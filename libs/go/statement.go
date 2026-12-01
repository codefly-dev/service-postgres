package postgres

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ErrTransactionControl: a statement sent through a ReadTx or a WriteTx would
// end the transaction it runs in, change the role it runs as, or leave a
// temporary table on the pooled connection.
var ErrTransactionControl = errors.New("postgres: a scoped transaction does not accept transaction-control or role-changing statements")

// checkStatement refuses, before it is sent, a statement that would end the
// scoped transaction or change its role: BEGIN, START TRANSACTION, COMMIT,
// END, ROLLBACK, ABORT, SAVEPOINT, RELEASE, PREPARE TRANSACTION, DISCARD,
// SET [SESSION | LOCAL] ROLE, SET SESSION AUTHORIZATION, and RESET of either
// or of ALL. The transaction's boundaries belong to the callback's return
// value, and its savepoints to Savepoint.
//
// It also refuses CREATE TEMPORARY TABLE without ON COMMIT DROP. Such a table
// outlives the transaction on its connection, which goes back to the pool: the
// next caller of that connection, of any partition, could read it.
//
// A function body written BEGIN ATOMIC ... END is refused as well, because its
// inner semicolons read as statement ends; write the body dollar-quoted.
//
// It catches the mistake, by the leading keywords of each statement in the
// string. It is not a sandbox: set_config, a quoted "role", or a function that
// does any of this is not seen, and what such SQL can reach is fenced by the
// login's role memberships alone.
func checkStatement(sql string) error {
	for _, start := range statementStarts(sql) {
		if err := checkLeadingKeywords(sql[start:]); err != nil {
			return err
		}
	}
	return nil
}

// statementStarts returns where each statement of a string begins: its start,
// and after every semicolon that is not inside a string constant, a quoted
// identifier, a dollar-quoted body or a comment. An argument-less Exec uses the
// simple protocol, which runs every statement of the string.
func statementStarts(sql string) []int {
	starts := []int{0}
	for position := 0; position < len(sql); {
		switch character := sql[position]; {
		case character == ';':
			position++
			starts = append(starts, position)
		case character == '\'' || character == '"':
			// E'...' is the one constant in which a backslash escapes a quote.
			// An e that ends a name (name'...') does not make one.
			escapes := character == '\'' && position > 0 && (sql[position-1] == 'E' || sql[position-1] == 'e') &&
				(position < 2 || !isWordByte(sql[position-2]))
			for position++; position < len(sql); position++ {
				if escapes && sql[position] == '\\' {
					position++
				} else if sql[position] == character {
					if position+1 < len(sql) && sql[position+1] == character {
						position++ // a doubled quote is the quote itself
					} else {
						break
					}
				}
			}
			position++
		case character == '$' && (position == 0 || !isWordByte(sql[position-1])):
			end := position + 1
			for end < len(sql) && isWordByte(sql[end]) && sql[end] != '$' && sql[end] != '.' {
				end++
			}
			if end >= len(sql) || sql[end] != '$' {
				position++ // a parameter such as $1, not a dollar quote
				break
			}
			tag := sql[position : end+1]
			if closing := strings.Index(sql[end+1:], tag); closing >= 0 {
				position = end + 1 + closing + len(tag)
			} else {
				position = len(sql)
			}
		case strings.HasPrefix(sql[position:], "--") || strings.HasPrefix(sql[position:], "/*"):
			position = max(skipSpaceAndComments(sql, position), position+2)
		default:
			position++
		}
	}
	return starts
}

func checkLeadingKeywords(sql string) error {
	words := leadingKeywords(sql, 4)
	refused := false
	switch words[0] {
	case "BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "DISCARD":
		refused = true
	case "PREPARE":
		refused = words[1] == "TRANSACTION"
	case "SET":
		target := words[1:]
		if (target[0] == "SESSION" || target[0] == "LOCAL") && target[1] != "AUTHORIZATION" {
			target = target[1:]
		}
		refused = target[0] == "ROLE" || (target[0] == "SESSION" && target[1] == "AUTHORIZATION")
	case "RESET":
		refused = words[1] == "ROLE" || words[1] == "ALL" || (words[1] == "SESSION" && words[2] == "AUTHORIZATION")
	}
	if refused {
		return fmt.Errorf("%w: %s", ErrTransactionControl, strings.TrimSpace(strings.Join(words[:2], " ")))
	}
	if words[0] == "CREATE" {
		kind := words[1:]
		if kind[0] == "GLOBAL" || kind[0] == "LOCAL" {
			kind = kind[1:]
		}
		if (kind[0] == "TEMP" || kind[0] == "TEMPORARY") && kind[1] == "TABLE" && !onCommitDrop.MatchString(sql) {
			return fmt.Errorf("%w: a temporary table must be created ON COMMIT DROP, or it stays on the pooled connection for the next caller", ErrTransactionControl)
		}
	}
	return nil
}

var onCommitDrop = regexp.MustCompile(`(?i)\bON\s+COMMIT\s+DROP\b`)

// leadingKeywords returns the first count bare words of a statement in upper
// case, skipping white space and comments. A position holds "" once anything
// other than a bare word is reached.
func leadingKeywords(sql string, count int) []string {
	words := make([]string, count)
	position := 0
	for index := range words {
		position = skipSpaceAndComments(sql, position)
		start := position
		for position < len(sql) && isWordByte(sql[position]) {
			position++
		}
		if position == start {
			break
		}
		words[index] = strings.ToUpper(sql[start:position])
	}
	return words
}

// isWordByte is wider than a keyword's letters on purpose: role2, role.x and
// role$x are names of their own, not the keyword ROLE.
func isWordByte(character byte) bool {
	return character == '_' || character == '.' || character == '$' ||
		(character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9')
}

func skipSpaceAndComments(sql string, position int) int {
	for position < len(sql) {
		switch {
		case strings.ContainsRune(" \t\r\n\f\v;", rune(sql[position])):
			position++
		case strings.HasPrefix(sql[position:], "--"):
			end := strings.IndexByte(sql[position:], '\n')
			if end < 0 {
				return len(sql)
			}
			position += end + 1
		case strings.HasPrefix(sql[position:], "/*"):
			// Postgres block comments nest.
			depth := 0
			for position < len(sql) {
				if strings.HasPrefix(sql[position:], "/*") {
					depth++
					position += 2
				} else if strings.HasPrefix(sql[position:], "*/") {
					depth--
					position += 2
					if depth == 0 {
						break
					}
				} else {
					position++
				}
			}
		default:
			return position
		}
	}
	return position
}

// refusedRow is the pgx.Row of a QueryRow that was never sent.
type refusedRow struct{ err error }

func (row refusedRow) Scan(...any) error { return row.err }

var _ pgx.Row = refusedRow{}
