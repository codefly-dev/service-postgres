package postgres

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ErrTransactionControl: a statement sent through a ReadTx or a WriteTx would
// end the transaction it runs in, or change the role it runs as.
var ErrTransactionControl = errors.New("postgres: a scoped transaction does not accept transaction-control or role-changing statements")

// checkStatement refuses, before it is sent, a statement that would end the
// scoped transaction or change its role: BEGIN, START TRANSACTION, COMMIT,
// END, ROLLBACK, ABORT, SAVEPOINT, RELEASE, PREPARE TRANSACTION, DISCARD,
// SET [SESSION | LOCAL] ROLE, SET SESSION AUTHORIZATION, and RESET of either
// or of ALL. The transaction's boundaries belong to the callback's return
// value, and its savepoints to Savepoint.
//
// It catches the mistake, by the statement's leading keywords. It is not a
// sandbox: set_config, a quoted "role", or a function that does any of this
// is not seen, and what such SQL can reach is fenced by the login's role
// memberships alone.
func checkStatement(sql string) error {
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
	return nil
}

// leadingKeywords returns the first count bare words of a statement in upper
// case, skipping white space and comments. A position holds "" once anything
// other than a bare word is reached.
func leadingKeywords(sql string, count int) []string {
	words := make([]string, count)
	position := 0
	for index := range words {
		position = skipSpaceAndComments(sql, position)
		start := position
		for position < len(sql) && isKeywordByte(sql[position]) {
			position++
		}
		if position == start {
			break
		}
		words[index] = strings.ToUpper(sql[start:position])
	}
	return words
}

func isKeywordByte(character byte) bool {
	return character == '_' || (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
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
