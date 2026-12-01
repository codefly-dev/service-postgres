"""Refuse, before it is sent, a statement that would end the scoped transaction,
change its role, or leave a temporary table on the pooled connection.

A function body written ``BEGIN ATOMIC ... END`` is refused as well, because
its inner semicolons read as statement ends; write the body dollar-quoted.

It catches the mistake, by the leading keywords of each statement in the
string. It is not a sandbox: ``set_config``, a quoted ``"role"`` or a function
that does any of this is not seen, and what such SQL can reach is fenced by the
login's role memberships alone.
"""

import re

from .errors import TransactionControlError

_ALWAYS = {"BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "DISCARD"}
_SPACE = " \t\r\n\f\v;"
_ON_COMMIT_DROP = re.compile(r"\bON\s+COMMIT\s+DROP\b", re.IGNORECASE)


def check_statement(sql: str) -> None:
    for start in _statement_starts(sql):
        _check_leading_keywords(sql[start:])


def _statement_starts(sql: str) -> list[int]:
    """Where each statement of a string begins: its start, and after every
    semicolon that is not inside a string constant, a quoted identifier, a
    dollar-quoted body or a comment."""
    starts = [0]
    position = 0
    while position < len(sql):
        character = sql[position]
        if character == ";":
            position += 1
            starts.append(position)
        elif character in "'\"":
            # E'...' is the one constant in which a backslash escapes a quote.
            # An e that ends a name (name'...') does not make one.
            escapes = (
                character == "'" and position > 0 and sql[position - 1] in "Ee"
                and (position < 2 or not _is_word(sql[position - 2]))
            )
            position += 1
            while position < len(sql):
                if escapes and sql[position] == "\\":
                    position += 1
                elif sql[position] == character:
                    if sql.startswith(character, position + 1):
                        position += 1  # a doubled quote is the quote itself
                    else:
                        break
                position += 1
            position += 1
        elif character == "$" and (position == 0 or not _is_word(sql[position - 1])):
            end = position + 1
            while end < len(sql) and _is_word(sql[end]) and sql[end] not in "$.":
                end += 1
            if end >= len(sql) or sql[end] != "$":
                position += 1  # a parameter such as $1, not a dollar quote
                continue
            tag = sql[position : end + 1]
            closing = sql.find(tag, end + 1)
            position = len(sql) if closing < 0 else closing + len(tag)
        elif sql.startswith(("--", "/*"), position):
            position = max(_skip_space_and_comments(sql, position), position + 2)
        else:
            position += 1
    return starts


def _is_word(character: str) -> bool:
    # Wider than a keyword's letters on purpose: role2, role.x and role$x are
    # names of their own, not the keyword ROLE.
    return character in "_.$" or (character.isascii() and character.isalnum())


def _check_leading_keywords(sql: str) -> None:
    words = _leading_keywords(sql, 4)
    refused = False
    if words[0] in _ALWAYS:
        refused = True
    elif words[0] == "PREPARE":
        refused = words[1] == "TRANSACTION"
    elif words[0] == "SET":
        target = words[1:]
        if target[0] in ("SESSION", "LOCAL") and target[1] != "AUTHORIZATION":
            target = target[1:]
        refused = target[0] == "ROLE" or (target[0] == "SESSION" and target[1] == "AUTHORIZATION")
    elif words[0] == "RESET":
        refused = words[1] in ("ROLE", "ALL") or (words[1] == "SESSION" and words[2] == "AUTHORIZATION")
    if words[0] == "CREATE":
        kind = words[2:] if words[1] in ("GLOBAL", "LOCAL") else words[1:]
        if kind[0] in ("TEMP", "TEMPORARY") and kind[1] == "TABLE" and not _ON_COMMIT_DROP.search(sql):
            # A temporary table outlives the transaction on its connection,
            # and the next caller of that connection can read it.
            raise TransactionControlError(
                "a temporary table in a scoped transaction must be created ON COMMIT DROP: "
                "it would stay on the pooled connection for the next caller"
            )
    if refused:
        raise TransactionControlError(
            "a scoped transaction does not accept transaction-control or role-changing statements: "
            + " ".join(words[:2]).strip()
        )


def _leading_keywords(sql: str, count: int) -> list[str]:
    words = [""] * count
    position = 0
    for index in range(count):
        position = _skip_space_and_comments(sql, position)
        start = position
        while position < len(sql) and _is_word(sql[position]):
            position += 1
        if position == start:
            break
        words[index] = sql[start:position].upper()
    return words


def _skip_space_and_comments(sql: str, position: int) -> int:
    while position < len(sql):
        if sql[position] in _SPACE:
            position += 1
        elif sql.startswith("--", position):
            end = sql.find("\n", position)
            if end < 0:
                return len(sql)
            position = end + 1
        elif sql.startswith("/*", position):
            depth = 0  # Postgres block comments nest.
            while position < len(sql):
                if sql.startswith("/*", position):
                    depth += 1
                    position += 2
                elif sql.startswith("*/", position):
                    depth -= 1
                    position += 2
                    if depth == 0:
                        break
                else:
                    position += 1
        else:
            return position
    return position
