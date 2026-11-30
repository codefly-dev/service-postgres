"""Refuse, before it is sent, a statement that would end the scoped transaction
or change its role.

It catches the mistake, by the statement's leading keywords. It is not a
sandbox: ``set_config``, a quoted ``"role"``, a second statement after a ``;``
or a function that does any of this is not seen, and what such SQL can reach is
fenced by the login's role memberships alone.
"""

from .errors import TransactionControlError

_ALWAYS = {"BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "DISCARD"}
_SPACE = " \t\r\n\f\v;"


def check_statement(sql: str) -> None:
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
        while position < len(sql) and (sql[position] == "_" or (sql[position].isascii() and sql[position].isalpha())):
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
