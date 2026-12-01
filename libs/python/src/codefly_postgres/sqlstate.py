"""The SQLSTATEs an application branches on. Each helper looks through
``__cause__``, ``__context__`` and exception groups."""

from __future__ import annotations

import asyncpg


def _reported(err: BaseException | None, seen: set[int] | None = None) -> asyncpg.PostgresError | None:
    seen = set() if seen is None else seen
    while err is not None and id(err) not in seen:
        seen.add(id(err))
        if isinstance(err, asyncpg.PostgresError) and err.sqlstate:
            return err
        if isinstance(err, BaseExceptionGroup):
            for inner in err.exceptions:
                if (found := _reported(inner, seen)) is not None:
                    return found
        # ``raise ... from None`` says the earlier error is not this one's cause.
        err = err.__cause__ or (None if err.__suppress_context__ else err.__context__)
    return None


def sqlstate(err: BaseException | None) -> str:
    """The SQLSTATE the server reported, or "" when err carries none: a
    connection failure, a timeout, an application error."""
    reported = _reported(err)
    return reported.sqlstate or "" if reported else ""


def _violated(err, state: str, constraint: str | None) -> bool:
    reported = _reported(err)
    return bool(reported) and reported.sqlstate == state and (not constraint or getattr(reported, "constraint_name", None) == constraint)


def is_unique_violation(err: BaseException | None, constraint: str | None = None) -> bool:
    return _violated(err, "23505", constraint)


def is_foreign_key_violation(err: BaseException | None, constraint: str | None = None) -> bool:
    return _violated(err, "23503", constraint)


def is_check_violation(err: BaseException | None, constraint: str | None = None) -> bool:
    return _violated(err, "23514", constraint)


def is_not_null_violation(err: BaseException | None, column: str | None = None) -> bool:
    reported = _reported(err)
    return bool(reported) and reported.sqlstate == "23502" and (not column or getattr(reported, "column_name", None) == column)


def is_serialization_failure(err: BaseException | None) -> bool:
    """40001: the transaction lost to a concurrent one and was rolled back."""
    return sqlstate(err) == "40001"


def is_deadlock_detected(err: BaseException | None) -> bool:
    """40P01: the server chose this transaction as a deadlock's victim."""
    return sqlstate(err) == "40P01"


def is_retryable(err: BaseException | None) -> bool:
    """A failure the server says left nothing behind and may succeed if the
    whole transaction runs again. Never true of a connection that dropped,
    because a commit that was sent on it may have happened."""
    return is_serialization_failure(err) or is_deadlock_detected(err)


def is_insufficient_privilege(err: BaseException | None) -> bool:
    """42501. That is two things the server does not tell apart by code: a row
    policy refused a written row (a caller reaching outside its Binding), or
    the role holds no privilege on the object (a missing grant). Do not report
    every 42501 as the first."""
    return sqlstate(err) == "42501"
