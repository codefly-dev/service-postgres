"""Synchronous, library-owned transactions for existing psycopg 3 consumers.

Install ``codefly-postgres[psycopg]``. Async callers can use ``asyncio.to_thread``
around a complete operation; cancellation of that await does not cancel the
worker's transaction. Never pass a transaction handle between threads.
"""

from __future__ import annotations

import contextlib
import contextvars
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any, TypeVar

import psycopg
from psycopg.pq import TransactionStatus
from psycopg_pool import ConnectionPool

from .errors import (
    MaintenanceNotQualifiedError,
    NestedTransactionError,
    TransactionAbortedError,
    TransactionClosedError,
)
from .maintenance import Maintenance as AsyncMaintenance, _QUALIFIED
from .statement import check_statement
from .store import ROLE_REFUSED, Settings, _login

T = TypeVar("T")
Parameters = Sequence[Any] | Mapping[str, Any] | None
_open: contextvars.ContextVar[tuple[object, ...]] = contextvars.ContextVar("psycopg_maintenance_open", default=())
# This is the library's fixed qualification query, not application SQL. Only
# its one parameter marker differs between the two drivers.
_QUALIFIED_PSYCOPG = _QUALIFIED.replace("$1", "%s")


class ReadTx:
    """A callback's read transaction, using psycopg's %s / %(name)s parameters.

    Results are tuples. No cursor or underlying connection escapes the handle.
    """

    def __init__(self, connection: psycopg.Connection) -> None:
        self._connection: psycopg.Connection | None = connection

    def _cursor(self, statement: str, parameters: Parameters):
        if self._connection is None:
            raise TransactionClosedError("this transaction has ended")
        check_statement(statement)
        return self._connection.execute(statement, parameters)

    def fetch(self, statement: str, parameters: Parameters = None) -> list[tuple]:
        with self._cursor(statement, parameters) as cursor:
            return cursor.fetchall()

    def fetchrow(self, statement: str, parameters: Parameters = None) -> tuple | None:
        with self._cursor(statement, parameters) as cursor:
            return cursor.fetchone()

    def fetchval(self, statement: str, parameters: Parameters = None, *, column: int = 0) -> Any:
        row = self.fetchrow(statement, parameters)
        return row[column] if row is not None else None


class WriteTx(ReadTx):
    """A read-write transaction that ends only when its callback returns."""

    def execute(self, statement: str, parameters: Parameters = None) -> str:
        with self._cursor(statement, parameters) as cursor:
            return cursor.statusmessage or ""

    @contextlib.contextmanager
    def savepoint(self) -> Iterator[None]:
        if self._connection is None:
            raise TransactionClosedError("this transaction has ended")
        # psycopg owns savepoint naming, rollback and release within our outer
        # transaction. The handle still belongs to that outer transaction.
        with self._connection.transaction():
            yield


class Maintenance:
    """One restricted application role, shared safely by synchronous workers.

    Construct with open_maintenance. The library owns the pool and all role,
    identity-setting and transaction handling. No caller identity is invented.
    """

    def __init__(self, pool: ConnectionPool, role: str, settings: Settings, reject_nested: bool) -> None:
        self._pool, self._role, self._settings = pool, role, settings
        self._reject_nested = reject_nested

    def read(self, fn: Callable[[ReadTx], T]) -> T:
        return self._run(fn, ReadTx, "READ ONLY")

    def write(self, fn: Callable[[WriteTx], T]) -> T:
        return self._run(fn, WriteTx, "READ WRITE")

    def _run(self, fn, handle, access):
        opened = _open.get()
        if self._reject_nested and self in opened:
            raise NestedTransactionError("pass the open transaction to the nested operation")
        token = _open.set((*opened, self))
        try:
            with self._pool.connection() as connection, connection.transaction():
                connection.execute("SET TRANSACTION " + access)
                self._bind(connection)
                tx = handle(connection)
                try:
                    result = fn(tx)
                    if connection.info.transaction_status == TransactionStatus.INERROR:
                        raise TransactionAbortedError("a failed statement was swallowed without a savepoint")
                    return result
                finally:
                    tx._connection = None
        finally:
            _open.reset(token)

    def _bind(self, connection: psycopg.Connection) -> None:
        s = self._settings
        try:
            connection.execute(
                "SELECT set_config(%s, '', true), set_config(%s, '', true), set_config(%s, '', true), "
                "set_config(%s, '', true), set_config(%s, '', true), set_config(%s, '', true), "
                "set_config('role', %s, true)" + ", set_config(%s, '', true)" * len(s.extra),
                (s.partition, s.user, s.reach, s.principal, s.actor, s.write_reach, self._role, *s.extra),
            )
        except psycopg.Error as err:
            if err.sqlstate in ROLE_REFUSED:
                raise MaintenanceNotQualifiedError("this login may not assume the maintenance role") from err
            raise
        with connection.execute(_QUALIFIED_PSYCOPG, (self._role,)) as cursor:
            row = cursor.fetchone()
        if row is None or row[0] is not True:
            raise MaintenanceNotQualifiedError("maintenance requires a restricted login and NOLOGIN role")


def open_maintenance(
    connection: str,
    application_role: str,
    *,
    settings: Settings = Settings(),
    min_size: int = 1,
    max_size: int = 4,
    timeout: float = 5,
    connect_timeout: int = 5,
    statement_timeout: int = 5000,
    reject_nested: bool = True,
) -> tuple[Maintenance, Callable[[], None]]:
    """Open and qualify a psycopg pool; return Maintenance and its closer.

    timeout bounds pool acquisition, connect_timeout connection establishment
    (seconds), and statement_timeout each database statement (milliseconds).
    The connection is an explicit URL with a login and no startup role.
    """
    if not _login(connection, {}):
        raise ValueError("the maintenance connection must name its login")
    # Share the existing role/setting validation with the async boundary.
    AsyncMaintenance(object(), application_role, settings=settings)
    if timeout <= 0 or connect_timeout <= 0 or statement_timeout <= 0:
        raise ValueError("Postgres timeouts must be positive")

    def configure(conn):
        conn.execute("SELECT set_config('statement_timeout', %s, false)", (str(statement_timeout),))

    pool = ConnectionPool(
        connection, min_size=min_size, max_size=max_size, timeout=timeout,
        kwargs={"autocommit": True, "connect_timeout": connect_timeout},
        configure=configure, open=False,
    )
    try:
        pool.open(wait=True, timeout=timeout)
        maintenance = Maintenance(pool, application_role, settings, reject_nested)
        maintenance.read(lambda tx: None)
        return maintenance, pool.close
    except BaseException:
        pool.close()
        raise
