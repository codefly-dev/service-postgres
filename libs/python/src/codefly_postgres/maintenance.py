"""The boundary of work that belongs to no caller: a retention job, a
re-index, a cross-partition repair.

A Maintenance is wired separately from the request Store, on its own pool and
its own login, into the process that does that work and no other. Each
transaction assumes one explicit application role and clears every identity
setting, so a policy can authorize it by that role alone and never by an
identity a pooled connection happened to carry.

This is the Python counterpart of ``Maintenance`` in ``libs/go``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

import asyncpg

from .errors import MaintenanceNotQualifiedError
from .store import (
    ISOLATION_LEVELS,
    ROLE_REFUSED,
    ReadTx,
    Settings,
    TransactionTracer,
    WriteTx,
    _login,
    _open_pools,
    _Plan,
    _extra_settings_sql,
    _run,
)

T = TypeVar("T")

# The role the transaction runs as is the application role, it is no login,
# and neither it nor the login behind it could set row security aside: by
# attribute, by owning the database, or by owning a table whose row security is
# enabled and not forced (an owner is exempt from such a table's policies).
_QUALIFIED = """
SELECT current_user::text = $1::text AND NOT a.rolcanlogin
   AND NOT (a.rolsuper OR a.rolcreatedb OR a.rolcreaterole OR a.rolreplication OR a.rolbypassrls)
   AND NOT (l.rolsuper OR l.rolcreatedb OR l.rolcreaterole OR l.rolreplication OR l.rolbypassrls)
   AND d.datdba NOT IN (a.oid, l.oid)
   AND NOT EXISTS (
       SELECT FROM pg_catalog.pg_class c
        WHERE c.relkind IN ('r', 'p') AND c.relrowsecurity AND NOT c.relforcerowsecurity
          AND (pg_catalog.pg_has_role(a.oid, c.relowner, 'MEMBER')
            OR pg_catalog.pg_has_role(l.oid, c.relowner, 'MEMBER')))
  FROM pg_catalog.pg_roles a, pg_catalog.pg_roles l, pg_catalog.pg_database d
 WHERE a.rolname = current_user AND l.rolname = session_user AND d.datname = current_database()
"""


class Maintenance:
    """Build one in the maintenance process, from its own asyncpg pool. The
    caller owns the pool's lifecycle."""

    def __init__(
        self,
        pool: Any,
        application_role: str,
        *,
        settings: Settings = Settings(),
        operation_timeout: float | None = None,
        read_isolation: str = "",
        write_isolation: str = "",
        reject_nested: bool = False,
        tracer: TransactionTracer | None = None,
    ) -> None:
        if pool is None:
            raise ValueError("a maintenance Postgres pool is required")
        role = application_role
        if not isinstance(role, str) or not role or role != role.strip() or len(role.encode()) > 63 or "\x00" in role:
            raise ValueError("a valid Postgres application role is required")
        if role.lower() == "none":
            raise ValueError("a maintenance role must not be NONE: that is the login itself")
        settings.validate()
        if operation_timeout is not None and operation_timeout <= 0:
            raise ValueError("a Postgres operation timeout must be positive")
        for isolation in (read_isolation, write_isolation):
            if isolation and isolation not in ISOLATION_LEVELS:
                raise ValueError(f"unsupported Postgres isolation {isolation!r}")
        self._pool, self._role, self._settings = pool, role, settings
        self._operation_timeout = operation_timeout
        self._read_isolation, self._write_isolation = read_isolation, write_isolation
        self._reject_nested, self._tracer = reject_nested, tracer

    async def read(self, fn: Callable[[ReadTx], Awaitable[T]]) -> T:
        """Run fn in one read-only transaction as the application role and
        return its value."""
        return await _run(self, self._plan("read", self._read_isolation), fn, ReadTx)

    async def write(self, fn: Callable[[WriteTx], Awaitable[T]]) -> T:
        """Run fn in one read-write transaction as the application role and
        return its value once it committed."""
        return await _run(self, self._plan("write", self._write_isolation), fn, WriteTx)

    def _plan(self, access: str, isolation: str) -> _Plan:
        return _Plan(self._pool, access, self._role, isolation, self._bind, self._settings.partition, "maintenance")

    async def _bind(self, connection: Any) -> None:
        settings = self._settings
        try:
            # Cleared transaction-locally, including on a connection that
            # arrived with session defaults.
            await connection.execute(
                "SELECT set_config($1, '', true), set_config($2, '', true), set_config($3, '', true), "
                "set_config($4, '', true), set_config($5, '', true), set_config($6, '', true), "
                "set_config('role', $7, true)" + _extra_settings_sql(8, len(settings.extra), cleared=True),
                settings.partition, settings.user, settings.reach, settings.principal, settings.actor,
                settings.write_reach, self._role, *settings.extra,
            )
        except asyncpg.PostgresError as err:
            if err.sqlstate in ROLE_REFUSED:
                raise MaintenanceNotQualifiedError(f"this login may not assume the maintenance role: {err}") from err
            raise
        # Asked in every transaction: the pool reconnects, and a membership or
        # an attribute can change under a connection that stays open.
        if await connection.fetchval(_QUALIFIED, self._role) is not True:
            raise MaintenanceNotQualifiedError(
                "maintenance requires a restricted login and a NOLOGIN application role that owns neither the "
                "database nor a table whose row security is not forced"
            )


async def open_maintenance(
    connection: str,
    application_role: str,
    *,
    min_size: int = 1,
    max_size: int = 4,
    pool_options: dict[str, Any] | None = None,
    **options: Any,
) -> tuple[Maintenance, Callable[[], Awaitable[None]]]:
    """Open the maintenance pool and return the Maintenance with the coroutine
    function that closes it. The connection must name its login and select no
    startup role."""
    pool_options = dict(pool_options or {})
    if not _login(connection, pool_options):
        raise ValueError("the maintenance connection must name its login")
    Maintenance(object(), application_role, **options)  # validated before a pool is opened
    (pool,) = await _open_pools((connection,), min_size, max_size, pool_options)
    return Maintenance(pool, application_role, **options), pool.close
