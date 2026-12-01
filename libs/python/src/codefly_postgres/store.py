"""The request-time database boundary of a row-confined store.

A Store binds every transaction to one Binding: the partition, the reach and
the principal as transaction-local settings, and the mode and the access as a
database role assumed for the transaction. It is one object per process and
holds no identity; the identity arrives with each call, from the Binder.

This is the Python counterpart of ``Store`` in ``libs/go``: the same settings,
the same roles, the same statement, so a table protected for one is protected
for the other.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import inspect
import json
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

import psycopg
import psycopg.sql
from psycopg.conninfo import conninfo_to_dict
from psycopg_pool import AsyncConnectionPool

from .binding import Access, Binding, Roles, normalize_binding
from .errors import (
    ModeNotGrantedError,
    NestedTransactionError,
    NoBindingError,
    ReadOnlyError,
    TransactionAbortedError,
    TransactionClosedError,
    UnauthenticatedError,
    UnauthorizedError,
)
from .retry import attempt_var
from .statement import check_statement

T = TypeVar("T")

ISOLATION_LEVELS = ("read committed", "repeatable read", "serializable")
# Bounds the rollback of a transaction whose own deadline has already passed.
ROLLBACK_TIMEOUT = 5.0

Binder = Callable[[], "Binding | Awaitable[Binding]"]


@dataclass(frozen=True)
class Settings:
    """The transaction-local settings the policies read. The defaults are the
    ones package rowscope's policies and the Go library use."""

    partition: str = "codefly.current_tenant_id"
    user: str = "codefly.current_user_id"
    reach: str = "codefly.current_scopes"
    principal: str = "codefly.current_principal"
    actor: str = "codefly.current_actor"
    write_reach: str = "codefly.current_write_scopes"

    def validate(self) -> None:
        names = [self.partition, self.user, self.reach, self.principal, self.actor, self.write_reach]
        if len(set(names)) != len(names):
            raise ValueError("a binding setting is used twice")
        for name in names:
            segments = name.split(".")
            if len(segments) < 2 or not all(
                segment and segment.isascii() and segment.replace("_", "a").isalnum() for segment in segments
            ):
                raise ValueError(f"setting {name!r} must be namespaced and contain only letters, digits and underscores")


@dataclass(frozen=True)
class TransactionInfo:
    """What is known of a transaction before it begins. Nothing in it
    identifies a tenant, a principal or a row: all of it is safe as a metric
    label."""

    access: str  # "read" or "write"
    role: str  # the role assumed, which names the mode and the access
    isolation: str  # "" is the database's default
    attempt: int  # 1, or the attempt number under retry
    nested: bool  # opened inside another transaction of the same store
    boundary: str = "store"


@dataclass
class TransactionResult:
    """How a transaction ended and where its time went, in seconds."""

    info: TransactionInfo
    error: BaseException | None = None  # None is a commit
    committed: bool = False  # true only when the database acknowledged it
    begin: float = 0.0  # the wait for a pooled connection, and BEGIN
    bind: float = 0.0  # the statement that installs the Binding
    work: float = 0.0  # the callback
    commit: float = 0.0
    total: float = 0.0  # also covers the rollback


class TransactionTracer(Protocol):
    """Observes every transaction of a Store: the envelope, not the statements
    inside it."""

    def transaction_start(self, info: TransactionInfo) -> None: ...

    def transaction_end(self, result: TransactionResult) -> None: ...


class ReadTx:
    """One bound, read-only transaction. It lives for the callback."""

    def __init__(self, connection: Any, partition_setting: str) -> None:
        self._connection = connection
        self._partition_setting = partition_setting
        self._savepoints = 0
        self._closed = False

    def _open_connection(self) -> Any:
        if self._closed:
            raise TransactionClosedError("this transaction has ended; its connection is back in the pool")
        return self._connection

    async def query(self, sql: Any, params: Any = None, *, row_factory: Any = None):
        """Send one statement and return its cursor (``fetchall``, ``fetchone``,
        ``rowcount``). sql is a string or a ``psycopg.sql`` composition."""
        connection = self._open_connection()
        if isinstance(sql, psycopg.sql.Composable):
            sql = sql.as_string(connection)
        elif isinstance(sql, bytes):
            sql = sql.decode()
        check_statement(sql)
        cursor = connection.cursor(row_factory=row_factory) if row_factory else connection.cursor()
        return await cursor.execute(sql, params)

    def pipeline(self):
        """Send the statements issued inside ``async with tx.pipeline():`` in
        one round trip. Their cursors are readable once the block exits."""
        return self._open_connection().pipeline()


class WriteTx(ReadTx):
    """One bound, read-write transaction. A writer may query to enforce
    invariants; what it reads is what its write role reads."""

    async def execute(self, sql: str, params: Any = None):
        return await self.query(sql, params)

    @contextlib.asynccontextmanager
    async def savepoint(self) -> AsyncIterator[None]:
        """Run the block inside a savepoint. When it raises, what it wrote is
        undone, the transaction stays usable with the same role and settings,
        and the exception propagates for the caller to handle. Savepoints
        nest."""
        connection = self._open_connection()
        self._savepoints += 1
        # The name is this package's own nesting depth: nothing of the caller's.
        name = f"codefly_savepoint_{self._savepoints}"
        try:
            await connection.execute(f"SAVEPOINT {name}")
            try:
                yield
            except BaseException:
                await connection.execute(f"ROLLBACK TO SAVEPOINT {name}")
                await connection.execute(f"RELEASE SAVEPOINT {name}")
                raise
            await connection.execute(f"RELEASE SAVEPOINT {name}")
        finally:
            self._savepoints -= 1

    async def scoped_advisory_lock(self, namespace: str, *components: str) -> None:
        """Serialize a logical resource inside the bound partition until the
        transaction ends. The key is computed exactly as the Go library's, so
        a Go and a Python service contend for the same lock."""
        namespace = namespace.strip()
        if not namespace:
            raise ValueError("a scoped advisory lock requires a namespace")
        await self._open_connection().execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array("
            "NULLIF(current_setting(%s, true), ''), %s::text, %s::jsonb)::text, 0))",
            (self._partition_setting, namespace, json.dumps(list(components)) if components else "null"),
        )


@dataclass(frozen=True)
class _Plan:
    pool: Any
    access: str
    role: str
    isolation: str
    settings: tuple[Any, ...]


@dataclass(frozen=True)
class Capability:
    """An opaque Binding for work that has no call to derive one from: a job
    replaying the Binding its admission recorded. One Store never honours
    another's."""

    _store: "Store"
    _binding: Binding = field(repr=False)

    @contextlib.contextmanager
    def bound(self):
        """Bind the capability to the calls made inside the ``with`` block."""
        token = _capability.set(self)
        try:
            yield
        finally:
            _capability.reset(token)


_capability: contextvars.ContextVar[Capability | None] = contextvars.ContextVar("codefly_postgres_capability", default=None)


@dataclass(eq=False)
class _OpenTransaction:
    store: "Store"
    # Set when the callback returns: a task it started and that outlives it
    # copied the context, and no longer runs inside an open transaction.
    ended: bool = False


_open: contextvars.ContextVar[tuple[_OpenTransaction, ...]] = contextvars.ContextVar("codefly_postgres_open", default=())


class Store:
    """Build one per process, at the composition root, from the reader's and
    the writer's pool. Both pools must be opened with ``autocommit=True``
    (``open_store`` does): the Store sends BEGIN, COMMIT and ROLLBACK itself.
    The caller owns the pools' lifecycle and that their logins hold no table
    privilege of their own."""

    def __init__(
        self,
        reader: Any,
        writer: Any,
        binder: Binder,
        roles: Roles,
        *,
        settings: Settings = Settings(),
        operation_timeout: float | None = None,
        read_isolation: str = "",
        write_isolation: str = "",
        reject_nested: bool = False,
        tracer: TransactionTracer | None = None,
    ) -> None:
        if reader is None or writer is None:
            raise ValueError("a read-only and a read-write Postgres pool are required")
        if not callable(binder):
            raise ValueError("a Postgres binder is required")
        roles.validate()
        settings.validate()
        if operation_timeout is not None and operation_timeout <= 0:
            raise ValueError("a Postgres operation timeout must be positive")
        for isolation in (read_isolation, write_isolation):
            if isolation and isolation not in ISOLATION_LEVELS:
                raise ValueError(f"unsupported Postgres isolation {isolation!r}")
        self._reader, self._writer, self._binder, self._roles = reader, writer, binder, roles
        self._settings, self._operation_timeout = settings, operation_timeout
        self._read_isolation, self._write_isolation = read_isolation, write_isolation
        self._reject_nested, self._tracer = reject_nested, tracer

    async def read(self, fn: Callable[[ReadTx], Awaitable[T]]) -> T:
        """Run fn in one read-only transaction bound to the call's Binding and
        return its value. The transaction assumes the read role of the
        Binding's mode, whatever its access."""
        binding = await self._bind()
        return await self._run(self._read_plan(binding), fn, ReadTx)

    async def write(self, fn: Callable[[WriteTx], Awaitable[T]]) -> T:
        """Run fn in one read-write transaction bound to the call's Binding and
        return its value once it committed. A READ binding is ReadOnlyError."""
        binding = await self._bind()
        return await self._run(self._write_plan(binding), fn, WriteTx)

    def capability(self, binding: Binding) -> Capability:
        """Validate binding and return it as an opaque capability of this
        Store. One no transaction of this Store could honour is refused here,
        not where it is replayed."""
        normalized = normalize_binding(binding)
        try:
            self._read_plan(normalized)
        except ModeNotGrantedError:
            self._write_plan(normalized)
        return Capability(self, normalized)

    async def verify_roles(self) -> None:
        """Check, against the database, that each pool's login can assume the
        roles this Store names for it. Each is assumed in a transaction that is
        rolled back, exactly as a bound transaction does. Call it at startup or
        from a readiness probe: a role that was renamed, never created or never
        granted is found there, as ModeNotGrantedError naming the pool and the
        role. It proves the logins hold enough, not that they hold no more."""
        refused: list[str] = []
        async with _deadline(self._operation_timeout):
            for name, pool, roles in (
                ("reader", self._reader, (self._roles.strict_read, self._roles.privileged_read)),
                ("writer", self._writer, (self._roles.strict_write, self._roles.privileged_write)),
            ):
                for role in filter(None, roles):
                    async with pool.connection() as connection:
                        _require_autocommit(connection)
                        await connection.execute("BEGIN READ ONLY")
                        try:
                            await connection.execute("SELECT set_config('role', %s, true)", (role,))
                        except psycopg.Error as err:
                            if err.sqlstate not in ("42501", "22023"):
                                raise
                            refused.append(f"the {name} login and role {role!r}: {err}")
                        finally:
                            await _rollback(connection)
        if refused:
            raise ModeNotGrantedError("; ".join(refused))

    async def _bind(self) -> Binding:
        capability = _capability.get()
        if capability is not None and capability._store is self:
            return normalize_binding(capability._binding)
        try:
            binding = self._binder()
            if inspect.isawaitable(binding):
                binding = await binding
        except (UnauthenticatedError, UnauthorizedError):
            raise  # already says who or what was refused
        except Exception as err:
            raise NoBindingError("no binding on this call") from err
        return normalize_binding(binding)

    def _read_plan(self, binding: Binding) -> _Plan:
        role = self._roles.read(binding.mode)
        if not role:
            raise ModeNotGrantedError("this store names no read role for the binding's mode")
        return _Plan(self._reader, "read", role, self._read_isolation, self._bound(binding, role, ()))

    def _write_plan(self, binding: Binding) -> _Plan:
        if binding.access is not Access.READ_WRITE:
            raise ReadOnlyError("this binding may not write")
        role = self._roles.write(binding.write_mode)
        if not role:
            raise ModeNotGrantedError("this store names no write role for the binding's write mode")
        return _Plan(self._writer, "write", role, self._write_isolation, self._bound(binding, role, binding.write_reach))

    def _bound(self, binding: Binding, role: str, write_reach: tuple[str, ...]) -> tuple[Any, ...]:
        settings = self._settings
        return (
            settings.partition, binding.partition,
            # The setting older policies read keeps its bare value.
            settings.user, binding.principal.partition(":")[2],
            settings.reach, ",".join(binding.reach),
            settings.principal, binding.principal,
            settings.actor, binding.actor,
            role,
            # Installed in every transaction and empty in a read one, so a
            # write policy that reads it fails closed there.
            settings.write_reach, ",".join(write_reach),
        )

    async def _run(self, plan: _Plan, fn: Callable[[Any], Awaitable[T]], tx_type: type) -> T:
        if not callable(fn):
            raise ValueError("a transaction callback is required")
        nested = any(entry.store is self and not entry.ended for entry in _open.get())
        if nested and self._reject_nested:
            raise NestedTransactionError(
                "a transaction of this store is already open on this call; pass its ReadTx or WriteTx instead of opening another"
            )
        result = TransactionResult(TransactionInfo(plan.access, plan.role, plan.isolation, attempt_var.get(), nested))
        if self._tracer is not None:
            self._tracer.transaction_start(result.info)
        started = time.monotonic()
        try:
            async with _deadline(self._operation_timeout):
                return await self._execute(plan, fn, tx_type, result)
        except BaseException as err:
            result.error = err
            raise
        finally:
            result.total = time.monotonic() - started
            if self._tracer is not None:
                self._tracer.transaction_end(result)

    async def _execute(self, plan: _Plan, fn, tx_type: type, result: TransactionResult):
        mark = time.monotonic()
        async with plan.pool.connection() as connection:
            _require_autocommit(connection)
            begin = "BEGIN READ ONLY" if plan.access == "read" else "BEGIN READ WRITE"
            if plan.isolation:
                begin += " ISOLATION LEVEL " + plan.isolation.upper()
            await connection.execute(begin)
            result.begin = time.monotonic() - mark
            try:
                mark = time.monotonic()
                await _install_binding(connection, plan.settings)
                result.bind = time.monotonic() - mark
                mark = time.monotonic()
                entry = _OpenTransaction(self)
                token = _open.set(_open.get() + (entry,))
                tx = tx_type(connection, self._settings.partition)
                try:
                    value = await fn(tx)
                finally:
                    # The handle dies with the callback: a task that kept it
                    # must not reach a connection that now serves someone else.
                    tx._closed = entry.ended = True
                    _open.reset(token)
                    result.work = time.monotonic() - mark
            except BaseException as err:
                if (undo := await _rollback(connection)) is not None:
                    err.add_note(f"the rollback also failed: {undo!r}")
                raise
            mark = time.monotonic()
            try:
                committed = await connection.execute("COMMIT")
            except BaseException:
                # The commit did not come back: whether it happened is unknown,
                # and this connection is not reused to find out.
                await _rollback(connection)
                raise
            finally:
                result.commit = time.monotonic() - mark
            # In a transaction a failed statement aborted, COMMIT is answered
            # with ROLLBACK and no error.
            if committed.statusmessage != "COMMIT":
                raise TransactionAbortedError(
                    "a statement failed and the callback returned normally: the transaction was rolled back"
                )
            result.committed = True
            return value


async def _install_binding(connection: Any, settings: tuple[Any, ...]) -> None:
    """The one statement that binds a transaction: six transaction-local
    settings and the role, which is SET LOCAL ROLE with the name as a
    parameter."""
    try:
        await connection.execute(
            "SELECT set_config(%s, %s, true), set_config(%s, %s, true), set_config(%s, %s, true), "
            "set_config(%s, %s, true), set_config(%s, %s, true), set_config('role', %s, true), "
            "set_config(%s, %s, true)",
            settings,
        )
    except psycopg.Error as err:
        # 42501: the login is not a member of the role with SET. 22023: there
        # is no such role. Either way it is not this login's to assume.
        if err.sqlstate in ("42501", "22023"):
            raise ModeNotGrantedError(f"this login may not assume the mode's role: {err}") from err
        raise


async def _rollback(connection: Any) -> BaseException | None:
    """Roll back shielded from the caller's cancellation and deadline, so a
    callback that gave up still returns a usable connection to the pool. A
    connection whose rollback fails is closed, and the pool discards it."""
    try:
        await asyncio.wait_for(asyncio.shield(_send_rollback(connection)), ROLLBACK_TIMEOUT)
        return None
    except BaseException as err:
        with contextlib.suppress(BaseException):
            await asyncio.wait_for(asyncio.shield(connection.close()), ROLLBACK_TIMEOUT)
        if isinstance(err, asyncio.CancelledError):
            raise  # a cancellation that arrives during the rollback is still one
        return err


async def _send_rollback(connection: Any) -> None:
    await connection.execute("ROLLBACK")


def _require_autocommit(connection: Any) -> None:
    if not connection.autocommit:
        raise RuntimeError("a Store's pools must be opened with autocommit=True: the Store sends BEGIN and COMMIT itself")


@contextlib.asynccontextmanager
async def _deadline(seconds: float | None) -> AsyncIterator[None]:
    if seconds is None:
        yield
    else:
        async with asyncio.timeout(seconds):
            yield


async def open_store(
    read_only_connection: str,
    read_write_connection: str,
    binder: Binder,
    roles: Roles,
    *,
    min_size: int = 1,
    max_size: int = 10,
    **options: Any,
) -> tuple[Store, Callable[[], Awaitable[None]]]:
    """Open the reader's and the writer's pool and return the Store with the
    coroutine function that closes both. The two connections must be two
    different logins, and neither may select a startup role: a login that
    starts as a mode role holds that role's privileges with nothing bound."""
    roles.validate()
    logins = []
    for connection in (read_only_connection, read_write_connection):
        parsed = conninfo_to_dict(connection)
        if re.search(r"(?:^|\s)(?:-c\s*|--)role\s*=", str(parsed.get("options", "")), re.IGNORECASE):
            raise ValueError("a Postgres store connection must not select a startup role")
        logins.append(parsed.get("user"))
    # Each must name its login: one left to PGUSER could be the other's.
    if not logins[0] or not logins[1] or logins[0] == logins[1]:
        raise ValueError("the read-only and the read-write connection must each name a login, and two different ones")
    pools = [
        AsyncConnectionPool(connection, min_size=min_size, max_size=max_size, kwargs={"autocommit": True}, open=False)
        for connection in (read_only_connection, read_write_connection)
    ]

    async def close() -> None:
        for pool in pools:
            await pool.close()

    try:
        store = Store(pools[0], pools[1], binder, roles, **options)
        for pool in pools:
            await pool.open(wait=True)
    except BaseException:
        await close()
        raise
    return store, close
