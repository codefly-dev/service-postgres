"""The Store without a database: what it refuses before a connection is
acquired, and what it sends."""

import asyncio
import contextlib

import psycopg
import pytest

from codefly_postgres import (
    Access,
    Binding,
    InvalidReachError,
    Mode,
    ModeNotGrantedError,
    NestedTransactionError,
    NoBindingError,
    NoPartitionError,
    NoPrincipalError,
    NoReachError,
    ReadOnlyError,
    RetryPolicy,
    Roles,
    Settings,
    Store,
    TransactionControlError,
    UnauthenticatedError,
    UnauthorizedError,
    UnknownAccessError,
    UnknownModeError,
    WriteExceedsReadError,
    access_roles,
    is_retryable,
    is_serialization_failure,
    is_unique_violation,
    open_store,
    retry,
    sqlstate,
)
from codefly_postgres.statement import check_statement

ROLES = access_roles("app_x")


class FakeConnection:
    autocommit = True

    def __init__(self, pool):
        self.pool = pool
        self.closed = False

    async def execute(self, sql, params=None):
        self.pool.sent.append((sql, params))
        for prefix, error in self.pool.failures.items():
            if sql.startswith(prefix):
                raise error
        return self

    def cursor(self, **_):
        return self

    async def close(self):
        self.closed = True


class FakePool:
    def __init__(self):
        self.sent, self.failures, self.acquired = [], {}, 0

    @contextlib.asynccontextmanager
    async def connection(self):
        self.acquired += 1
        self.last = FakeConnection(self)
        yield self.last

    def statements(self):
        return [sql for sql, _ in self.sent]


def strict(**changes) -> Binding:
    base = dict(partition="p1", principal="human:dana", reach=("s1", "s2"), mode=Mode.STRICT, access=Access.READ_WRITE, actor="service:wiki")
    return Binding(**{**base, **changes})


def store_for(bound, roles=ROLES, **options):
    reader, writer = FakePool(), FakePool()
    return Store(reader, writer, (lambda: bound), roles, **options), reader, writer


async def nothing(tx):
    return None


def server_error(state):
    error = psycopg.errors.lookup(state)()
    return error


async def test_a_transaction_binds_settings_and_role_in_one_statement():
    store, reader, writer = store_for(strict())
    await store.read(nothing)
    assert reader.statements()[0] == "BEGIN READ ONLY" and reader.statements()[-1] == "COMMIT"
    sql, params = reader.sent[1]
    assert sql.count(", true)") == 7 and "set_config('role', %s, true)" in sql
    assert params == (
        "codefly.current_tenant_id", "p1",
        "codefly.current_user_id", "dana",  # the older setting keeps its bare value
        "codefly.current_scopes", "s1,s2",
        "codefly.current_principal", "human:dana",
        "codefly.current_actor", "service:wiki",
        "app_x_strict_read",
        "codefly.current_write_scopes", "",  # a read transaction has no write reach
    )
    assert writer.acquired == 0

    store, reader, writer = store_for(strict(mode=Mode.PRIVILEGED, write_mode=Mode.STRICT, write_reach=("s1",)), write_isolation="serializable")
    assert await store.write(lambda tx: asyncio.sleep(0, "value")) == "value"
    assert writer.statements()[0] == "BEGIN READ WRITE ISOLATION LEVEL SERIALIZABLE"
    assert writer.sent[1][1][10] == "app_x_strict_write" and writer.sent[1][1][12] == "s1"
    assert reader.acquired == 0


@pytest.mark.parametrize(
    "changes, refusal, base",
    [
        (dict(partition=" "), NoPartitionError, UnauthenticatedError),
        (dict(principal=""), NoPrincipalError, UnauthenticatedError),
        (dict(principal="dana"), NoPrincipalError, UnauthenticatedError),
        (dict(principal=":dana"), NoPrincipalError, UnauthenticatedError),
        (dict(principal="human:"), NoPrincipalError, UnauthenticatedError),
        (dict(mode=None), UnknownModeError, UnauthorizedError),
        (dict(mode="strict"), UnknownModeError, UnauthorizedError),
        (dict(access=None), UnknownAccessError, UnauthorizedError),
        (dict(reach=()), NoReachError, UnauthorizedError),
        (dict(reach=("s1", "")), InvalidReachError, UnauthorizedError),
        (dict(reach=("s1,s2",)), InvalidReachError, UnauthorizedError),
        (dict(reach=(" s1",)), InvalidReachError, UnauthorizedError),
        (dict(reach="s1"), InvalidReachError, UnauthorizedError),
        (dict(write_mode=Mode.PRIVILEGED), WriteExceedsReadError, UnauthorizedError),
        (dict(write_reach=("s3",)), WriteExceedsReadError, UnauthorizedError),
        (dict(write_reach=()), NoReachError, UnauthorizedError),
    ],
)
async def test_an_incomplete_binding_is_refused_before_database_access(changes, refusal, base):
    store, reader, writer = store_for(strict(**changes))
    for run in (store.read, store.write):
        with pytest.raises(refusal) as refused:
            await run(nothing)
        assert isinstance(refused.value, base)
    with pytest.raises(refusal):
        store.capability(strict(**changes))
    assert reader.acquired == 0 and writer.acquired == 0


async def test_a_binder_that_fails_or_returns_nothing_is_no_binding():
    def failing():
        raise LookupError("no admission")

    for binder in (failing, lambda: None):
        store = Store(FakePool(), FakePool(), binder, ROLES)
        with pytest.raises(NoBindingError):
            await store.read(nothing)

    async def asynchronous():
        return strict()

    store = Store(FakePool(), FakePool(), asynchronous, ROLES)
    await store.read(nothing)


async def test_access_and_roles_decide_who_gets_a_transaction():
    store, _, writer = store_for(strict(access=Access.READ))
    with pytest.raises(ReadOnlyError):
        await store.write(nothing)
    assert writer.acquired == 0

    readers, reader, _ = store_for(strict(), Roles(privileged_read="r"))
    with pytest.raises(ModeNotGrantedError):
        await readers.read(nothing)
    with pytest.raises(ModeNotGrantedError):
        readers.capability(strict())
    assert reader.acquired == 0

    refused, reader, _ = store_for(strict())
    reader.failures["SELECT set_config"] = server_error("42501")
    with pytest.raises(ModeNotGrantedError):
        await refused.read(nothing)
    assert reader.statements()[-1] == "ROLLBACK"

    for roles in (Roles(), Roles(strict_read="a", strict_write="a"), Roles(strict_read="none"), Roles(strict_read=" a")):
        with pytest.raises(ValueError):
            Store(FakePool(), FakePool(), strict, roles)
    with pytest.raises(ValueError):
        Store(FakePool(), FakePool(), strict, ROLES, settings=Settings(partition="tenant"))
    with pytest.raises(ValueError):
        Store(FakePool(), FakePool(), strict, ROLES, write_isolation="read uncommitted")
    with pytest.raises(ValueError):
        await open_store("postgresql://app@db/x", "postgresql://app@db/x", strict, ROLES)
    with pytest.raises(ValueError):
        await open_store("postgresql://ro@db/x?options=-c%20role%3Dapp_x_strict_write", "postgresql://rw@db/x", strict, ROLES)


async def test_a_capability_carries_a_recorded_binding_and_is_its_stores_alone():
    def nobody():
        raise LookupError("no call")

    store = Store(FakePool(), FakePool(), nobody, ROLES)
    other = Store(FakePool(), FakePool(), nobody, ROLES)
    capability = store.capability(strict(access=Access.READ))
    with capability.bound():
        await store.read(nothing)
        with pytest.raises(ReadOnlyError):  # what was recorded cannot be upgraded
            await store.write(nothing)
        with pytest.raises(NoBindingError):
            await other.read(nothing)
    with pytest.raises(NoBindingError):
        await store.read(nothing)
    assert "human:dana" not in repr(capability)


async def test_a_failed_callback_rolls_back_and_a_failed_commit_is_not_reused():
    store, _, writer = store_for(strict())

    async def failing(tx):
        raise KeyError("repository failed")

    with pytest.raises(KeyError):
        await store.write(failing)
    assert writer.statements()[-1] == "ROLLBACK" and "COMMIT" not in writer.statements()

    store, _, writer = store_for(strict())
    writer.failures["ROLLBACK"] = OSError("connection reset")
    with pytest.raises(KeyError) as failed:
        await store.write(failing)
    assert writer.last.closed and "rollback also failed" in failed.value.__notes__[0]

    store, _, writer = store_for(strict())
    writer.failures["COMMIT"] = server_error("40001")
    with pytest.raises(psycopg.Error) as conflict:
        await store.write(nothing)
    assert is_serialization_failure(conflict.value) and writer.statements()[-1] == "ROLLBACK"


async def test_nested_transactions_are_refused_only_when_asked_and_only_on_the_same_store():
    lenient, reader, _ = store_for(strict())
    await lenient.write(lambda tx: lenient.read(nothing))
    assert reader.acquired == 1

    store, reader, writer = store_for(strict(), reject_nested=True)
    other, _, _ = store_for(strict(), reject_nested=True)

    async def outer(tx):
        with pytest.raises(NestedTransactionError):
            await store.read(nothing)
        await other.write(nothing)  # another store is another database as far as this one knows
        with pytest.raises(NestedTransactionError):
            await other.write(lambda tx: store.write(nothing))

    await store.write(outer)
    assert reader.acquired == 0 and writer.acquired == 1
    await store.write(nothing)  # the guard ended with the callback


def test_statements_that_end_the_transaction_or_change_its_role_are_refused():
    refused = [
        "COMMIT", "  commit;", "-- done\nCOMMIT", "/* a /* nested */ comment */ROLLBACK", "BEGIN",
        "START TRANSACTION", "END", "ABORT", "SAVEPOINT a", "ROLLBACK TO SAVEPOINT a", "RELEASE SAVEPOINT a",
        "PREPARE TRANSACTION 'x'", "DISCARD ALL", "SET ROLE app_privileged", "set local role app_privileged",
        "SET SESSION ROLE app_privileged", "SET role = 'app_privileged'", "SET SESSION AUTHORIZATION app_owner",
        "SET LOCAL SESSION AUTHORIZATION x", "RESET ROLE", "RESET ALL", "RESET SESSION AUTHORIZATION",
    ]
    accepted = [
        "SELECT 1", "", "SET LOCAL statement_timeout = '5s'", "SET LOCAL lock_timeout = 100", "RESET statement_timeout",
        "PREPARE plan AS SELECT 1", "INSERT INTO commits (note) VALUES (%s)", "UPDATE roles SET role = 'admin'",
        "SELECT 'COMMIT'", "WITH begin AS (SELECT 1) SELECT * FROM begin", "ENDPOINT",
    ]
    for statement in refused:
        with pytest.raises(TransactionControlError):
            check_statement(statement)
    for statement in accepted:
        check_statement(statement)


async def test_a_refused_statement_is_not_sent_and_savepoints_are_the_stores():
    store, _, writer = store_for(strict())

    async def work(tx):
        for statement in ("COMMIT", "SET ROLE x"):
            with pytest.raises(TransactionControlError):
                await tx.execute(statement)
        async with tx.savepoint():
            await tx.execute("INSERT 1")
        with pytest.raises(KeyError):
            async with tx.savepoint():
                async with tx.savepoint():
                    pass
                raise KeyError("optional step failed")
        await tx.execute("INSERT 2")

    await store.write(work)
    assert writer.statements()[2:] == [
        "SAVEPOINT codefly_savepoint_1", "INSERT 1", "RELEASE SAVEPOINT codefly_savepoint_1",
        "SAVEPOINT codefly_savepoint_1",
        "SAVEPOINT codefly_savepoint_2", "RELEASE SAVEPOINT codefly_savepoint_2",
        "ROLLBACK TO SAVEPOINT codefly_savepoint_1", "RELEASE SAVEPOINT codefly_savepoint_1",
        "INSERT 2", "COMMIT",
    ]


async def test_retry_runs_the_whole_operation_again_only_when_the_server_rolled_it_back():
    fast = RetryPolicy(max_attempts=3, base_delay=0.0001)
    attempts = 0

    async def conflicted():
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise RuntimeError("commit") from server_error("40001")
        return "done"

    assert await retry(fast, conflicted) == "done" and attempts == 3

    for failure, expected in ((server_error("40P01"), 3), (server_error("23505"), 1), (OSError("unexpected EOF"), 1)):
        attempts = 0

        async def failing():
            nonlocal attempts
            attempts += 1
            raise failure

        with pytest.raises(type(failure)):
            await retry(fast, failing)
        assert attempts == expected, failure
    with pytest.raises(ValueError):
        await retry(RetryPolicy(max_attempts=0), conflicted)


async def test_the_tracer_sees_every_transaction_and_nothing_that_identifies_a_caller():
    class Recorder:
        def __init__(self):
            self.started, self.ended = [], []

        def transaction_start(self, info):
            self.started.append(info)

        def transaction_end(self, result):
            self.ended.append(result)

    tracer = Recorder()
    store, _, writer = store_for(strict(), tracer=tracer, write_isolation="serializable")
    conflicts = [server_error("40001")]

    async def work(tx):
        if conflicts:
            raise conflicts.pop()
        await store.read(nothing)

    await retry(RetryPolicy(max_attempts=2, base_delay=0.0001), lambda: store.write(work))
    seen = [(info.access, info.role, info.isolation, info.attempt, info.nested) for info in tracer.started]
    assert seen == [
        ("write", "app_x_strict_write", "serializable", 1, False),
        ("write", "app_x_strict_write", "serializable", 2, False),
        ("read", "app_x_strict_read", "", 2, True),
    ]
    assert [result.committed for result in tracer.ended] == [False, True, True]
    assert is_retryable(tracer.ended[0].error) and tracer.ended[1].error is None
    assert not any("dana" in repr(event) or "p1" in repr(event) for event in tracer.started)


def test_sqlstate_helpers_read_chained_and_grouped_errors():
    unique = server_error("23505")
    wrapped = RuntimeError("insert order")
    wrapped.__cause__ = unique
    grouped = ExceptionGroup("several", [OSError("other"), wrapped])
    assert sqlstate(grouped) == "23505" and is_unique_violation(grouped)
    assert not is_unique_violation(grouped, "users_key")  # a fake error names no constraint
    assert sqlstate(OSError("eof")) == "" and sqlstate(None) == ""
    assert not is_retryable(unique) and is_retryable(server_error("40P01"))
