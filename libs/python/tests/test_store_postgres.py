"""The Store against a real server, on runtime logins that hold no table
privilege of their own."""

import asyncio
import contextlib

import psycopg
import psycopg.sql
import pytest

from codefly_postgres import (
    Access,
    Binding,
    Mode,
    ModeNotGrantedError,
    NestedTransactionError,
    ReadOnlyError,
    RetryPolicy,
    Roles,
    TransactionAbortedError,
    TransactionControlError,
    is_insufficient_privilege,
    is_serialization_failure,
    is_unique_violation,
    open_store,
    retry,
    sqlstate,
)


def binding(principal="human:a", mode=Mode.STRICT, access=Access.READ_WRITE, **more) -> Binding:
    return Binding(partition="t1", principal=principal, reach=("s1",), mode=mode, access=access, **more)


async def opened(sandbox, bound: Binding, roles: Roles | None = None, **options):
    return await open_store(sandbox.read_only, sandbox.read_write, lambda: bound, roles or sandbox.roles, **options)


async def bodies(tx) -> str:
    cursor = await tx.query('SELECT body FROM item ORDER BY body COLLATE "C"')
    return ",".join(row[0] for row in await cursor.fetchall())


INSERT = "INSERT INTO item (tenant, scope, principal, shared, body) VALUES ('t1', %s, %s, false, %s)"


async def test_each_mode_reads_and_writes_what_its_binding_says(sandbox):
    strict, close_strict = await opened(sandbox, binding())
    privileged, close_privileged = await opened(sandbox, binding("agent:s1", Mode.PRIVILEGED))
    try:
        assert await strict.read(bodies) == "a-private,b-shared"
        assert await privileged.read(bodies) == "a-private,b-private,b-shared"

        async def who(tx):
            cursor = await tx.query(
                "SELECT concat_ws('|', current_user, session_user, current_setting('codefly.current_user_id'),"
                " current_setting('codefly.current_principal'), current_setting('codefly.current_scopes'),"
                " current_setting('codefly.current_write_scopes'))"
            )
            return (await cursor.fetchone())[0]

        p = sandbox.prefix
        assert await strict.read(who) == f"{p}_strict_read|{p}_ro|a|human:a|s1|"
        assert await strict.write(who) == f"{p}_strict_write|{p}_rw|a|human:a|s1|s1"

        async def write_own(tx):
            await tx.execute(INSERT, ("s1", "human:a", "a-new"))
            cursor = await tx.execute("UPDATE item SET body = body || '!'")
            await tx.scoped_advisory_lock("item", "a-new")
            return cursor.rowcount

        assert await strict.write(write_own) == 2  # its own two rows, not the shared one

        for statement, params in (
            (INSERT, ("s1", "human:b", "forged")),  # another principal's row
            (INSERT, ("s2", "human:a", "outside")),  # a scope outside its reach
            ("UPDATE item SET principal = 'human:a'", None),  # an immutable column
            ("TRUNCATE item", None),
        ):
            with pytest.raises(Exception) as refused:
                await strict.write(lambda tx: tx.execute(statement, params))
            assert is_insufficient_privilege(refused.value), statement
        assert await sandbox.bodies() == "a-in-s2,a-in-t2,a-new!,a-private!,b-private,b-shared"
    finally:
        await close_strict()
        await close_privileged()


async def test_a_read_binding_cannot_write_by_any_route(sandbox):
    store, close = await opened(sandbox, binding(access=Access.READ))
    try:
        with pytest.raises(ReadOnlyError):
            await store.write(lambda tx: tx.execute("DELETE FROM item"))
        with pytest.raises(Exception) as refused:
            await store.read(lambda tx: tx.query("DELETE FROM item"))
        assert sqlstate(refused.value) in ("25006", "42501")  # read-only transaction, and a role with SELECT alone
        assert await store.read(bodies) == "a-private,b-shared"
    finally:
        await close()


async def test_the_binding_ends_with_its_transaction_on_a_shared_connection(sandbox):
    callers = [binding("agent:s1", Mode.PRIVILEGED), binding("human:a")]
    current = [callers[0]]
    store, close = await open_store(sandbox.read_only, sandbox.read_write, lambda: current[0], sandbox.roles, max_size=1)
    try:
        assert await store.read(bodies) == "a-private,b-private,b-shared"
        # Between calls the one pooled connection is the bare login again, with
        # every setting empty: nothing of the last caller is left on it.
        async with store._reader.connection() as raw:
            cursor = await raw.execute(
                "SELECT concat_ws('|', current_user, current_setting('codefly.current_tenant_id', true),"
                " current_setting('codefly.current_principal', true), current_setting('codefly.current_scopes', true))"
            )
            assert (await cursor.fetchone())[0] == f"{sandbox.prefix}_ro|||"
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                await raw.execute("SELECT * FROM item")
        current[0] = callers[1]  # the next call, on the same pooled connection
        assert await store.read(bodies) == "a-private,b-shared"
    finally:
        await close()


async def test_savepoint_undoes_a_refused_write_and_keeps_the_binding(sandbox):
    store, close = await opened(sandbox, binding())
    try:
        async def work(tx):
            await tx.execute(INSERT, ("s1", "human:a", "before"))
            with pytest.raises(Exception) as refused:
                async with tx.savepoint():
                    await tx.execute(INSERT, ("s1", "human:a", "undone"))
                    await tx.execute(INSERT, ("s1", "human:b", "forged"))
            assert is_insufficient_privilege(refused.value)
            cursor = await tx.query("SELECT current_user::text")
            assert (await cursor.fetchone())[0] == sandbox.roles.strict_write
            async with tx.savepoint():
                await tx.execute(INSERT, ("s1", "human:a", "kept"))

        await store.write(work)
        assert await store.read(bodies) == "a-private,b-shared,before,kept"
    finally:
        await close()


async def test_pipeline_runs_under_the_binding_in_one_round_trip(sandbox):
    store, close = await opened(sandbox, binding())
    try:
        async def counts(tx):
            async with tx.pipeline():
                everything = await tx.query("SELECT count(*) FROM item")
                theirs = await tx.query("SELECT count(*) FROM item WHERE principal = %s", ("human:b",))
            return (await everything.fetchone())[0], (await theirs.fetchone())[0]

        assert await store.read(counts) == (2, 1)
    finally:
        await close()


async def test_retry_runs_a_serialization_failure_again(sandbox):
    store, close = await opened(sandbox, binding(), write_isolation="serializable")
    attempts = 0
    try:
        async def append(tx):
            nonlocal attempts
            attempts += 1
            cursor = await tx.query("SELECT body FROM item WHERE body LIKE 'a-private%'")
            body = (await cursor.fetchone())[0]
            if attempts == 1:  # another session changes the row and commits
                await sandbox.execute("UPDATE item SET body = body || '+other' WHERE body LIKE 'a-private%'")
            cursor = await tx.execute(
                "UPDATE item SET body = %s WHERE principal = 'human:a' AND scope = 's1' RETURNING body", (body + "+mine",)
            )
            return (await cursor.fetchone())[0]

        assert await retry(RetryPolicy(max_attempts=3), lambda: store.write(append)) == "a-private+other+mine"
        assert attempts == 2

        attempts = 0  # the same conflict without retry is the caller's to see
        with pytest.raises(Exception) as conflict:
            await store.write(append)
        assert is_serialization_failure(conflict.value)
    finally:
        await close()


async def test_transaction_control_and_nesting_are_refused_and_the_transaction_stays_bound(sandbox):
    store, close = await opened(sandbox, binding(), reject_nested=True)
    try:
        async def work(tx):
            await tx.execute(INSERT, ("s1", "human:a", "kept"))
            for statement in ("COMMIT", "ROLLBACK", "RESET ROLE", f"SET LOCAL ROLE {sandbox.roles.privileged_write}", "SAVEPOINT mine"):
                with pytest.raises(TransactionControlError):
                    await tx.execute(statement)
            cursor = await tx.query("SELECT current_user::text")
            assert (await cursor.fetchone())[0] == sandbox.roles.strict_write
            with pytest.raises(NestedTransactionError):
                await store.read(bodies)

        await store.write(work)
        assert await store.read(bodies) == "a-private,b-shared,kept"
        with pytest.raises(Exception) as duplicate:
            await store.write(lambda tx: tx.execute(INSERT, ("s1", "human:a", "kept")))
        assert is_unique_violation(duplicate.value) and is_unique_violation(duplicate.value, "item_body_key")

        # A callback that swallows a failed statement did not commit anything.
        async def swallowing(tx):
            await tx.execute(INSERT, ("s1", "human:a", "lost"))
            with contextlib.suppress(psycopg.errors.UniqueViolation):
                await tx.execute(INSERT, ("s1", "human:a", "kept"))
            return "looked fine"

        with pytest.raises(TransactionAbortedError):
            await store.write(swallowing)
        # Two statements in one string are both read; a composed query is too.
        with pytest.raises(TransactionControlError):
            await store.write(lambda tx: tx.execute("UPDATE item SET body = body; COMMIT"))
        composed = psycopg.sql.SQL("SELECT count(*) FROM {}").format(psycopg.sql.Identifier("item"))
        cursor_row = await store.read(lambda tx: tx.query(composed))
        assert cursor_row.rowcount == 1
        assert await store.read(bodies) == "a-private,b-shared,kept"
    finally:
        await close()


async def test_a_callback_past_its_deadline_or_cancelled_returns_a_usable_connection(sandbox):
    store, close = await open_store(
        sandbox.read_only, sandbox.read_write, lambda: binding(), sandbox.roles, max_size=1, operation_timeout=0.3
    )
    try:
        async def slow(tx):
            await tx.execute(INSERT, ("s1", "human:a", "abandoned"))
            await tx.query("SELECT pg_sleep(5)")

        with pytest.raises(TimeoutError):
            await store.write(slow)
        task = asyncio.ensure_future(store.write(slow))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # The one connection of each pool is back, unbound, and nothing stayed.
        assert await store.write(bodies) == "a-private,b-shared"
        assert await sandbox.bodies() == "a-in-s2,a-in-t2,a-private,b-private,b-shared"
    finally:
        await close()


async def test_verify_roles_finds_what_a_login_cannot_assume(sandbox):
    store, close = await opened(sandbox, binding())
    try:
        await store.verify_roles()
    finally:
        await close()

    renamed = Roles(strict_read=sandbox.roles.strict_read, strict_write=sandbox.prefix + "_strict_writer_renamed")
    store, close = await opened(sandbox, binding(), renamed)
    try:
        with pytest.raises(ModeNotGrantedError, match="the writer login") as refused:
            await store.verify_roles()
        assert "reader login" not in str(refused.value)
        with pytest.raises(ModeNotGrantedError):
            await store.write(bodies)
        assert await store.read(bodies) == "a-private,b-shared"
    finally:
        await close()

    # A role that exists and was not granted to this login is the same refusal.
    crossed = Roles(strict_read=sandbox.roles.strict_write, strict_write=sandbox.roles.strict_read)
    store, close = await opened(sandbox, binding(), crossed)
    try:
        with pytest.raises(ModeNotGrantedError, match="the reader login"):
            await store.verify_roles()
    finally:
        await close()
