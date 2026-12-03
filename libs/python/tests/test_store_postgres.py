"""The Store against a real server, on runtime logins that hold no table
privilege of their own."""

import asyncio
import contextlib
import contextvars

import asyncpg
import pytest

from codefly_postgres import (
    Access,
    Binding,
    Maintenance,
    MaintenanceNotQualifiedError,
    Mode,
    ModeNotGrantedError,
    NestedTransactionError,
    ReadOnlyError,
    RetryPolicy,
    Roles,
    Settings,
    Store,
    TransactionAbortedError,
    TransactionControlError,
    is_insufficient_privilege,
    is_serialization_failure,
    is_unique_violation,
    open_maintenance,
    open_store,
    retry,
    sqlstate,
)


def binding(principal="human:a", mode=Mode.STRICT, access=Access.READ_WRITE, **more) -> Binding:
    return Binding(partition="t1", principal=principal, reach=("s1",), mode=mode, access=access, **more)


async def opened(sandbox, bound: Binding, roles: Roles | None = None, **options):
    return await open_store(sandbox.read_only, sandbox.read_write, lambda: bound, roles or sandbox.roles, **options)


async def bodies(tx) -> str:
    return ",".join(row[0] for row in await tx.fetch('SELECT body FROM item ORDER BY body COLLATE "C"'))


async def nothing(tx) -> None:
    return None


INSERT = "INSERT INTO item (tenant, scope, principal, shared, body) VALUES ('t1', $1, $2, false, $3)"


@pytest.mark.parametrize("capability", [False, True])
async def test_opaque_partitions_remain_distinct_under_rls(sandbox, capability):
    partitions = ("tenant", "tenant ", " tenant", " ")
    current = Binding(partition=partitions[0], principal="service:model", reach=("s1",),
                      mode=Mode.PRIVILEGED, access=Access.READ_WRITE)
    store, close = await open_store(sandbox.read_only, sandbox.read_write, lambda: current,
                                    sandbox.roles, max_size=1, reject_nested=True)
    try:
        await store.verify_roles()
        for partition in partitions:
            current = Binding(partition=partition, principal="service:model", reach=("s1",),
                              mode=Mode.PRIVILEGED, access=Access.READ_WRITE)
            with store.capability(current).bound() if capability else contextlib.nullcontext():
                async def insert(tx):
                    assert await tx.fetchval("SELECT current_setting('codefly.current_tenant_id')") == partition
                    await tx.execute(
                        "INSERT INTO item (tenant, scope, principal, body) VALUES ($1, 's1', 'service:model', $1)",
                        partition,
                    )
                await store.write(insert)
        for partition in partitions:
            current = Binding(partition=partition, principal="service:model", reach=("s1",),
                              mode=Mode.PRIVILEGED, access=Access.READ_WRITE)
            with store.capability(current).bound() if capability else contextlib.nullcontext():
                async def read(tx):
                    assert await tx.fetchval("SELECT current_setting('codefly.current_tenant_id')") == partition
                    # No tenant predicate: the database policy alone must keep
                    # the other whitespace variants out, on either login.
                    rows = await tx.fetch("SELECT tenant, body FROM item")
                    assert [tuple(row) for row in rows] == [(partition, partition)]
                await store.read(read)
                await store.write(read)
    finally:
        await close()


async def test_each_mode_reads_and_writes_what_its_binding_says(sandbox):
    strict, close_strict = await opened(sandbox, binding())
    privileged, close_privileged = await opened(sandbox, binding("agent:s1", Mode.PRIVILEGED))
    try:
        assert await strict.read(bodies) == "a-private,b-shared"
        assert await privileged.read(bodies) == "a-private,b-private,b-shared"

        async def who(tx):
            return await tx.fetchval(
                "SELECT concat_ws('|', current_user, session_user, current_setting('codefly.current_user_id'),"
                " current_setting('codefly.current_principal'), current_setting('codefly.current_scopes'),"
                " current_setting('codefly.current_write_scopes'))"
            )

        p = sandbox.prefix
        assert await strict.read(who) == f"{p}_strict_read|{p}_ro|a|human:a|s1|"
        assert await strict.write(who) == f"{p}_strict_write|{p}_rw|a|human:a|s1|s1"

        async def write_own(tx):
            await tx.execute(INSERT, "s1", "human:a", "a-new")
            tag = await tx.execute("UPDATE item SET body = body || '!'")
            await tx.scoped_advisory_lock("item", "a-new")
            return tag

        assert await strict.write(write_own) == "UPDATE 2"  # its own two rows, not the shared one

        for statement, params in (
            (INSERT, ("s1", "human:b", "forged")),  # another principal's row
            (INSERT, ("s2", "human:a", "outside")),  # a scope outside its reach
            ("UPDATE item SET principal = 'human:a'", ()),  # an immutable column
            ("TRUNCATE item", ()),
        ):
            with pytest.raises(Exception) as refused:
                await strict.write(lambda tx: tx.execute(statement, *params))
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
            await store.read(lambda tx: tx.fetch("DELETE FROM item"))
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
        async with store._reader.acquire() as raw:
            assert await raw.fetchval(
                "SELECT concat_ws('|', current_user, current_setting('codefly.current_tenant_id', true),"
                " current_setting('codefly.current_principal', true), current_setting('codefly.current_scopes', true))"
            ) == f"{sandbox.prefix}_ro|||"
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await raw.execute("SELECT * FROM item")
        current[0] = callers[1]  # the next call, on the same pooled connection
        assert await store.read(bodies) == "a-private,b-shared"
    finally:
        await close()


async def test_savepoint_undoes_a_refused_write_and_keeps_the_binding(sandbox):
    store, close = await opened(sandbox, binding())
    try:
        async def work(tx):
            await tx.execute(INSERT, "s1", "human:a", "before")
            with pytest.raises(Exception) as refused:
                async with tx.savepoint():
                    await tx.execute(INSERT, "s1", "human:a", "undone")
                    await tx.execute(INSERT, "s1", "human:b", "forged")
            assert is_insufficient_privilege(refused.value)
            assert await tx.fetchval("SELECT current_user::text") == sandbox.roles.strict_write
            async with tx.savepoint():
                await tx.execute(INSERT, "s1", "human:a", "kept")

        await store.write(work)
        assert await store.read(bodies) == "a-private,b-shared,before,kept"
    finally:
        await close()


async def test_executemany_writes_under_the_binding_and_one_refused_row_undoes_all(sandbox):
    store, close = await opened(sandbox, binding())
    try:
        await store.write(lambda tx: tx.executemany(INSERT, [("s1", "human:a", "one"), ("s1", "human:a", "two")]))
        with pytest.raises(Exception) as refused:
            await store.write(lambda tx: tx.executemany(INSERT, [("s1", "human:a", "three"), ("s1", "human:b", "forged")]))
        assert is_insufficient_privilege(refused.value)
        assert await store.read(bodies) == "a-private,b-shared,one,two"
    finally:
        await close()


async def test_retry_runs_a_serialization_failure_again(sandbox):
    store, close = await opened(sandbox, binding(), write_isolation="serializable")
    attempts = 0
    try:
        async def append(tx):
            nonlocal attempts
            attempts += 1
            body = await tx.fetchval("SELECT body FROM item WHERE body LIKE 'a-private%'")
            if attempts == 1:  # another session changes the row and commits
                await sandbox.execute("UPDATE item SET body = body || '+other' WHERE body LIKE 'a-private%'")
            return await tx.fetchval(
                "UPDATE item SET body = $1 WHERE principal = 'human:a' AND scope = 's1' RETURNING body", body + "+mine"
            )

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
            await tx.execute(INSERT, "s1", "human:a", "kept")
            for statement in ("COMMIT", "ROLLBACK", "RESET ROLE", f"SET LOCAL ROLE {sandbox.roles.privileged_write}", "SAVEPOINT mine"):
                with pytest.raises(TransactionControlError):
                    await tx.execute(statement)
            assert await tx.fetchval("SELECT current_user::text") == sandbox.roles.strict_write
            with pytest.raises(NestedTransactionError):
                await store.read(bodies)

        await store.write(work)
        assert await store.read(bodies) == "a-private,b-shared,kept"
        with pytest.raises(Exception) as duplicate:
            await store.write(lambda tx: tx.execute(INSERT, "s1", "human:a", "kept"))
        assert is_unique_violation(duplicate.value) and is_unique_violation(duplicate.value, "item_body_key")

        # A callback that swallows a failed statement did not commit anything.
        async def swallowing(tx):
            await tx.execute(INSERT, "s1", "human:a", "lost")
            with contextlib.suppress(asyncpg.UniqueViolationError):
                await tx.execute(INSERT, "s1", "human:a", "kept")
            return "looked fine"

        with pytest.raises(TransactionAbortedError):
            await store.write(swallowing)
        # Two statements in one string are both read.
        with pytest.raises(TransactionControlError):
            await store.write(lambda tx: tx.execute("UPDATE item SET body = body; COMMIT"))
        assert await store.read(bodies) == "a-private,b-shared,kept"
    finally:
        await close()


async def test_a_callback_past_its_deadline_or_cancelled_returns_a_usable_connection(sandbox):
    # One connection per pool, shared by a Store with a deadline and one with
    # none: the second proves what the first left behind, on any machine.
    pools = [await asyncpg.create_pool(dsn, min_size=1, max_size=1) for dsn in (sandbox.read_only, sandbox.read_write)]
    store = Store(pools[0], pools[1], binding, sandbox.roles, operation_timeout=0.3)
    patient = Store(pools[0], pools[1], binding, sandbox.roles)

    async def close():
        for pool in pools:
            await pool.close()

    try:
        async def slow(tx):
            await tx.execute(INSERT, "s1", "human:a", "abandoned")
            await tx.fetch("SELECT pg_sleep(5)")

        with pytest.raises(TimeoutError):
            await store.write(slow)
        task = asyncio.ensure_future(store.write(slow))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # The one connection of each pool is back, unbound, and nothing stayed.
        assert await patient.write(bodies) == "a-private,b-shared"
        assert await patient.read(bodies) == "a-private,b-shared"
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


async def test_verify_roles_refuses_one_login_behind_both_pools(sandbox):
    pools = [await asyncpg.create_pool(sandbox.read_write, min_size=1, max_size=1) for _ in range(2)]
    try:
        store = Store(pools[0], pools[1], binding, Roles(strict_write=sandbox.roles.strict_write))
        with pytest.raises(ModeNotGrantedError, match="the same login"):
            await store.verify_roles()
    finally:
        for pool in pools:
            await pool.close()


async def test_maintenance_crosses_partitions_as_its_role_and_carries_no_identity(sandbox):
    maintenance, close = await open_maintenance(sandbox.maintenance, sandbox.maintenance_role, max_size=1)
    try:
        assert await maintenance.read(bodies) == "a-in-s2,a-in-t2,a-private,b-private,b-shared"

        async def who(tx):
            return await tx.fetchval(
                "SELECT concat_ws('|', current_user, session_user, current_setting('codefly.current_tenant_id'),"
                " current_setting('codefly.current_principal'), current_setting('codefly.current_scopes'))"
            )

        assert await maintenance.write(who) == f"{sandbox.maintenance_role}|{sandbox.prefix}_job|||"
        assert await maintenance.write(lambda tx: tx.execute("DELETE FROM item WHERE tenant = 't2'")) == "DELETE 1"
        with pytest.raises(Exception) as refused:  # the role holds what it was granted, and no more
            await maintenance.write(lambda tx: tx.execute("UPDATE item SET tenant = 't1'"))
        assert is_insufficient_privilege(refused.value)
        # Between transactions the pooled connection is the bare login, which reads nothing.
        async with maintenance._pool.acquire() as raw:
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await raw.execute("SELECT * FROM item")
    finally:
        await close()
    assert await sandbox.bodies() == "a-in-s2,a-private,b-private,b-shared"


async def test_maintenance_refuses_a_login_or_a_role_that_could_set_row_security_aside(sandbox):
    refused = (
        (sandbox.admin, sandbox.maintenance_role),  # a superuser behind the role
        (sandbox.maintenance, f"{sandbox.prefix}_strict_write"),  # a role this login was not granted
        (sandbox.maintenance, f"{sandbox.prefix}_missing"),
    )
    for connection, role in refused:
        pool = await asyncpg.create_pool(connection, min_size=1, max_size=1)
        try:
            ran = []
            with pytest.raises(MaintenanceNotQualifiedError):
                await Maintenance(pool, role).read(lambda tx: ran.append(tx))
            assert not ran, role
        finally:
            await pool.close()
    # A role that can log in is no application role, even when it may be assumed.
    await sandbox.execute(f"GRANT {sandbox.prefix}_rw TO {sandbox.prefix}_job WITH INHERIT FALSE, SET TRUE")
    pool = await asyncpg.create_pool(sandbox.maintenance, min_size=1, max_size=1)
    try:
        with pytest.raises(MaintenanceNotQualifiedError):
            await Maintenance(pool, f"{sandbox.prefix}_rw").read(bodies)
    finally:
        await pool.close()
    with pytest.raises(ValueError):
        await open_maintenance(sandbox.maintenance + ("&" if "?" in sandbox.maintenance else "?") + "role=x", sandbox.maintenance_role)


async def test_maintenance_refuses_a_role_that_owns_a_table_whose_row_security_is_not_forced(sandbox):
    role = sandbox.maintenance_role
    # An owner is exempt from its table's policies unless they are forced.
    await sandbox.execute(
        f"CREATE TABLE owned (tenant text NOT NULL, body text NOT NULL)",
        "INSERT INTO owned VALUES ('t1', 'one'), ('t2', 'two')",
        "ALTER TABLE owned ENABLE ROW LEVEL SECURITY",
        f"ALTER TABLE owned OWNER TO {role}",
    )
    maintenance, close = await open_maintenance(sandbox.maintenance, role, max_size=1)
    try:
        ran = []
        with pytest.raises(MaintenanceNotQualifiedError):
            await maintenance.read(lambda tx: ran.append(tx))
        assert not ran
        await sandbox.execute("ALTER TABLE owned FORCE ROW LEVEL SECURITY")
        assert await maintenance.read(lambda tx: tx.fetchval("SELECT count(*) FROM owned")) == 0  # no policy admits it
        assert await maintenance.read(bodies) == "a-in-s2,a-in-t2,a-private,b-private,b-shared"
    finally:
        await close()


async def test_pool_options_carry_a_token_password_and_a_connector(sandbox):
    """What a cloud deployment passes: a password asked for per connection (an
    IAM token) and a connect callable (a connector). Proven here on the
    mechanism, against a local server, not against a cloud."""
    asked, connected = [], []

    def token() -> str:
        asked.append(1)
        return "isolated-fixture-only"

    async def connector(*args, **kwargs):
        connected.append(kwargs.get("user") or args)
        return await asyncpg.connect(*args, **kwargs)

    def without_password(url: str) -> str:
        return url.replace(":isolated-fixture-only@", "@")

    store, close = await open_store(
        without_password(sandbox.read_only), without_password(sandbox.read_write), binding, sandbox.roles,
        pool_options={"password": token, "connect": connector},
    )
    try:
        await store.verify_roles()
        assert await store.read(bodies) == "a-private,b-shared"
        assert len(asked) >= 2 and len(connected) >= 2  # one connection per pool at least
    finally:
        await close()
    with pytest.raises(ValueError):  # the login is each URL's, never shared
        await open_store(sandbox.read_only, sandbox.read_write, binding, sandbox.roles, pool_options={"user": "x"})
    with pytest.raises(ValueError):
        await open_store(
            sandbox.read_only, sandbox.read_write, binding, sandbox.roles,
            pool_options={"server_settings": {"role": sandbox.roles.strict_write}},
        )


async def test_each_pool_takes_its_own_options(sandbox):
    """Per-pool options reach their own login's pool only: each pool asks its
    own password callable, and the label set per pool is the one its login's
    sessions carry. The fixture trusts loopback, so this proves which callable
    each pool calls, not that a server checked the token."""
    asked = []

    def token(login: str):
        def password() -> str:
            asked.append(login)
            return "isolated-fixture-only"
        return password

    def without_password(url: str) -> str:
        return url.replace(":isolated-fixture-only@", "@")

    store, close = await open_store(
        without_password(sandbox.read_only), without_password(sandbox.read_write), binding, sandbox.roles,
        pool_options={"command_timeout": 5},
        reader_pool_options={"password": token("reader"), "server_settings": {"application_name": "reader-pool"}},
        writer_pool_options={"password": token("writer"), "server_settings": {"application_name": "writer-pool"}},
    )

    async def session(tx):
        return await tx.fetchval("SELECT session_user || '|' || current_setting('application_name')")

    try:
        await store.verify_roles()
        p = sandbox.prefix
        assert await store.read(session) == f"{p}_ro|reader-pool"
        assert await store.write(session) == f"{p}_rw|writer-pool"
        assert await store.read(bodies) == "a-private,b-shared"
        assert set(asked) == {"reader", "writer"}
    finally:
        await close()


async def test_callers_cancelled_at_random_never_leave_anything_on_a_connection(sandbox):
    """A soak: many callers of two tenants share two connections, and a third
    of them are cancelled at a random moment. Afterwards every connection is
    out of a transaction, is the bare login, and carries no identity; and no
    caller ever read a row of the other tenant."""
    import random

    rng = random.Random(20261201)
    callers = [binding("human:a"), Binding(partition="t2", principal="human:a", reach=("s1",), mode=Mode.STRICT, access=Access.READ_WRITE)]
    expected = {"t1": {"a-private", "b-shared"}, "t2": {"a-in-t2"}}
    current: contextvars.ContextVar[Binding] = contextvars.ContextVar("caller")
    store, close = await open_store(sandbox.read_only, sandbox.read_write, current.get, sandbox.roles, max_size=2)
    leaked: list[str] = []

    async def call(index: int) -> None:
        bound = callers[index % 2]
        current.set(bound)

        async def work(tx):
            await asyncio.sleep(rng.random() * 0.01)
            seen = {row[0] for row in await tx.fetch("SELECT body FROM item")}
            if not seen <= expected[bound.partition]:
                leaked.append(f"{bound.partition} read {seen}")
            await tx.fetch("SELECT pg_sleep($1)", rng.random() * 0.01)

        await (store.write(work) if index % 3 else store.read(work))

    try:
        tasks = [asyncio.ensure_future(call(index)) for index in range(300)]
        for task in tasks:
            if rng.random() < 0.35:
                await asyncio.sleep(rng.random() * 0.02)
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        assert not leaked, leaked[:3]
        for pool, login in ((store._reader, "ro"), (store._writer, "rw")):
            for _ in range(2):
                async with pool.acquire() as raw:
                    assert not raw.is_in_transaction()
                    assert await raw.fetchval(
                        "SELECT concat_ws('|', current_user, current_setting('codefly.current_tenant_id', true),"
                        " current_setting('codefly.current_principal', true))"
                    ) == f"{sandbox.prefix}_{login}||"
        assert await sandbox.bodies() == "a-in-s2,a-in-t2,a-private,b-private,b-shared"
    finally:
        await close()


async def test_an_extra_setting_confines_through_a_restrictive_policy_and_ends_with_its_transaction(sandbox):
    owner = "app.owner_principal"
    await sandbox.execute(
        "DELETE FROM item",
        "ALTER TABLE item ADD COLUMN owner text NOT NULL DEFAULT ''",
        # current_setting without missing_ok: an uninstalled setting is an
        # error, not a silently empty reading.
        f"""CREATE POLICY owner_scope ON item AS RESTRICTIVE FOR ALL
            USING (current_setting('{owner}') = '*' OR owner = current_setting('{owner}'))
            WITH CHECK (current_setting('{owner}') <> '*' AND owner = current_setting('{owner}'))""",
        """INSERT INTO item (tenant, scope, principal, shared, body, owner) VALUES
            ('t1','s1','agent:s1',false,'inst-42','installation:42'),
            ('t1','s1','agent:s1',false,'inst-7','installation:7'),
            ('t1','s1','agent:s1',false,'unowned','')""",
    )
    current = [binding("agent:s1", Mode.PRIVILEGED)]
    # One connection per pool: every transaction reuses the one before it.
    store, close = await open_store(sandbox.read_only, sandbox.read_write, lambda: current[0], sandbox.roles,
                                    max_size=1, settings=Settings(extra=(owner,)))

    async def left_on(pool) -> str | None:
        async with pool.acquire() as raw:
            return await raw.fetchval("SELECT current_setting($1, true)", owner)

    def bound(value):
        return binding("agent:s1", Mode.PRIVILEGED, settings=None if value is None else {owner: value})

    try:
        for value, want in (("installation:42", "inst-42"), ("", "unowned"), ("*", "inst-42,inst-7,unowned"), (None, "unowned")):
            current[0] = bound("installation:42")
            await store.read(nothing)
            current[0] = bound(value)
            assert await store.read(bodies) == want, value
            assert await left_on(store._reader) in ("", None)

        current[0] = bound("installation:42")

        async def own_row(tx):
            assert await tx.fetchval("SELECT current_setting($1)", owner) == "installation:42"
            assert await bodies(tx) == "inst-42"
            await tx.execute("INSERT INTO item (tenant, scope, principal, shared, body, owner) VALUES ('t1','s1','agent:s1',false,'new',$1)", "installation:42")

        await store.write(own_row)
        assert await left_on(store._writer) in ("", None)
        for value, row_owner in (("installation:42", "installation:7"), ("*", "*"), ("*", "installation:42")):
            current[0] = bound(value)
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await store.write(lambda tx: tx.execute(
                    "INSERT INTO item (tenant, scope, principal, shared, body, owner) VALUES ('t1','s1','agent:s1',false,'refused',$1)", row_owner))
        assert await sandbox.bodies() == "inst-42,inst-7,new,unowned"
    finally:
        await close()
