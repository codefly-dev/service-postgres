"""Real connection-tier behavior on a runtime login, without tenant fiction."""

import asyncio

import asyncpg
import pytest

from codefly_postgres import open_pool


async def test_sdk_operations_commit_before_return_and_survive_reopening(sandbox):
    await sandbox.execute(
        "CREATE TABLE reservation (key text PRIMARY KEY)",
        f"GRANT SELECT, INSERT, DELETE ON reservation TO {sandbox.prefix}_rw",
    )
    pool, close = await open_pool(sandbox.read_write, min_size=0, max_size=2)
    try:
        assert pool.get_size() == 1  # even a lazy pool has actually connected
        async def reserve():
            return await pool.fetchval(
                "INSERT INTO reservation VALUES ('one') ON CONFLICT DO NOTHING RETURNING key"
            )

        results = await asyncio.gather(*(reserve() for _ in range(20)))
        assert results.count("one") == 1
        assert results.count(None) == 19
        # A separate physical connection sees the commit before pool closure.
        observer = await asyncpg.connect(sandbox.read_write)
        try:
            assert await observer.fetchval("SELECT count(*) FROM reservation") == 1
        finally:
            await observer.close()
        # No synthetic Store binding or Maintenance role was installed.
        assert await pool.fetchval("SELECT current_user = session_user")
        assert not await pool.fetchval("SELECT current_setting('codefly.current_tenant_id', true)")
    finally:
        await close()
        await close()
    assert pool.is_closing()
    pool, close = await open_pool(sandbox.read_write, max_size=1)
    try:
        assert await pool.fetchval("SELECT key FROM reservation") == "one"
    finally:
        await close()


async def test_command_timeout_is_preserved_and_connection_recovers(sandbox):
    pool, close = await open_pool(sandbox.read_write, max_size=1, pool_options={"command_timeout": 0.1})
    try:
        with pytest.raises(TimeoutError):
            await pool.execute("SELECT pg_sleep(30)")
        assert await pool.fetchval("SELECT 1") == 1
    finally:
        await close()


async def test_readiness_failure_closes_the_connections(sandbox):
    connections = []

    async def connect(*args, **kwargs):
        connection = await asyncpg.connect(*args, **kwargs)
        connections.append(connection)
        return connection

    async def setup(connection):
        raise RuntimeError("checkout refused")

    with pytest.raises(RuntimeError, match="checkout refused"):
        await open_pool(sandbox.read_write, pool_options={"connect": connect, "setup": setup})
    assert connections and all(connection.is_closed() for connection in connections)


async def test_cancelled_close_terminates_a_held_connection(sandbox):
    connections = []

    async def connect(*args, **kwargs):
        connection = await asyncpg.connect(*args, **kwargs)
        connections.append(connection)
        return connection

    pool, close = await open_pool(sandbox.read_write, pool_options={"connect": connect})
    held = await pool.acquire()
    try:
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(close(), timeout=0.1)
        assert pool.is_closing()
        assert connections and all(connection.is_closed() for connection in connections)
        with pytest.raises(asyncpg.InterfaceError):
            await held.fetchval("SELECT 1")
    finally:
        await pool.release(held)


@pytest.mark.parametrize("returns_after_cancel", [False, True])
async def test_failed_parallel_startup_cancels_and_joins_other_connections(sandbox, returns_after_cancel):
    connections, tasks = [], []
    third_started, release_third = asyncio.Event(), asyncio.Event()
    calls = 0

    async def connect(*args, **kwargs):
        nonlocal calls
        calls += 1
        attempt = calls
        tasks.append(asyncio.current_task())
        if attempt == 2:
            await third_started.wait()
            raise RuntimeError("second connection failed")
        if attempt == 3:
            third_started.set()
            try:
                await release_third.wait()
            except asyncio.CancelledError:
                if not returns_after_cancel:
                    raise
        connection = await asyncpg.connect(*args, **kwargs)
        connections.append(connection)
        return connection

    try:
        with pytest.raises(RuntimeError, match="second connection failed"):
            await open_pool(sandbox.read_write, min_size=3, max_size=3, pool_options={"connect": connect})
        assert tasks[-1].done(), "a sibling connection is still opening after failed startup"
        assert connections and all(connection.is_closed() for connection in connections)
    finally:
        release_third.set()
        await asyncio.gather(*(task for task in tasks if task is not asyncio.current_task()), return_exceptions=True)
        for connection in connections:
            await connection.close()


async def test_cancellation_during_parallel_init_closes_every_connection(sandbox):
    connections = []
    initialized = asyncio.Event()

    async def init(connection):
        connections.append(connection)
        if len(connections) == 1:
            return
        if len(connections) == 3:
            initialized.set()
        await asyncio.Event().wait()

    opening = asyncio.create_task(open_pool(
        sandbox.read_write, min_size=3, max_size=3, pool_options={"init": init}
    ))
    try:
        await asyncio.wait_for(initialized.wait(), 5)
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
        assert len(connections) == 3 and all(connection.is_closed() for connection in connections)
    finally:
        opening.cancel()
        await asyncio.gather(opening, return_exceptions=True)


async def test_connector_remains_usable_after_startup(sandbox):
    connections = []

    async def connect(*args, **kwargs):
        connection = await asyncpg.connect(*args, **kwargs)
        connections.append(connection)
        return connection

    pool, close = await open_pool(sandbox.read_write, max_size=1, pool_options={"connect": connect})
    try:
        await pool.expire_connections()
        assert await pool.fetchval("SELECT 1") == 1
        assert len(connections) == 2
        assert connections[0].is_closed() and not connections[1].is_closed()
    finally:
        await close()
