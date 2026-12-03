"""The connection tier for consumers that own their transactions."""

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import asyncpg


async def open_pool(
    connection: str,
    *,
    min_size: int = 1,
    max_size: int = 4,
    pool_options: dict[str, Any] | None = None,
) -> tuple[asyncpg.Pool, Callable[[], Awaitable[None]]]:
    """Open and check one pool, returning it and its async, idempotent closer.

    For SDK-owned transactions (such as an unscoped admission replay store)
    or session leases. Tenant work uses ``open_store``; cross-tenant background
    work uses ``open_maintenance``. This connection tier binds no identity,
    selects no role and adds no transaction or privilege checks.

    The caller supplies the resolved connection. ``pool_options`` passes
    asyncpg's TLS, password/connect callables, timeouts and other pool options
    unchanged. A query checks readiness even with ``min_size=0``. Startup
    failure or cancellation terminates the pool before propagating; successful
    startup transfers its lifecycle to the caller. The closer waits for held
    connections; cancelling it terminates them, as asyncpg documents.
    """
    if not isinstance(connection, str) or not connection.strip():
        raise ValueError("a resolved Postgres connection is required")
    options = dict(pool_options or {})
    connect = options.pop("connect", None) or asyncpg.connect
    opening, abandoned = True, False
    tasks: set[asyncio.Task] = set()
    connections: list[asyncpg.Connection] = []

    async def tracked_connect(*args, **kwargs):
        # asyncpg warms multiple connections with gather. One failure does not
        # cancel its siblings: terminate() alone can miss a late connection.
        # Its public connect hook lets us own those attempts until startup ends.
        if abandoned:
            raise asyncio.CancelledError
        if opening:
            tasks.add(asyncio.current_task())
        connected = await connect(*args, **kwargs)
        if abandoned:
            connected.terminate()
            raise asyncio.CancelledError
        if opening:
            connections.append(connected)
        return connected

    pool = asyncpg.create_pool(
        connection, min_size=min_size, max_size=max_size, connect=tracked_connect, **options
    )
    try:
        await pool
        await pool.fetchval("SELECT 1")
    except BaseException as failure:
        abandoned = True
        siblings = tasks - {asyncio.current_task()}

        async def cleanup():
            for task in siblings:
                task.cancel()
            # A connection may still be in init, not yet owned by a pool holder.
            for connected in connections:
                try:
                    connected.terminate()
                except Exception:
                    failure.add_note("a startup connection could not be terminated")
            await asyncio.gather(*siblings, return_exceptions=True)
            try:
                pool.terminate()
            except Exception:
                failure.add_note("the failed startup pool could not be terminated")

        cleaning = asyncio.create_task(cleanup())
        # Repeated cancellation must not abandon sibling connection attempts.
        while not cleaning.done():
            try:
                await asyncio.shield(cleaning)
            except asyncio.CancelledError:
                pass
        raise
    opening = False
    tasks.clear()
    connections.clear()
    return pool, pool.close
