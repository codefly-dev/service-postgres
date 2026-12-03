"""open_store's shared and per-pool options, observed at asyncpg.create_pool:
which options reach which login's pool, what is refused before any pool
opens, and what is closed when the second pool fails to start."""

import asyncpg
import pytest

from codefly_postgres import Access, Binding, Mode, Roles, open_store

ROLES = Roles(strict_read="app_x_strict_read", strict_write="app_x_strict_write")
READER = "postgresql://app_ro@db.invalid/x"
WRITER = "postgresql://app_rw@db.invalid/x"


def binder():
    return Binding(partition="t1", principal="human:a", mode=Mode.STRICT, access=Access.READ)


class RecordedPool:
    def __init__(self, dsn, options):
        self.dsn, self.options, self.closed = dsn, options, False

    async def close(self):
        self.closed = True


@pytest.fixture
def created(monkeypatch):
    pools: list[RecordedPool] = []
    failing: set[str] = set()

    async def create_pool(dsn, *, min_size, max_size, **options):
        if dsn in failing:
            raise OSError("startup failed")
        pool = RecordedPool(dsn, options)
        pools.append(pool)
        return pool

    monkeypatch.setattr(asyncpg, "create_pool", create_pool)
    return pools, failing


async def test_each_login_gets_only_its_own_password_callback(created):
    pools, _ = created
    calls = []

    async def reader_token():
        calls.append("reader")
        return "reader-token"

    async def writer_token():
        calls.append("writer")
        return "writer-token"

    tls = object()
    store, close = await open_store(
        READER, WRITER, binder, ROLES,
        pool_options={"ssl": tls, "command_timeout": 5},
        reader_pool_options={"password": reader_token},
        writer_pool_options={"password": writer_token},
    )
    by_login = {pool.dsn: pool.options for pool in pools}
    assert by_login[READER] == {"ssl": tls, "command_timeout": 5, "password": reader_token}
    assert by_login[WRITER] == {"ssl": tls, "command_timeout": 5, "password": writer_token}
    # Each pool refreshes through its own callback on every (re)connect, and
    # never falls back to the other's.
    for _ in range(2):
        await by_login[READER]["password"]()
        await by_login[WRITER]["password"]()
    assert calls == ["reader", "writer", "reader", "writer"]
    await close()
    assert all(pool.closed for pool in pools)


async def test_shared_options_alone_still_reach_both_pools(created):
    pools, _ = created

    def token():
        return "shared"

    _, close = await open_store(READER, WRITER, binder, ROLES, pool_options={"password": token})
    assert [pool.options for pool in pools] == [{"password": token}, {"password": token}]
    await close()


@pytest.mark.parametrize("arguments", [
    # A conflicting declaration, shared and per pool, is refused whatever its value.
    {"pool_options": {"password": "a"}, "reader_pool_options": {"password": "b"}},
    {"pool_options": {"ssl": True}, "writer_pool_options": {"ssl": True}},
    # No options name the login, shared or per pool.
    {"pool_options": {"user": "app_rw"}},
    {"reader_pool_options": {"user": "app_rw"}},
    {"writer_pool_options": {"user": "app_ro"}},
    # A startup role through either pool's effective options.
    {"reader_pool_options": {"server_settings": {"role": "app_x_strict_write"}}},
    {"writer_pool_options": {"server_settings": {"options": "-c role=app_x_strict_write"}}},
    {"pool_options": {"server_settings": {"ROLE": "app_x_strict_write"}}},
])
async def test_refused_before_either_pool_opens(created, arguments):
    pools, _ = created
    with pytest.raises(ValueError):
        await open_store(READER, WRITER, binder, ROLES, **arguments)
    assert pools == []


async def test_the_logins_stay_distinct_with_per_pool_options(created):
    pools, _ = created
    with pytest.raises(ValueError):
        await open_store(READER, READER, binder, ROLES, reader_pool_options={"password": "a"}, writer_pool_options={"password": "b"})
    assert pools == []


async def test_second_pool_failure_closes_the_first(created):
    pools, failing = created
    failing.add(WRITER)
    with pytest.raises(OSError):
        await open_store(READER, WRITER, binder, ROLES, reader_pool_options={"password": "a"}, writer_pool_options={"password": "b"})
    assert [pool.dsn for pool in pools] == [READER]
    assert pools[0].closed
