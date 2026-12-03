"""The connection tier owns startup and cleanup, but no tenant or transaction."""

import asyncio

import pytest

from codefly_postgres import open_pool


class Pool:
    def __init__(self, fail=None):
        self.fail = fail
        self.events = []

    def __await__(self):
        async def initialize():
            self.events.append("initialize")
            if self.fail == "initialize":
                raise RuntimeError("initialization failed")
            return self

        return initialize().__await__()

    async def fetchval(self, sql):
        self.events.append(sql)
        if self.fail == "ping":
            raise RuntimeError("ping failed")
        if self.fail == "cancel":
            raise asyncio.CancelledError
        return 1

    def terminate(self):
        self.events.append("terminate")

    async def close(self):
        self.events.append("close")


async def test_opens_and_checks_even_a_lazy_pool_without_binding_or_a_transaction(monkeypatch):
    pool = Pool()
    calls = []

    def create(dsn, **options):
        calls.append((dsn, options))
        return pool

    monkeypatch.setattr("asyncpg.create_pool", create)
    options = {"timeout": 15, "command_timeout": 5, "password": object(), "connect": object()}
    opened, close = await open_pool("postgres://sdk@database/app", min_size=0, max_size=4, pool_options=options)
    assert opened is pool
    assert calls[0][0] == "postgres://sdk@database/app"
    assert callable(calls[0][1]["connect"])
    assert {key: value for key, value in calls[0][1].items() if key != "connect"} == {
        "min_size": 0, "max_size": 4, **{key: value for key, value in options.items() if key != "connect"}
    }
    assert pool.events == ["initialize", "SELECT 1"]
    await close()
    assert pool.events[-1] == "close"


@pytest.mark.parametrize("phase", ["initialize", "ping", "cancel"])
async def test_failed_or_cancelled_startup_terminates_the_pool(monkeypatch, phase):
    pool = Pool(phase)
    monkeypatch.setattr("asyncpg.create_pool", lambda *args, **kwargs: pool)
    with pytest.raises(asyncio.CancelledError if phase == "cancel" else RuntimeError):
        await open_pool("postgres://sdk@database/app")
    assert pool.events[-1] == "terminate"


@pytest.mark.parametrize("dsn", [None, "", "  "])
async def test_does_not_open_from_an_absent_connection(monkeypatch, dsn):
    def unexpected(*args, **kwargs):
        pytest.fail("driver reached without a resolved connection")

    monkeypatch.setattr("asyncpg.create_pool", unexpected)
    with pytest.raises(ValueError):
        await open_pool(dsn)


async def test_cleanup_failure_does_not_replace_startup_failure(monkeypatch):
    failure = RuntimeError("original startup failure")

    class BrokenPool(Pool):
        async def fetchval(self, sql):
            raise failure

        def terminate(self):
            raise RuntimeError("cleanup failure")

    monkeypatch.setattr("asyncpg.create_pool", lambda *args, **kwargs: BrokenPool())
    with pytest.raises(RuntimeError) as raised:
        await open_pool("postgres://sdk@database/app")
    assert raised.value is failure
    assert failure.__notes__ == ["the failed startup pool could not be terminated"]
