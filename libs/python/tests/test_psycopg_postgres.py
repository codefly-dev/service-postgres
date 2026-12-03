"""The synchronous boundary on real roles, including concurrent nonce claims."""

import asyncio
import time
import threading
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest

from codefly_postgres import (
    MaintenanceNotQualifiedError,
    NestedTransactionError,
    TransactionAbortedError,
    TransactionClosedError,
    TransactionControlError,
)
from codefly_postgres.psycopg import open_maintenance


async def test_psycopg_transactions_qualify_scope_and_lifetime(sandbox):
    maintenance, close = open_maintenance(sandbox.maintenance, sandbox.maintenance_role, max_size=1)
    try:
        assert maintenance.read(lambda tx: len(tx.fetch("SELECT body FROM item"))) == 5
        assert maintenance.read(lambda tx: tx.fetchrow("SELECT %s::int", (7,))) == (7,)
        assert maintenance.read(lambda tx: tx.fetchval("SELECT %(v)s::text", {"v": "bound"})) == "bound"
        assert maintenance.read(lambda tx: tx.fetchval("SELECT current_user")) == sandbox.maintenance_role
        assert maintenance.read(lambda tx: tx.fetchval("SELECT current_setting('codefly.current_tenant_id')")) == ""
        with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
            maintenance.read(lambda tx: tx.fetch("DELETE FROM item RETURNING body"))
        escaped = maintenance.read(lambda tx: tx)
        with pytest.raises(TransactionClosedError):
            escaped.fetchval("SELECT 1")
        with pytest.raises(NestedTransactionError):
            maintenance.write(lambda tx: maintenance.read(lambda nested: None))
        for statement in ("COMMIT", "SET ROLE NONE", "CREATE TEMP TABLE leak (x int)"):
            with pytest.raises(TransactionControlError):
                maintenance.write(lambda tx: tx.execute(statement))

        def aborted(tx):
            tx.execute("UPDATE item SET body = 'lost' WHERE body = 'a-private'")
            try:
                tx.fetchval("SELECT 1/0")
            except psycopg.errors.DivisionByZero:
                pass

        with pytest.raises(TransactionAbortedError):
            maintenance.write(aborted)
        assert "a-private" in await sandbox.bodies()

        def saved(tx):
            with pytest.raises(psycopg.errors.DivisionByZero), tx.savepoint():
                tx.execute("UPDATE item SET body = 'lost' WHERE body = 'a-private'")
                tx.fetchval("SELECT 1/0")
            return tx.execute("UPDATE item SET body = 'kept' WHERE body = 'a-private'")

        assert maintenance.write(saved) == "UPDATE 1"
        assert "kept" in await sandbox.bodies()
        with psycopg.connect(sandbox.maintenance) as conn:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute("SELECT * FROM item")
    finally:
        close()


async def test_psycopg_refuses_unqualified_logins_and_roles(sandbox):
    for dsn, role in (
        (sandbox.admin, sandbox.maintenance_role),
        (sandbox.read_only, sandbox.maintenance_role),
        (sandbox.maintenance, sandbox.prefix + "_job"),
    ):
        with pytest.raises(MaintenanceNotQualifiedError):
            open_maintenance(dsn, role)


async def test_psycopg_shared_nonce_and_worker_calls(sandbox):
    await sandbox.execute(
        "CREATE TABLE nonce (id text PRIMARY KEY, expires timestamptz NOT NULL, active bool NOT NULL)",
        f"GRANT SELECT, INSERT, UPDATE ON nonce TO {sandbox.maintenance_role}",
    )
    maintenance, close = open_maintenance(sandbox.maintenance, sandbox.maintenance_role)
    reserve = """WITH reserved AS (
        INSERT INTO nonce SELECT %(id)s, to_timestamp(%(until)s), true
        WHERE to_timestamp(%(until)s) > clock_timestamp() ON CONFLICT DO NOTHING RETURNING id)
        SELECT CASE WHEN EXISTS (SELECT FROM reserved) THEN 'reserved'
        WHEN to_timestamp(%(until)s) > clock_timestamp() THEN 'replayed' ELSE 'expired' END"""
    try:
        def claim(nonce="n", until=None):
            return maintenance.write(lambda tx: tx.fetchval(reserve, {"id": nonce, "until": until or time.time() + 60}))

        with ThreadPoolExecutor(max_workers=8) as workers:
            outcomes = list(workers.map(lambda _: claim(), range(16)))
        assert outcomes.count("reserved") == 1
        assert outcomes.count("replayed") == 15
        assert await asyncio.to_thread(claim, "async") == "reserved"
        assert claim("late", time.time() - 60) == "expired"
        maintenance.write(lambda tx: tx.execute("UPDATE nonce SET active = false WHERE id = %s", ("n",)))
        assert claim() == "replayed"

        class Cancelled(BaseException):
            pass

        def interrupted(tx):
            tx.execute("UPDATE nonce SET active = true WHERE id = %s", ("n",))
            raise Cancelled()

        with pytest.raises(Cancelled):
            maintenance.write(interrupted)
        assert maintenance.read(lambda tx: tx.fetchval("SELECT active FROM nonce WHERE id = %s", ("n",))) is False
    finally:
        close()


@pytest.mark.parametrize("connection,role", [
    ("postgres:///db", "job"),
    ("postgres://worker@localhost/db?options=-c%20role%3Djob", "job"),
    ("postgres://worker@localhost/db", "none"),
])
def test_psycopg_invalid_capability_is_refused_before_connect(connection, role):
    with pytest.raises(ValueError):
        open_maintenance(connection, role)


async def test_psycopg_timeout_rolls_back_and_pool_stays_usable(sandbox):
    maintenance, close = open_maintenance(sandbox.maintenance, sandbox.maintenance_role, statement_timeout=100)
    try:
        def slow(tx):
            tx.execute("UPDATE item SET body = 'lost' WHERE body = 'a-private'")
            tx.fetchval("SELECT pg_sleep(1)")

        with pytest.raises(psycopg.errors.QueryCanceled):
            maintenance.write(slow)
        assert maintenance.read(lambda tx: tx.fetchval("SELECT count(*) FROM item WHERE body = 'a-private'")) == 1
    finally:
        close()


async def test_cancelling_thread_await_does_not_claim_to_cancel_transaction(sandbox):
    maintenance, close = open_maintenance(sandbox.maintenance, sandbox.maintenance_role, max_size=1)
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()

    def operation():
        try:
            def callback(tx):
                tx.execute("UPDATE item SET body = 'worker-committed' WHERE body = 'a-private'")
                entered.set()
                if not release.wait(5):
                    raise TimeoutError("test did not release worker")
            maintenance.write(callback)
        finally:
            finished.set()

    task = asyncio.create_task(asyncio.to_thread(operation))
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        release.set()
        assert await asyncio.to_thread(finished.wait, 5)
        assert maintenance.read(lambda tx: tx.fetchval("SELECT count(*) FROM item WHERE body = 'worker-committed'")) == 1
    finally:
        release.set()
        await asyncio.to_thread(finished.wait, 5)
        close()
