"""A disposable database with the roles, logins and policies a row-confined
store needs, built by hand in SQL so the suite depends on nothing but a
superuser DSN. The settings and role names are the ones libs/go binds."""

import os
import secrets

import psycopg
import pytest
import pytest_asyncio
from psycopg.conninfo import make_conninfo

from codefly_postgres import Roles

SEED = """INSERT INTO item (tenant, scope, principal, shared, body) VALUES
    ('t1','s1','human:a',false,'a-private'),
    ('t1','s1','human:b',false,'b-private'),
    ('t1','s1','human:b',true ,'b-shared'),
    ('t1','s2','human:a',false,'a-in-s2'),
    ('t2','s1','human:a',false,'a-in-t2')"""


class Sandbox:
    def __init__(self, admin: str, prefix: str) -> None:
        self.prefix = prefix
        self.admin = make_conninfo(admin, dbname=prefix)
        self.read_only = make_conninfo(admin, dbname=prefix, user=f"{prefix}_ro", password="isolated-fixture-only")
        self.read_write = make_conninfo(admin, dbname=prefix, user=f"{prefix}_rw", password="isolated-fixture-only")
        self.roles = Roles(
            strict_read=f"{prefix}_strict_read", strict_write=f"{prefix}_strict_write",
            privileged_read=f"{prefix}_privileged_read", privileged_write=f"{prefix}_privileged_write",
        )

    async def execute(self, *statements: str) -> None:
        async with await psycopg.AsyncConnection.connect(self.admin, autocommit=True) as connection:
            for statement in statements:
                await connection.execute(statement)

    async def bodies(self) -> str:
        async with await psycopg.AsyncConnection.connect(self.admin, autocommit=True) as connection:
            cursor = await connection.execute('SELECT body FROM item ORDER BY body COLLATE "C"')
            return ",".join(row[0] for row in await cursor.fetchall())


def _schema(p: str) -> list[str]:
    readers, writers = f"{p}_strict_read, {p}_privileged_read", f"{p}_strict_write, {p}_privileged_write"
    setting = "NULLIF(current_setting('codefly.current_{}', true), '')"
    principal = setting.format("principal")
    reach = f"string_to_array({setting.format('scopes')}, ',')"
    write_reach = f"string_to_array({setting.format('write_scopes')}, ',')"
    return [
        *(f"CREATE ROLE {p}_{role} NOLOGIN NOINHERIT" for role in ("strict_read", "strict_write", "privileged_read", "privileged_write")),
        *(f"CREATE ROLE {p}_{login} LOGIN NOINHERIT PASSWORD 'isolated-fixture-only'" for login in ("ro", "rw")),
        f"GRANT {readers} TO {p}_ro WITH INHERIT FALSE, SET TRUE",
        f"GRANT {writers} TO {p}_rw WITH INHERIT FALSE, SET TRUE",
        """CREATE TABLE item (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, tenant text NOT NULL,
            scope text NOT NULL, principal text NOT NULL, shared boolean NOT NULL DEFAULT false,
            body text NOT NULL DEFAULT '' UNIQUE)""",
        "ALTER TABLE item ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE item FORCE ROW LEVEL SECURITY",
        f"GRANT SELECT ON item TO {readers}, {writers}",
        f"GRANT INSERT, DELETE, UPDATE (shared, body) ON item TO {writers}",
        f"""CREATE POLICY wall ON item AS RESTRICTIVE FOR ALL TO {readers}, {writers}
            USING (tenant = {setting.format('tenant_id')} AND scope = ANY ({reach}))""",
        f"""CREATE POLICY write_reach ON item AS RESTRICTIVE FOR INSERT TO {writers}
            WITH CHECK (scope = ANY ({write_reach}))""",
        f"CREATE POLICY strict_select ON item FOR SELECT TO {p}_strict_read, {p}_strict_write USING (shared OR principal = {principal})",
        f"CREATE POLICY privileged_select ON item FOR SELECT TO {p}_privileged_read, {p}_privileged_write USING (true)",
        f"CREATE POLICY strict_insert ON item FOR INSERT TO {p}_strict_write WITH CHECK (principal = {principal})",
        f"CREATE POLICY strict_update ON item FOR UPDATE TO {p}_strict_write USING (principal = {principal}) WITH CHECK (principal = {principal})",
        f"CREATE POLICY strict_delete ON item FOR DELETE TO {p}_strict_write USING (principal = {principal})",
        f"CREATE POLICY privileged_insert ON item FOR INSERT TO {p}_privileged_write WITH CHECK (true)",
        f"CREATE POLICY privileged_update ON item FOR UPDATE TO {p}_privileged_write USING (true) WITH CHECK (true)",
        f"CREATE POLICY privileged_delete ON item FOR DELETE TO {p}_privileged_write USING (true)",
        SEED,
    ]


@pytest_asyncio.fixture
async def sandbox():
    admin = os.environ.get("ROW_SCOPE_TEST_DSN")
    if not admin:
        if os.environ.get("CI"):  # a skipped test is green: in CI it must run
            pytest.fail("ROW_SCOPE_TEST_DSN is not set")
        pytest.skip("ROW_SCOPE_TEST_DSN is not set")
    prefix = "py_" + secrets.token_hex(5)
    async with await psycopg.AsyncConnection.connect(admin, autocommit=True) as connection:
        await connection.execute(f"CREATE DATABASE {prefix}")
    box = Sandbox(admin, prefix)
    await box.execute(*_schema(prefix))
    try:
        yield box
    finally:
        async with await psycopg.AsyncConnection.connect(admin, autocommit=True) as connection:
            await connection.execute(f"DROP DATABASE {prefix} WITH (FORCE)")
            for role in ("ro", "rw", "strict_read", "strict_write", "privileged_read", "privileged_write"):
                await connection.execute(f"DROP ROLE {prefix}_{role}")
