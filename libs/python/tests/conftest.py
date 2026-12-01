"""A disposable database with the roles, logins and policies a row-confined
store needs, built by hand in SQL so the suite depends on nothing but a
superuser DSN. The settings and role names are the ones libs/go binds."""

import os
import secrets

from urllib.parse import urlsplit, urlunsplit

import asyncpg
import pytest
import pytest_asyncio

from codefly_postgres import Roles

SEED = """INSERT INTO item (tenant, scope, principal, shared, body) VALUES
    ('t1','s1','human:a',false,'a-private'),
    ('t1','s1','human:b',false,'b-private'),
    ('t1','s1','human:b',true ,'b-shared'),
    ('t1','s2','human:a',false,'a-in-s2'),
    ('t2','s1','human:a',false,'a-in-t2')"""


PASSWORD = "isolated-fixture-only"


def _url(admin: str, database: str, user: str | None = None) -> str:
    """admin's server, on another database and, when named, another login."""
    parts = urlsplit(admin)
    netloc = parts.netloc if user is None else f"{user}:{PASSWORD}@{parts.netloc.rpartition('@')[2]}"
    return urlunsplit((parts.scheme, netloc, "/" + database, parts.query, ""))


class Sandbox:
    def __init__(self, admin: str, prefix: str) -> None:
        self.prefix = prefix
        self.admin = _url(admin, prefix)
        self.read_only = _url(admin, prefix, f"{prefix}_ro")
        self.read_write = _url(admin, prefix, f"{prefix}_rw")
        self.maintenance = _url(admin, prefix, f"{prefix}_job")
        self.maintenance_role = f"{prefix}_maintenance"
        self.roles = Roles(
            strict_read=f"{prefix}_strict_read", strict_write=f"{prefix}_strict_write",
            privileged_read=f"{prefix}_privileged_read", privileged_write=f"{prefix}_privileged_write",
        )

    async def execute(self, *statements: str) -> None:
        connection = await asyncpg.connect(self.admin)
        try:
            for statement in statements:
                await connection.execute(statement)
        finally:
            await connection.close()

    async def bodies(self) -> str:
        connection = await asyncpg.connect(self.admin)
        try:
            return ",".join(row[0] for row in await connection.fetch('SELECT body FROM item ORDER BY body COLLATE "C"'))
        finally:
            await connection.close()


def _schema(p: str) -> list[str]:
    readers, writers = f"{p}_strict_read, {p}_privileged_read", f"{p}_strict_write, {p}_privileged_write"
    setting = "NULLIF(current_setting('codefly.current_{}', true), '')"
    principal = setting.format("principal")
    reach = f"string_to_array({setting.format('scopes')}, ',')"
    write_reach = f"string_to_array({setting.format('write_scopes')}, ',')"
    return [
        *(f"CREATE ROLE {p}_{role} NOLOGIN NOINHERIT" for role in ("strict_read", "strict_write", "privileged_read", "privileged_write")),
        *(f"CREATE ROLE {p}_{login} LOGIN NOINHERIT PASSWORD '{PASSWORD}'" for login in ("ro", "rw", "job")),
        f"CREATE ROLE {p}_maintenance NOLOGIN NOINHERIT",
        f"GRANT {p}_maintenance TO {p}_job WITH INHERIT FALSE, SET TRUE",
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
        # Maintenance is authorized by its role alone, across partitions.
        f"GRANT SELECT, UPDATE (body), DELETE ON item TO {p}_maintenance",
        f"CREATE POLICY maintenance_all ON item FOR ALL TO {p}_maintenance USING (true) WITH CHECK (true)",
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
    connection = await asyncpg.connect(admin)
    try:
        await connection.execute(f"CREATE DATABASE {prefix}")
    finally:
        await connection.close()
    box = Sandbox(admin, prefix)
    await box.execute(*_schema(prefix))
    try:
        yield box
    finally:
        connection = await asyncpg.connect(admin)
        try:
            await connection.execute(f"DROP DATABASE {prefix} WITH (FORCE)")
            for role in ("ro", "rw", "job", "maintenance", "strict_read", "strict_write", "privileged_read", "privileged_write"):
                await connection.execute(f"DROP ROLE {prefix}_{role}")
        finally:
            await connection.close()
