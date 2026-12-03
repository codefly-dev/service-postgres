# Postgres Python library

The Python counterpart of [`libs/go`](../go/README.md), for services built on
asyncpg. It installs the same transaction-local settings and
assumes the same roles in the same single statement, so a table protected by
package `rowscope` is confined identically for a Go and a Python service.

It covers the **bound transaction**: `Store`, `Binding`, read and write
transactions, what only the owner of the transaction can do, and `Maintenance`
for background work that belongs to no caller. `open_pool` supplies the
connection tier for SDK-owned transactions and session leases. It does **not**
yet have what the Go
library has for the connection itself — connection profiles, cloud identity
(Cloud SQL connector, Entra tokens), trust anchors, connection policies — nor
`Factory`. Until it does, a deployment that needs any of those passes
`pool_options` to `open_store` (a `password` callable, a `connect` callable for
a cloud connector, `ssl`; per login with `reader_pool_options` and
`writer_pool_options`): the library still opens and owns both pools, which
is what the agent's usage rule `PG-OPEN-001` asks of a consumer.

The driver is asyncpg because that is what the Python services this library is
for already use: a transaction handle has asyncpg's `fetch`, `fetchrow`,
`fetchval`, `execute` and `executemany`, with `$1` parameters.

```python
from codefly_postgres import Access, Binding, Mode, access_roles, open_store

def binder() -> Binding:           # from whatever your framework verified
    caller = current_caller.get()  # a contextvar your middleware set
    return Binding(
        partition=caller.tenant, principal=f"human:{caller.user}",
        reach=tuple(caller.scopes), mode=Mode.STRICT, access=Access.READ_WRITE,
    )

store, close = await open_store(read_only_dsn, read_write_dsn, binder, access_roles("app_x"))
await store.verify_roles()         # at startup: each login can assume its roles

async def rename(tx):
    return await tx.fetchval("UPDATE item SET body = $1 WHERE id = $2 RETURNING id", body, item_id)

renamed = await store.write(rename)
```

## What each object is

| Object | Made | Lives for | Carries an identity? |
| --- | --- | --- | --- |
| `Store` | at startup, once per process | the process | no: two pools, the role names and a binder |
| `Binding` | per call, by your binder | one call | yes: partition (the tenant), principal (the user), reach, mode, access |
| `ReadTx` / `WriteTx` | inside `store.read` / `store.write` | the callback | yes, as a role and settings on the connection until commit or rollback |
| `Capability` | `store.capability(binding)`, when a job is admitted | the job record | yes: one recorded Binding, honoured by its own Store only |
| `Maintenance` | at startup, in the maintenance process only | the process | no, and its transactions carry none: one application role, every identity setting cleared |
| `open_pool`'s asyncpg pool | at startup, for an SDK that owns its transactions or a session lease | the process | only the resolved connection's login; no binding or role is installed |

Repository functions take a `ReadTx` or a `WriteTx`; a `WriteTx` is a `ReadTx`.

## Where it matches the Go library, and where it is Python

| | Go | Python |
| --- | --- | --- |
| open | `OpenStore(ctx, ro, rw, binder, roles, opts...)` | `await open_store(ro, rw, binder, roles, **opts)` |
| run | `store.Read(ctx, fn)`, `store.Write(ctx, fn)` | `await store.read(fn)`, `await store.write(fn)`; both return fn's value |
| the call's identity | `Binder.Bind(ctx)` | `binder()`, sync or async, usually reading a `contextvar` |
| statements | `tx.Query`, `tx.QueryRow`, `tx.Exec` | `await tx.fetch(sql, *args)`, `tx.fetchrow`, `tx.fetchval`, and on a `WriteTx` `tx.execute`, which returns the command tag |
| part that may fail alone | `postgres.Savepoint(ctx, tx, fn)` | `async with tx.savepoint():` |
| one round trip | `postgres.SendBatch(ctx, tx, batch)` | `await tx.executemany(sql, rows)`: one statement, many argument tuples |
| lock a resource in the tenant | `tx.ScopedAdvisoryLock(ctx, ns, parts...)` | `await tx.scoped_advisory_lock(ns, *parts)`; the same key |
| retry | `postgres.Retry(ctx, policy, op)` | `await retry(policy, op)` |
| isolation | `WithReadIsolation`, `WithWriteIsolation` | `read_isolation=`, `write_isolation=` |
| nesting | `WithoutNestedTransactions()` | `reject_nested=True` |
| tracing | `WithTransactionTracer` | `tracer=` |
| startup check | `store.VerifyRoles(ctx)` | `await store.verify_roles()`; it also refuses one login behind both pools |
| work that belongs to no caller | `OpenMaintenance(ctx, conn, role, opts...)` | `await open_maintenance(conn, role, **opts)`, then `maintenance.read(fn)` / `maintenance.write(fn)` |
| deadline | `WithOperationTimeout` | `operation_timeout=` seconds |
| errors | `errors.Is(err, postgres.ErrReadOnly)` | `except ReadOnlyError` |
| SQLSTATEs | `IsUniqueViolation(err, name)` … | `is_unique_violation(err, name)` … |

Not in Python: the two-role form of `Roles`, the deprecated `ReadOnly` field
and implicit read-write access (a new library has no old callers to keep), and
`CopyIntoTemporaryTable`.

## Maintenance

A retention job or a cross-tenant repair has no caller to bind. It gets a
`Maintenance`, wired on its own pool and login into the process that does that
work and no other:

```python
maintenance, close = await open_maintenance(maintenance_dsn, "app_x_maintenance")
await maintenance.write(lambda tx: tx.execute("DELETE FROM item WHERE expires_at < now()"))
```

Each transaction assumes the application role and clears every identity
setting, so a policy authorizes it by that role alone. It is refused, as
`MaintenanceNotQualifiedError`, when the login may not assume the role, when
the role can log in, or when either of them is a superuser, holds `BYPASSRLS`,
`CREATEROLE`, `CREATEDB` or `REPLICATION`, owns the database, or owns a table
whose row security is enabled and not forced. An owner is exempt from such a
table's policies, so what maintenance may reach is what its migrations
granted, never an exemption from row security. Package `rowscope` forces row
security on every table it protects. Go asks that once per new connection; Python asks it in every
transaction, which costs one round trip.

## Partition identity

Python 0.1.3 preserves the partition exactly, including surrounding whitespace;
only the empty string is refused. `tenant` and `tenant ` are different partitions.
Earlier Python releases trimmed partitions: callers upgrading from those releases
must supply the intended identity explicitly, never rely on the library to
normalize it. Go parity is tracked separately in
[#254](https://github.com/codefly-dev/service-postgres/issues/254).

## Extra settings a policy reads

The counterpart of Go's `WithExtraSettings`: declare the names on the Store's
`Settings`, carry the values on the Binding.

```python
store, close = await open_store(read_only, read_write, binder, roles,
                                settings=Settings(extra=("app.owner_principal",)))
Binding(..., settings={"app.owner_principal": "installation:42"})  # or "" or "*"
```

Each declared name is installed in the binding statement of every read and
write transaction, transaction-locally; one the Binding leaves out is installed
as the empty string. An undeclared key, or a value that is not a string without
a NUL byte, is `UndeclaredSettingError` before a connection is acquired. The
normalized Binding holds a read-only copy, so a capability cannot be changed
after it is minted. Maintenance (asyncpg and psycopg) installs every declared
name empty. The Go README's `WithExtraSettings` section has the policy and what
the three values mean there.

## A pool for an SDK that owns its transactions

`open_pool` is the connection tier, like Go's `OpenPool`. Use it for an SDK's
own transaction lifecycle or a session lease. In particular, an admission
replay SDK may need a committed nonce reservation before a request is admitted;
that operation has no application's tenant to bind and is not background
maintenance. Keep replay rules in that SDK and give it the pool:

```python
from codefly_postgres import open_pool

pool, close = await open_pool(
    resolved_connection, min_size=1, max_size=4,
    pool_options={"timeout": 15, "command_timeout": 5},
)
try:
    replay = ReplayStore(pool)  # the SDK owns statements and transaction semantics
    await serve(replay)
finally:
    await close()
```

It returns the native asyncpg pool and its async closer. A `SELECT 1` checks
readiness before return, even with `min_size=0`; failed or cancelled startup
terminates the pool. Closing waits for connections the caller holds; repeated
closure is safe, and a cancelled close terminates remaining connections.
Callers can put their shutdown deadline around `close()`.
Failed parallel startup cancels and waits for sibling connection attempts,
including connectors that return a connection after cancellation. Custom
connect/init hooks must cooperate with cancellation and their configured
timeouts; an arbitrary hook that never returns can prevent startup cleanup
from completing. The package requires asyncpg 0.30 or later for its public
`connect` hook.

Pool sizing, TLS, `password` and `connect` callables, and connection/command
timeouts retain asyncpg's behavior through `pool_options`. No connection
profile or cloud identity implementation is added by this API. As with Go's
connection tier, it grants no privileges, binds no tenant, assumes no role,
and installs no transaction guard. The SDK owns transactions; single pool
statements commit before returning under asyncpg's ordinary semantics.

Tenant-scoped application work still belongs on `Store`, with its two logins,
and cross-tenant background work on `Maintenance`. A pool is not a way to
bypass their binding or role checks. Migrations and runtime login grants must
limit the SDK to the objects it needs.

## Rules that are the same in both

- **`access` is required.** A Binding that names neither `READ` nor
  `READ_WRITE` is `UnknownAccessError` before a connection is acquired.
- **The callback is the transaction.** Returning commits; raising rolls back,
  on a path shielded from the caller's cancellation and deadline, so a callback
  that gave up still returns a usable connection to the pool.
- **`COMMIT`, `ROLLBACK`, `BEGIN`, `SAVEPOINT`, `SET ROLE`, `RESET ROLE` and the
  like are `TransactionControlError`, not sent.** That catches the mistake by
  the leading keywords of each statement in the string; it is not a sandbox.
- **A function body written `BEGIN ATOMIC … END` is refused too**, because its
  inner semicolons read as statement ends. Write the body dollar-quoted.
- **A temporary table must be `ON COMMIT DROP`.** Any other stays on the pooled
  connection, where the next caller, of any tenant, can read it; `CREATE TEMP
  TABLE` without it is `TransactionControlError`.
- **A callback that swallows a failed statement did not commit.** Postgres has
  aborted the transaction; `store.write` raises `TransactionAbortedError`
  instead of returning. Use `tx.savepoint()` for a step that may fail.
- **A `tx` dies with its callback.** Used afterwards, by a task that kept it,
  it raises `TransactionClosedError`: its connection may already serve another
  caller.
- **A transaction opened inside a callback is a second transaction**, on
  another connection, that commits on its own. Pass the open `tx` instead;
  `reject_nested=True` makes the mistake `NestedTransactionError`.
- **`retry` runs the whole operation again**, only for a serialization failure
  (`40001`) or a deadlock (`40P01`), never for a dropped connection. Whatever
  the callback does outside the database happens once per attempt.
- **`42501` is two things**: a row policy refusing a written row, and a role
  with no privilege on the object. `is_insufficient_privilege` does not tell
  you which.
- **It is not a boundary against SQL the process can be made to run verbatim.**
  Such SQL can rebind the settings. What it cannot do is assume a role its
  login was not granted, so the mode and the access are fenced by which roles
  each login holds. See *Who enforces what* in the Go README.

## Installing

The package has its own version, tagged `libs/python/vX.Y.Z`. Until it is
published under a name on a package index, a consumer pins that tag:

```
codefly-postgres @ git+https://github.com/codefly-dev/service-postgres@libs/python/v0.1.5#subdirectory=libs/python
```

A deployment whose connections need more than a URL passes `pool_options` to
`open_store`, which hands them to `asyncpg.create_pool`: a `password` callable
for a short-lived token, a `connect` callable for a cloud connector, `ssl`.

`pool_options` goes to both pools. What differs between the two logins goes in
`reader_pool_options` and `writer_pool_options`, one pool each — typically each
login's own short-lived credential, since asyncpg calls a `password` callable
without saying which login it is for:

```python
store, close = await open_store(
    read_only_dsn, read_write_dsn, binder, access_roles("app_x"),
    pool_options={"ssl": tls},
    reader_pool_options={"password": reader_token.current},
    writer_pool_options={"password": writer_token.current},
)
```

An option is declared once, shared or per pool: the same key in both is
refused rather than silently overridden. No options may name a `user` — the
login is each URL's — and each pool's effective options are checked for a
startup role before either pool opens. The two logins must still differ. If
the second pool fails to start, the first is closed before the error is raised.

The default API changed from psycopg 3 to asyncpg in `0.1.0`. Its transaction
handles have different methods. Since `0.1.4`, existing synchronous psycopg 3
consumers can use the optional Maintenance API below without changing drivers.

### Synchronous psycopg Maintenance

Install the `psycopg` extra, and import from `codefly_postgres.psycopg`:

```python
from codefly_postgres.psycopg import open_maintenance

maintenance, close = open_maintenance(connection, "app_retention")
try:
    count = maintenance.read(lambda tx: tx.fetchval("SELECT count(*) FROM expired"))
    maintenance.write(lambda tx: tx.execute("DELETE FROM expired WHERE id = %s", (record_id,)))
finally:
    close()
```

The library opens and owns a thread-safe psycopg pool, qualifies its login and
NOLOGIN role at startup and in every transaction, clears the same six identity
settings as async Maintenance, and assumes the role only for the transaction.
The login must have no elevated role flags or database ownership; the role and
login must not own an RLS table without FORCE. The same statement checks apply.
Callback success commits; any exception rolls back. A swallowed SQL failure is
`TransactionAbortedError`. `with tx.savepoint():` allows a step to fail alone.
Handles expire when the callback ends, and nested transactions are refused by
default. No connection or cursor is returned to the application.

Parameters use psycopg's `%s` or `%(name)s` syntax and a sequence or mapping.
`fetch`, `fetchrow`, and `fetchval` return tuples, one tuple, and one column;
`execute` returns the command tag. Pool acquisition and connection timeouts are
five seconds, and statement timeout is 5000 milliseconds by default; the opener
exposes each explicitly. Pool sizes default to one through four connections.

An async caller may run a **whole operation** with `asyncio.to_thread`.
Cancelling that await does not cancel its worker: the operation can still commit,
and its result must be treated as unknown by the cancelled caller. No transaction
handle should cross threads. A blocking callback has no Python deadline; database
statements retain their configured timeout. This API is Maintenance only; tenant
work continues to use Store on asyncpg.

> **Stopgap.** A `git+https` pin is an address, not a published name: it says
> where the bytes came from and not who released them. The platform's package
> decision record ends such pins for the packages we author, in favour of a
> name and a version on an index. Which index is not decided. Pin a tag, never
> a branch, and expect this line to become `codefly-postgres==X.Y.Z`.

## Tests

```sh
uv venv .venv && uv pip install -p .venv/bin/python -e '.[dev]'
.venv/bin/pytest                      # no database
ROW_SCOPE_TEST_DSN=postgres://postgres@127.0.0.1:5432/postgres .venv/bin/pytest
```

With `ROW_SCOPE_TEST_DSN`, a superuser on a disposable server, the suite builds
its own database, logins, roles and policies, and runs the Store against them.
Without it those tests skip.
