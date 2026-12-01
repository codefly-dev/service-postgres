# Postgres Python library

The Python counterpart of [`libs/go`](../go/README.md), for services built on
psycopg 3 with `asyncio`. It installs the same transaction-local settings and
assumes the same roles in the same single statement, so a table protected by
package `rowscope` is confined identically for a Go and a Python service.

It covers the **bound transaction**: `Store`, `Binding`, read and write
transactions, and what only the owner of the transaction can do. It opens its
pools from a plain connection string. It does **not** yet have what the Go
library has for the connection itself — connection profiles, cloud identity
(Cloud SQL connector, Entra tokens), trust anchors, connection policies — nor
`Factory` or `Maintenance`.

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
    cursor = await tx.execute("UPDATE item SET body = %s WHERE id = %s RETURNING id", (body, item_id))
    return (await cursor.fetchone())[0]

renamed = await store.write(rename)
```

## What each object is

| Object | Made | Lives for | Carries an identity? |
| --- | --- | --- | --- |
| `Store` | at startup, once per process | the process | no: two pools, the role names and a binder |
| `Binding` | per call, by your binder | one call | yes: partition (the tenant), principal (the user), reach, mode, access |
| `ReadTx` / `WriteTx` | inside `store.read` / `store.write` | the callback | yes, as a role and settings on the connection until commit or rollback |
| `Capability` | `store.capability(binding)`, when a job is admitted | the job record | yes: one recorded Binding, honoured by its own Store only |

Repository functions take a `ReadTx` or a `WriteTx`; a `WriteTx` is a `ReadTx`.

## Where it matches the Go library, and where it is Python

| | Go | Python |
| --- | --- | --- |
| open | `OpenStore(ctx, ro, rw, binder, roles, opts...)` | `await open_store(ro, rw, binder, roles, **opts)` |
| run | `store.Read(ctx, fn)`, `store.Write(ctx, fn)` | `await store.read(fn)`, `await store.write(fn)`; both return fn's value |
| the call's identity | `Binder.Bind(ctx)` | `binder()`, sync or async, usually reading a `contextvar` |
| statements | `tx.Query`, `tx.QueryRow`, `tx.Exec` | `await tx.query(sql, params)`, `await tx.execute(sql, params)`; both return a psycopg cursor |
| part that may fail alone | `postgres.Savepoint(ctx, tx, fn)` | `async with tx.savepoint():` |
| one round trip | `postgres.SendBatch(ctx, tx, batch)` | `async with tx.pipeline():` |
| lock a resource in the tenant | `tx.ScopedAdvisoryLock(ctx, ns, parts...)` | `await tx.scoped_advisory_lock(ns, *parts)`; the same key |
| retry | `postgres.Retry(ctx, policy, op)` | `await retry(policy, op)` |
| isolation | `WithReadIsolation`, `WithWriteIsolation` | `read_isolation=`, `write_isolation=` |
| nesting | `WithoutNestedTransactions()` | `reject_nested=True` |
| tracing | `WithTransactionTracer` | `tracer=` |
| startup check | `store.VerifyRoles(ctx)` | `await store.verify_roles()` |
| deadline | `WithOperationTimeout` | `operation_timeout=` seconds |
| errors | `errors.Is(err, postgres.ErrReadOnly)` | `except ReadOnlyError` |
| SQLSTATEs | `IsUniqueViolation(err, name)` … | `is_unique_violation(err, name)` … |

Not in Python: the two-role form of `Roles`, the deprecated `ReadOnly` field
and implicit read-write access (a new library has no old callers to keep), and
`CopyIntoTemporaryTable`.

## Rules that are the same in both

- **`access` is required.** A Binding that names neither `READ` nor
  `READ_WRITE` is `UnknownAccessError` before a connection is acquired.
- **The callback is the transaction.** Returning commits; raising rolls back,
  on a path shielded from the caller's cancellation and deadline, so a callback
  that gave up still returns a usable connection to the pool.
- **`COMMIT`, `ROLLBACK`, `BEGIN`, `SAVEPOINT`, `SET ROLE`, `RESET ROLE` and the
  like are `TransactionControlError`, not sent.** That catches the mistake by
  the leading keywords of each statement in the string; it is not a sandbox.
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

The library is versioned with the repository: every release `vX.Y.Z` carries a
companion tag `libs/python/vX.Y.Z` on the same commit. Until it is published
under a name on a package index, a consumer pins that tag:

```
codefly-postgres @ git+https://github.com/codefly-dev/service-postgres@libs/python/v0.0.156#subdirectory=libs/python
```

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
