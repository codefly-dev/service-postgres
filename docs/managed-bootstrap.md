# Managed identity bootstrap preview

The `cmd/managed-bootstrap` command applies the existing schema-plan package
through the pinned `golang-migrate` executable, then calls
`controlplane.ReconcileRuntimeAccess`. It is an explicit owner operation in this
database primitive. Application services supply their domain migration files;
they do not copy this runner or the role engine.

This preview is qualified on disposable PostgreSQL 16 with a restricted
CREATEROLE migration owner and a passwordless TCP and private Unix-socket endpoints. Managed cloud
execution, identity proxies, container packaging and deployment integration are
separate qualification steps. The ordinary agent `Build` still rejects
`auth-mode: external-identity`; its password bootstrap must not be used for this
path. The new command does not remove that guard or enable runtime startup DDL.

## Inputs and ownership

Supply the builder's `bootstrap/plan.json` and `bootstrap/sources` tree, plus a
separate deployment binding. The shared `libs/go/schemaplan` package defines the
same v1 artifact and digest used by the builder. No format or existing content
identity changes in this preview.

The binding must name pre-provisioned cloud login principals and the connected
migration owner. Either principal list may be empty — a store whose consumers all
write has no reader — but a binding naming no principal at all is refused before
any connection. For example, with entirely synthetic role names:

```json
{
  "plan-sha256": "<SHA-256 of the exact plan.json file>",
  "plan-digest": "sha256:<digest recorded inside that plan>",
  "owner-role": "migration_owner",
  "read-only-principals": ["external_reader"],
  "read-write-principals": ["external_writer"]
}
```

Both identities are checked. The exact file SHA additionally binds field
boundaries and inventory bytes; the plan digest binds the plan's content.
The plan supplies the database, NOLOGIN groups, schemas, delegated write roles,
extensions and independently versioned migration ledgers. The deployment owner
must review the exact plan and binding together. Group names are not inferred
from a provider identity, and the command cannot override the plan's access
policy. The connected `current_user` must equal the explicit owner so migration
ownership and default privileges agree.

Login identities must already exist. They must differ from the migration owner,
the managed groups, delegated roles and each other. A configured group that is
already a LOGIN or elevated role fails before migration. The command never
creates login identities, alters their passwords or obtains cloud credentials.
The canonical role engine owns NOLOGIN group creation and access reconciliation.
Its existing restrictions on administration authority and stable grantors apply.

The migration owner needs authority for the declared DDL, extension operations,
group administration, grants and its own default privileges. The runner also
needs permission to terminate its own child sessions, supported by PostgreSQL
14+ and qualified here on PostgreSQL 16. It never requests superuser or bypass-RLS
rights. Managed-provider SQL permissions still need separate qualification.

## Build and run

Build both executables from one reviewed, immutable checkout. The migration
executable uses the version pinned in `go.mod`.

```sh
go build -trimpath -o /tmp/managed-bootstrap ./cmd/managed-bootstrap
go build -trimpath -tags postgres -o /tmp/migrate \
  github.com/golang-migrate/migrate/v4/cmd/migrate
```

Supply `CODEFLY_POSTGRES_MIGRATION_CONNECTION` privately through the deployment
composition. This preview accepts an explicit passwordless URL, for example
`postgres://migration_owner@127.0.0.1:5432/example?sslmode=disable` for a disposable
local fixture or an already authenticated local proxy. Direct network endpoints
should use their reviewed TLS mode and trust configuration. The supported query
keys are `sslmode`, `sslrootcert`, `sslcert`, `sslkey` and the private socket `host`; the runner owns connection,
lock and statement budgets. Static passwords, hidden service files, implicit
principals, alternate databases and arbitrary connection options are rejected.
The owner connection rejects ambient service selectors and clears ambient password, TLS-client credential and role configuration before parsing. The child receives no inherited configuration.

For an existing identity proxy's private Unix socket use, for example,
`postgres://migration_owner@/example?host=/private/proxy&sslmode=disable`.
The host must be one absolute socket directory, the authority host must be empty,
and the socket port is fixed to 5432. This mode requires `sslmode=disable` because
the separately qualified proxy owns remote authentication and TLS. The socket
mount must be private to this owner workload and its approved identity proxy;
this does not authorize an unauthenticated network endpoint. The local fixture
also executes the actual Linux binaries over a Unix socket.

```sh
/tmp/managed-bootstrap \
  -package /mounted/bootstrap \
  -binding /mounted/binding.json \
  -migrate /tmp/migrate \
  -timeout 10m -lock-timeout 30s -statement-timeout 5m
```

The deployment owner must pin both binaries and the schema package in its own
immutable image/artifact. A local build or editable checkout is not cloud release
evidence. This change does not ship a cloud Job or automatically publish a
managed bootstrap image.

## Execution and failure semantics

The runner verifies the exact plan, lineage/file hashes and inventory before
connecting. It executes a private snapshot of those verified bytes, so a later
input edit cannot change a running migration. Changed bytes, duplicate versions,
unknown fields, path traversal, symlinks and missing identity bindings fail closed.

One owner connection holds the existing per-database `codefly-runtime-access`
advisory lock across extensions, every migration subprocess and the canonical
access transaction. Independent lineages retain their original ledgers. Concurrent
jobs serialize; reruns use `golang-migrate`'s existing no-change behavior. There
are no automatic migration retries or force/repair actions.

A failed or dirty migration prevents access reconciliation. Migrations are not
atomic with each other or with the final grants transaction: earlier completed
lineages remain committed. Use [the dirty-migration runbook](dirty-migrations.md)
to inspect and reconcile failures. Do not force a ledger clean merely to rerun.

The total execution budget cancels subprocesses; lock and statement timeouts also
bound server work. Killing a client alone is not proof that its SQL stopped, so
the runner drains only that child's uniquely named owner sessions while it still
holds the shared lock. Cleanup has a separate five-second bound. An uncertain
cleanup/commit is an operator reconciliation outcome, not safe-retry permission.
Uncatchable process loss or loss of the lock-owning connection remains a deployed
recovery qualification gap; this local test does not claim restart recovery.

Standard output is a JSON receipt containing the exact plan file SHA-256, plan digest, completed lineages,
skipped optional extensions and whether access committed. Exit zero requires
committed access. Errors omit SQL, connection URLs and subprocess output; inspect
SQL state through the privileged operator path. This receipt is not a durable
migration audit service or a substitute for the actual version ledgers.

## Qualification

With Docker running and the workflow's pinned fixture available locally:

```sh
POSTGRES_TEST_IMAGE=postgres@sha256:fe03a7605299a34ddf5e4f285dff78c3d7190a576b3c6b46f2fcff69f4bffd54 \
  python3 scripts/qualify-controlplane.py
```

The harness builds the actual command and pinned migration CLI, and exercises
concurrent jobs, TCP and Unix-socket command replay, one migration execution, unchanged external
passwords, reader/writer DML, denied runtime DDL, default sequence privileges,
missing-principal and LOGIN-group rejection, bounded shared-lock contention,
dirty-state preservation, cancellation and child-session cleanup. Failure tests
verify that runtime access is not reconciled and sensitive SQL is not returned.
The existing restricted-session and canonical role-engine suites also run.

The managed command still needs an immutable deployment artifact and managed
provider qualification before use against a shared endpoint. Provider IAM,
workload identity, secret/token refresh, application database clients and cloud
backup/restore are outside this runner's responsibility.

## Reader grants: direct or delegated

There is one plan contract, `codefly.dev/postgres-schema-plan/v1`. A plan states
how its read-only group gets its authority in `access.reader-grants`, and an
installation selects one of two:

- `direct`: the group holds SELECT on the plan's schemas and default SELECT on
  what the owner creates there. The service builder writes this when the service
  settings omit `runtime-read-only-roles`. A direct plan names no
  `read-only-roles`.
- `delegated`: the group holds no table authority of its own and is a member of
  exactly `access.read-only-roles`. The builder writes this when the settings
  declare `runtime-read-only-roles`, including an explicit empty list.

The two are alternatives, not generations, so the contract version does not
choose between them. The engine refuses, by name and before comparing any
identity:

- a plan that does not state `access.reader-grants`, whatever contract version
  it states. That is the format in which the label chose the grants (`v1` meant
  direct, `v2` and `v3` delegated); reading it as either mode would grant or
  withhold SELECT on a guess. Build the package again with a current builder.
- a plan stating any contract version other than `v1`, telling its author to
  state `v1`.
- a `direct` plan that names `read-only-roles`, and a mode other than these two.

The reader grants are part of the plan digest, so every plan written in the
earlier format has a different digest once rebuilt, and its package metadata,
binding (`plan-sha256`, `plan-digest`) and digest approval are produced again
with it.

For a module with its own read-only role and RLS policy, its package composition
states delegated reader grants and declares, for example:

```json
"access": {
  "reader-grants": "delegated",
  "read-only-role": "managed_reader_group",
  "read-write-role": "managed_writer_group",
  "schemas": ["public"],
  "read-write-roles": ["app_writer"],
  "read-only-roles": ["app_reader"]
}
```

The existing module migration creates `app_reader` and grants its table/RLS
permissions. The canonical reconciler creates the managed group in external
identity mode and reconciles its application-role memberships. Platform bindings
still supply the pre-existing login principals. Packages must not reconstruct the
primitive's role-name algorithm or create its managed groups in application SQL.

Delegation holds in both authentication modes. An engine from before
`access.reader-grants` refuses every plan that states it, as an unknown field,
so no earlier engine applies a delegated password plan with generic grants.

For self-hosted password plans, the same delegated policy applies directly to the
managed read-only login. The login explicitly selects its application reader
role per transaction. Additional writer logins do not grant it direct SELECT.

A declared legacy reader login may delegate to the same SELECT-only application
role as the managed read-only login. This supports rolling upgrades: existing
sessions keep their application reader role while new sessions use the managed
read-only credential. Each additional login reconciles only its own authority;
it does not repeat or broaden the primary reader's grants. The agent regression
`TestDeclaredReaderSurvivesManagedReaderDelegationDocker` exercises that transition
with an already-connected legacy session and a fresh managed-reader session.

Reader delegation is exclusive: the group has CONNECT/USAGE, no direct table or
sequence privileges, and no default SELECT. Sessions explicitly select the
application reader role, just as they select an application writer role. An empty
or omitted delegated `read-only-roles` list removes all memberships held by the reader
group and provides no table authority; it never falls back to broad SELECT. Changes
to this list change the plan digest, while leaving SQL lineage digests alone.

Reader roles must already exist, be non-login, differ from the owner, managed
groups, writer roles and physical principals, and have no transitive privileged
role/owner/writer membership. Reconciliation also refuses CREATE, column/table and
sequence write privileges in the declared schemas, including through NOINHERIT
memberships a session could explicitly select. Module owners remain responsible for
future grants and the behavior of callable routines; this is not proof that every
SQL expression or SECURITY DEFINER function is free of effects. The owner must
hold the existing per-database reconciliation lock and roll back on any error.

Replacing or removing reader roles reconciles the whole reader group's inherited
role set; only module-owned reader groups should opt in. Drain request sessions
before changing grants and replace their connections afterward: revoking a role
does not terminate a session that already selected it. Reapplying a direct plan is
not a safe rollback of delegated access, because it deliberately restores broad
SELECT and does not own reader-membership cleanup. Use an explicitly reviewed
delegated policy to reduce or remove access.

Adoption requires a newly built/published managed-bootstrap engine and an image
containing it, plus new package metadata and approval of the plan digest. Older
engines reject a plan stating its reader grants. A Go dependency bump alone does not update a pinned migration
image. The previous engine/image and previously executed SQL remain immutable.
This contract does not rewrite migration ledgers, validate historical file hashes,
or authorize changing previously applied migration bytes. Preserve the original
inventory for an existing lineage and use its owner's reviewed forward migration
path. Migration completion and access reconciliation remain separately recorded;
schema changes are not undone when a later access check refuses a binding.

### Cloud SQL consumer access

The environment supplies the instance connection name, migration owner and
runtime principals for each managed store. The platform's infrastructure
creates the logical database named by the store's `spec.database-name`.
Bootstrap connects to that database and applies its schema and grants.

By default the runtime principals are members of the writer group. Codefly
can select a subset through the managed service's `read-only-principals`
setting, a comma-separated list of service account emails. These identities
go into the reader group only. The CLI requests the scoped login mode when
this setting is present, so an older agent rejects the deployment. Every reader
must be a runtime consumer, and the migration owner cannot be a consumer.

For a reader that should see only selected tables, use a delegated reader
role as described above and grant it the required SQL privileges in the
store's migrations. Tenant policies still apply to those tables.

### Dedicated managed logins

A schema plan can declare named runtime logins alongside the ordinary reader
and writer. Each entry in `access.named-logins` specifies a name, a database
group and the application roles that migrations create. These declarations
participate in the plan digest. The deployment binding's `named-principals`
object maps each declared name to one existing database login. Bootstrap
requires a distinct principal for every name and checks the logins before
running migrations.

Bootstrap reconciles the membership of each named group in the same transaction
as the ordinary runtime grants. Changing a principal removes the previous
principal from that group. Retiring a group entirely requires an explicit
migration to revoke its grants before removing its declaration.
