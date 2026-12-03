//go:build controlplaneintegration

package postgres_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	postgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/codefly-dev/service-postgres/libs/go/internal/rowscopefixture"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep these under TestRowScope: qualify-controlplane.py requires every
// selected row-scope test to run against its real Postgres fixture, without
// skips.

var heldBinding = postgres.Binding{Partition: "t1", Principal: "agent:s1", Reach: []string{"s1"}, Mode: postgres.Privileged, Access: postgres.ReadWrite}

const heldInsert = `INSERT INTO item (tenant, scope, principal, shared, body) VALUES ('t1','s1','agent:s1',false,$1)`

func heldSandbox(t *testing.T) *rowscopefixture.Sandbox {
	t.Helper()
	sandbox := rowscopefixture.Open(t)
	sandbox.Migrate(t, "item")
	return sandbox
}

// onePool opens a pool of exactly one connection, so whatever a transaction
// leaves on it is what the next one finds.
func onePool(t *testing.T, ctx context.Context, connection string) *pgxpool.Pool {
	t.Helper()
	u, err := url.Parse(connection)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("pool_max_conns", "1")
	u.RawQuery = q.Encode()
	pool, closePool, err := postgres.OpenPool(ctx, u.String(), postgres.ConnectionProfile{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closePool)
	return pool
}

func advisoryLocks(t *testing.T, ctx context.Context, sandbox *rowscopefixture.Sandbox) int {
	t.Helper()
	return scalar[int](t, ctx, sandbox.Connect(t, sandbox.Admin),
		`SELECT count(*)::int FROM pg_locks l JOIN pg_database d ON d.oid = l.database WHERE l.locktype = 'advisory' AND d.datname = current_database()`)
}

func TestRowScopeHeldLockFencesWhileOtherWritesCommit(t *testing.T) {
	sandbox, ctx := heldSandbox(t), spikeContext(t)
	store, closeStore, err := postgres.OpenStore(ctx, sandbox.ReadOnly, sandbox.ReadWrite, postgres.FixedBinder(heldBinding), sandbox.Roles(),
		postgres.WithoutNestedTransactions())
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()
	fenced, held, err := store.Hold(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if err := held.ScopedAdvisoryLock(fenced, "fence", "installation-1"); err != nil {
		t.Fatal(err)
	}
	// Other work under the fence: its own transaction commits while the hold
	// stays open, and is not refused as nested.
	if err := store.Write(fenced, func(ctx context.Context, tx postgres.WriteTx) error {
		_, err := tx.Exec(ctx, heldInsert, "committed-under-the-fence")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := bodies(t, ctx, sandbox.Connect(t, sandbox.Fixture), "item"); got != "committed-under-the-fence" {
		t.Fatalf("the write under the fence did not commit: %q", got)
	}
	if n := advisoryLocks(t, ctx, sandbox); n != 1 {
		t.Fatalf("%d advisory locks while held, want 1", n)
	}
	// The fence is real: another transaction cannot take it.
	contender := func(timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
			return tx.ScopedAdvisoryLock(ctx, "fence", "installation-1")
		})
	}
	if err := contender(500 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a second transaction took the held lock: %v", err)
	}
	held.Release()
	if n := advisoryLocks(t, ctx, sandbox); n != 0 {
		t.Fatalf("%d advisory locks after Release", n)
	}
	if err := contender(30 * time.Second); err != nil {
		t.Fatalf("the lock was not free after Release: %v", err)
	}
	if fenced.Err() == nil {
		t.Fatal("the hold's context outlived the hold")
	}
}

type heldEnds chan postgres.TransactionResult

func (heldEnds) TransactionStart(ctx context.Context, _ postgres.TransactionInfo) context.Context {
	return ctx
}
func (ends heldEnds) TransactionEnd(_ context.Context, result postgres.TransactionResult) {
	ends <- result
}

func TestRowScopeHeldOnAPoolOfOneLeavesNothingBehind(t *testing.T) {
	sandbox, ctx := heldSandbox(t), spikeContext(t)
	reader, writer := onePool(t, ctx, sandbox.ReadOnly), onePool(t, ctx, sandbox.ReadWrite)
	ends := make(heldEnds, 8)
	store, err := postgres.NewStore(reader, writer, postgres.FixedBinder(heldBinding), sandbox.Roles(), postgres.WithTransactionTracer(ends))
	if err != nil {
		t.Fatal(err)
	}
	bare := func(when string) {
		t.Helper()
		if n := writer.Stat().AcquiredConns(); n != 0 {
			t.Fatalf("%s: %d connections still acquired", when, n)
		}
		got := scalar[string](t, ctx, writer, `SELECT concat_ws('|', current_user,
			current_setting('codefly.current_tenant_id', true), current_setting('codefly.current_principal', true),
			current_setting('codefly.current_scopes', true), current_setting('codefly.current_write_scopes', true))`)
		if want := sandbox.Role("rw") + "||||"; got != want {
			t.Fatalf("%s: the pooled connection holds %q, want %q", when, got, want)
		}
		if n := advisoryLocks(t, ctx, sandbox); n != 0 {
			t.Fatalf("%s: %d advisory locks", when, n)
		}
	}
	insertHeld := func(hctx context.Context, held *postgres.Held, body string) {
		t.Helper()
		if _, err := held.Exec(hctx, heldInsert, body); err != nil {
			t.Fatal(err)
		}
		if err := held.ScopedAdvisoryLock(hctx, "fence", body); err != nil {
			t.Fatal(err)
		}
		if got := scalar[string](t, hctx, held, `SELECT current_setting('codefly.current_tenant_id')`); got != "t1" {
			t.Fatalf("the hold is bound to %q", got)
		}
	}

	// Release rolls back and returns the one connection.
	hctx, held, err := store.Hold(ctx)
	if err != nil {
		t.Fatal(err)
	}
	insertHeld(hctx, held, "released")
	held.Release()
	<-ends
	bare("after Release")

	// The end of the hold's context does the same, with nobody calling Release.
	cancelled, cancel := context.WithCancel(ctx)
	hctx, held, err = store.Hold(cancelled)
	if err != nil {
		t.Fatal(err)
	}
	insertHeld(hctx, held, "cancelled")
	cancel()
	if result := <-ends; result.Committed || !errors.Is(result.Err, context.Canceled) {
		t.Fatalf("the cancelled hold ended with %+v", result)
	}
	if _, err := held.Exec(ctx, "SELECT 1"); !errors.Is(err, postgres.ErrHeldTransactionEnded) {
		t.Fatalf("the cancelled hold still ran a statement: %v", err)
	}
	bare("after its context ended")

	// Commit keeps what the hold wrote, and leaves the connection bare too.
	hctx, held, err = store.Hold(ctx)
	if err != nil {
		t.Fatal(err)
	}
	insertHeld(hctx, held, "committed")
	if err := held.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	held.Release()
	<-ends
	bare("after Commit")
	if got := bodies(t, ctx, sandbox.Connect(t, sandbox.Fixture), "item"); got != "committed" {
		t.Fatalf("the table holds %q", got)
	}
}
