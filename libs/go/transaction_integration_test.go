//go:build controlplaneintegration

package postgres_test

// What a scoped transaction offers beyond its three statements, against a real
// server and on the runtime logins: each of them leaves the Binding where the
// Store put it.

import (
	"context"
	"errors"
	"strings"
	"testing"

	postgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/codefly-dev/service-postgres/libs/go/internal/rowscopefixture"
	"github.com/codefly-dev/service-postgres/libs/go/rowscope"
	"github.com/jackc/pgx/v5"
)

func strictWriter(principal string) postgres.Binding {
	return postgres.Binding{Partition: "t1", Principal: principal, Reach: []string{"s1"}, Mode: postgres.Strict, Access: postgres.ReadWrite}
}

func TestRowScopeSavepointUndoesARefusedWriteAndKeepsTheBinding(t *testing.T) {
	sandbox := rowscopefixture.Open(t)
	sandbox.Migrate(t, "item")
	sandbox.Exec(t, sandbox.Fixture, rowScopeSeed)
	ctx := spikeContext(t)
	store := openRowScopeStore(t, sandbox, strictWriter("human:a"), sandbox.Roles())
	who := `SELECT current_user::text || '/' || current_setting('codefly.current_principal')`
	want := sandbox.Role("strict_write") + "/human:a"

	if err := store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO item (tenant, scope, principal, shared, body) VALUES ('t1','s1','human:a',false,'before')`); err != nil {
			return err
		}
		// A row for someone else is refused by the database; without the
		// savepoint that refusal would have aborted the whole transaction.
		err := postgres.Savepoint(ctx, tx, func(ctx context.Context, tx postgres.WriteTx) error {
			if got := scalar[string](t, ctx, tx, who); got != want {
				t.Fatalf("inside the savepoint: %q, want %q", got, want)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO item (tenant, scope, principal, shared, body) VALUES ('t1','s1','human:a',false,'undone')`); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO item (tenant, scope, principal, shared, body) VALUES ('t1','s1','human:b',false,'forged')`)
			return err
		})
		if !postgres.IsInsufficientPrivilege(err) {
			t.Fatalf("the refused savepoint returned %v, want SQLSTATE 42501", err)
		}
		if got := scalar[string](t, ctx, tx, who); got != want {
			t.Fatalf("after the refused savepoint: %q, want %q", got, want)
		}
		return postgres.Savepoint(ctx, tx, func(ctx context.Context, tx postgres.WriteTx) error {
			_, err := tx.Exec(ctx, `INSERT INTO item (tenant, scope, principal, shared, body) VALUES ('t1','s1','human:a',false,'kept')`)
			return err
		})
	}); err != nil {
		t.Fatal(err)
	}
	if got := readBodies(t, store); got != "a-private,before,b-shared,kept" {
		t.Fatalf("after the transaction the caller reads %q", got)
	}
}

func TestRowScopeBatchRunsUnderTheBinding(t *testing.T) {
	sandbox := rowscopefixture.Open(t)
	sandbox.Migrate(t, "item")
	sandbox.Exec(t, sandbox.Fixture, rowScopeSeed)
	ctx := spikeContext(t)
	store := openRowScopeStore(t, sandbox, strictWriter("human:a"), sandbox.Roles())

	counts, err := postgres.ReadResult(ctx, store, func(ctx context.Context, tx postgres.ReadTx) ([]int, error) {
		batch := &pgx.Batch{}
		batch.Queue(`SELECT count(*) FROM item`)
		batch.Queue(`SELECT count(*) FROM item WHERE principal = $1`, "human:b")
		results, err := postgres.SendBatch(ctx, tx, batch)
		if err != nil {
			return nil, err
		}
		var counts []int
		for range batch.Len() {
			var count int
			if err := results.QueryRow().Scan(&count); err != nil {
				return nil, errors.Join(err, results.Close())
			}
			counts = append(counts, count)
		}
		return counts, results.Close()
	})
	// Its own row and the one shared with it, of the five in the table.
	if err != nil || len(counts) != 2 || counts[0] != 2 || counts[1] != 1 {
		t.Fatalf("batched reads = %v (%v), want [2 1]", counts, err)
	}

	// A write queued on a read transaction is refused by the database.
	err = store.Read(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		batch := &pgx.Batch{}
		batch.Queue(`DELETE FROM item`)
		results, err := postgres.SendBatch(ctx, tx, batch)
		if err != nil {
			return err
		}
		_, err = results.Exec()
		return errors.Join(err, results.Close())
	})
	if !postgres.IsInsufficientPrivilege(err) && postgres.SQLState(err) != readOnlyTransaction {
		t.Fatalf("a write batched on a read transaction: %v", err)
	}
	if got := readBodies(t, store); got != "a-private,b-shared" {
		t.Fatalf("after the refused batch the caller reads %q", got)
	}
}

func TestRowScopeRetryRunsASerializationFailureAgain(t *testing.T) {
	sandbox := rowscopefixture.Open(t)
	sandbox.Migrate(t, "item")
	sandbox.Exec(t, sandbox.Fixture, rowScopeSeed)
	ctx := spikeContext(t)
	store, closeStore, err := postgres.OpenStore(ctx, sandbox.ReadOnly, sandbox.ReadWrite,
		postgres.FixedBinder(strictWriter("human:a")), sandbox.Roles(), postgres.WithWriteIsolation(pgx.Serializable))
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()

	attempts := 0
	appended, err := postgres.RetryResult(ctx, postgres.RetryPolicy{MaxAttempts: 3}, func(ctx context.Context) (string, error) {
		attempts++
		return postgres.WriteResult(ctx, store, func(ctx context.Context, tx postgres.WriteTx) (string, error) {
			if got := scalar[string](t, ctx, tx, `SELECT current_setting('transaction_isolation')`); got != "serializable" {
				t.Fatalf("write isolation = %q", got)
			}
			// The snapshot is taken; then, on the first attempt only, another
			// session changes the row and commits.
			body := scalar[string](t, ctx, tx, `SELECT body FROM item WHERE body LIKE 'a-private%'`)
			if attempts == 1 {
				sandbox.Exec(t, sandbox.Fixture, `UPDATE item SET body = body || '+other' WHERE body = 'a-private'`)
			}
			var updated string
			err := tx.QueryRow(ctx, `UPDATE item SET body = $1 WHERE principal = 'human:a' AND scope = 's1' RETURNING body`, body+"+mine").Scan(&updated)
			return updated, err
		})
	})
	if err != nil || attempts != 2 || appended != "a-private+other+mine" {
		t.Fatalf("retried write = %q after %d attempts (%v), want the second attempt to see the other session's commit", appended, attempts, err)
	}

	// The same conflict without Retry is the caller's to see, as 40001.
	attempts = 0
	err = store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		_ = scalar[string](t, ctx, tx, `SELECT body FROM item WHERE principal = 'human:a' AND scope = 's1'`)
		sandbox.Exec(t, sandbox.Fixture, `UPDATE item SET body = body || '!' WHERE principal = 'human:a' AND scope = 's1'`)
		_, err := tx.Exec(ctx, `UPDATE item SET body = 'lost' WHERE principal = 'human:a' AND scope = 's1'`)
		return err
	})
	if !postgres.IsSerializationFailure(err) || !postgres.IsRetryable(err) {
		t.Fatalf("an unretried conflict: %v, want SQLSTATE 40001", err)
	}
}

func TestRowScopeTransactionControlIsRefusedAndTheTransactionStaysBound(t *testing.T) {
	sandbox := rowscopefixture.Open(t)
	sandbox.Migrate(t, "item")
	sandbox.Exec(t, sandbox.Fixture, rowScopeSeed)
	ctx := spikeContext(t)
	store, closeStore, err := postgres.OpenStore(ctx, sandbox.ReadOnly, sandbox.ReadWrite,
		postgres.FixedBinder(strictWriter("human:a")), sandbox.Roles(), postgres.WithoutNestedTransactions())
	if err != nil {
		t.Fatal(err)
	}
	defer closeStore()

	if err := store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO item (tenant, scope, principal, shared, body) VALUES ('t1','s1','human:a',false,'kept')`); err != nil {
			return err
		}
		for _, statement := range []string{`COMMIT`, `ROLLBACK`, `RESET ROLE`, `SET LOCAL ROLE ` + sandbox.Role("privileged_write"), `SAVEPOINT mine`} {
			if _, err := tx.Exec(ctx, statement); !errors.Is(err, postgres.ErrTransactionControl) {
				t.Fatalf("%s: %v, want ErrTransactionControl", statement, err)
			}
		}
		// Nothing was sent: the transaction is open, and as bound as it was.
		if got := scalar[string](t, ctx, tx, `SELECT current_user::text`); got != sandbox.Role("strict_write") {
			t.Fatalf("after the refused statements current_user = %q", got)
		}
		if err := store.Read(ctx, func(context.Context, postgres.ReadTx) error { return nil }); !errors.Is(err, postgres.ErrNestedTransaction) {
			t.Fatalf("a transaction inside the callback: %v, want ErrNestedTransaction", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := readBodies(t, store); got != "a-private,b-shared,kept" {
		t.Fatalf("after the transaction the caller reads %q", got)
	}
}

func TestRowScopeVerifyRolesFindsWhatALoginCannotAssume(t *testing.T) {
	sandbox := rowscopefixture.Open(t)
	sandbox.Migrate(t, "item")
	ctx := spikeContext(t)

	if err := openRowScopeStore(t, sandbox, strictWriter("human:a"), sandbox.Roles()).VerifyRoles(ctx); err != nil {
		t.Fatalf("the fixture's own logins and roles: %v", err)
	}

	// Logins granted the strict roles alone, on a Store that names all four.
	peopleRO, peopleRW := sandbox.Login(t, "people_ro"), sandbox.Login(t, "people_rw")
	grant, err := rowscope.Bootstrap(postgres.Roles{StrictRead: sandbox.Role("strict_read"), StrictWrite: sandbox.Role("strict_write")},
		rowscope.Logins{StrictRead: []string{sandbox.Role("people_ro")}, StrictWrite: []string{sandbox.Role("people_rw")}})
	if err != nil {
		t.Fatal(err)
	}
	sandbox.Exec(t, sandbox.Owner, rowscope.Script(grant))
	open := func(roles postgres.Roles) *postgres.Store {
		store, closeStore, err := postgres.OpenStore(ctx, peopleRO, peopleRW, postgres.FixedBinder(strictWriter("human:a")), roles)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(closeStore)
		return store
	}
	err = open(sandbox.Roles()).VerifyRoles(ctx)
	if !errors.Is(err, postgres.ErrModeNotGranted) {
		t.Fatalf("strict-only logins on a four-role store: %v, want ErrModeNotGranted", err)
	}
	for role, refused := range map[string]bool{"strict_read": false, "strict_write": false, "privileged_read": true, "privileged_write": true} {
		if strings.Contains(err.Error(), `"`+sandbox.Role(role)+`"`) != refused {
			t.Fatalf("role %s: named=%t, want %t, in %v", role, !refused, refused, err)
		}
	}
	// The roles those logins do hold verify, and a renamed one does not.
	strictOnly := postgres.Roles{StrictRead: sandbox.Role("strict_read"), StrictWrite: sandbox.Role("strict_write")}
	if err := open(strictOnly).VerifyRoles(ctx); err != nil {
		t.Fatalf("strict-only logins on a strict-only store: %v", err)
	}
	strictOnly.StrictWrite = sandbox.Role("strict_writer_renamed")
	if err := open(strictOnly).VerifyRoles(ctx); !errors.Is(err, postgres.ErrModeNotGranted) || !strings.Contains(err.Error(), "the writer login") {
		t.Fatalf("a role that does not exist: %v, want ErrModeNotGranted for the writer", err)
	}
}
