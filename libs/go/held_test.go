package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
)

var _ WriteTx = (*Held)(nil)

func TestHoldBindsLikeAWriteAndCommitsOnce(t *testing.T) {
	tracer := &recordingTracer{}
	tx := &fakeTransaction{}
	backend := &fakeBeginner{tx: tx}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), accessRoles, WithTransactionTracer(tracer))
	heldCtx, held, err := store.Hold(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if backend.options.AccessMode != pgx.ReadWrite || len(tx.executions) != 1 || tx.executions[0].arguments[10] != "app_x_strict_write" {
		t.Fatalf("hold bound %#v with %+v", tx.executions, backend.options)
	}
	if _, err := held.Exec(heldCtx, "UPDATE item SET body = 'x'"); err != nil {
		t.Fatal(err)
	}
	// The same statement checks as a callback's WriteTx.
	if _, err := held.Exec(heldCtx, "SET ROLE app_x_privileged_write"); !errors.Is(err, ErrTransactionControl) {
		t.Fatalf("SET ROLE in a hold: %v", err)
	}
	if err := held.ScopedAdvisoryLock(heldCtx, "item", "1"); err != nil {
		t.Fatal(err)
	}
	if err := Savepoint(heldCtx, held, func(ctx context.Context, tx WriteTx) error { return errors.New("undone") }); err == nil {
		t.Fatal("savepoint error was swallowed")
	}
	if heldCtx.Err() != nil || len(tracer.ended) != 0 {
		t.Fatal("the hold ended before Commit")
	}
	if err := held.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !tx.committed || heldCtx.Err() == nil {
		t.Fatalf("commit: committed=%t, context=%v", tx.committed, heldCtx.Err())
	}
	held.Release()
	held.Release()
	if tx.rollbackCalls != 0 {
		t.Fatalf("Release after Commit rolled back %d times", tx.rollbackCalls)
	}
	executed := len(tx.executions)
	if _, err := held.Exec(context.Background(), "SELECT 1"); !errors.Is(err, ErrHeldTransactionEnded) {
		t.Fatalf("exec after commit: %v", err)
	}
	if err := held.QueryRow(context.Background(), "SELECT 1").Scan(); !errors.Is(err, ErrHeldTransactionEnded) {
		t.Fatalf("query row after commit: %v", err)
	}
	if err := held.Commit(context.Background()); !errors.Is(err, ErrHeldTransactionEnded) {
		t.Fatalf("second commit: %v", err)
	}
	if len(tx.executions) != executed {
		t.Fatal("a statement reached the database after the hold ended")
	}
	if len(tracer.started) != 1 || len(tracer.ended) != 1 || !tracer.ended[0].Committed || tracer.ended[0].Err != nil {
		t.Fatalf("tracer saw %+v / %+v", tracer.started, tracer.ended)
	}
}

func TestHoldReleaseRollsBackOnceAndEndsItsContext(t *testing.T) {
	tx := &fakeTransaction{}
	backend := &fakeBeginner{tx: tx}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), accessRoles)
	heldCtx, held, err := store.Hold(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	held.Release()
	held.Release()
	if tx.rollbackCalls != 1 || tx.committed || heldCtx.Err() == nil {
		t.Fatalf("release: %d rollbacks, committed=%t, context=%v", tx.rollbackCalls, tx.committed, heldCtx.Err())
	}
	if err := held.Commit(context.Background()); !errors.Is(err, ErrHeldTransactionEnded) {
		t.Fatalf("commit after release: %v", err)
	}
	var none *Held
	none.Release()
}

func TestHoldRollsBackWhenItsContextEnds(t *testing.T) {
	tx := &fakeTransaction{}
	backend := &fakeBeginner{tx: tx}
	ended := endSignal(make(chan TransactionResult, 1))
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), accessRoles, WithTransactionTracer(ended))
	ctx, cancel := context.WithCancel(context.Background())
	_, held, err := store.Hold(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	// The tracer hears the end once the rollback was sent, on the goroutine
	// that sent it.
	if result := <-ended; result.Committed || !errors.Is(result.Err, context.Canceled) {
		t.Fatalf("the hold ended with %+v", result)
	}
	if tx.rollbackCalls != 1 || tx.committed {
		t.Fatalf("context end: %d rollbacks, committed=%t", tx.rollbackCalls, tx.committed)
	}
	if err := held.Commit(context.Background()); !errors.Is(err, ErrHeldTransactionEnded) || !errors.Is(err, context.Canceled) {
		t.Fatalf("commit after the context ended: %v", err)
	}
	held.Release()
	if tx.rollbackCalls != 1 {
		t.Fatal("Release rolled back a second time")
	}
}

func TestHoldWaitsForAnOpenResultBeforeEnding(t *testing.T) {
	tx := &fakeTransaction{}
	backend := &fakeBeginner{tx: tx}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), accessRoles)
	heldCtx, held, err := store.Hold(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	batch := &pgx.Batch{}
	batch.Queue("SELECT 1")
	results, err := SendBatch(heldCtx, held, batch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := held.Exec(heldCtx, "SELECT 2"); !errors.Is(err, ErrHeldResultOpen) {
		t.Fatalf("exec with a batch open: %v", err)
	}
	if err := held.Commit(heldCtx); !errors.Is(err, ErrHeldResultOpen) || tx.committed {
		t.Fatalf("commit with a batch open: %v", err)
	}
	held.Release()
	if tx.rollbackCalls != 0 || heldCtx.Err() != nil {
		t.Fatal("the rollback raced the open batch")
	}
	if _, err := held.Exec(heldCtx, "SELECT 3"); !errors.Is(err, ErrHeldTransactionEnded) {
		t.Fatalf("exec after release was asked: %v", err)
	}
	_ = results.Close()
	_ = results.Close()
	if tx.rollbackCalls != 1 || heldCtx.Err() == nil {
		t.Fatalf("closing the batch did not finish the release: %d rollbacks", tx.rollbackCalls)
	}
}

func TestHoldNestingAndRefusals(t *testing.T) {
	tx := &fakeTransaction{}
	backend := &fakeBeginner{tx: tx}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), accessRoles, WithoutNestedTransactions())
	// A hold taken inside a callback of the same Store is a nested transaction.
	if err := store.Write(context.Background(), func(ctx context.Context, _ WriteTx) error {
		if _, _, err := store.Hold(ctx); !errors.Is(err, ErrNestedTransaction) {
			t.Fatalf("hold inside a write: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Work under the fence opens its own transactions, and is not refused.
	heldCtx, held, err := store.Hold(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if err := store.Write(heldCtx, func(context.Context, WriteTx) error { return nil }); err != nil {
		t.Fatalf("a write under a hold was refused: %v", err)
	}
	if err := store.Read(heldCtx, func(context.Context, ReadTx) error { return nil }); err != nil {
		t.Fatalf("a read under a hold was refused: %v", err)
	}

	reader := strictBinding()
	reader.Access = Read
	readOnly := newTestStore(t, backend, backend, FixedBinder(reader), accessRoles)
	if _, _, err := readOnly.Hold(context.Background()); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("hold on a read binding: %v", err)
	}
	failing := &fakeBeginner{tx: &fakeTransaction{execError: errors.New("bind failed")}}
	broken := newTestStore(t, failing, failing, FixedBinder(strictBinding()), accessRoles)
	if _, _, err := broken.Hold(context.Background()); err == nil || failing.tx.rollbackCalls != 1 {
		t.Fatalf("a failed bind: %v after %d rollbacks", err, failing.tx.rollbackCalls)
	}
}

func TestMaintenanceHoldClearsTheScopeAndCanSwitchRoles(t *testing.T) {
	tx := &fakeTransaction{}
	c, err := configured(WithMaintenanceRoles("app_jobs"))
	if err != nil {
		t.Fatal(err)
	}
	m := &Maintenance{backend: &fakeBeginner{tx: tx}, config: c, applicationRole: "app_control"}
	heldCtx, held, err := m.Hold(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	if len(tx.executions) != 2 || !reflect.DeepEqual(tx.executions[1].arguments, []any{"codefly.current_tenant_id", "", "codefly.current_user_id", ""}) {
		t.Fatalf("maintenance hold bound %#v", tx.executions)
	}
	if err := AsRole(heldCtx, held, "app_jobs", Scope{Tenant: "org-1"}, func(ctx context.Context, inner WriteTx) error {
		if err := held.Commit(ctx); !errors.Is(err, ErrRoleTransition) {
			t.Fatalf("commit inside AsRole: %v", err)
		}
		_, err := inner.Exec(ctx, "SELECT enqueue()")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := held.Commit(context.Background()); err != nil || !tx.committed {
		t.Fatalf("maintenance commit: %v", err)
	}
	if err := AsRole(context.Background(), held, "app_jobs", Scope{}, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrRoleTransition) {
		t.Fatalf("AsRole after commit: %v", err)
	}
}

type endSignal chan TransactionResult

func (endSignal) TransactionStart(ctx context.Context, _ TransactionInfo) context.Context { return ctx }
func (signal endSignal) TransactionEnd(_ context.Context, result TransactionResult) {
	signal <- result
}
