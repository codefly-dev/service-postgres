package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func sqlStateError(code string) error { return &pgconn.PgError{Code: code} }

func statements(tx *fakeTransaction) []string {
	var sent []string
	for _, execution := range tx.executions[1:] { // the first installs the scope
		sent = append(sent, execution.statement)
	}
	return sent
}

// A Binding nobody decided may write does not write: the zero Access is
// refused, ReadOnly still narrows, and the old reading is an explicit option.
func TestBindingAccessIsRequired(t *testing.T) {
	undecided := strictBinding()
	undecided.Access = 0
	backend := &fakeBeginner{tx: &fakeTransaction{}}
	store := newTestStore(t, backend, backend, FixedBinder(undecided), testRoles)
	for name, err := range map[string]error{
		"read":  store.Read(context.Background(), func(context.Context, ReadTx) error { return nil }),
		"write": store.Write(context.Background(), func(context.Context, WriteTx) error { return nil }),
	} {
		if !errors.Is(err, ErrUnknownAccess) || !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("%s with no access: %v, want ErrUnknownAccess", name, err)
		}
	}
	if _, err := store.Capability(undecided); !errors.Is(err, ErrUnknownAccess) {
		t.Fatalf("capability with no access: %v, want ErrUnknownAccess", err)
	}
	if backend.beginCalls != 0 {
		t.Fatal("a binding with no access opened a transaction")
	}

	narrowed := undecided
	narrowed.ReadOnly = true
	store = newTestStore(t, backend, backend, FixedBinder(narrowed), testRoles)
	if err := store.Read(context.Background(), func(context.Context, ReadTx) error { return nil }); err != nil {
		t.Fatalf("ReadOnly with no access: %v", err)
	}
	if err := store.Write(context.Background(), func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("ReadOnly with no access wrote: %v", err)
	}

	legacy := newTestStore(t, backend, backend, FixedBinder(undecided), testRoles, WithImplicitReadWriteAccess())
	if err := legacy.Write(context.Background(), func(context.Context, WriteTx) error { return nil }); err != nil {
		t.Fatalf("implicit read-write: %v", err)
	}
}

func TestNestedTransactionsAreRefusedOnlyWhenAskedAndOnlyOnTheSameBoundary(t *testing.T) {
	write := func(store *Store, ctx context.Context, inner func(context.Context) error) error {
		return store.Write(ctx, func(ctx context.Context, _ WriteTx) error { return inner(ctx) })
	}
	nothing := func(context.Context) error { return nil }

	backend := &fakeBeginner{tx: &fakeTransaction{}}
	lenient := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles)
	if err := write(lenient, context.Background(), func(ctx context.Context) error { return write(lenient, ctx, nothing) }); err != nil {
		t.Fatalf("nesting without the option: %v", err)
	}

	backend = &fakeBeginner{tx: &fakeTransaction{}}
	strict := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles, WithoutNestedTransactions())
	other := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles, WithoutNestedTransactions())
	err := write(strict, context.Background(), func(ctx context.Context) error {
		// A read inside a write is a second transaction just the same.
		if err := strict.Read(ctx, func(context.Context, ReadTx) error { return nil }); !errors.Is(err, ErrNestedTransaction) {
			t.Fatalf("nested read: %v, want ErrNestedTransaction", err)
		}
		if backend.beginCalls != 1 {
			t.Fatalf("a refused nested transaction reached the pool: %d begins", backend.beginCalls)
		}
		// Another boundary is another database as far as this one knows.
		if err := write(other, ctx, nothing); err != nil {
			t.Fatalf("a transaction of another store: %v", err)
		}
		// Two levels down is still nested.
		return write(other, ctx, func(ctx context.Context) error { return write(strict, ctx, nothing) })
	})
	if !errors.Is(err, ErrNestedTransaction) {
		t.Fatalf("nested write: %v, want ErrNestedTransaction", err)
	}
	// The guard is the context's: after the callback the store is free again,
	// and so is a context the callback kept for work after its commit.
	if err := write(strict, context.Background(), nothing); err != nil {
		t.Fatalf("a transaction after a nested refusal: %v", err)
	}
	var kept context.Context
	if err := write(strict, context.Background(), func(ctx context.Context) error { kept = ctx; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := write(strict, kept, nothing); err != nil {
		t.Fatalf("a transaction on a context kept past its callback: %v", err)
	}
}

func TestRollbackOutlivesTheOperationAndIsNotSentAfterCommit(t *testing.T) {
	principal := fakeAuthenticator{principal: testPrincipal{tenant: "tenant-a", user: "user-a"}}
	run := func(tx *fakeTransaction, ctx context.Context, fn func(context.Context, WriteTx) error) error {
		writer, err := newTestFactory(t, &fakeBeginner{tx: tx}, &fakeBeginner{tx: tx}, principal).Writer(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return writer.InTransaction(ctx, fn)
	}

	committed := &fakeTransaction{}
	if err := run(committed, context.Background(), func(context.Context, WriteTx) error { return nil }); err != nil || committed.rollbackCalls != 0 {
		t.Fatalf("commit: err=%v rollbacks=%d, want none", err, committed.rollbackCalls)
	}

	// The callback gave up because its context ended; the rollback still has
	// a live context to be sent on.
	cancelled := &fakeTransaction{}
	ctx, cancel := context.WithCancel(context.Background())
	err := run(cancelled, ctx, func(ctx context.Context, _ WriteTx) error {
		cancel()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || cancelled.rollbackCalls != 1 || cancelled.rollbackCtxErr != nil || !cancelled.rollbackCtxBounded {
		t.Fatalf("cancelled: err=%v rollbacks=%d rollback context error=%v bounded=%t", err, cancelled.rollbackCalls, cancelled.rollbackCtxErr, cancelled.rollbackCtxBounded)
	}

	// A rollback that fails on a live context is reported beside its cause.
	failure, undone := errors.New("repository failed"), errors.New("connection reset")
	if err := run(&fakeTransaction{rollbackError: undone}, context.Background(), func(context.Context, WriteTx) error { return failure }); !errors.Is(err, failure) || !errors.Is(err, undone) {
		t.Fatalf("failed rollback: %v, want both errors", err)
	}
	if err := run(&fakeTransaction{rollbackError: pgx.ErrTxClosed}, context.Background(), func(context.Context, WriteTx) error { return failure }); errors.Is(err, pgx.ErrTxClosed) {
		t.Fatalf("a closed transaction was reported as a failed rollback: %v", err)
	}

	refused := &fakeTransaction{commitError: errors.New("commit refused")}
	if err := run(refused, context.Background(), func(context.Context, WriteTx) error { return nil }); err == nil || !strings.Contains(err.Error(), "commit scoped Postgres transaction") || refused.rollbackCalls != 0 {
		t.Fatalf("failed commit: err=%v rollbacks=%d", err, refused.rollbackCalls)
	}

	panicked := &fakeTransaction{}
	func() {
		defer func() { _ = recover() }()
		_ = run(panicked, context.Background(), func(context.Context, WriteTx) error { panic("repository bug") })
	}()
	if panicked.committed || panicked.rollbackCalls != 1 {
		t.Fatalf("panic: commit=%t rollbacks=%d", panicked.committed, panicked.rollbackCalls)
	}
}

func TestStatementsThatEndTheTransactionOrChangeItsRoleAreRefused(t *testing.T) {
	for statement, refused := range map[string]bool{
		"COMMIT":                               true,
		"  commit;":                            true,
		"-- done\nCOMMIT":                      true,
		"/* a /* nested */ comment */ROLLBACK": true,
		"BEGIN":                                true,
		"START TRANSACTION":                    true,
		"END":                                  true,
		"ABORT":                                true,
		"SAVEPOINT a":                          true,
		"ROLLBACK TO SAVEPOINT a":              true,
		"RELEASE SAVEPOINT a":                  true,
		"PREPARE TRANSACTION 'x'":              true,
		"DISCARD ALL":                          true,
		"SET ROLE app_privileged":              true,
		"set local role app_privileged":        true,
		"SET SESSION ROLE app_privileged":      true,
		"SET role = 'app_privileged'":          true,
		"SET SESSION AUTHORIZATION app_owner":  true,
		"SET LOCAL SESSION AUTHORIZATION x":    true,
		"RESET ROLE":                           true,
		"RESET ALL":                            true,
		"RESET SESSION AUTHORIZATION":          true,

		"UPDATE t SET x = 1; COMMIT":      true,
		"SELECT 1;\n-- then\n RESET ROLE": true,
		"SELECT $1; rollback":             true,
		"SELECT E'it\\'s'; COMMIT":        true,
		// The e ends a name: no escape string, so the quote closes.
		"SELECT name'\\'; COMMIT; --'": true,
		// A temporary table stays on the pooled connection unless it is dropped at commit.
		"CREATE TEMP TABLE t AS SELECT 1":                        true,
		"create temporary table t (x int)":                       true,
		"CREATE LOCAL TEMP TABLE t (x int)":                      true,
		"CREATE TEMP TABLE t (x int) ON COMMIT DELETE ROWS":      true,
		"SELECT 1; CREATE TEMP TABLE t (x int)":                  true,
		"CREATE TEMP TABLE t (x int) ON COMMIT DROP":             false,
		"CREATE TEMPORARY TABLE t ON  commit\n drop AS SELECT 1": false,
		"CREATE TABLE temp (x int)":                              false,
		"CREATE TEMP VIEW v AS SELECT 1":                         false,
		"SELECT ';COMMIT'":                                       false,
		"SELECT 'it''s; COMMIT'":                                 false,
		"SELECT E'\\'; COMMIT'":                                  false,
		`SELECT 1 AS "x; COMMIT"`:                                false,
		"SELECT $$; ROLLBACK$$":                                  false,
		"DO $body$ BEGIN PERFORM 1; END $body$":                  false,
		"SELECT 1 -- ; COMMIT":                                   false,
		"SELECT 1 /* ; COMMIT */":                                false,
		"SET LOCAL role.audit = 'on'":                            false,
		"SET LOCAL role2 = 'x'":                                  false,
		"SELECT 1":                                               false,
		"":                                                       false,
		"SET LOCAL statement_timeout = '5s'":                     false,
		"SET LOCAL lock_timeout = 100":                           false,
		"RESET statement_timeout":                                false,
		"PREPARE plan AS SELECT 1":                               false,
		"INSERT INTO commits (note) VALUES ($1)":                 false,
		"UPDATE roles SET role = 'admin'":                        false,
		"SELECT 'COMMIT'":                                        false,
		"WITH begin AS (SELECT 1) SELECT * FROM begin":           false,
		"ENDPOINT": false,
	} {
		if err := checkStatement(statement); errors.Is(err, ErrTransactionControl) != refused {
			t.Errorf("%q: %v, want refused=%t", statement, err, refused)
		}
	}

	backend := &fakeBeginner{tx: &fakeTransaction{}}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles)
	if err := store.Write(context.Background(), func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.Exec(ctx, "COMMIT"); !errors.Is(err, ErrTransactionControl) {
			t.Fatalf("Exec: %v", err)
		}
		if _, err := tx.Query(ctx, "ROLLBACK"); !errors.Is(err, ErrTransactionControl) {
			t.Fatalf("Query: %v", err)
		}
		if err := tx.QueryRow(ctx, "SET ROLE x").Scan(); !errors.Is(err, ErrTransactionControl) {
			t.Fatalf("QueryRow: %v", err)
		}
		batch := &pgx.Batch{}
		batch.Queue("SELECT 1")
		batch.Queue("RESET ROLE")
		if _, err := SendBatch(ctx, tx, batch); !errors.Is(err, ErrTransactionControl) {
			t.Fatalf("SendBatch: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(context.Background(), func(ctx context.Context, tx ReadTx) error {
		if _, err := tx.Query(ctx, "COMMIT"); !errors.Is(err, ErrTransactionControl) {
			t.Fatalf("read Query: %v", err)
		}
		if err := tx.QueryRow(ctx, "COMMIT").Scan(); !errors.Is(err, ErrTransactionControl) {
			t.Fatalf("read QueryRow: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if sent := statements(backend.tx); len(sent) != 1 || len(backend.tx.batches) != 0 { // the second transaction's scope
		t.Fatalf("a refused statement was sent: %q, %d batches", sent, len(backend.tx.batches))
	}
}

func TestSavepointUndoesItsOwnFailureAndKeepsTheTransaction(t *testing.T) {
	backend := &fakeBeginner{tx: &fakeTransaction{}}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles)
	failure := errors.New("optional step failed")
	if err := store.Write(context.Background(), func(ctx context.Context, tx WriteTx) error {
		if err := Savepoint(ctx, tx, func(ctx context.Context, tx WriteTx) error {
			_, err := tx.Exec(ctx, "INSERT 1")
			return err
		}); err != nil {
			return err
		}
		err := Savepoint(ctx, tx, func(ctx context.Context, tx WriteTx) error {
			if err := Savepoint(ctx, tx, func(context.Context, WriteTx) error { return nil }); err != nil {
				return err
			}
			return failure
		})
		if !errors.Is(err, failure) {
			t.Fatalf("savepoint error = %v, want its callback's", err)
		}
		_, err = tx.Exec(ctx, "INSERT 2")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"SAVEPOINT codefly_savepoint_1", "INSERT 1", "RELEASE SAVEPOINT codefly_savepoint_1",
		"SAVEPOINT codefly_savepoint_1",
		"SAVEPOINT codefly_savepoint_2", "RELEASE SAVEPOINT codefly_savepoint_2",
		"ROLLBACK TO SAVEPOINT codefly_savepoint_1", "RELEASE SAVEPOINT codefly_savepoint_1",
		"INSERT 2",
	}
	if got := statements(backend.tx); !reflect.DeepEqual(got, want) || !backend.tx.committed {
		t.Fatalf("committed=%t statements=%q, want %q", backend.tx.committed, got, want)
	}
}

func TestSavepointUndoesAPanicTheCallerRecovers(t *testing.T) {
	backend := &fakeBeginner{tx: &fakeTransaction{}}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles)
	if err := store.Write(context.Background(), func(ctx context.Context, tx WriteTx) error {
		func() {
			defer func() { _ = recover() }()
			_ = Savepoint(ctx, tx, func(ctx context.Context, tx WriteTx) error {
				if _, err := tx.Exec(ctx, "INSERT 1"); err != nil {
					return err
				}
				panic("repository bug")
			})
		}()
		return Savepoint(ctx, tx, func(context.Context, WriteTx) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"SAVEPOINT codefly_savepoint_1", "INSERT 1",
		"ROLLBACK TO SAVEPOINT codefly_savepoint_1", "RELEASE SAVEPOINT codefly_savepoint_1",
		"SAVEPOINT codefly_savepoint_1", "RELEASE SAVEPOINT codefly_savepoint_1",
	}
	if got := statements(backend.tx); !reflect.DeepEqual(got, want) {
		t.Fatalf("statements=%q, want %q", got, want)
	}
}

type foreignTx struct{ WriteTx }

func TestOptionalOperationsAreRefusedOnATransactionThatLacksThem(t *testing.T) {
	if err := Savepoint(context.Background(), foreignTx{}, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrUnsupportedTransaction) {
		t.Fatalf("savepoint on a foreign transaction: %v", err)
	}
	if _, err := SendBatch(context.Background(), foreignTx{}, &pgx.Batch{}); !errors.Is(err, ErrUnsupportedTransaction) {
		t.Fatalf("batch on a foreign transaction: %v", err)
	}
}

func TestBatchIsSentInsideTheTransaction(t *testing.T) {
	backend := &fakeBeginner{tx: &fakeTransaction{}}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles)
	batch := &pgx.Batch{}
	batch.Queue("SELECT 1")
	if err := store.Read(context.Background(), func(ctx context.Context, tx ReadTx) error {
		_, err := SendBatch(ctx, tx, batch)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(backend.tx.batches) != 1 || backend.tx.batches[0] != batch {
		t.Fatalf("batches sent: %d", len(backend.tx.batches))
	}
}

func TestRetryRunsTheWholeOperationAgainOnlyWhenTheServerRolledItBack(t *testing.T) {
	fast := RetryPolicy{MaxAttempts: 3, BaseDelay: time.Microsecond}
	attempts := 0
	value, err := RetryResult(context.Background(), fast, func(context.Context) (string, error) {
		if attempts++; attempts < 3 {
			return "discarded", fmt.Errorf("commit: %w", sqlStateError("40001"))
		}
		return "done", nil
	})
	if err != nil || value != "done" || attempts != 3 {
		t.Fatalf("value=%q err=%v attempts=%d", value, err, attempts)
	}

	attempts = 0
	if err := Retry(context.Background(), fast, func(context.Context) error { attempts++; return sqlStateError("40P01") }); !IsDeadlockDetected(err) || attempts != 3 {
		t.Fatalf("exhausted: err=%v attempts=%d", err, attempts)
	}

	for name, failure := range map[string]error{
		"unique violation":   sqlStateError("23505"),
		"dropped connection": errors.New("unexpected EOF"),
		"context":            context.DeadlineExceeded,
	} {
		attempts = 0
		if err := Retry(context.Background(), fast, func(context.Context) error { attempts++; return failure }); !errors.Is(err, failure) || attempts != 1 {
			t.Fatalf("%s: err=%v attempts=%d, want one attempt", name, err, attempts)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	attempts = 0
	err = Retry(ctx, RetryPolicy{MaxAttempts: 5, BaseDelay: time.Hour, MaxDelay: time.Hour}, func(context.Context) error {
		attempts++
		cancel()
		return sqlStateError("40001")
	})
	if !errors.Is(err, context.Canceled) || !IsSerializationFailure(err) || attempts != 1 {
		t.Fatalf("cancelled wait: err=%v attempts=%d", err, attempts)
	}

	for _, policy := range []RetryPolicy{{}, {MaxAttempts: -1}, {MaxAttempts: 1, BaseDelay: -1}} {
		if err := Retry(context.Background(), policy, func(context.Context) error { return nil }); err == nil {
			t.Fatalf("policy %+v was accepted", policy)
		}
	}
}

type recordingTracer struct {
	started []TransactionInfo
	ended   []TransactionResult
}

type tracedKey struct{}

func (tracer *recordingTracer) TransactionStart(ctx context.Context, info TransactionInfo) context.Context {
	tracer.started = append(tracer.started, info)
	return context.WithValue(ctx, tracedKey{}, len(tracer.started))
}

func (tracer *recordingTracer) TransactionEnd(ctx context.Context, result TransactionResult) {
	if ctx.Value(tracedKey{}) == nil {
		panic("TransactionEnd did not receive the context TransactionStart returned")
	}
	tracer.ended = append(tracer.ended, result)
}

func TestTracerSeesEveryTransactionAndNothingThatIdentifiesACaller(t *testing.T) {
	tracer := &recordingTracer{}
	tx := &fakeTransaction{}
	backend := &fakeBeginner{tx: tx}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), accessRoles,
		WithTransactionTracer(tracer), WithWriteIsolation(pgx.Serializable))

	if err := store.Read(context.Background(), func(ctx context.Context, _ ReadTx) error {
		if ctx.Value(tracedKey{}) == nil {
			t.Fatal("the callback did not run with the tracer's context")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	conflicts := 1
	tx.onExec = func(statement string) error {
		if statement == "UPDATE" && conflicts > 0 {
			conflicts--
			return sqlStateError("40001")
		}
		return nil
	}
	if err := Retry(context.Background(), RetryPolicy{MaxAttempts: 2, BaseDelay: time.Microsecond}, func(ctx context.Context) error {
		return store.Write(ctx, func(ctx context.Context, tx WriteTx) error {
			_, err := tx.Exec(ctx, "UPDATE")
			if err == nil {
				err = store.Read(ctx, func(context.Context, ReadTx) error { return nil })
			}
			return err
		})
	}); err != nil {
		t.Fatal(err)
	}

	want := []TransactionInfo{
		{Boundary: "store", Access: "read", Role: "app_x_strict_read", Attempt: 1},
		{Boundary: "store", Access: "write", Role: "app_x_strict_write", Isolation: pgx.Serializable, Attempt: 1},
		{Boundary: "store", Access: "write", Role: "app_x_strict_write", Isolation: pgx.Serializable, Attempt: 2},
		{Boundary: "store", Access: "read", Role: "app_x_strict_read", Attempt: 2, Nested: true},
	}
	if !reflect.DeepEqual(tracer.started, want) {
		t.Fatalf("started %+v\nwant    %+v", tracer.started, want)
	}
	if len(tracer.ended) != 4 {
		t.Fatalf("%d transactions ended, want 4", len(tracer.ended))
	}
	// Ends arrive innermost first: read, failed write, nested read, write.
	for index, committed := range []bool{true, false, true, true} {
		result := tracer.ended[index]
		if result.Committed != committed || (result.Err == nil) != committed {
			t.Fatalf("transaction %d: committed=%t err=%v", index, result.Committed, result.Err)
		}
	}
	if !IsSerializationFailure(tracer.ended[1].Err) {
		t.Fatalf("the failed attempt ended with %v", tracer.ended[1].Err)
	}

	if _, err := newStore(backend, backend, FixedBinder(strictBinding()), testRoles, WithTransactionTracer(nil)); err == nil {
		t.Fatal("a nil tracer was accepted")
	}
	maintenance := &Maintenance{backend: backend, config: config{tracer: tracer, tenantSetting: "a.b", userSetting: "a.c"}}
	writer, _ := maintenance.Writer(context.Background())
	func() {
		defer func() { _ = recover() }()
		_ = writer.InTransaction(context.Background(), func(context.Context, WriteTx) error { panic("bug") })
	}()
	last := tracer.ended[len(tracer.ended)-1]
	if last.Info.Boundary != "maintenance" || last.Err == nil || last.Committed {
		t.Fatalf("a panicked transaction ended as %+v", last)
	}
}

func TestIsolationOptionsFailClosed(t *testing.T) {
	if _, err := configured(WithWriteIsolation(pgx.ReadUncommitted)); err == nil {
		t.Fatal("read uncommitted write isolation was accepted")
	}
	backend := &fakeBeginner{tx: &fakeTransaction{}}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles, WithWriteIsolation(pgx.RepeatableRead))
	if err := store.Read(context.Background(), func(context.Context, ReadTx) error { return nil }); err != nil || backend.options.IsoLevel != "" {
		t.Fatalf("write isolation reached a read: %q (%v)", backend.options.IsoLevel, err)
	}
	if err := store.Write(context.Background(), func(context.Context, WriteTx) error { return nil }); err != nil || backend.options.IsoLevel != pgx.RepeatableRead {
		t.Fatalf("write began at %q (%v), want repeatable read", backend.options.IsoLevel, err)
	}
}

func TestSQLStateHelpersReadWrappedAndJoinedErrors(t *testing.T) {
	unique := &pgconn.PgError{Code: "23505", ConstraintName: "orders_key"}
	wrapped := errors.Join(errors.New("other"), fmt.Errorf("insert order: %w", unique))
	if !IsUniqueViolation(wrapped, "") || !IsUniqueViolation(wrapped, "orders_key") || IsUniqueViolation(wrapped, "users_key") {
		t.Fatal("unique violation was not matched by constraint")
	}
	if SQLState(wrapped) != "23505" || SQLState(errors.New("eof")) != "" || SQLState(nil) != "" {
		t.Fatal("SQLState misread an error")
	}
	for name, test := range map[string]struct {
		match func(error) bool
		err   error
	}{
		"foreign key":   {func(err error) bool { return IsForeignKeyViolation(err, "orders_customer_fkey") }, &pgconn.PgError{Code: "23503", ConstraintName: "orders_customer_fkey"}},
		"check":         {func(err error) bool { return IsCheckViolation(err, "") }, &pgconn.PgError{Code: "23514", ConstraintName: "positive"}},
		"not null":      {func(err error) bool { return IsNotNullViolation(err, "email") }, &pgconn.PgError{Code: "23502", ColumnName: "email"}},
		"serialization": {IsSerializationFailure, sqlStateError("40001")},
		"deadlock":      {IsDeadlockDetected, sqlStateError("40P01")},
		"retryable":     {IsRetryable, sqlStateError("40P01")},
		"privilege":     {IsInsufficientPrivilege, sqlStateError("42501")},
	} {
		if !test.match(test.err) || test.match(unique) || test.match(nil) {
			t.Errorf("%s helper misclassified", name)
		}
	}
	if IsNotNullViolation(&pgconn.PgError{Code: "23502", ColumnName: "email"}, "name") {
		t.Error("not-null violation matched another column")
	}
}

func TestVerifyRolesAssumesEachPoolsRolesAndNamesWhatIsRefused(t *testing.T) {
	reader, writer := &fakeBeginner{tx: &fakeTransaction{}}, &fakeBeginner{tx: &fakeTransaction{}}
	store := newTestStore(t, reader, writer, FixedBinder(strictBinding()), accessRoles)
	if err := store.VerifyRoles(context.Background()); err != nil {
		t.Fatal(err)
	}
	assumed := func(tx *fakeTransaction) (roles []any) {
		for _, execution := range tx.executions {
			roles = append(roles, execution.arguments...)
		}
		return roles
	}
	if got := assumed(reader.tx); !reflect.DeepEqual(got, []any{"app_x_strict_read", "app_x_privileged_read"}) {
		t.Fatalf("reader assumed %v", got)
	}
	if got := assumed(writer.tx); !reflect.DeepEqual(got, []any{"app_x_strict_write", "app_x_privileged_write"}) {
		t.Fatalf("writer assumed %v", got)
	}
	if reader.tx.committed || writer.tx.committed || reader.tx.rollbackCalls != 2 || writer.tx.rollbackCalls != 2 {
		t.Fatal("role verification did not roll back each of its transactions")
	}

	writer.tx.execError = sqlStateError("42501")
	err := store.VerifyRoles(context.Background())
	if !errors.Is(err, ErrModeNotGranted) || !strings.Contains(err.Error(), `the writer login and role "app_x_privileged_write"`) || strings.Contains(err.Error(), "reader login") {
		t.Fatalf("refused write roles: %v", err)
	}
	// A database that cannot be reached is not a role that was not granted.
	unreachable := newTestStore(t, &fakeBeginner{beginError: errors.New("connection refused")}, writer, FixedBinder(strictBinding()), Roles{StrictRead: "r"})
	if err := unreachable.VerifyRoles(context.Background()); err == nil || errors.Is(err, ErrModeNotGranted) {
		t.Fatalf("unreachable reader: %v", err)
	}
}

func TestResultHelpersReturnTheValueOnlyOnSuccess(t *testing.T) {
	backend := &fakeBeginner{tx: &fakeTransaction{}}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles)
	count, err := ReadResult(context.Background(), store, func(context.Context, ReadTx) (int, error) { return 7, nil })
	if err != nil || count != 7 {
		t.Fatalf("read result %d, %v", count, err)
	}
	name, err := WriteResult(context.Background(), store, func(context.Context, WriteTx) (string, error) { return "kept", nil })
	if err != nil || name != "kept" {
		t.Fatalf("write result %q, %v", name, err)
	}
	backend.tx.commitError = errors.New("commit refused")
	name, err = WriteResult(context.Background(), store, func(context.Context, WriteTx) (string, error) { return "not committed", nil })
	if err == nil || name != "" {
		t.Fatalf("a value survived a failed commit: %q, %v", name, err)
	}
	var missing *Store
	if _, err := ReadResult(context.Background(), missing, func(context.Context, ReadTx) (int, error) { return 0, nil }); err == nil {
		t.Fatal("a nil store was accepted")
	}
}
