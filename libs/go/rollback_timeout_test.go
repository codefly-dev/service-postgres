package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type cleanupTransaction struct {
	fakeTransaction
	check func(context.Context)
}

func (tx *cleanupTransaction) Rollback(ctx context.Context) error {
	tx.check(ctx)
	return tx.fakeTransaction.Rollback(ctx)
}

type cleanupBeginner struct{ tx transaction }

func (b cleanupBeginner) BeginTx(context.Context, pgx.TxOptions) (transaction, error) {
	return b.tx, nil
}

func TestRollbackTimeout(t *testing.T) {
	for _, boundary := range []string{"store-read", "store-write", "factory-read", "factory-write", "maintenance-read", "maintenance-write", "verify"} {
		for _, outcome := range []string{"error", "panic", "binding-error"} {
			t.Run(boundary+"/"+outcome, func(t *testing.T) {
				const budget = 2 * time.Second
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				failure := errors.New("work failed")
				tx := &cleanupTransaction{check: func(cleanup context.Context) {
					if cleanup.Err() != nil {
						t.Fatalf("cleanup inherited cancellation: %v", cleanup.Err())
					}
					deadline, ok := cleanup.Deadline()
					remaining := time.Until(deadline)
					if !ok || remaining <= 0 || remaining > budget || remaining < budget-time.Second {
						t.Fatalf("cleanup budget = %s, want %s", remaining, budget)
					}
				}}
				backend := cleanupBeginner{tx}
				opts := []Option{WithOperationTimeout(time.Minute), WithRollbackTimeout(budget)}
				store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles, opts...)
				factory, err := newFactory(backend, backend, fakeAuthenticator{principal: testPrincipal{tenant: "tenant", user: "user"}}, opts...)
				if err != nil {
					t.Fatal(err)
				}
				configuration, err := configured(opts...)
				if err != nil {
					t.Fatal(err)
				}
				maintenance := &Maintenance{backend: backend, config: configuration}
				work := func(context.Context) error {
					cancel()
					if outcome == "panic" {
						panic(failure)
					}
					return failure
				}
				if outcome == "binding-error" || boundary == "verify" {
					tx.onExec = func(string) error { cancel(); return failure }
				}
				read := func(c context.Context, _ ReadTx) error { return work(c) }
				write := func(c context.Context, _ WriteTx) error { return work(c) }
				var recovered any
				func() {
					defer func() { recovered = recover() }()
					switch boundary {
					case "store-read":
						err = store.Read(ctx, read)
					case "store-write":
						err = store.Write(ctx, write)
					case "factory-read":
						r, e := factory.Reader(ctx)
						if e != nil {
							t.Fatal(e)
						}
						err = r.InTransaction(ctx, read)
					case "factory-write":
						w, e := factory.Writer(ctx)
						if e != nil {
							t.Fatal(e)
						}
						err = w.InTransaction(ctx, write)
					case "maintenance-read":
						r, e := maintenance.Reader(ctx)
						if e != nil {
							t.Fatal(e)
						}
						err = r.InTransaction(ctx, read)
					case "maintenance-write":
						w, e := maintenance.Writer(ctx)
						if e != nil {
							t.Fatal(e)
						}
						err = w.InTransaction(ctx, write)
					case "verify":
						err = store.VerifyRoles(ctx)
					}
				}()
				if outcome == "panic" && boundary != "verify" {
					if recovered != failure {
						t.Fatalf("panic = %v", recovered)
					}
				} else if recovered != nil || !errors.Is(err, failure) {
					t.Fatalf("error = %v, panic = %v", err, recovered)
				}
				if tx.rollbackCalls == 0 {
					t.Fatal("no rollback")
				}
			})
		}
	}
}

func TestRollbackTimeoutDefaultsAndValidation(t *testing.T) {
	for _, invalid := range []time.Duration{0, -time.Second} {
		if _, err := configured(WithRollbackTimeout(invalid)); err == nil {
			t.Fatalf("accepted timeout %s", invalid)
		}
	}
	tx := &cleanupTransaction{check: func(ctx context.Context) {
		deadline, ok := ctx.Deadline()
		remaining := time.Until(deadline)
		if !ok || remaining > 5*time.Second || remaining < 4*time.Second {
			t.Fatalf("default cleanup budget = %s", remaining)
		}
	}}
	backend := cleanupBeginner{tx}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles)
	failure := errors.New("work failed")
	if err := store.Write(t.Context(), func(context.Context, WriteTx) error { return failure }); !errors.Is(err, failure) {
		t.Fatal(err)
	}
}
