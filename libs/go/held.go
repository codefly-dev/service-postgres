package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// A held transaction is a write transaction that stays open between calls
// instead of for one callback: a fence a caller takes, keeps while it does
// other work — other transactions of the same Store included — and lifts with
// Commit or Release. The callback forms remain the default; a hold is for work
// whose extent no single callback can wrap, such as a streaming RPC.

var (
	// ErrHeldTransactionEnded: the held transaction was committed, released,
	// or rolled back because the context it was taken with ended. Nothing
	// more runs in it.
	ErrHeldTransactionEnded = errors.New("postgres: the held transaction has ended")
	// ErrHeldResultOpen: a Rows or BatchResults of the held transaction is
	// still open. Close it before the next statement or Commit.
	ErrHeldResultOpen = errors.New("postgres: a result of the held transaction is still open")

	errHeldReleased = errors.New("postgres: the held transaction was released without a commit")
)

// Held is one write transaction kept open until Commit or Release, bound and
// checked exactly as the WriteTx of a callback is: the same role and
// settings, the same statement checks, Savepoint, SendBatch and, for a
// Maintenance opened by OpenMaintenance, AsRole. It is safe for concurrent use:
// its statements are serialized, and an open Rows or BatchResults holds the
// transaction until it is closed.
type Held struct {
	writeTx
	state *heldTransaction
}

// Hold opens a write transaction bound to the call's Binding and keeps it open
// until Commit, Release, or the end of ctx, whichever comes first. A Read
// binding is ErrReadOnly.
//
// The returned context derives from ctx and is cancelled when the hold ends;
// run the work the hold fences with it, so ending the hold interrupts that
// work. It carries no open transaction: Read and Write on it, or on ctx, open
// their own transactions on other connections — that is what a hold is for —
// and WithoutNestedTransactions does not refuse them. Those transactions do
// not see what the hold wrote and have not committed, and wait on any lock it
// holds. Hold itself, called from inside a Read or Write callback of the same
// Store, is a nested transaction and is refused under
// WithoutNestedTransactions like any other.
//
// When ctx ends the transaction is rolled back and its connection returned to
// the pool, so a hold that is never released holds neither a connection nor a
// lock past its context. WithOperationTimeout bounds acquiring and binding the
// transaction, not how long it is held: the hold lasts as long as ctx.
func (s *Store) Hold(ctx context.Context) (context.Context, *Held, error) {
	binding, err := s.bind(ctx)
	if err != nil {
		return nil, nil, err
	}
	scope, err := s.writeScope(binding)
	if err != nil {
		return nil, nil, err
	}
	return hold(ctx, s.config.plan(s, "store", s.writer, scope, s.config.writeIsolation))
}

// Hold is Store.Hold for a Maintenance: a write transaction as its
// application role, with every identity setting cleared, held until Commit,
// Release or the end of ctx. A Maintenance opened by OpenMaintenance may
// switch roles inside it with AsRole.
func (m *Maintenance) Hold(ctx context.Context) (context.Context, *Held, error) {
	if m == nil || m.backend == nil || ctx == nil {
		return nil, nil, ErrUnauthorized
	}
	return hold(ctx, m.config.plan(m, "maintenance", m.backend, m.scope(), m.config.writeIsolation))
}

func hold(ctx context.Context, plan transactionPlan) (_ context.Context, _ *Held, err error) {
	if ctx == nil {
		return nil, nil, errors.New("scoped Postgres transaction context is required")
	}
	nested := nestedIn(ctx, plan.owner)
	if nested && plan.rejectNested {
		return nil, nil, ErrNestedTransaction
	}
	started := time.Now()
	result := &TransactionResult{}
	if plan.tracer != nil {
		result.Info = plan.info(ctx, pgx.ReadWrite, nested)
		if traced := plan.tracer.TransactionStart(ctx, result.Info); traced != nil {
			ctx = traced
		}
		defer func() {
			if err != nil {
				result.Err, result.Total = err, time.Since(started)
				plan.tracer.TransactionEnd(ctx, *result)
			}
		}()
	}
	opening := ctx
	if plan.operationTimeout > 0 {
		var cancel context.CancelFunc
		opening, cancel = context.WithTimeout(ctx, plan.operationTimeout)
		defer cancel()
	}
	mark := time.Now()
	tx, err := plan.beginner.BeginTx(opening, pgx.TxOptions{AccessMode: pgx.ReadWrite, IsoLevel: plan.isolation})
	result.Begin = time.Since(mark)
	if err != nil {
		return nil, nil, fmt.Errorf("begin scoped Postgres transaction: %w", err)
	}
	mark = time.Now()
	err = installScope(opening, tx, plan.scope)
	result.Bind = time.Since(mark)
	if err != nil {
		return nil, nil, errors.Join(err, rollbackTransaction(ctx, tx, plan.rollbackTimeout))
	}

	heldCtx, cancel := context.WithCancel(ctx)
	state := &heldTransaction{tx: tx, ctx: ctx, rollbackTimeout: plan.rollbackTimeout}
	var transition *roleTransition
	if plan.scope.maintenanceRole != "" {
		transition = &roleTransition{scope: plan.scope}
	}
	worked := time.Now()
	stop := context.AfterFunc(ctx, func() { state.release(context.Cause(ctx)) })
	state.onEnd = func(committed bool, reason error, commit time.Duration) {
		stop()
		cancel()
		if transition != nil {
			transition.ended.Store(true)
		}
		if plan.tracer != nil {
			result.Work, result.Commit, result.Committed = time.Since(worked)-commit, commit, committed
			result.Err, result.Total = reason, time.Since(started)
			plan.tracer.TransactionEnd(ctx, *result)
		}
	}
	return heldCtx, &Held{
		writeTx: writeTx{tx: state, tenantSetting: plan.scope.tenantSetting, userSetting: plan.scope.userSetting,
			userOnly: plan.scope.userOnly, savepoints: new(int), transition: transition},
		state: state,
	}, nil
}

// Commit commits the held transaction and ends it. An open Rows or
// BatchResults is ErrHeldResultOpen and commits nothing; a hold that already
// ended is ErrHeldTransactionEnded. A failed commit ends the transaction too.
func (h *Held) Commit(ctx context.Context) error {
	if h == nil || h.state == nil || ctx == nil {
		return errors.New("a held Postgres transaction and a context are required")
	}
	if h.transition != nil && h.transition.active.Load() {
		return fmt.Errorf("%w: a held transaction cannot commit inside AsRole", ErrRoleTransition)
	}
	return h.state.commit(ctx)
}

// Release rolls the held transaction back unless it was committed, and
// returns its connection to the pool. It is idempotent and safe to defer
// beside Commit. With a Rows or BatchResults still open, the rollback happens
// when that result is closed.
func (h *Held) Release() {
	if h == nil || h.state == nil {
		return
	}
	h.state.release(errHeldReleased)
}

// heldTransaction is the transaction under a Held: every statement, and the
// end of the transaction, is serialized by mu, and an open result keeps the
// transaction until it is closed. That is what lets the end of the hold's
// context roll back from another goroutine without racing the caller.
type heldTransaction struct {
	mu              sync.Mutex
	tx              transaction
	ctx             context.Context
	rollbackTimeout time.Duration
	// reason is set when the transaction ends: nil for a commit.
	ended      bool
	reason     error
	resultOpen bool
	// pending is a release asked for while a result was open.
	pending error
	onEnd   func(committed bool, reason error, commit time.Duration)
}

// enter takes the transaction for one statement.
func (h *heldTransaction) enter() error {
	h.mu.Lock()
	switch {
	case h.ended || h.pending != nil:
		h.mu.Unlock()
		return ErrHeldTransactionEnded
	case h.resultOpen:
		h.mu.Unlock()
		return ErrHeldResultOpen
	}
	return nil
}

func (h *heldTransaction) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	if err := h.enter(); err != nil {
		return pgconn.CommandTag{}, err
	}
	defer h.mu.Unlock()
	return h.tx.Exec(ctx, sql, arguments...)
}

func (h *heldTransaction) CopyFrom(ctx context.Context, table pgx.Identifier, columns []string, source pgx.CopyFromSource) (int64, error) {
	if err := h.enter(); err != nil {
		return 0, err
	}
	defer h.mu.Unlock()
	return h.tx.CopyFrom(ctx, table, columns, source)
}

func (h *heldTransaction) Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error) {
	if err := h.enter(); err != nil {
		return nil, err
	}
	defer h.mu.Unlock()
	rows, err := h.tx.Query(ctx, sql, arguments...)
	if err != nil {
		return rows, err
	}
	h.resultOpen = true
	return &heldRows{Rows: rows, held: h}, nil
}

func (h *heldTransaction) QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row {
	rows, err := h.Query(ctx, sql, arguments...)
	if err != nil {
		return refusedRow{err: err}
	}
	return heldRow{rows: rows}
}

func (h *heldTransaction) SendBatch(ctx context.Context, batch *pgx.Batch) pgx.BatchResults {
	if err := h.enter(); err != nil {
		return refusedBatch{err: err}
	}
	defer h.mu.Unlock()
	h.resultOpen = true
	return &heldBatch{BatchResults: h.tx.SendBatch(ctx, batch), held: h}
}

// Commit and Rollback are the transaction interface's; a Held ends through
// commit and release, which nothing else calls.
func (h *heldTransaction) Commit(ctx context.Context) error { return h.commit(ctx) }

func (h *heldTransaction) Rollback(context.Context) error {
	h.release(errHeldReleased)
	return nil
}

func (h *heldTransaction) commit(ctx context.Context) error {
	if err := h.enter(); err != nil {
		if errors.Is(err, ErrHeldTransactionEnded) {
			h.mu.Lock()
			reason := h.reason
			h.mu.Unlock()
			if reason != nil && !errors.Is(reason, errHeldReleased) {
				return errors.Join(err, reason)
			}
		}
		return err
	}
	mark := time.Now()
	err := h.tx.Commit(ctx)
	elapsed := time.Since(mark)
	h.ended = true
	if err != nil {
		err = fmt.Errorf("commit scoped Postgres transaction: %w", err)
		h.reason = err
	}
	h.mu.Unlock()
	h.onEnd(err == nil, err, elapsed)
	return err
}

func (h *heldTransaction) release(reason error) {
	h.mu.Lock()
	if h.ended || h.pending != nil {
		h.mu.Unlock()
		return
	}
	if h.resultOpen {
		h.pending = reason
		h.mu.Unlock()
		return
	}
	h.rollbackLocked(reason)
}

// rollbackLocked ends the transaction with mu held, and releases mu.
func (h *heldTransaction) rollbackLocked(reason error) {
	err := rollbackTransaction(h.ctx, h.tx, h.rollbackTimeout)
	h.ended, h.reason, h.pending = true, errors.Join(reason, err), nil
	h.mu.Unlock()
	h.onEnd(false, h.reason, 0)
}

// closeResult is an open result's Close: the transaction is free again, and a
// release asked for meanwhile happens now.
func (h *heldTransaction) closeResult() {
	h.mu.Lock()
	h.resultOpen = false
	if h.pending != nil && !h.ended {
		h.rollbackLocked(h.pending)
		return
	}
	h.mu.Unlock()
}

type heldRows struct {
	pgx.Rows
	held   *heldTransaction
	closed sync.Once
}

func (r *heldRows) Next() bool {
	if r.Rows.Next() {
		return true
	}
	r.Close() // pgx closes rows that are exhausted
	return false
}

func (r *heldRows) Close() {
	r.Rows.Close()
	r.closed.Do(r.held.closeResult)
}

// heldRow is QueryRow's row: the first row of a query that closes on Scan.
type heldRow struct {
	rows pgx.Rows
}

func (r heldRow) Scan(dest ...any) error {
	defer r.rows.Close()
	if !r.rows.Next() {
		if err := r.rows.Err(); err != nil {
			return err
		}
		return pgx.ErrNoRows
	}
	if err := r.rows.Scan(dest...); err != nil {
		return err
	}
	r.rows.Close()
	return r.rows.Err()
}

type heldBatch struct {
	pgx.BatchResults
	held   *heldTransaction
	closed sync.Once
}

func (b *heldBatch) Close() error {
	var err error
	if b.BatchResults != nil {
		err = b.BatchResults.Close()
	}
	b.closed.Do(b.held.closeResult)
	return err
}

type refusedBatch struct{ err error }

func (b refusedBatch) Exec() (pgconn.CommandTag, error) { return pgconn.CommandTag{}, b.err }
func (b refusedBatch) Query() (pgx.Rows, error)         { return nil, b.err }
func (b refusedBatch) QueryRow() pgx.Row                { return refusedRow{err: b.err} }
func (b refusedBatch) Close() error                     { return b.err }
func (b refusedBatch) Tx() pgx.Tx                       { return nil }
