package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// What a scoped transaction offers beyond Query, QueryRow and Exec. Each is an
// optional interface the transactions of this package implement, reached
// through a function, so that an application's own ReadTx or WriteTx (a test
// fake) keeps compiling without it. None of them leaves the transaction: the
// role, the settings and the commit stay where the Reader or Writer put them.

// ErrUnsupportedTransaction: the ReadTx or WriteTx is not one this package
// opened, and does not implement the operation asked of it.
var ErrUnsupportedTransaction = errors.New("postgres: this transaction does not support the operation")

// BatchTx is a transaction that sends several statements in one round trip.
type BatchTx interface {
	SendBatch(context.Context, *pgx.Batch) (pgx.BatchResults, error)
}

// SendBatch sends the queued statements of batch in one round trip, inside
// tx. The caller reads each result in order and must Close the results before
// using tx again. A batch on a ReadTx is as read-only as the transaction.
func SendBatch(ctx context.Context, tx ReadTx, batch *pgx.Batch) (pgx.BatchResults, error) {
	batcher, ok := tx.(BatchTx)
	if !ok {
		return nil, ErrUnsupportedTransaction
	}
	return batcher.SendBatch(ctx, batch)
}

func sendBatch(ctx context.Context, tx transaction, batch *pgx.Batch) (pgx.BatchResults, error) {
	if ctx == nil || tx == nil || batch == nil {
		return nil, errors.New("scoped Postgres batch requires a transaction, a context and a batch")
	}
	for _, queued := range batch.QueuedQueries {
		if err := checkStatement(queued.SQL); err != nil {
			return nil, err
		}
	}
	return tx.SendBatch(ctx, batch), nil
}

// SavepointTx is a write transaction part of which can fail on its own.
type SavepointTx interface {
	Savepoint(context.Context, func(context.Context, WriteTx) error) error
}

// Savepoint runs fn inside a savepoint of tx. When fn returns an error, what
// it wrote is undone, tx stays usable, and the error is returned for the
// caller to handle or to return in turn; when it returns nil its writes become
// part of tx and commit, or not, with it. The role and the settings of the
// transaction are the same inside and after. Savepoints nest.
func Savepoint(ctx context.Context, tx WriteTx, fn func(context.Context, WriteTx) error) error {
	savepointer, ok := tx.(SavepointTx)
	if !ok {
		return ErrUnsupportedTransaction
	}
	return savepointer.Savepoint(ctx, fn)
}

func (w writeTx) Savepoint(ctx context.Context, fn func(context.Context, WriteTx) error) error {
	if ctx == nil || w.tx == nil || w.savepoints == nil || fn == nil {
		return errors.New("scoped Postgres savepoint requires a transaction, a context and a callback")
	}
	if err := w.usable(); err != nil {
		return err
	}
	// The name is this package's own nesting depth: nothing of the caller's
	// is in it, and siblings reuse it once released.
	*w.savepoints++
	defer func() { *w.savepoints-- }()
	name := fmt.Sprintf("codefly_savepoint_%d", *w.savepoints)
	if _, err := w.tx.Exec(ctx, "SAVEPOINT "+name); err != nil {
		return fmt.Errorf("open scoped Postgres savepoint: %w", err)
	}
	returned := false
	defer func() {
		if !returned { // fn panicked: undo it even if the caller recovers
			_, _ = w.tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+name)
			_, _ = w.tx.Exec(ctx, "RELEASE SAVEPOINT "+name)
		}
	}()
	failure := fn(ctx, w)
	returned = true
	if failure != nil {
		if _, err := w.tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+name); err != nil {
			return errors.Join(failure, fmt.Errorf("roll back scoped Postgres savepoint: %w", err))
		}
	}
	if _, err := w.tx.Exec(ctx, "RELEASE SAVEPOINT "+name); err != nil {
		return errors.Join(failure, fmt.Errorf("release scoped Postgres savepoint: %w", err))
	}
	return failure
}

// ReadResult runs fn in one read-only transaction of store and returns its
// value. store is a *Store, or anything with its Read method.
func ReadResult[T any](
	ctx context.Context,
	store interface {
		Read(context.Context, func(context.Context, ReadTx) error) error
	},
	fn func(context.Context, ReadTx) (T, error),
) (T, error) {
	var value, zero T
	if isNil(store) || fn == nil {
		return zero, errors.New("a Postgres store and a read transaction callback are required")
	}
	err := store.Read(ctx, func(ctx context.Context, tx ReadTx) (err error) {
		value, err = fn(ctx, tx)
		return err
	})
	if err != nil {
		return zero, err
	}
	return value, nil
}

// WriteResult runs fn in one read-write transaction of store and returns its
// value once the transaction committed; on any error, commit included, it
// returns the zero value. store is a *Store, or anything with its Write
// method.
func WriteResult[T any](
	ctx context.Context,
	store interface {
		Write(context.Context, func(context.Context, WriteTx) error) error
	},
	fn func(context.Context, WriteTx) (T, error),
) (T, error) {
	var value, zero T
	if isNil(store) || fn == nil {
		return zero, errors.New("a Postgres store and a write transaction callback are required")
	}
	err := store.Write(ctx, func(ctx context.Context, tx WriteTx) (err error) {
		value, err = fn(ctx, tx)
		return err
	})
	if err != nil {
		return zero, err
	}
	return value, nil
}
