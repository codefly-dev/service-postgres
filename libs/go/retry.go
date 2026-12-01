package postgres

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"
)

// RetryPolicy is how Retry runs an operation again.
type RetryPolicy struct {
	// MaxAttempts is the most times the operation runs. Required, at least 1.
	MaxAttempts int
	// BaseDelay is the longest wait before the second attempt; it doubles for
	// each attempt after, up to MaxDelay, and the wait is a random time up to
	// that. Zero is 10ms and 1s.
	BaseDelay, MaxDelay time.Duration
	// Retryable decides which failures are run again. Nil is IsRetryable:
	// serialization failures and deadlocks, which the server has rolled back.
	Retryable func(error) bool
}

type retryAttemptKey struct{}

// Retry runs op, and runs it again while it fails with an error the policy
// retries, for at most policy.MaxAttempts attempts and until ctx ends. op is
// the whole unit of work, a call to Store.Write or a Writer's InTransaction,
// so each attempt binds and begins a new transaction and runs the callback
// from its first statement:
//
//	err := postgres.Retry(ctx, postgres.RetryPolicy{MaxAttempts: 3}, func(ctx context.Context) error {
//		return store.Write(ctx, transfer)
//	})
//
// What op does outside the database happens once per attempt: it must send no
// message and call no service. With the default policy an attempt is retried
// only when the server reported that it rolled the transaction back, so no
// attempt that was retried committed anything. Retry itself must not be
// called inside a transaction's callback: one statement of an aborted
// transaction cannot be retried on its own.
func Retry(ctx context.Context, policy RetryPolicy, op func(context.Context) error) error {
	_, err := RetryResult(ctx, policy, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, op(ctx)
	})
	return err
}

// RetryResult is Retry for an operation that returns a value.
func RetryResult[T any](ctx context.Context, policy RetryPolicy, op func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx == nil || op == nil {
		return zero, errors.New("Postgres retry requires a context and an operation")
	}
	if policy.MaxAttempts < 1 || policy.BaseDelay < 0 || policy.MaxDelay < 0 {
		return zero, errors.New("Postgres retry policy requires at least one attempt and no negative delay")
	}
	retryable := policy.Retryable
	if retryable == nil {
		retryable = IsRetryable
	}
	ceiling, limit := policy.BaseDelay, policy.MaxDelay
	if ceiling == 0 {
		ceiling = 10 * time.Millisecond
	}
	if limit == 0 {
		limit = max(time.Second, ceiling)
	}
	for attempt := 1; ; attempt++ {
		value, err := op(context.WithValue(ctx, retryAttemptKey{}, attempt))
		if err == nil {
			return value, nil
		}
		if attempt >= policy.MaxAttempts || !retryable(err) {
			return zero, err
		}
		ceiling = min(ceiling, limit)
		wait := time.NewTimer(rand.N(ceiling) + 1)
		select {
		case <-ctx.Done():
			wait.Stop()
			return zero, errors.Join(err, ctx.Err())
		case <-wait.C:
		}
		ceiling *= 2
	}
}
