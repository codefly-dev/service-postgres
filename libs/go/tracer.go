package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// TransactionTracer observes every transaction of the Factory, Store or
// Maintenance it was given to: the envelope this package owns, not the
// statements inside it. It is told nothing that identifies a tenant, a
// principal or a row, so everything in a TransactionInfo is safe as a metric
// label.
type TransactionTracer interface {
	// TransactionStart is called before a connection is acquired. The context
	// it returns is the one the transaction and its callback run with.
	TransactionStart(ctx context.Context, info TransactionInfo) context.Context
	// TransactionEnd is called once the transaction committed, rolled back or
	// could not begin, with the context TransactionStart returned.
	TransactionEnd(ctx context.Context, result TransactionResult)
}

// TransactionInfo is what is known of a transaction before it begins.
type TransactionInfo struct {
	// Boundary is "factory", "store" or "maintenance".
	Boundary string
	// Access is "read" or "write".
	Access string
	// Role is the role a Store's transaction assumes, which names its mode and
	// access. It is empty for a Factory and for Maintenance.
	Role string
	// Isolation is the level asked for; empty is the database's default.
	Isolation pgx.TxIsoLevel
	// Attempt is 1, or the attempt number under Retry.
	Attempt int
	// Nested reports a transaction opened from inside the callback of another
	// of the same boundary; see WithoutNestedTransactions.
	Nested bool
}

// TransactionResult is how a transaction ended and where its time went.
type TransactionResult struct {
	Info TransactionInfo
	// Err is what the transaction returned to its caller; nil is a commit.
	Err error
	// Committed is true only when the database acknowledged the commit.
	Committed bool
	// Begin is the wait for a pooled connection and BEGIN, Bind the statement
	// that installs the scope or the Binding, Work the callback, and Commit
	// the commit. Total also covers the rollback.
	Begin, Bind, Work, Commit, Total time.Duration
}

// WithTransactionTracer reports every transaction to tracer.
func WithTransactionTracer(tracer TransactionTracer) Option {
	return func(configuration *config) error {
		if isNil(tracer) {
			return errors.New("Postgres transaction tracer is required")
		}
		configuration.tracer = tracer
		return nil
	}
}

func (plan transactionPlan) info(ctx context.Context, accessMode pgx.TxAccessMode, nested bool) TransactionInfo {
	info := TransactionInfo{Boundary: plan.boundary, Access: "write", Isolation: plan.isolation, Attempt: 1, Nested: nested}
	if accessMode == pgx.ReadOnly {
		info.Access = "read"
	}
	if plan.scope.bound != nil {
		info.Role = plan.scope.bound.role
	}
	if attempt, ok := ctx.Value(retryAttemptKey{}).(int); ok {
		info.Attempt = attempt
	}
	return info
}
