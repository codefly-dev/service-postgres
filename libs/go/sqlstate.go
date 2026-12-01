package postgres

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

// The SQLSTATEs an application branches on. Each helper looks through wrapped
// and joined errors, so it reads the error a transaction returned as it is.

const (
	sqlStateNotNullViolation      = "23502"
	sqlStateForeignKeyViolation   = "23503"
	sqlStateUniqueViolation       = "23505"
	sqlStateCheckViolation        = "23514"
	sqlStateSerializationFailure  = "40001"
	sqlStateDeadlockDetected      = "40P01"
	sqlStateInsufficientPrivilege = "42501"
)

// SQLState returns the SQLSTATE the server reported, or "" when err carries
// none: a connection failure, a context error, an application error.
func SQLState(err error) string {
	var reported *pgconn.PgError
	if errors.As(err, &reported) {
		return reported.Code
	}
	return ""
}

func violated(err error, state, constraint string) bool {
	var reported *pgconn.PgError
	return errors.As(err, &reported) && reported.Code == state && (constraint == "" || reported.ConstraintName == constraint)
}

// IsUniqueViolation reports a unique or primary-key violation of constraint,
// or of any constraint when constraint is "".
func IsUniqueViolation(err error, constraint string) bool {
	return violated(err, sqlStateUniqueViolation, constraint)
}

// IsForeignKeyViolation reports a foreign-key violation of constraint, or of
// any constraint when constraint is "".
func IsForeignKeyViolation(err error, constraint string) bool {
	return violated(err, sqlStateForeignKeyViolation, constraint)
}

// IsCheckViolation reports a CHECK violation of constraint, or of any
// constraint when constraint is "".
func IsCheckViolation(err error, constraint string) bool {
	return violated(err, sqlStateCheckViolation, constraint)
}

// IsNotNullViolation reports a NULL in column, or in any NOT NULL column when
// column is "".
func IsNotNullViolation(err error, column string) bool {
	var reported *pgconn.PgError
	return errors.As(err, &reported) && reported.Code == sqlStateNotNullViolation && (column == "" || reported.ColumnName == column)
}

// IsSerializationFailure reports SQLSTATE 40001: the transaction lost to a
// concurrent one under REPEATABLE READ or SERIALIZABLE and was rolled back.
func IsSerializationFailure(err error) bool { return SQLState(err) == sqlStateSerializationFailure }

// IsDeadlockDetected reports SQLSTATE 40P01: the server chose this
// transaction as the victim of a deadlock and rolled it back.
func IsDeadlockDetected(err error) bool { return SQLState(err) == sqlStateDeadlockDetected }

// IsRetryable reports a failure the server says left nothing behind and may
// succeed if the whole transaction is run again: a serialization failure or a
// deadlock. It is never true of a connection that dropped, because a commit
// that was sent on it may have happened.
func IsRetryable(err error) bool { return IsSerializationFailure(err) || IsDeadlockDetected(err) }

// IsInsufficientPrivilege reports SQLSTATE 42501. That is two different
// things the server does not tell apart by code: a row-level-security policy
// refused a row that was written, or the role holds no privilege on the
// object at all. The first is a caller reaching outside its Binding; the
// second is a missing grant, which is a deployment defect. Do not report
// every 42501 as the first.
func IsInsufficientPrivilege(err error) bool { return SQLState(err) == sqlStateInsufficientPrivilege }
