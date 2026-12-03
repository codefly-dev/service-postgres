// Package postgres provides authenticated, transaction-scoped access to a
// Codefly Postgres service. It deliberately has no admin capability: schema
// ownership and cross-tenant maintenance belong to separately wired control
// plane dependencies, never to request handlers.
package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrUnauthenticated = errors.New("postgres scope requires an authenticated principal")
	ErrUnauthorized    = errors.New("postgres write capability is not authorized")
)

// Principal is the minimal authenticated identity required by tenant RLS.
// Applications adapt their verified auth/proto identity to this interface at
// the request boundary; repositories never accept tenant or user IDs directly.
type Principal interface {
	DatabaseTenantID() string
	DatabaseUserID() string
}

// Authenticator resolves an already verified principal from context and owns
// the application-specific decision to issue a write capability.
type Authenticator interface {
	AuthenticatedPrincipal(context.Context) (Principal, error)
	AuthorizeDatabaseWrite(context.Context, Principal) error
}

// WorkloadIssuer decorates an application's request authenticator with
// server-owned background-work capabilities. Workload identity is carried by
// a private context value tied to this issuer instance, so external metadata
// and workload values issued by another composition root cannot forge it.
type WorkloadIssuer struct {
	requests Authenticator
}

type workloadContextKey struct{}

type workloadPrincipal struct {
	issuer   *WorkloadIssuer
	tenantID string
	userID   string
	writable bool
}

func (principal workloadPrincipal) DatabaseTenantID() string { return principal.tenantID }
func (principal workloadPrincipal) DatabaseUserID() string   { return principal.userID }

// Workload is an opaque database identity issued at a trusted composition
// root. Callers can bind it to a context but cannot inspect or alter its scope.
type Workload struct {
	principal workloadPrincipal
}

// NewWorkloadIssuer adds server workload identities to a verified request
// authenticator. Pass the issuer itself to NewFactory.
func NewWorkloadIssuer(requests Authenticator) (*WorkloadIssuer, error) {
	if isNil(requests) {
		return nil, errors.New("request authenticator is required")
	}
	return &WorkloadIssuer{requests: requests}, nil
}

// Issue creates a tenant/user-bound workload capability. writable=false is a
// read-only application capability even when the underlying writer pool exists.
func (issuer *WorkloadIssuer) Issue(tenantID, workloadID string, writable bool) (*Workload, error) {
	if issuer == nil || issuer.requests == nil {
		return nil, errors.New("workload issuer is not configured")
	}
	tenantID = strings.TrimSpace(tenantID)
	workloadID = strings.TrimSpace(workloadID)
	if tenantID == "" || workloadID == "" {
		return nil, errors.New("workload tenant and identity are required")
	}
	return &Workload{principal: workloadPrincipal{
		issuer: issuer, tenantID: tenantID, userID: "workload:" + workloadID, writable: writable,
	}}, nil
}

// Context binds the opaque workload to ctx. Nil contexts become Background;
// a nil workload leaves the context unauthenticated.
func (workload *Workload) Context(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if workload == nil || workload.principal.issuer == nil {
		return ctx
	}
	return context.WithValue(ctx, workloadContextKey{}, workload.principal)
}

func (issuer *WorkloadIssuer) AuthenticatedPrincipal(ctx context.Context) (Principal, error) {
	if issuer == nil || issuer.requests == nil || ctx == nil {
		return nil, ErrUnauthenticated
	}
	if principal, ok := ctx.Value(workloadContextKey{}).(workloadPrincipal); ok && principal.issuer == issuer && principal.tenantID != "" && principal.userID != "" {
		return principal, nil
	}
	return issuer.requests.AuthenticatedPrincipal(ctx)
}

func (issuer *WorkloadIssuer) AuthorizeDatabaseWrite(ctx context.Context, principal Principal) error {
	if issuer == nil || issuer.requests == nil {
		return ErrUnauthorized
	}
	if workload, ok := principal.(workloadPrincipal); ok && workload.issuer == issuer {
		if workload.writable {
			return nil
		}
		return errors.New("database workload has no write capability")
	}
	return issuer.requests.AuthorizeDatabaseWrite(ctx, principal)
}

var _ Authenticator = (*WorkloadIssuer)(nil)

// ReadTx intentionally exposes query operations only. Even if it is
// circumvented, the transaction and its dedicated credential are read-only at
// the database layer as defense in depth.
type ReadTx interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// WriteTx adds mutation to ReadTx. A writer may query to enforce invariants;
// a reader can never obtain Exec through this API.
type WriteTx interface {
	ReadTx
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	// CopyIntoTemporaryTable streams rows into a transaction-local staging
	// table. The destination is always resolved through pg_temp, so bulk
	// loading cannot bypass the scoped transaction's RLS-protected durable
	// writes. Applications create the temporary table with Exec, stream into
	// it here, then publish with an ordinary INSERT ... SELECT.
	CopyIntoTemporaryTable(context.Context, string, []string, pgx.CopyFromSource) (int64, error)
	ScopedAdvisoryLock(context.Context, string, ...string) error
}

type config struct {
	maxConnections       int32
	applicationName      string
	maintenanceRoles     []string
	tenantSetting        string
	tenantSettingAliases []string
	userSettingAliases   []string
	userSetting          string
	reachSetting         string
	principalSetting     string
	actorSetting         string
	writeReachSetting    string
	extraSettings        []string
	operationTimeout     time.Duration
	rollbackTimeout      time.Duration
	readIsolation        pgx.TxIsoLevel
	writeIsolation       pgx.TxIsoLevel
	rejectNested         bool
	implicitReadWrite    bool
	tracer               TransactionTracer
	accessTokenProvider  AccessTokenProvider
	externalIdentity     string
	restrictedSession    bool
	deniedRoles          []string
	readerProfile        ConnectionProfile
	writerProfile        ConnectionProfile
	maintenanceProfile   ConnectionProfile
	readerPolicy         ConnectionPolicy
	writerPolicy         ConnectionPolicy
	maintenancePolicy    ConnectionPolicy
	distinctProxySockets bool
}

// Option configures the RLS settings used by application policies.
type Option func(*config) error

// WithScopeSettings changes the transaction-local Postgres settings. Custom
// settings must use the extension-style namespace required by Postgres, e.g.
// "app.current_tenant_id" and "app.current_user_id".
func WithScopeSettings(tenantSetting, userSetting string) Option {
	return func(configuration *config) error {
		if err := validateSettingName(tenantSetting); err != nil {
			return fmt.Errorf("tenant setting: %w", err)
		}
		if err := validateSettingName(userSetting); err != nil {
			return fmt.Errorf("user setting: %w", err)
		}
		if tenantSetting == userSetting {
			return errors.New("tenant and user settings must be distinct")
		}
		configuration.tenantSetting = tenantSetting
		configuration.userSetting = userSetting
		return nil
	}
}

// WithOperationTimeout bounds each complete database transaction, including
// pool acquisition, scope installation, repository work, and commit. Callers
// keep control of policy by opting in; an earlier deadline already present on
// the request context always wins.
//
// This is intentionally an operation timeout rather than only a SQL statement
// timeout: a dead database or stale container port can otherwise block while
// acquiring a connection before Postgres ever receives a statement.
func WithOperationTimeout(timeout time.Duration) Option {
	return func(configuration *config) error {
		if timeout <= 0 {
			return errors.New("Postgres operation timeout must be positive")
		}
		configuration.operationTimeout = timeout
		return nil
	}
}

// WithRollbackTimeout bounds transaction cleanup independently of the operation
// deadline. Cleanup is detached from caller cancellation so a failed or panicking
// callback can return its connection cleanly. The default is five seconds.
// The option applies to Store, Factory, Maintenance and Store.VerifyRoles.
func WithRollbackTimeout(timeout time.Duration) Option {
	return func(configuration *config) error {
		if timeout <= 0 {
			return errors.New("Postgres rollback timeout must be positive")
		}
		configuration.rollbackTimeout = timeout
		return nil
	}
}

// Factory owns the private reader/writer pools and converts authenticated
// request context into bound capabilities. It never exposes either raw pool.
type Factory struct {
	reader        transactionBeginner
	writer        transactionBeginner
	authenticator Authenticator
	config        config
}

// NewFactory constructs the request-time database boundary. The pools must be
// built from Codefly's read-only-connection and read-write-connection secrets,
// respectively.
func NewFactory(reader, writer *pgxpool.Pool, authenticator Authenticator, options ...Option) (*Factory, error) {
	if reader == nil {
		return nil, errors.New("read-only Postgres pool is required")
	}
	if writer == nil {
		return nil, errors.New("read-write Postgres pool is required")
	}
	return newFactory(poolBeginner{pool: reader}, poolBeginner{pool: writer}, authenticator, options...)
}

func newFactory(reader, writer transactionBeginner, authenticator Authenticator, options ...Option) (*Factory, error) {
	if reader == nil || writer == nil {
		return nil, errors.New("Postgres transaction beginners are required")
	}
	if isNil(authenticator) {
		return nil, errors.New("Postgres authenticator is required")
	}
	configuration, err := configured(options...)
	if err != nil {
		return nil, err
	}
	return &Factory{
		reader:        reader,
		writer:        writer,
		authenticator: authenticator,
		config:        configuration,
	}, nil
}

// Reader resolves the authenticated principal and returns a bound read-only
// capability. It does not authorize or construct a writer.
func (f *Factory) Reader(ctx context.Context) (*Reader, error) {
	_, scope, err := f.principal(ctx)
	if err != nil {
		return nil, err
	}
	return &Reader{plan: f.config.plan(f, "factory", f.reader, scope, f.config.readIsolation)}, nil
}

// Writer resolves the authenticated principal and requires an explicit
// application authorization decision before returning a write capability.
func (f *Factory) Writer(ctx context.Context) (*Writer, error) {
	principal, scope, err := f.principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := f.authenticator.AuthorizeDatabaseWrite(ctx, principal); err != nil {
		return nil, errors.Join(ErrUnauthorized, err)
	}
	return &Writer{plan: f.config.plan(f, "factory", f.writer, scope, f.config.writeIsolation)}, nil
}

// RequireTenant verifies that a tenant identity embedded in an immutable
// domain artifact matches the authenticated database scope. It does not return
// the scope and must never be used to construct SQL predicates; RLS remains
// the authority for row visibility and writes.
func (f *Factory) RequireTenant(ctx context.Context, tenantID string) error {
	_, scope, err := f.principal(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(tenantID) == "" || strings.TrimSpace(tenantID) != scope.tenantID {
		return errors.Join(ErrUnauthorized, errors.New("artifact tenant does not match authenticated database scope"))
	}
	return nil
}

// RequireUser verifies that a user identity embedded in an immutable domain
// artifact matches the authenticated database scope. Like RequireTenant, it
// performs no database access and must not be used to construct SQL scope;
// transaction-local settings and RLS remain authoritative.
func (f *Factory) RequireUser(ctx context.Context, userID string) error {
	_, scope, err := f.principal(ctx)
	if err != nil {
		return err
	}
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(userID) != scope.userID {
		return errors.Join(ErrUnauthorized, errors.New("artifact user does not match authenticated database scope"))
	}
	return nil
}

func (f *Factory) principal(ctx context.Context) (Principal, transactionScope, error) {
	if f == nil || isNil(f.authenticator) || ctx == nil {
		return nil, transactionScope{}, ErrUnauthenticated
	}
	principal, err := f.authenticator.AuthenticatedPrincipal(ctx)
	if err != nil {
		return nil, transactionScope{}, errors.Join(ErrUnauthenticated, err)
	}
	if isNil(principal) {
		return nil, transactionScope{}, ErrUnauthenticated
	}
	tenantID := strings.TrimSpace(principal.DatabaseTenantID())
	userID := strings.TrimSpace(principal.DatabaseUserID())
	if tenantID == "" || userID == "" {
		return nil, transactionScope{}, ErrUnauthenticated
	}
	return principal, transactionScope{
		tenantSetting:        f.config.tenantSetting,
		tenantSettingAliases: f.config.tenantSettingAliases,
		userSettingAliases:   f.config.userSettingAliases,
		tenantID:             tenantID,
		userSetting:          f.config.userSetting,
		userID:               userID,
		extraSettings:        f.config.extraSettings,
	}, nil
}

// Reader is a transaction-scoped read capability, bound to an authenticated
// principal by Factory or to an explicit service-owned Maintenance capability.
type Reader struct {
	plan transactionPlan
}

// InTransaction runs fn in a database-enforced read-only transaction after
// installing tenant/user scope with transaction-local settings.
func (r *Reader) InTransaction(ctx context.Context, fn func(context.Context, ReadTx) error) error {
	if fn == nil {
		return errors.New("read transaction callback is required")
	}
	return runTransaction(ctx, r.plan, pgx.ReadOnly, func(ctx context.Context, tx transaction) error {
		return fn(ctx, readTx{tx: tx})
	})
}

// Writer is an authenticated, authorized, principal-bound write capability.
type Writer struct {
	plan transactionPlan
}

// InTransaction runs fn in a read-write transaction after installing
// transaction-local tenant/user scope.
func (w *Writer) InTransaction(ctx context.Context, fn func(context.Context, WriteTx) error) error {
	if fn == nil {
		return errors.New("write transaction callback is required")
	}
	return runTransaction(ctx, w.plan, pgx.ReadWrite, func(ctx context.Context, tx transaction) error {
		var transition *roleTransition
		if w.plan.scope.maintenanceRole != "" {
			transition = &roleTransition{scope: w.plan.scope}
			defer transition.ended.Store(true)
		}
		return fn(ctx, writeTx{tx: tx, tenantSetting: w.plan.scope.tenantSetting,
			userSetting: w.plan.scope.userSetting, userOnly: w.plan.scope.userOnly, savepoints: new(int), transition: transition})
	})
}

type transactionScope struct {
	// maintenanceRole is captured by OpenMaintenance; trusted NewMaintenance
	// compositions retain responsibility for their own role selection.
	maintenanceRole string
	// maintenanceRoles are the further roles WithMaintenanceRoles declared,
	// the only ones AsRole may switch a maintenance transaction to.
	maintenanceRoles     []string
	tenantSetting        string
	tenantSettingAliases []string
	userSettingAliases   []string
	tenantID             string
	userSetting          string
	userID               string
	// userOnly gives personal requests a lock namespace isolated from tenants
	// and other users. Tenant-bearing requests retain their existing lock keys.
	userOnly bool
	// extraSettings are the names WithExtraSettings declared, installed in the
	// same statement as the scope; extraValues holds a Store binding's values.
	// A name with no value is installed empty, so Maintenance and Factory
	// clear every one of them.
	extraSettings []string
	extraValues   map[string]string
	// bound is set by a Store alone: the rest of a Binding and the role of its
	// mode and access.
	bound *boundScope
}

type transactionBeginner interface {
	BeginTx(context.Context, pgx.TxOptions) (transaction, error)
}

type transaction interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	CopyFrom(context.Context, pgx.Identifier, []string, pgx.CopyFromSource) (int64, error)
	SendBatch(context.Context, *pgx.Batch) pgx.BatchResults
	Commit(context.Context) error
	Rollback(context.Context) error
}

type poolBeginner struct {
	pool *pgxpool.Pool
}

func (p poolBeginner) BeginTx(ctx context.Context, options pgx.TxOptions) (transaction, error) {
	return p.pool.BeginTx(ctx, options)
}

type readTx struct {
	tx transaction
}

func (r readTx) Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error) {
	if err := checkStatement(sql); err != nil {
		return nil, err
	}
	return r.tx.Query(ctx, sql, arguments...)
}

func (r readTx) QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row {
	if err := checkStatement(sql); err != nil {
		return refusedRow{err: err}
	}
	return r.tx.QueryRow(ctx, sql, arguments...)
}

func (r readTx) SendBatch(ctx context.Context, batch *pgx.Batch) (pgx.BatchResults, error) {
	return sendBatch(ctx, r.tx, batch)
}

type writeTx struct {
	tx            transaction
	tenantSetting string
	userSetting   string
	userOnly      bool
	// savepoints numbers the transaction's savepoints, so nested ones are distinct.
	savepoints *int
	// transition is the role-transition state of a Maintenance transaction
	// opened by OpenMaintenance, and nil everywhere else.
	transition *roleTransition
	// live is set on the handle AsRole gives its callback, and cleared when
	// the callback returns: the handle is refused once the role is restored.
	live *atomic.Bool
}

func (w writeTx) Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error) {
	if err := w.checkStatement(sql); err != nil {
		return nil, err
	}
	return w.tx.Query(ctx, sql, arguments...)
}

func (w writeTx) QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row {
	if err := w.checkStatement(sql); err != nil {
		return refusedRow{err: err}
	}
	return w.tx.QueryRow(ctx, sql, arguments...)
}

func (w writeTx) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	if err := w.checkStatement(sql); err != nil {
		return pgconn.CommandTag{}, err
	}
	return w.tx.Exec(ctx, sql, arguments...)
}

func (w writeTx) SendBatch(ctx context.Context, batch *pgx.Batch) (pgx.BatchResults, error) {
	if err := w.usable(); err != nil {
		return nil, err
	}
	return sendBatch(ctx, w.tx, batch)
}

// checkStatement is the package's statement check, after the handle's own.
func (w writeTx) checkStatement(sql string) error {
	if err := w.usable(); err != nil {
		return err
	}
	return checkStatement(sql)
}

// CopyIntoTemporaryTable exposes pgx's bounded streaming copy path without
// exposing arbitrary COPY destinations. pg_temp is connection-local, and the
// surrounding transaction remains the only route from staging data into a
// durable, tenant-scoped relation.
func (w writeTx) CopyIntoTemporaryTable(ctx context.Context, table string, columns []string, source pgx.CopyFromSource) (int64, error) {
	table = strings.TrimSpace(table)
	if ctx == nil || w.tx == nil || table == "" || len(columns) == 0 || source == nil {
		return 0, errors.New("scoped Postgres temporary copy requires a transaction, context, table, columns, and source")
	}
	if err := w.usable(); err != nil {
		return 0, err
	}
	for _, column := range columns {
		if strings.TrimSpace(column) == "" {
			return 0, errors.New("scoped Postgres temporary copy columns cannot be empty")
		}
	}
	rows, err := w.tx.CopyFrom(ctx, pgx.Identifier{"pg_temp", table}, columns, source)
	if err != nil {
		return rows, fmt.Errorf("copy into scoped Postgres temporary table %q: %w", table, err)
	}
	return rows, nil
}

// ScopedAdvisoryLock serializes a logical resource inside the authenticated
// tenant (or user, for an explicitly user-only request) without exposing that
// identity to application code. Namespace and
// components are encoded as an unambiguous tuple before Postgres maps it onto
// its transaction-scoped 64-bit advisory-lock space.
func (w writeTx) ScopedAdvisoryLock(ctx context.Context, namespace string, components ...string) error {
	namespace = strings.TrimSpace(namespace)
	if ctx == nil || w.tx == nil || w.tenantSetting == "" || namespace == "" {
		return errors.New("scoped Postgres advisory lock requires a transaction, context, and namespace")
	}
	if err := w.usable(); err != nil {
		return err
	}
	encoded, err := json.Marshal(components)
	if err != nil {
		return fmt.Errorf("encode scoped Postgres advisory lock: %w", err)
	}
	setting := w.tenantSetting
	if w.userOnly {
		setting = w.userSetting
	}
	_, err = w.tx.Exec(ctx, `
		SELECT pg_advisory_xact_lock(hashtextextended(
			jsonb_build_array(
				CASE WHEN $4::boolean
					THEN jsonb_build_object('user', NULLIF(current_setting($1, true), ''))
					ELSE to_jsonb(NULLIF(current_setting($1, true), '')) END,
				$2::text,
				$3::jsonb
			)::text,
			0
		))
	`, setting, namespace, string(encoded), w.userOnly)
	if err != nil {
		return fmt.Errorf("acquire scoped Postgres advisory lock: %w", err)
	}
	return nil
}

// transactionPlan is everything one transaction of a Reader or a Writer is run
// with, decided when the capability was resolved.
type transactionPlan struct {
	beginner         transactionBeginner
	scope            transactionScope
	operationTimeout time.Duration
	rollbackTimeout  time.Duration
	isolation        pgx.TxIsoLevel
	// owner is the Factory, Store or Maintenance the capability came from: a
	// transaction is nested when its owner already has one open on the context.
	owner        any
	boundary     string
	rejectNested bool
	tracer       TransactionTracer
}

func (c config) plan(owner any, boundary string, beginner transactionBeginner, scope transactionScope, isolation pgx.TxIsoLevel) transactionPlan {
	return transactionPlan{
		beginner: beginner, scope: scope, operationTimeout: c.operationTimeout, rollbackTimeout: c.rollbackTimeout, isolation: isolation,
		owner: owner, boundary: boundary, rejectNested: c.rejectNested, tracer: c.tracer,
	}
}

// ErrNestedTransaction: a transaction was opened from inside the callback of
// another transaction of the same Factory, Store or Maintenance, which was
// built WithoutNestedTransactions.
var ErrNestedTransaction = errors.New("postgres: a transaction is already open on this context; pass its ReadTx or WriteTx instead of opening another")

// WithoutNestedTransactions refuses, with ErrNestedTransaction and before a
// connection is acquired, a transaction opened with the context of another
// transaction's callback on the same Factory, Store or Maintenance.
//
// Such a transaction is not part of the outer one. It runs on a second
// connection, commits or rolls back on its own, cannot see the outer one's
// uncommitted rows, can wait forever on a lock the outer one holds, and holds
// two connections of the pool per call. Work that belongs together takes the
// callback's ReadTx or WriteTx as a parameter; work that may fail on its own
// uses Savepoint. Only the context is checked: a transaction opened on a
// context that did not come from the callback is not seen.
func WithoutNestedTransactions() Option {
	return func(configuration *config) error {
		configuration.rejectNested = true
		return nil
	}
}

type openTransactionKey struct{}

// openTransaction is the chain of transactions open on a context.
type openTransaction struct {
	owner any
	outer *openTransaction
	// ended is set when the callback returns: a context kept past it, by a
	// goroutine or an after-commit hook, no longer carries an open transaction.
	ended atomic.Bool
}

func nestedIn(ctx context.Context, owner any) bool {
	open, _ := ctx.Value(openTransactionKey{}).(*openTransaction)
	for ; open != nil; open = open.outer {
		if open.owner == owner && !open.ended.Load() {
			return true
		}
	}
	return false
}

// defaultRollbackTimeout bounds the rollback of a transaction whose own context has
// already ended.
const defaultRollbackTimeout = 5 * time.Second

var errTransactionPanicked = errors.New("scoped Postgres transaction callback panicked")

func runTransaction(ctx context.Context, plan transactionPlan, accessMode pgx.TxAccessMode, callback func(context.Context, transaction) error) error {
	if ctx == nil {
		return errors.New("scoped Postgres transaction context is required")
	}
	nested := nestedIn(ctx, plan.owner)
	if nested && plan.rejectNested {
		return ErrNestedTransaction
	}
	outer, _ := ctx.Value(openTransactionKey{}).(*openTransaction)
	open := &openTransaction{owner: plan.owner, outer: outer}
	if plan.tracer == nil {
		return executeTransaction(ctx, plan, accessMode, open, callback, &TransactionResult{})
	}
	result := TransactionResult{Info: plan.info(ctx, accessMode, nested)}
	if traced := plan.tracer.TransactionStart(ctx, result.Info); traced != nil {
		ctx = traced
	}
	started := time.Now()
	panicked := true
	defer func() {
		if panicked {
			result.Err = errTransactionPanicked
		}
		result.Total = time.Since(started)
		plan.tracer.TransactionEnd(ctx, result)
	}()
	result.Err = executeTransaction(ctx, plan, accessMode, open, callback, &result)
	panicked = false
	return result.Err
}

func executeTransaction(
	ctx context.Context,
	plan transactionPlan,
	accessMode pgx.TxAccessMode,
	open *openTransaction,
	callback func(context.Context, transaction) error,
	result *TransactionResult,
) error {
	if plan.operationTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, plan.operationTimeout)
		defer cancel()
	}
	mark := time.Now()
	tx, err := plan.beginner.BeginTx(ctx, pgx.TxOptions{AccessMode: accessMode, IsoLevel: plan.isolation})
	result.Begin = time.Since(mark)
	if err != nil {
		return fmt.Errorf("begin scoped Postgres transaction: %w", err)
	}
	settled := false
	defer func() {
		if !settled { // the callback panicked
			_ = rollbackTransaction(ctx, tx, plan.rollbackTimeout)
		}
	}()

	mark = time.Now()
	err = installScope(ctx, tx, plan.scope)
	result.Bind = time.Since(mark)
	if err == nil {
		mark = time.Now()
		err = func() error {
			defer open.ended.Store(true)
			return callback(context.WithValue(ctx, openTransactionKey{}, open), tx)
		}()
		result.Work = time.Since(mark)
	}
	if err != nil {
		settled = true
		return errors.Join(err, rollbackTransaction(ctx, tx, plan.rollbackTimeout))
	}
	settled = true
	mark = time.Now()
	err = tx.Commit(ctx)
	result.Commit = time.Since(mark)
	if err != nil {
		// Commit ended the transaction either way; there is nothing to roll back.
		return fmt.Errorf("commit scoped Postgres transaction: %w", err)
	}
	result.Committed = true
	return nil
}

func installScope(ctx context.Context, tx transaction, scope transactionScope) error {
	if scope.maintenanceRole != "" {
		// A callback may have changed the session role. Reassert the capability's
		// role locally on every transaction, before any application work runs.
		if _, err := tx.Exec(ctx, `SELECT set_config('role', $1, true)`, scope.maintenanceRole); err != nil {
			return fmt.Errorf("install Postgres maintenance role: %w", err)
		}
	}
	if scope.bound != nil {
		if err := installBinding(ctx, tx, scope); err != nil {
			return fmt.Errorf("install Postgres transaction binding: %w", err)
		}
		return nil
	}
	statement, args := scope.withScopeAliases(
		`SELECT set_config($1, $2, true), set_config($3, $4, true)`,
		[]any{scope.tenantSetting, scope.tenantID, scope.userSetting, scope.userID},
	)
	if _, err := tx.Exec(ctx, statement, args...); err != nil {
		return fmt.Errorf("install Postgres transaction scope: %w", err)
	}
	return nil
}

// rollbackTransaction rolls back on a context that outlives the operation's:
// a callback that failed because its deadline passed still gets its rollback
// sent, and the connection goes back to the pool usable.
func rollbackTransaction(ctx context.Context, tx transaction, timeout time.Duration) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	err := tx.Rollback(cleanup)
	// When the operation's context ended mid-statement pgx has already closed
	// the connection, and the server discards the transaction with it: the
	// rollback that could not be sent is not a second failure to report.
	if err == nil || errors.Is(err, pgx.ErrTxClosed) || ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("roll back scoped Postgres transaction: %w", err)
}

func configured(options ...Option) (config, error) {
	configuration := config{
		rollbackTimeout:   defaultRollbackTimeout,
		tenantSetting:     "codefly.current_tenant_id",
		userSetting:       "codefly.current_user_id",
		reachSetting:      "codefly.current_scopes",
		principalSetting:  "codefly.current_principal",
		actorSetting:      "codefly.current_actor",
		writeReachSetting: "codefly.current_write_scopes",
	}
	for _, option := range options {
		if option == nil {
			continue
		}
		if err := option(&configuration); err != nil {
			return config{}, err
		}
	}
	if err := configuration.validateScopeAliases(); err != nil {
		return config{}, err
	}
	return configuration, nil
}

func validateSettingName(setting string) error {
	segments := strings.Split(setting, ".")
	if len(segments) < 2 {
		return fmt.Errorf("setting %q must contain a namespace", setting)
	}
	for _, segment := range segments {
		if segment == "" {
			return fmt.Errorf("setting %q contains an empty namespace segment", setting)
		}
		for _, character := range segment {
			if character == '_' ||
				(character >= 'a' && character <= 'z') ||
				(character >= 'A' && character <= 'Z') ||
				(character >= '0' && character <= '9') {
				continue
			}
			return fmt.Errorf("setting %q contains an unsafe character", setting)
		}
	}
	return nil
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
