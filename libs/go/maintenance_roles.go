package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
)

// ErrRoleTransition: AsRole refused a role transition, or a handle it gave
// out was used after the transition ended.
var ErrRoleTransition = errors.New("postgres: maintenance role transition refused")

// WithMaintenanceRoles declares the further NOLOGIN application roles a
// Maintenance opened by OpenMaintenance may switch to with AsRole, inside one
// of its write transactions. Every new backend qualifies each of them exactly
// as it qualifies the maintenance role itself — it cannot log in, holds no
// elevated attribute, does not own the database, and owns no table whose row
// security is not forced — and checks that the login can SET to it, so a
// missing membership fails at OpenMaintenance rather than at first use.
//
// A role not declared here is refused by AsRole before any SQL is sent. The
// option grants nothing: memberships and table grants stay the migrations'
// and the role reconciler's. It applies to OpenMaintenance only. Repeating
// it replaces the list; the caller's slice is copied.
func WithMaintenanceRoles(roles ...string) Option {
	declared := append([]string(nil), roles...)
	return func(c *config) error {
		seen := map[string]bool{}
		for _, role := range declared {
			if role == "" || strings.TrimSpace(role) != role || len(role) > 63 || strings.ContainsRune(role, 0) || strings.EqualFold(role, "none") || seen[role] {
				return errors.New("maintenance roles must be distinct application role names")
			}
			seen[role] = true
		}
		c.maintenanceRoles = append([]string(nil), declared...)
		return nil
	}
}

// maintenanceRoleQualified is the judgement of a maintenance application role
// $1 on the session's login, shared by the primary role and every declared one.
const maintenanceRoleQualified = `NOT a.rolcanlogin
 AND NOT (a.rolsuper OR a.rolcreatedb OR a.rolcreaterole OR a.rolreplication OR a.rolbypassrls)
 AND NOT (l.rolsuper OR l.rolcreatedb OR l.rolcreaterole OR l.rolreplication OR l.rolbypassrls)
 AND d.datdba NOT IN (a.oid,l.oid)
 AND NOT EXISTS (SELECT FROM pg_class c
   WHERE c.relkind IN ('r','p') AND c.relrowsecurity AND NOT c.relforcerowsecurity
     AND (pg_has_role(a.oid, c.relowner, 'MEMBER') OR pg_has_role(l.oid, c.relowner, 'MEMBER')))
 FROM pg_roles a, pg_roles l, pg_database d
 WHERE a.rolname=$1 AND l.rolname=session_user AND d.datname=current_database()`

// qualifyMaintenanceRole judges a declared role like the primary one, then
// proves the login may assume it, in a transaction that is rolled back.
func qualifyMaintenanceRole(ctx context.Context, conn *pgx.Conn, role string) error {
	var safe bool
	if err := conn.QueryRow(ctx, `SELECT `+maintenanceRoleQualified, role).Scan(&safe); err != nil {
		return errors.New("cannot qualify a declared maintenance Postgres role")
	}
	if !safe {
		return errors.New("a declared maintenance role must be a non-owner application group that owns no table whose row security is not forced")
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return errors.New("cannot qualify a declared maintenance Postgres role")
	}
	_, err = tx.Exec(ctx, `SELECT set_config('role', $1, true)`, role)
	if rollback := tx.Rollback(ctx); err == nil && rollback != nil {
		return errors.New("cannot qualify a declared maintenance Postgres role")
	}
	if err != nil {
		return errors.New("the maintenance login may not assume a declared maintenance role")
	}
	return nil
}

// Scope is the tenant and user AsRole binds while the transaction runs as
// another role. An empty field binds an empty setting, as Maintenance does.
type Scope struct {
	Tenant string
	User   string
}

// RoleTx is a Maintenance write transaction that can run part of its work as
// another declared application role.
type RoleTx interface {
	AsRole(ctx context.Context, role string, scope Scope, fn func(context.Context, WriteTx) error) error
}

// AsRole runs fn inside tx — the same transaction, its locks and its commit —
// as role, with the tenant and user settings (and their aliases) bound to
// scope. When fn returns, on success and on error alike, the Maintenance's
// own role is restored and both settings are cleared again, before AsRole
// returns. Nothing is rolled back on its own: fn's error is returned, and
// returning it from the transaction's callback rolls back everything, the
// work before, inside and after AsRole together.
//
// tx must be a write transaction of a Maintenance opened by OpenMaintenance,
// and role one declared with WithMaintenanceRoles; anything else, a call
// nested inside another AsRole, or a call after the transaction's callback
// returned is refused with ErrRoleTransition before any SQL is sent. The role
// change is the library's own statement; every statement fn sends is checked
// as on any WriteTx, so fn cannot SET ROLE itself. The handle fn receives is
// refused once fn has returned. The database still decides what the role may
// do: AsRole widens nothing beyond that role's own grants.
func AsRole(ctx context.Context, tx WriteTx, role string, scope Scope, fn func(context.Context, WriteTx) error) error {
	transitioner, ok := tx.(RoleTx)
	if !ok {
		return ErrUnsupportedTransaction
	}
	return transitioner.AsRole(ctx, role, scope, fn)
}

// roleTransition is the role-transition state of one Maintenance write
// transaction.
type roleTransition struct {
	// scope is the Maintenance's own: the role and settings restored after
	// every transition, and the roles it may switch to.
	scope transactionScope
	// active is set while a transition runs; ended once the transaction's
	// callback returned; broken when a restore failed, after which nothing
	// more may run in the transaction.
	active, ended, broken atomic.Bool
}

func (t *roleTransition) bind(ctx context.Context, tx transaction, role, tenant, user string) error {
	scope := t.scope
	scope.tenantID, scope.userID = tenant, user
	statement, args := scope.withScopeAliases(
		`SELECT set_config('role', $1, true), set_config($2, $3, true), set_config($4, $5, true)`,
		[]any{role, scope.tenantSetting, tenant, scope.userSetting, user},
	)
	_, err := tx.Exec(ctx, statement, args...)
	return err
}

func (t *roleTransition) restore(ctx context.Context, tx transaction) error {
	if err := t.bind(ctx, tx, t.scope.maintenanceRole, t.scope.tenantID, t.scope.userID); err != nil {
		t.broken.Store(true)
		return fmt.Errorf("%w: restore the maintenance role: %w", ErrRoleTransition, err)
	}
	return nil
}

// usable refuses a handle whose transition ended, and every handle of a
// transaction whose role could not be restored.
func (w writeTx) usable() error {
	if w.live != nil && !w.live.Load() {
		return fmt.Errorf("%w: the handle of a role transition was used after it ended", ErrRoleTransition)
	}
	if w.transition != nil && w.transition.broken.Load() {
		return fmt.Errorf("%w: the maintenance role could not be restored, so the transaction must roll back", ErrRoleTransition)
	}
	return nil
}

func (w writeTx) AsRole(ctx context.Context, role string, scope Scope, fn func(context.Context, WriteTx) error) error {
	if ctx == nil || w.tx == nil || fn == nil {
		return errors.New("a maintenance role transition requires a transaction, a context and a callback")
	}
	if err := w.usable(); err != nil {
		return err
	}
	t := w.transition
	switch {
	case t == nil:
		return fmt.Errorf("%w: only a write transaction of a Maintenance opened by OpenMaintenance can switch roles", ErrRoleTransition)
	case t.ended.Load():
		return fmt.Errorf("%w: the transaction's callback has returned", ErrRoleTransition)
	case !slices.Contains(t.scope.maintenanceRoles, role):
		return fmt.Errorf("%w: role %q was not declared with WithMaintenanceRoles", ErrRoleTransition, role)
	case strings.ContainsRune(scope.Tenant, 0) || strings.ContainsRune(scope.User, 0):
		return fmt.Errorf("%w: the scope contains a NUL byte", ErrRoleTransition)
	case !t.active.CompareAndSwap(false, true):
		return fmt.Errorf("%w: a role transition is already running in this transaction", ErrRoleTransition)
	}
	defer t.active.Store(false)
	if err := t.bind(ctx, w.tx, role, scope.Tenant, scope.User); err != nil {
		return errors.Join(fmt.Errorf("assume maintenance role: %w", err), t.restore(ctx, w.tx))
	}
	inner := w
	inner.live = new(atomic.Bool)
	inner.live.Store(true)
	returned := false
	defer func() {
		inner.live.Store(false)
		if !returned { // fn panicked: restore even if the caller recovers
			_ = t.restore(ctx, w.tx)
		}
	}()
	failure := fn(ctx, inner)
	returned = true
	return errors.Join(failure, t.restore(ctx, w.tx))
}
