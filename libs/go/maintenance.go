package postgres

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// WithReadIsolation selects the snapshot semantics of read transactions only.
// Writer isolation is WithWriteIsolation's.
func WithReadIsolation(level pgx.TxIsoLevel) Option {
	return func(c *config) error {
		switch level {
		case pgx.ReadCommitted, pgx.RepeatableRead, pgx.Serializable:
			c.readIsolation = level
			return nil
		default:
			return errors.New("unsupported Postgres read isolation")
		}
	}
}

// WithWriteIsolation selects the isolation of write transactions; without it
// they run at the database's default, normally READ COMMITTED. Under
// RepeatableRead or Serializable a write that loses to a concurrent one fails
// with SQLSTATE 40001 instead of waiting: run those writes under Retry.
func WithWriteIsolation(level pgx.TxIsoLevel) Option {
	return func(c *config) error {
		switch level {
		case pgx.ReadCommitted, pgx.RepeatableRead, pgx.Serializable:
			c.writeIsolation = level
			return nil
		default:
			return errors.New("unsupported Postgres write isolation")
		}
	}
}

// Maintenance is a service-owned capability for cross-tenant coordination.
// It is wired separately from authenticated request Factories and must never be
// passed to request handlers. It grants no privileges: application migrations
// and the owning service's role reconciler define its exact database access.
// There is no synthetic tenant and no admin/migration API or exposed pool.
type Maintenance struct {
	backend         transactionBeginner
	config          config
	applicationRole string
}

// NewMaintenance binds a preconfigured pool at a trusted composition boundary,
// like NewFactory. The caller owns its lifecycle and privilege qualification.
// Deployments should prefer OpenMaintenance, which validates the login and role.
func NewMaintenance(pool *pgxpool.Pool, options ...Option) (*Maintenance, error) {
	if pool == nil {
		return nil, errors.New("maintenance Postgres pool is required")
	}
	c, err := configured(options...)
	if err != nil {
		return nil, err
	}
	return &Maintenance{backend: poolBeginner{pool: pool}, config: c}, nil
}

// OpenMaintenance selects an explicit application group through a service-owned
// connection capability. It rejects privileged logins, login-enabled application
// roles and database owners, and a login or group that owns a table whose row
// security is enabled and not forced: an owner is exempt from such a table's
// policies. It never creates roles or changes memberships.
func OpenMaintenance(ctx context.Context, connection, applicationRole string, options ...Option) (*Maintenance, func(), error) {
	if ctx == nil || strings.TrimSpace(connection) == "" || strings.TrimSpace(applicationRole) == "" {
		return nil, nil, errors.New("maintenance context, connection and application role are required")
	}
	c, err := configured(options...)
	if err != nil {
		return nil, nil, err
	}
	connector := c.maintenanceProfile.Transport == CloudSQLConnector
	if connector {
		if err := checkCloudSQLIdentity(c); err != nil {
			return nil, nil, err
		}
	} else if err := resolveExternalIdentity(ctx, &c); err != nil {
		return nil, nil, err
	}
	if c.operationTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.operationTimeout)
		defer cancel()
	}
	var pc *pgxpool.Config
	closeDialer := func() {}
	if connector {
		// The connector's own login, or another reached with its borrowed
		// token (cloudSQLPoolConfig): a maintenance login is meant to be a
		// login of its own.
		pc, closeDialer, err = cloudSQLPoolConfig(ctx, connection, c.maintenanceProfile)
	} else {
		pc, err = ParseConnection(connection, c.maintenanceProfile, c.accessTokenProvider != nil)
	}
	if err != nil {
		if c.maintenanceProfile.Transport != "" {
			return nil, nil, err
		}
		return nil, nil, errors.New("invalid maintenance Postgres connection")
	}
	if err := c.applyPoolOptions(pc); err != nil {
		closeDialer()
		return nil, nil, err
	}
	if role := pc.ConnConfig.RuntimeParams["role"]; role != "" && role != applicationRole {
		closeDialer()
		return nil, nil, errors.New("maintenance application role conflicts with connection")
	}
	pc.ConnConfig.RuntimeParams["role"] = applicationRole
	if c.accessTokenProvider != nil {
		installAccessTokenProvider(pc, c.accessTokenProvider)
	}
	// Qualify each new backend, including after a reconnect or credential rotation.
	qualify := func(ctx context.Context, conn *pgx.Conn) error {
		var safe bool
		err := conn.QueryRow(ctx, `SELECT current_user=$1 AND NOT a.rolcanlogin
		 AND NOT (a.rolsuper OR a.rolcreatedb OR a.rolcreaterole OR a.rolreplication OR a.rolbypassrls)
		 AND NOT (l.rolsuper OR l.rolcreatedb OR l.rolcreaterole OR l.rolreplication OR l.rolbypassrls)
		 AND d.datdba NOT IN (a.oid,l.oid)
		 AND NOT EXISTS (SELECT FROM pg_class c
		   WHERE c.relkind IN ('r','p') AND c.relrowsecurity AND NOT c.relforcerowsecurity
		     AND (pg_has_role(a.oid, c.relowner, 'MEMBER') OR pg_has_role(l.oid, c.relowner, 'MEMBER')))
		 FROM pg_roles a, pg_roles l, pg_database d
		 WHERE a.rolname=current_user AND l.rolname=session_user AND d.datname=current_database()`, applicationRole).Scan(&safe)
		if err != nil {
			return errors.New("cannot qualify maintenance Postgres role")
		}
		if !safe {
			return errors.New("maintenance requires a restricted login and a non-owner application group that owns no table whose row security is not forced")
		}
		return nil
	}
	installConnectionValidation(pc, c, connectionValidation{
		capability: "maintenance", onConnect: qualify, policy: c.maintenancePolicy,
	})
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		closeDialer()
		return nil, nil, profileConnectionError(c.maintenanceProfile, errors.New("cannot open maintenance Postgres capability"))
	}
	var once sync.Once
	closePool := func() {
		once.Do(func() {
			pool.Close()
			closeDialer()
		})
	}
	if err := pool.Ping(ctx); err != nil {
		closePool()
		return nil, nil, profileConnectionError(c.maintenanceProfile, err)
	}
	maintenance, err := NewMaintenance(pool, options...)
	if err != nil {
		closePool()
		return nil, nil, profileConnectionError(c.maintenanceProfile, err)
	}
	maintenance.applicationRole = applicationRole
	return maintenance, closePool, nil
}

func (m *Maintenance) scope() transactionScope {
	// Clear tenant/user settings transaction-locally, including when a connection
	// arrived with session defaults. RLS can authorize only the explicit role.
	return transactionScope{tenantSetting: m.config.tenantSetting, tenantSettingAliases: m.config.tenantSettingAliases, userSettingAliases: m.config.userSettingAliases, userSetting: m.config.userSetting, maintenanceRole: m.applicationRole}
}

func (m *Maintenance) Reader(ctx context.Context) (*Reader, error) {
	if m == nil || m.backend == nil || ctx == nil {
		return nil, ErrUnauthenticated
	}
	return &Reader{plan: m.config.plan(m, "maintenance", m.backend, m.scope(), m.config.readIsolation)}, nil
}

func (m *Maintenance) Writer(ctx context.Context) (*Writer, error) {
	if m == nil || m.backend == nil || ctx == nil {
		return nil, ErrUnauthorized
	}
	return &Writer{plan: m.config.plan(m, "maintenance", m.backend, m.scope(), m.config.writeIsolation)}, nil
}
