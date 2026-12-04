package bootstrap

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	postgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/codefly-dev/service-postgres/libs/go/controlplane"
	"github.com/codefly-dev/service-postgres/libs/go/schemaplan"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/lib/pq"
)

// Options accepts a passwordless TCP or private Unix-socket endpoint supplied by an authenticated
// proxy/tunnel. Cloud authentication and the executable's immutable packaging
// remain deployment-owner responsibilities. This runner never obtains tokens.
type Options struct {
	Directory         string
	Binding           Binding
	Connection        string
	MigrateExecutable string
	Timeout           time.Duration
	LockTimeout       time.Duration
	StatementTimeout  time.Duration
	// ExternalIdentity names the cloud credential issuer, exactly as a served
	// process declares it (postgres.WithExternalIdentity). Empty keeps the
	// password-authenticated behaviour every existing caller has. The migration
	// owner is a cloud principal like any other login: it needs the same
	// credential by the same declaration, resolved through the same table, or the
	// job that creates the schema becomes the one place a password still has to
	// exist.
	ExternalIdentity string
	// ServerTrustAnchorPEM pins the authority the managed server must chain to.
	// It reaches two consumers with different needs: this process, which takes a
	// pool, and the migrate subprocess, which takes a file — so it is declared
	// once as a value here and materialized for the child.
	ServerTrustAnchorPEM string
	// CloudSQLInstance, when set, reaches the managed server through the Cloud
	// SQL connector (`project:region:instance`) as this process's own identity:
	// the runner serves it on a private socket in its staging directory and both
	// it and the migrate child connect there. The connector authenticates the
	// owner and fetches the server's authority itself, so Connection,
	// ServerTrustAnchorPEM and any token are refused beside it, and
	// ExternalIdentity must be the Cloud SQL issuer.
	CloudSQLInstance string
	// Password selects self-hosted (in-cluster) mode: the server is reached as
	// its owner with the owner's password, and the runtime logins are password
	// principals this run creates and sets (controlplane.ReconcilePasswordAccess),
	// exactly as the local runtime does. Nil is managed mode: external
	// principals reconciled into NOLOGIN groups. The owner password reaches the
	// connection and the migrate child the way a token does, never the DSN.
	Password *Password
	// ReadinessTimeout bounds how long the first connection is retried while the
	// server is still starting or unreachable. Zero tries once.
	ReadinessTimeout time.Duration
}

// Password carries the self-hosted credentials: the owner's, the read-only and
// read-write logins', and each declared login (with its delegated roles).
type Password struct {
	Owner     string
	ReadOnly  string
	ReadWrite string
	Logins    []controlplane.PasswordLogin
}

type Result struct {
	PlanSHA256        string   `json:"plan-sha256"`
	PlanDigest        string   `json:"plan-digest"`
	CompletedLineages []string `json:"completed-lineages"`
	SkippedExtensions []string `json:"skipped-extensions"`
	AccessCommitted   bool     `json:"access-committed"`
}

// Run serializes every lineage and access reconciliation with the same lock
// used by the service runtime and password bootstrap. Migrations are not one
// transaction with grants: failed/dirty lineages stop access reconciliation and
// require the existing dirty-migration runbook. Safe reruns use existing ledgers.
// Errors deliberately omit SQL, connection strings and subprocess output.
func Run(ctx context.Context, o Options) (result Result, err error) {
	if ctx == nil || o.Timeout < time.Second || o.Timeout > time.Hour || o.LockTimeout < time.Millisecond || o.LockTimeout > o.Timeout || o.StatementTimeout < time.Millisecond || o.StatementTimeout > o.Timeout {
		return result, errors.New("invalid managed bootstrap time budgets")
	}
	if !filepath.IsAbs(o.MigrateExecutable) {
		return result, errors.New("absolute migrate executable path is required")
	}
	info, e := os.Stat(o.MigrateExecutable)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return result, errors.New("migrate executable is unavailable")
	}
	if o.Password != nil && (o.Password.Owner == "" || o.CloudSQLInstance != "" || o.ExternalIdentity != "") {
		return result, errors.New("self-hosted bootstrap requires the owner password and no cloud identity")
	}
	if o.ReadinessTimeout < 0 || o.ReadinessTimeout > o.Timeout {
		return result, errors.New("invalid managed bootstrap time budgets")
	}
	p, staged, e := snapshot(o.Directory, o.Binding, o.Password != nil)
	if e != nil {
		return result, e
	}
	defer os.RemoveAll(staged)
	if o.CloudSQLInstance != "" {
		if o.Connection != "" || o.ServerTrustAnchorPEM != "" || o.ExternalIdentity != postgres.IssuerGCPCloudSQL {
			return result, errors.New("a Cloud SQL instance is reached by the connector alone: no connection, no server authority, and the gcp-cloud-sql identity")
		}
		socket, closeSocket, socketErr := postgres.CloudSQLSocket(ctx, staged, o.CloudSQLInstance)
		if socketErr != nil {
			return result, fmt.Errorf("managed bootstrap connector: %w", socketErr)
		}
		// Before the staging directory is removed: deferred calls run last-in first-out.
		defer closeSocket()
		o.Connection = (&url.URL{Scheme: "postgres", User: url.User(o.Binding.OwnerRole), Path: "/" + p.Database,
			RawQuery: url.Values{"host": {socket}, "sslmode": {"disable"}}.Encode()}).String()
		// The connector authenticates the owner; a token would be a second credential.
		o.ExternalIdentity = ""
	}
	dsn, e := connection(o, p)
	if e != nil {
		return result, e
	}
	// The anchor is written beside the staged migrations, which are already
	// removed on every exit path: the migrate subprocess reads a file, and this
	// is the one directory whose lifetime already matches the run's.
	anchorFile := ""
	if o.ServerTrustAnchorPEM != "" {
		anchorFile = filepath.Join(staged, "server-authority.pem")
		if e = os.WriteFile(anchorFile, []byte(o.ServerTrustAnchorPEM), 0o600); e != nil {
			return result, errors.New("managed server authority could not be staged")
		}
		dsn, e = withAnchorFile(dsn, anchorFile)
		if e != nil {
			return result, e
		}
	}
	var credential postgres.AccessTokenProvider
	if o.Password != nil {
		owner := o.Password.Owner
		credential = func(_ context.Context, user string) (string, error) {
			if user != o.Binding.OwnerRole {
				return "", errors.New("only the migration owner connects")
			}
			return owner, nil
		}
	} else if o.ExternalIdentity != "" {
		if credential, e = postgres.ExternalIdentityProvider(ctx, o.ExternalIdentity); e != nil {
			return result, fmt.Errorf("managed bootstrap identity: %w", e)
		}
	}
	cfg, e := managedConfig(dsn, o)
	if e != nil {
		return result, e
	}
	if o.ServerTrustAnchorPEM != "" {
		pool, anchorErr := postgres.ServerTrustAnchor(o.ServerTrustAnchorPEM)
		if anchorErr != nil {
			return result, anchorErr
		}
		if cfg.TLSConfig == nil {
			// A pinned authority with TLS off is a deployment that believes it is
			// verifying a server and is not.
			return result, errors.New("managed server authority declared on a connection that negotiates no TLS")
		}
		cfg.TLSConfig.RootCAs = pool
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	openOptions := []stdlib.OptionOpenDB{}
	if credential != nil {
		openOptions = append(openOptions, stdlib.OptionBeforeConnect(func(ctx context.Context, c *pgx.ConnConfig) error {
			token, err := credential(ctx, c.User)
			if err != nil {
				return err
			}
			c.Password = token
			return nil
		}))
	}
	db := stdlib.OpenDB(*cfg, openOptions...)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	defer db.Close()
	conn, e := awaitConnection(ctx, db, o.ReadinessTimeout)
	if e != nil {
		return result, e
	}
	defer conn.Close()
	var database, owner string
	if e = conn.QueryRowContext(ctx, "SELECT current_database(),current_user").Scan(&database, &owner); e != nil || database != p.Database || owner != o.Binding.OwnerRole {
		return result, errors.New("connected database or migration owner does not match binding")
	}
	if e = preflight(ctx, conn, p, o.Binding, o.Password != nil); e != nil {
		return result, e
	}
	if _, e = conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtext('codefly-runtime-access:' || current_database()))`); e != nil {
		return result, errors.New("managed bootstrap lock unavailable")
	}
	// This connection is never returned to an idle pool, including on failure;
	// closing it releases the session lock even when cancellation prevents unlock.
	result.PlanDigest = p.Digest
	result.PlanSHA256 = o.Binding.PlanSHA256
	for _, extension := range p.Extensions {
		if _, e = conn.ExecContext(ctx, "CREATE EXTENSION IF NOT EXISTS "+pq.QuoteIdentifier(extension.Name)); e != nil {
			if extension.Required {
				return result, errors.New("required extension failed")
			}
			result.SkippedExtensions = append(result.SkippedExtensions, extension.Name)
		}
	}
	for _, l := range p.Lineages {
		if e = ctx.Err(); e != nil {
			return result, errors.New("managed bootstrap deadline or cancellation")
		}
		u, _ := url.Parse(dsn)
		q := u.Query()
		q.Set("x-migrations-table", l.Ledger)
		application := fmt.Sprintf("codefly-bootstrap-%x", randomIdentity())
		q.Set("application_name", application)
		u.RawQuery = q.Encode()
		command := exec.CommandContext(ctx, o.MigrateExecutable, "-path", filepath.Join(staged, l.Stage), "-database", u.String(), "up")
		// No inherited PG service/password settings, cloud credentials or unrelated
		// secrets. The DSN is passwordless, including in the child process arguments.
		// Still no inherited settings, and still nothing in the arguments: a
		// credential there would be world-readable in /proc/<pid>/cmdline for the
		// life of the child, while its environment is readable only by its own
		// user. A fresh token per lineage, because a long run can outlive one.
		command.Env = []string{"PGPASSFILE=/dev/null"}
		if credential != nil {
			token, tokenErr := credential(ctx, o.Binding.OwnerRole)
			if tokenErr != nil {
				return result, errors.New("managed bootstrap could not mint the migration owner's credential")
			}
			command.Env = append(command.Env, "PGPASSWORD="+token)
		}
		command.WaitDelay = time.Second
		runErr := command.Run()
		// Killing a client does not prove its server-side statement has stopped.
		// Drain this child's uniquely named owner sessions before releasing the
		// shared control-plane lock, including after deadline cancellation.
		if e = drainChild(conn, application); e != nil {
			return result, e
		}
		if runErr != nil {
			return result, errors.New("migration lineage failed; inspect its ledger using docs/dirty-migrations.md")
		}
		result.CompletedLineages = append(result.CompletedLineages, l.Label)
	}
	tx, e := conn.BeginTx(ctx, nil)
	if e != nil {
		return result, errors.New("cannot begin runtime access reconciliation")
	}
	defer tx.Rollback()
	// Recheck under lock after migrations before the canonical engine can alter
	// group attributes. A preexisting LOGIN role is not a managed group.
	if e = preflight(ctx, tx, p, o.Binding, o.Password != nil); e != nil {
		return result, e
	}
	if o.Password != nil {
		if e = controlplane.ReconcilePasswordAccess(ctx, tx, controlplane.PasswordAccess{Database: p.Database, OwnerRole: o.Binding.OwnerRole,
			ReadOnlyRole: p.Access.ReadOnlyRole, ReadOnlyPassword: o.Password.ReadOnly,
			ReadOnlyRoles: p.Access.ReadOnlyRoles, ReconcileReadOnlyRoleMemberships: p.DelegatesReaders(), ReadWriteRole: p.Access.ReadWriteRole, ReadWritePassword: o.Password.ReadWrite,
			Schemas: p.Access.Schemas, ReadWriteRoles: p.Access.ReadWriteRoles, Logins: o.Password.Logins}); e != nil {
			return result, errors.New("runtime access reconciliation failed")
		}
		if e = tx.Commit(); e != nil {
			return result, errors.New("runtime access commit failed; verify database state before retry")
		}
		result.AccessCommitted = true
		return result, nil
	}
	a := controlplane.RuntimeAccess{Database: p.Database, OwnerRole: o.Binding.OwnerRole, ReadOnlyRole: p.Access.ReadOnlyRole, ReadWriteRole: p.Access.ReadWriteRole, Schemas: p.Access.Schemas, ReadWriteRoles: p.Access.ReadWriteRoles, ReconcileReadWriteRoleMemberships: true, AuthMode: controlplane.AuthModeExternalIdentity, ReadOnlyPrincipals: o.Binding.ReadOnlyPrincipals, ReadWritePrincipals: o.Binding.ReadWritePrincipals}
	a.ReadOnlyRoles = p.Access.ReadOnlyRoles
	a.ReconcileReadOnlyRoleMemberships = p.DelegatesReaders()
	if e = controlplane.ReconcileRuntimeAccess(ctx, tx, a); e != nil {
		return result, errors.New("runtime access reconciliation failed")
	}
	for _, login := range p.Access.NamedLogins {
		named := a
		named.ReadWriteRole = login.Group
		named.ReadWriteRoles = login.Roles
		named.ReadWritePrincipals = []string{o.Binding.NamedPrincipals[login.Name]}
		if e = controlplane.ReconcileNamedExternalAccess(ctx, tx, named); e != nil {
			return result, fmt.Errorf("named runtime access reconciliation: %w", e)
		}
	}
	if e = tx.Commit(); e != nil {
		return result, errors.New("runtime access commit failed; verify database state before retry")
	}
	result.AccessCommitted = true
	return result, nil
}

type querier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// preflight refuses a managed group that is a login. Self-hosted mode has no
// groups: its read-only and read-write roles are the password logins, which
// ReconcilePasswordAccess provisions and strips of elevated attributes itself.
func preflight(ctx context.Context, db querier, p schemaplan.Plan, b Binding, selfHosted bool) error {
	if selfHosted {
		return nil
	}
	groups := []string{p.Access.ReadOnlyRole, p.Access.ReadWriteRole}
	var named []string
	for _, login := range p.Access.NamedLogins {
		groups = append(groups, login.Group)
		named = append(named, b.NamedPrincipals[login.Name])
	}
	for _, group := range groups {
		var login bool
		e := db.QueryRowContext(ctx, "SELECT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname=$1", group).Scan(&login)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return errors.New("cannot verify managed group")
		}
		if login {
			return errors.New("managed group binding names a login or elevated role")
		}
	}
	for _, principals := range [][]string{b.ReadOnlyPrincipals, b.ReadWritePrincipals, named} {
		for _, principal := range principals {
			var login bool
			if e := db.QueryRowContext(ctx, "SELECT rolcanlogin FROM pg_roles WHERE rolname=$1", principal).Scan(&login); e != nil || !login {
				return errors.New("external principal must be an existing login role")
			}
		}
	}
	return nil
}

func connection(o Options, p schemaplan.Plan) (string, error) {
	invalid := errors.New("managed connection requires an explicit passwordless postgres URL matching the plan and owner")
	u, e := url.Parse(o.Connection)
	if e != nil || u == nil || u.Scheme != "postgres" || u.User == nil || u.User.Username() != o.Binding.OwnerRole || u.Path != "/"+p.Database || u.Fragment != "" {
		return "", invalid
	}
	if _, password := u.User.Password(); password {
		return "", invalid
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return "", invalid
	}
	for key, values := range q {
		switch key {
		case "sslmode", "sslrootcert", "sslcert", "sslkey", "host":
		default:
			return "", invalid
		}
		if len(values) != 1 {
			return "", invalid
		}
	}
	if _, present := q["host"]; present && q.Get("host") == "" {
		return "", invalid
	}
	if strings.Contains(u.Hostname(), ",") {
		return "", invalid
	}
	if socket := q.Get("host"); socket != "" {
		if u.Host != "" || !filepath.IsAbs(socket) || strings.ContainsAny(socket, ",\x00") || q.Get("sslmode") != "disable" {
			return "", invalid
		}
		q.Set("port", "5432")
	} else {
		if u.Hostname() == "" {
			return "", invalid
		}
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "5432")
		}
	}
	if q.Get("sslmode") == "" {
		return "", invalid
	}
	q.Set("search_path", "public")
	q.Set("connect_timeout", "5")
	q.Set("lock_timeout", fmt.Sprint(o.LockTimeout.Milliseconds()))
	q.Set("statement_timeout", fmt.Sprint(o.StatementTimeout.Milliseconds()))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// withAnchorFile names the staged authority in the DSN both consumers share.
// It refuses to displace one the caller already named: two anchors is no
// anchor, and the caller's is the one this process cannot have validated.
func withAnchorFile(dsn, path string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", errors.New("invalid managed connection")
	}
	q := u.Query()
	if existing := q.Get("sslrootcert"); existing != "" && existing != path {
		return "", errors.New("managed connection names a server authority file and a declared authority")
	}
	q.Set("sslrootcert", path)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// awaitConnection takes the run's one session, retrying while the server is
// starting or unreachable until the readiness budget is spent. A server that
// answered with anything but "starting up" (a refused credential, a missing
// database) is final: retrying it only delays the same answer.
func awaitConnection(ctx context.Context, db *sql.DB, budget time.Duration) (*sql.Conn, error) {
	deadline := time.Now().Add(budget)
	for {
		conn, err := db.Conn(ctx)
		if err == nil {
			if err = conn.PingContext(ctx); err == nil {
				return conn, nil
			}
			conn.Close()
		}
		var server *pgconn.PgError
		if errors.As(err, &server) && server.Code != "57P03" {
			return nil, errors.New("managed database connection refused by the server")
		}
		if !time.Now().Before(deadline) {
			if budget > 0 {
				return nil, fmt.Errorf("database did not accept connections within %s", budget)
			}
			return nil, errors.New("managed database connection failed")
		}
		select {
		case <-ctx.Done():
			return nil, errors.New("managed bootstrap deadline or cancellation")
		case <-time.After(2 * time.Second):
		}
	}
}

func randomIdentity() [16]byte { var id [16]byte; rand.Read(id[:]); return id }

func drainChild(conn *sql.Conn, application string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := conn.QueryContext(ctx, `SELECT pg_terminate_backend(pid,2000) FROM pg_stat_activity
 WHERE application_name=$1 AND usename=current_user AND datname=current_database() AND pid<>pg_backend_pid()`, application)
	if err != nil {
		return errors.New("migration session cleanup uncertain; reconcile owner sessions before retry")
	}
	defer rows.Close()
	for rows.Next() {
		var stopped bool
		if rows.Scan(&stopped) != nil {
			return errors.New("migration session cleanup uncertain; reconcile owner sessions before retry")
		}
	}
	if rows.Err() != nil || rows.Close() != nil {
		return errors.New("migration session cleanup uncertain; reconcile owner sessions before retry")
	}
	// A session can exit between the activity snapshot and termination. A false
	// signal result is safe only when the final observation confirms absence.
	var remaining int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=$1 AND usename=current_user AND datname=current_database()`, application).Scan(&remaining); err != nil || remaining != 0 {
		return errors.New("migration session cleanup uncertain; reconcile owner sessions before retry")
	}
	return nil
}

// pgx merges URL settings over environment/default files. Override identity,
// TLS credential defaults and reject an ambient service selector before parsing, rather than clearing a
// password only after an ambient service or client certificate was loaded.
func managedConfig(dsn string, o Options) (*pgx.ConnConfig, error) {
	if os.Getenv("PGSERVICE") != "" {
		return nil, errors.New("ambient PostgreSQL service binding is unsupported")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, errors.New("invalid managed connection")
	}
	q := u.Query()
	for key, value := range map[string]string{"password": "", "passfile": "/dev/null", "servicefile": "/dev/null", "sslpassword": "", "sslsni": "1", "sslnegotiation": "postgres", "options": "", "target_session_attrs": "any"} {
		q.Set(key, value)
	}
	for _, key := range []string{"sslcert", "sslkey", "sslrootcert"} {
		if _, explicit := q[key]; !explicit {
			q.Set(key, "")
		}
	}
	u.RawQuery = q.Encode()
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, errors.New("invalid managed connection")
	}
	cfg.Password = ""
	cfg.RuntimeParams = map[string]string{"lock_timeout": fmt.Sprint(o.LockTimeout.Milliseconds()), "statement_timeout": fmt.Sprint(o.StatementTimeout.Milliseconds()), "search_path": "public"}
	return cfg, nil
}
