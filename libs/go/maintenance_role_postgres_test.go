//go:build controlplaneintegration

package postgres_test

import (
	"context"
	"fmt"
	"net/url"
	"testing"

	postgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/codefly-dev/service-postgres/libs/go/internal/rowscopefixture"
)

func TestRowScopeMaintenanceRestoresRoleOnReusedConnection(t *testing.T) {
	sandbox := rowscopefixture.Open(t)
	ctx := spikeContext(t)
	role, other := sandbox.Role("worker"), sandbox.Role("other")
	login := sandbox.Login(t, "worker_login")
	sandbox.Exec(t, sandbox.Owner,
		`CREATE ROLE `+role+` NOLOGIN NOINHERIT`,
		`CREATE ROLE `+other+` NOLOGIN NOINHERIT`,
		`GRANT `+role+`, `+other+` TO `+sandbox.Role("worker_login")+` WITH INHERIT FALSE, SET TRUE`)
	endpoint, err := url.Parse(login)
	if err != nil {
		t.Fatal(err)
	}
	query := endpoint.Query()
	query.Set("pool_max_conns", "1")
	endpoint.RawQuery = query.Encode()
	maintain, closeMaintenance, err := postgres.OpenMaintenance(ctx, endpoint.String(), role, postgres.WithRestrictedSession())
	if err != nil {
		t.Fatal(err)
	}
	defer closeMaintenance()
	reader, err := maintain.Reader(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := maintain.Writer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var poisonedPID int
	poison := func() {
		t.Helper()
		if err := writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
			// A session-level change commits, so transaction rollback alone cannot
			// isolate the next borrower. The login legitimately holds both roles.
			return tx.QueryRow(ctx, `SELECT pg_backend_pid(), set_config('role', $1, false), set_config('codefly.current_tenant_id', 'stale-tenant', false), set_config('codefly.current_user_id', 'stale-user', false)`, other).Scan(&poisonedPID, new(string), new(string), new(string))
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(ctx context.Context, tx postgres.ReadTx) error {
		var pid int
		var current, tenant, user string
		if err := tx.QueryRow(ctx, `SELECT pg_backend_pid(), current_user, current_setting('codefly.current_tenant_id', true), current_setting('codefly.current_user_id', true)`).Scan(&pid, &current, &tenant, &user); err != nil {
			return err
		}
		if pid != poisonedPID || current != role || tenant != "" || user != "" {
			return fmt.Errorf("reused maintenance session: pid=%d want=%d role=%q want=%q tenant=%q user=%q", pid, poisonedPID, current, role, tenant, user)
		}
		return nil
	}
	for _, access := range []string{"reader", "writer"} {
		t.Run(access, func(t *testing.T) {
			poison()
			var err error
			if access == "reader" {
				err = reader.InTransaction(ctx, check)
			} else {
				err = writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error { return check(ctx, tx) })
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	poison()
	sandbox.Exec(t, sandbox.Owner, `REVOKE `+role+` FROM `+sandbox.Role("worker_login"))
	for _, access := range []string{"reader", "writer"} {
		called := false
		callback := func(context.Context, postgres.ReadTx) error { called = true; return nil }
		if access == "reader" {
			err = reader.InTransaction(ctx, callback)
		} else {
			err = writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error { return callback(ctx, tx) })
		}
		if called || sqlState(err) != insufficientPrivilege {
			t.Fatalf("%s after role revoke: callback=%t error=%v", access, called, err)
		}
	}
}
