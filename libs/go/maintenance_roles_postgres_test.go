//go:build controlplaneintegration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	postgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/codefly-dev/service-postgres/libs/go/internal/rowscopefixture"
)

// The installation shape of codefly-dev/service-postgres#268: a control-plane
// role updates an installation, and inside the same transaction a worker role
// enqueues a tenant job it alone may write. Neither role can do the other's work.
func TestRowScopeMaintenanceAsRole(t *testing.T) {
	sandbox := rowscopefixture.Open(t)
	ctx := spikeContext(t)
	control, worker, undeclared := sandbox.Role("control"), sandbox.Role("worker"), sandbox.Role("undeclared")
	login := sandbox.Login(t, "job_login")
	lacking := sandbox.Login(t, "lacking_login")
	sandbox.Exec(t, sandbox.Owner,
		`CREATE ROLE `+control+` NOLOGIN NOINHERIT`,
		`CREATE ROLE `+worker+` NOLOGIN NOINHERIT`,
		`CREATE ROLE `+undeclared+` NOLOGIN NOINHERIT`,
		`GRANT `+control+`, `+worker+`, `+undeclared+` TO `+sandbox.Role("job_login")+` WITH INHERIT FALSE, SET TRUE`,
		`GRANT `+control+` TO `+sandbox.Role("lacking_login")+` WITH INHERIT FALSE, SET TRUE`,
		`CREATE TABLE installation (id int PRIMARY KEY, state text NOT NULL)`,
		`INSERT INTO installation VALUES (1, 'new')`,
		`GRANT SELECT, UPDATE ON installation TO `+control,
		`CREATE TABLE job (tenant text NOT NULL, body text NOT NULL)`,
		`ALTER TABLE job ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE job FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY worker_tenant ON job TO `+worker+`
		   USING (tenant = current_setting('codefly.current_tenant_id', true) AND current_setting('codefly.current_user_id', true) = '')
		   WITH CHECK (tenant = current_setting('codefly.current_tenant_id', true) AND current_setting('codefly.current_user_id', true) = '')`,
		`GRANT SELECT, INSERT ON job TO `+worker)
	endpoint, err := url.Parse(login)
	if err != nil {
		t.Fatal(err)
	}
	query := endpoint.Query()
	query.Set("pool_max_conns", "1") // every transaction reuses one backend
	endpoint.RawQuery = query.Encode()
	maintain, closeMaintenance, err := postgres.OpenMaintenance(ctx, endpoint.String(), control,
		postgres.WithMaintenanceRoles(worker), postgres.WithRestrictedSession())
	if err != nil {
		t.Fatal(err)
	}
	defer closeMaintenance()
	writer, err := maintain.Writer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(ctx context.Context, tx postgres.ReadTx, role, tenant, user string) error {
		var current, gotTenant, gotUser string
		if err := tx.QueryRow(ctx, `SELECT current_user, current_setting('codefly.current_tenant_id', true), current_setting('codefly.current_user_id', true)`).Scan(&current, &gotTenant, &gotUser); err != nil {
			return err
		}
		if current != role || gotTenant != tenant || gotUser != user {
			return fmt.Errorf("identity %q tenant %q user %q, want %q %q %q", current, gotTenant, gotUser, role, tenant, user)
		}
		return nil
	}
	state := func() (string, int) {
		// The superuser: the owner is itself subject to the forced policy.
		conn := sandbox.Connect(t, sandbox.Admin)
		var installation string
		var jobs int
		if err := conn.QueryRow(ctx, `SELECT (SELECT state FROM installation WHERE id = 1), (SELECT count(*) FROM job)`).Scan(&installation, &jobs); err != nil {
			t.Fatal(err)
		}
		return installation, jobs
	}
	enqueue := func(body string) func(context.Context, postgres.WriteTx) error {
		return func(ctx context.Context, tx postgres.WriteTx) error {
			if err := identity(ctx, tx, worker, "org-1", ""); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO job VALUES ('org-1', $1)`, body)
			return err
		}
	}

	t.Run("commits atomically with the work around it", func(t *testing.T) {
		err := writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
			if _, err := tx.Exec(ctx, `UPDATE installation SET state = 'queued' WHERE id = 1`); err != nil {
				return err
			}
			if err := postgres.AsRole(ctx, tx, worker, postgres.Scope{Tenant: "org-1"}, func(ctx context.Context, inner postgres.WriteTx) error {
				if err := enqueue("first")(ctx, inner); err != nil {
					return err
				}
				// The worker cannot reach the control plane's table: AsRole
				// widens nothing. Inside a savepoint, so the rest goes on.
				refused := postgres.Savepoint(ctx, inner, func(ctx context.Context, inner postgres.WriteTx) error {
					_, err := inner.Exec(ctx, `UPDATE installation SET state = 'hijacked' WHERE id = 1`)
					return err
				})
				if sqlState(refused) != insufficientPrivilege {
					return fmt.Errorf("worker updated the installation: %v", refused)
				}
				// Nor can it switch roles by statement.
				if _, err := inner.Exec(ctx, `SET ROLE `+control); !errors.Is(err, postgres.ErrTransactionControl) {
					return fmt.Errorf("SET ROLE inside AsRole: %v", err)
				}
				return nil
			}); err != nil {
				return err
			}
			if err := identity(ctx, tx, control, "", ""); err != nil {
				return fmt.Errorf("after success: %w", err)
			}
			// And the control role cannot read the worker's jobs.
			refused := postgres.Savepoint(ctx, tx, func(ctx context.Context, tx postgres.WriteTx) error {
				_, err := tx.Exec(ctx, `SELECT 1 FROM job`)
				return err
			})
			if sqlState(refused) != insufficientPrivilege {
				return fmt.Errorf("control read jobs: %v", refused)
			}
			_, err := tx.Exec(ctx, `UPDATE installation SET state = 'done' WHERE id = 1`)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if installation, jobs := state(); installation != "done" || jobs != 1 {
			t.Fatalf("committed %q and %d jobs", installation, jobs)
		}
	})

	t.Run("a failure inside rolls back the whole transaction", func(t *testing.T) {
		failure := errors.New("enqueue refused")
		err := writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
			if _, err := tx.Exec(ctx, `UPDATE installation SET state = 'retrying' WHERE id = 1`); err != nil {
				return err
			}
			err := postgres.AsRole(ctx, tx, worker, postgres.Scope{Tenant: "org-1"}, func(ctx context.Context, inner postgres.WriteTx) error {
				if err := enqueue("second")(ctx, inner); err != nil {
					return err
				}
				return failure
			})
			if !errors.Is(err, failure) {
				return fmt.Errorf("AsRole: %v", err)
			}
			if err := identity(ctx, tx, control, "", ""); err != nil {
				return fmt.Errorf("after failure: %w", err)
			}
			return err
		})
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
		if installation, jobs := state(); installation != "done" || jobs != 1 {
			t.Fatalf("rolled back to %q and %d jobs", installation, jobs)
		}
		// A database error inside fn: the restore cannot run in the aborted
		// transaction, AsRole says so, and nothing commits.
		err = writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
			if _, err := tx.Exec(ctx, `UPDATE installation SET state = 'retrying' WHERE id = 1`); err != nil {
				return err
			}
			return postgres.AsRole(ctx, tx, worker, postgres.Scope{Tenant: "org-1"}, func(ctx context.Context, inner postgres.WriteTx) error {
				if err := enqueue("third")(ctx, inner); err != nil {
					return err
				}
				_, err := inner.Exec(ctx, `INSERT INTO job VALUES ('org-2', 'other tenant')`)
				return err
			})
		})
		if sqlState(err) != insufficientPrivilege || !errors.Is(err, postgres.ErrRoleTransition) {
			t.Fatalf("database error inside AsRole: %v", err)
		}
		if installation, jobs := state(); installation != "done" || jobs != 1 {
			t.Fatalf("rolled back to %q and %d jobs", installation, jobs)
		}
		// The next transaction on the same backend starts as the Maintenance.
		for i := 0; i < 2; i++ {
			if err := writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
				return identity(ctx, tx, control, "", "")
			}); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("an undeclared role is refused", func(t *testing.T) {
		called := false
		err := writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
			return postgres.AsRole(ctx, tx, undeclared, postgres.Scope{}, func(context.Context, postgres.WriteTx) error {
				called = true
				return nil
			})
		})
		if called || !errors.Is(err, postgres.ErrRoleTransition) {
			t.Fatalf("undeclared role: called=%t %v", called, err)
		}
	})

	t.Run("a login lacking the membership is refused at open", func(t *testing.T) {
		if _, _, err := postgres.OpenMaintenance(ctx, lacking, control, postgres.WithMaintenanceRoles(worker)); err == nil {
			t.Fatal("opened a maintenance whose login cannot assume a declared role")
		}
		// The same login without the declaration opens: the refusal is the
		// declared role's, not the primary one's.
		_, closeLacking, err := postgres.OpenMaintenance(ctx, lacking, control)
		if err != nil {
			t.Fatal(err)
		}
		closeLacking()
		// A revoked membership refuses new backends too.
		sandbox.Exec(t, sandbox.Owner, `REVOKE `+worker+` FROM `+sandbox.Role("job_login"))
		if _, _, err := postgres.OpenMaintenance(ctx, login, control, postgres.WithMaintenanceRoles(worker)); err == nil {
			t.Fatal("opened after the declared role was revoked")
		}
	})

	t.Run("a declared role that owns an unforced row-security table is refused", func(t *testing.T) {
		owning := sandbox.Role("owning")
		sandbox.Exec(t, sandbox.Owner,
			`CREATE ROLE `+owning+` NOLOGIN NOINHERIT`,
			`GRANT `+owning+` TO `+sandbox.Role("job_login")+` WITH INHERIT FALSE, SET TRUE`,
			`CREATE TABLE owned (v text)`,
			`ALTER TABLE owned ENABLE ROW LEVEL SECURITY`,
			`GRANT `+owning+` TO `+sandbox.Role("owner"),
			`GRANT CREATE ON SCHEMA public TO `+owning,
			`ALTER TABLE owned OWNER TO `+owning)
		if _, _, err := postgres.OpenMaintenance(ctx, login, control, postgres.WithMaintenanceRoles(owning)); err == nil {
			t.Fatal("opened with a declared role exempt from a table's row security")
		}
	})
}
