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

// TestRowScope is selected by qualify-controlplane.py and fails that gate if
// skipped. These are ordinary tenant/user policies, not rowscope-generated ones:
// a user owns personal data before belonging to any tenant.
func TestRowScopeExplicitRequestScopes(t *testing.T) {
	s := rowscopefixture.Open(t)
	ctx := t.Context()
	readRole, writeRole := s.Role("read"), s.Role("write")
	s.Exec(t, s.Owner,
		`CREATE ROLE `+readRole+` NOLOGIN NOSUPERUSER NOBYPASSRLS`,
		`CREATE ROLE `+writeRole+` NOLOGIN NOSUPERUSER NOBYPASSRLS`,
		`GRANT `+readRole+` TO `+s.Role("ro")+` WITH INHERIT FALSE, SET TRUE`,
		`GRANT `+writeRole+` TO `+s.Role("rw")+` WITH INHERIT FALSE, SET TRUE`)
	for table, predicate := range map[string]string{
		"tenant_data":      `tenant = NULLIF(current_setting('codefly.current_tenant_id', true), '')`,
		"legacy_user_data": `person = NULLIF(current_setting('app.current_user_id', true), '')`,
		"user_data":        `person = NULLIF(current_setting('codefly.current_user_id', true), '')`,
		"combined_data":    `tenant = NULLIF(current_setting('codefly.current_tenant_id', true), '') AND person = NULLIF(current_setting('codefly.current_user_id', true), '')`,
	} {
		s.Exec(t, s.Owner,
			`CREATE TABLE `+table+` (tenant text, person text, body text)`,
			`ALTER TABLE `+table+` ENABLE ROW LEVEL SECURITY`,
			`ALTER TABLE `+table+` FORCE ROW LEVEL SECURITY`,
			`CREATE POLICY request_scope ON `+table+` TO `+readRole+`, `+writeRole+` USING (`+predicate+`) WITH CHECK (`+predicate+`)`,
			`GRANT SELECT ON `+table+` TO `+readRole,
			`GRANT SELECT, INSERT, UPDATE, DELETE ON `+table+` TO `+writeRole)
		s.Exec(t, s.Fixture, `INSERT INTO `+table+` VALUES ('t1','u1','one'), ('t2','u2','two'), ('t1','u2','three')`)
	}
	roles := postgres.Roles{PrivilegedRead: readRole, PrivilegedWrite: writeRole}
	binding := func(scope postgres.RequestScope) postgres.Binding {
		return postgres.Binding{RequestScope: &scope, Principal: "service:accounts", Reach: []string{"personal-data"}, Mode: postgres.Privileged, Access: postgres.ReadWrite}
	}
	oneConnection := func(connection string) string {
		u, err := url.Parse(connection)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("pool_max_conns", "1")
		u.RawQuery = q.Encode()
		return u.String()
	}
	open := func() *postgres.Store {
		t.Helper()
		store, closeStore, err := postgres.OpenStore(ctx, oneConnection(s.ReadOnly), oneConnection(s.ReadWrite), postgres.FixedBinder(binding(postgres.RequestScope{UserID: "u1"})), roles, postgres.WithoutNestedTransactions(), postgres.WithTenantSettingAliases("app.current_org_id"), postgres.WithUserSettingAliases("app.current_user_id"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(closeStore)
		if err := store.VerifyRoles(ctx); err != nil {
			t.Fatal(err)
		}
		return store
	}
	store := open()
	bound := func(store *postgres.Store, parent context.Context, scope postgres.RequestScope) context.Context {
		t.Helper()
		capability, err := store.Capability(binding(scope))
		if err != nil {
			t.Fatal(err)
		}
		return capability.Context(parent)
	}
	check := func(ctx context.Context, tx postgres.ReadTx, scope postgres.RequestScope, want [3]int) error {
		var tenant, user, principal, legacyTenant, legacyUser string
		if err := tx.QueryRow(ctx, `SELECT current_setting('codefly.current_tenant_id'), current_setting('codefly.current_user_id'), current_setting('codefly.current_principal'), current_setting('app.current_org_id'), current_setting('app.current_user_id')`).Scan(&tenant, &user, &principal, &legacyTenant, &legacyUser); err != nil {
			return err
		}
		if tenant != scope.TenantID || user != scope.UserID || principal != "service:accounts" || legacyTenant != tenant || legacyUser != user {
			return fmt.Errorf("scope = tenant %q user %q principal %q, want %+v", tenant, user, principal, scope)
		}
		for i, table := range []string{"tenant_data", "user_data", "combined_data", "legacy_user_data"} {
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
				return err
			}
			index := i
			if i == 3 {
				index = 1
			}
			if count != want[index] {
				return fmt.Errorf("%s count = %d, want %d", table, count, want[index])
			}
		}
		return nil
	}
	for name, tc := range map[string]struct {
		scope  postgres.RequestScope
		counts [3]int
	}{
		"user":       {postgres.RequestScope{UserID: "u1"}, [3]int{0, 1, 0}},
		"tenant":     {postgres.RequestScope{TenantID: "t1"}, [3]int{2, 0, 0}},
		"combined":   {postgres.RequestScope{TenantID: "t1", UserID: "u1"}, [3]int{2, 1, 1}},
		"other user": {postgres.RequestScope{UserID: "u2"}, [3]int{0, 2, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, write := range []bool{false, true} {
				operation := bound(store, ctx, tc.scope)
				var err error
				if write {
					err = store.Write(operation, func(ctx context.Context, tx postgres.WriteTx) error { return check(ctx, tx, tc.scope, tc.counts) })
				} else {
					err = store.Read(operation, func(ctx context.Context, tx postgres.ReadTx) error { return check(ctx, tx, tc.scope, tc.counts) })
				}
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	// A user-only write is allowed only on that user's personal data. It cannot
	// borrow the tenant the record happens to name, or another user's identity.
	if err := store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		_, err := tx.Exec(ctx, `INSERT INTO user_data VALUES ('t2','u1','committed'); INSERT INTO legacy_user_data VALUES ('t2','u1','committed')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO user_data VALUES ('t1','u2','forbidden')`,
		`INSERT INTO legacy_user_data VALUES ('t1','u2','forbidden')`,
		`INSERT INTO tenant_data VALUES ('t1','u1','forbidden')`,
		`INSERT INTO combined_data VALUES ('t1','u1','forbidden')`,
	} {
		err := store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error { _, err := tx.Exec(ctx, statement); return err })
		if !postgres.IsInsufficientPrivilege(err) {
			t.Fatalf("user-only write widened scope: %v", err)
		}
	}
	// Real distinct runtime logins have no inherited privilege and a reader
	// cannot become a writer even through SQL the statement check cannot see.
	err := store.Read(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		var role string
		return tx.QueryRow(ctx, `SELECT set_config('role',$1,true)`, writeRole).Scan(&role)
	})
	if !postgres.IsInsufficientPrivilege(err) {
		t.Fatalf("reader assumed writer: %v", err)
	}
	for _, login := range []string{s.ReadOnly, s.ReadWrite} {
		var count int
		err := s.Connect(t, login).QueryRow(ctx, `SELECT count(*) FROM user_data`).Scan(&count)
		if !postgres.IsInsufficientPrivilege(err) {
			t.Fatalf("bare login read personal data: %v", err)
		}
	}
	// Deliberately contaminate the single pooled backend. Each next operation
	// must mask both session defaults, including the dimension it does not carry.
	if err := store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		_, err := tx.Exec(ctx, `SELECT set_config('codefly.current_tenant_id','t2',false), set_config('codefly.current_user_id','u2',false), set_config('app.current_org_id','t2',false), set_config('app.current_user_id','u2',false)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		var tenant, user, oldTenant, oldUser string
		return tx.QueryRow(ctx, `SELECT set_config('codefly.current_tenant_id','t2',false), set_config('codefly.current_user_id','u2',false), set_config('app.current_org_id','t2',false), set_config('app.current_user_id','u2',false)`).Scan(&tenant, &user, &oldTenant, &oldUser)
	}); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("rollback request")
	for _, cancelled := range []bool{false, true} {
		operation, cancel := context.WithCancel(ctx)
		err := store.Write(operation, func(ctx context.Context, tx postgres.WriteTx) error {
			if err := check(ctx, tx, postgres.RequestScope{UserID: "u1"}, [3]int{0, 2, 0}); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO user_data VALUES ('t1','u1','rolled-back')`); err != nil {
				return err
			}
			if cancelled {
				cancel()
				return operation.Err()
			}
			return stop
		})
		cancel()
		want := stop
		if cancelled {
			want = context.Canceled
		}
		if !errors.Is(err, want) {
			t.Fatalf("rollback: %v", err)
		}
		if err := store.Write(bound(store, ctx, postgres.RequestScope{TenantID: "t1"}), func(ctx context.Context, tx postgres.WriteTx) error {
			return check(ctx, tx, postgres.RequestScope{TenantID: "t1"}, [3]int{2, 0, 0})
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Read(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		return check(ctx, tx, postgres.RequestScope{UserID: "u1"}, [3]int{0, 2, 0})
	}); err != nil {
		t.Fatal(err)
	}
	// No nested transaction can exhaust the one-connection pool.
	err = store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		return store.Read(ctx, func(context.Context, postgres.ReadTx) error { return nil })
	})
	if !errors.Is(err, postgres.ErrNestedTransaction) {
		t.Fatalf("nested transaction: %v", err)
	}

	// Lock identity is user-scoped when no tenant exists. The same user and key
	// contend, another user and even a same-spelled tenant do not. Tenant-bearing
	// requests retain the original lock key across the API migration.
	other := open()
	if err := store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		if err := tx.ScopedAdvisoryLock(ctx, "record", "same"); err != nil {
			return err
		}
		for _, scope := range []postgres.RequestScope{{UserID: "u2"}, {TenantID: "u1"}, {UserID: "u1"}} {
			err := other.Write(bound(other, t.Context(), scope), func(ctx context.Context, tx postgres.WriteTx) error {
				if _, err := tx.Exec(ctx, `SELECT set_config('lock_timeout','100ms',true)`); err != nil {
					return err
				}
				return tx.ScopedAdvisoryLock(ctx, "record", "same")
			})
			if scope.UserID == "u1" {
				if sqlState(err) != "55P03" {
					return fmt.Errorf("same-user lock did not contend: %v", err)
				}
			} else if err != nil {
				return fmt.Errorf("unrelated scope lock contended: %w", err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	probe := s.Connect(t, s.ReadWrite)
	if err := store.Write(bound(store, ctx, postgres.RequestScope{TenantID: "t1"}), func(ctx context.Context, tx postgres.WriteTx) error {
		if err := tx.ScopedAdvisoryLock(ctx, "record", "same"); err != nil {
			return err
		}
		var acquired bool
		if err := probe.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended(jsonb_build_array('t1'::text, 'record'::text, '["same"]'::jsonb)::text, 0))`).Scan(&acquired); err != nil {
			return err
		}
		if acquired {
			return errors.New("tenant request no longer uses the pre-migration advisory lock key")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Maintenance clears canonical and legacy scope on every operation too,
	// even when its backend arrived with both dimensions poisoned.
	maintenance, closeMaintenance, err := postgres.OpenMaintenance(ctx, oneConnection(s.ReadWrite), writeRole,
		postgres.WithTenantSettingAliases("app.current_org_id"), postgres.WithUserSettingAliases("app.current_user_id"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeMaintenance)
	writer, err := maintenance.Writer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		_, err := tx.Exec(ctx, `SELECT set_config('codefly.current_tenant_id','t2',false), set_config('codefly.current_user_id','u2',false), set_config('app.current_org_id','t2',false), set_config('app.current_user_id','u2',false)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	assertEmpty := func(ctx context.Context, tx postgres.ReadTx) error {
		var tenant, user, oldTenant, oldUser string
		if err := tx.QueryRow(ctx, `SELECT current_setting('codefly.current_tenant_id'), current_setting('codefly.current_user_id'), current_setting('app.current_org_id'), current_setting('app.current_user_id')`).Scan(&tenant, &user, &oldTenant, &oldUser); err != nil {
			return err
		}
		if tenant != "" || user != "" || oldTenant != "" || oldUser != "" {
			return fmt.Errorf("maintenance retained request scope: %q/%q/%q/%q", tenant, user, oldTenant, oldUser)
		}
		return nil
	}
	reader, err := maintenance.Reader(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.InTransaction(ctx, assertEmpty); err != nil {
		t.Fatal(err)
	}
	if err := writer.InTransaction(ctx, func(ctx context.Context, tx postgres.WriteTx) error { return assertEmpty(ctx, tx) }); err != nil {
		t.Fatal(err)
	}

}
