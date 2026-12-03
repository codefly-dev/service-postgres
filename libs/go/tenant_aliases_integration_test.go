//go:build controlplaneintegration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	postgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep this under TestRowScope: qualify-controlplane.py requires every selected
// row-scope test to run against its real Postgres fixture, without skips.
func TestRowScopeTenantAliasesAcrossPolicyRename(t *testing.T) {
	s, ctx := openAccessSpike(t), spikeContext(t)
	const alias = "app.previous_partition"
	for _, statement := range s.tableSQL("legacy_item") {
		s.Exec(t, s.Owner, strings.ReplaceAll(statement, "codefly.current_tenant_id", alias))
	}
	s.Exec(t, s.Fixture, fmt.Sprintf(spikeSeed, "legacy_item"))
	pool := func(connection string) *pgxpool.Pool {
		t.Helper()
		u, err := url.Parse(connection)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("pool_max_conns", "1")
		u.RawQuery = q.Encode()
		p, closePool, err := postgres.OpenPool(ctx, u.String(), postgres.ConnectionProfile{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(closePool)
		return p
	}
	reader, writer := pool(s.logins["privileged_read"]), pool(s.logins["privileged_write"])
	roles := postgres.Roles{PrivilegedRead: s.privilegedRead, PrivilegedWrite: s.privilegedWrite}
	binding := postgres.Binding{Partition: "t1", Principal: "service:store", Reach: []string{"s1"}, Mode: postgres.Privileged, Access: postgres.ReadWrite}
	newStore := func(options ...postgres.Option) *postgres.Store {
		t.Helper()
		store, err := postgres.NewStore(reader, writer, postgres.FixedBinder(binding), roles, options...)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.VerifyRoles(ctx); err != nil {
			t.Fatal(err)
		}
		return store
	}
	// The control demonstrates the original failure: the new canonical setting
	// reads the new policy, but the legacy policy silently hides the same rows.
	plain := newStore()
	if err := plain.Read(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		if got := bodies(t, ctx, tx, "item"); got != "a-private,b-private,b-shared" {
			t.Fatalf("canonical control = %q", got)
		}
		if got := bodies(t, ctx, tx, "legacy_item"); got != "" {
			t.Fatalf("wrong-name control = %q", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err := plain.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		_, err := tx.Exec(ctx, `INSERT INTO legacy_item (tenant,scope,principal,shared) VALUES ('t1','s1','service:store',false)`)
		return err
	})
	if !postgres.IsInsufficientPrivilege(err) {
		t.Fatalf("wrong-name write control = %v", err)
	}
	store := newStore(postgres.WithTenantSettingAliases(alias), postgres.WithoutNestedTransactions())
	checkScope := func(ctx context.Context, tx postgres.ReadTx, tenant string) error {
		var canonical, legacy string
		if err := tx.QueryRow(ctx, `SELECT current_setting('codefly.current_tenant_id'), current_setting($1)`, alias).Scan(&canonical, &legacy); err != nil {
			return err
		}
		if canonical != tenant || legacy != tenant {
			return fmt.Errorf("scope = %q/%q, want %q", canonical, legacy, tenant)
		}
		return nil
	}
	// Both policy generations see identical confined rows and allow writes.
	if err := store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		if err := checkScope(ctx, tx, "t1"); err != nil {
			return err
		}
		for _, table := range []string{"item", "legacy_item"} {
			if got := bodies(t, ctx, tx, table); got != "a-private,b-private,b-shared" {
				t.Fatalf("%s = %q", table, got)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO `+table+` (tenant,scope,principal,shared,body) VALUES ('t1','s1','service:store',false,'committed')`); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		if err := checkScope(ctx, tx, "t1"); err != nil {
			return err
		}
		for _, table := range []string{"item", "legacy_item"} {
			if got := bodies(t, ctx, tx, table); got != "a-private,b-private,b-shared,committed" {
				t.Fatalf("%s = %q", table, got)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"item", "legacy_item"} {
		err := store.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
			_, err := tx.Exec(ctx, `INSERT INTO `+table+` (tenant,scope,principal,shared) VALUES ('t2','s1','service:store',false)`)
			return err
		})
		if !postgres.IsInsufficientPrivilege(err) {
			t.Fatalf("%s cross-tenant write = %v", table, err)
		}
	}
	// Aliases grant no role membership: the reader still cannot become a writer.
	err = store.Read(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		var role string
		return tx.QueryRow(ctx, `SELECT set_config('role', $1, true)`, s.privilegedWrite).Scan(&role)
	})
	if !postgres.IsInsufficientPrivilege(err) {
		t.Fatalf("reader assumed write role: %v", err)
	}
	// One connection per pool makes the following an actual connection-reuse test.
	assertCleared := func(p *pgxpool.Pool) {
		t.Helper()
		var canonical, legacy, current, session string
		if err := p.QueryRow(ctx, `SELECT COALESCE(current_setting('codefly.current_tenant_id',true),''), COALESCE(current_setting($1,true),''), current_user, session_user`, alias).Scan(&canonical, &legacy, &current, &session); err != nil {
			t.Fatal(err)
		}
		if canonical != "" || legacy != "" || current != session {
			t.Fatalf("scope leaked: %q/%q role=%s login=%s", canonical, legacy, current, session)
		}
	}
	assertCleared(reader)
	assertCleared(writer)
	for _, login := range []*pgxpool.Pool{reader, writer} {
		var count int
		err := login.QueryRow(ctx, `SELECT count(*) FROM legacy_item`).Scan(&count)
		if !postgres.IsInsufficientPrivilege(err) {
			t.Fatalf("bare login can read tenant table: %v", err)
		}
	}

	stop := errors.New("rollback this write")
	for _, cancelled := range []bool{false, true} {
		operation, cancel := context.WithCancel(ctx)
		err := store.Write(operation, func(ctx context.Context, tx postgres.WriteTx) error {
			if err := checkScope(ctx, tx, "t1"); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO legacy_item (tenant,scope,principal,shared,body) VALUES ('t1','s1','service:store',false,'rolled-back')`); err != nil {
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
			t.Fatalf("rollback = %v, want %v", err, want)
		}
		assertCleared(writer)
	}
	other := binding
	other.Partition = "t2"
	capability, err := store.Capability(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Read(capability.Context(ctx), func(ctx context.Context, tx postgres.ReadTx) error {
		if err := checkScope(ctx, tx, "t2"); err != nil {
			return err
		}
		if got := bodies(t, ctx, tx, "legacy_item"); got != "a-in-t2" {
			t.Fatalf("next tenant = %q", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		if got := bodies(t, ctx, tx, "legacy_item"); got != "a-private,b-private,b-shared,committed" {
			t.Fatalf("rollback persisted: %q", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertCleared(reader)
	// Maintenance must clear aliases too, even if a connection has a legacy
	// session default; otherwise a cross-tenant operation inherits a stale tenant.
	if _, err := writer.Exec(ctx, `SELECT set_config($1,'t2',false)`, alias); err != nil {
		t.Fatal(err)
	}
	maintenance, err := postgres.NewMaintenance(writer, postgres.WithTenantSettingAliases(alias))
	if err != nil {
		t.Fatal(err)
	}
	mreader, err := maintenance.Reader(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := mreader.InTransaction(ctx, func(ctx context.Context, tx postgres.ReadTx) error {
		return checkScope(ctx, tx, "")
	}); err != nil {
		t.Fatal(err)
	}
	var baseline string
	if err := writer.QueryRow(ctx, `SELECT current_setting($1)`, alias).Scan(&baseline); err != nil || baseline != "t2" {
		t.Fatalf("transaction-local clear changed session baseline: %q, %v", baseline, err)
	}
}
