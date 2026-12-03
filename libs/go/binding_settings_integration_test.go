//go:build controlplaneintegration

package postgres_test

import (
	"context"
	"net/url"
	"testing"

	postgres "github.com/codefly-dev/service-postgres/libs/go"
	"github.com/codefly-dev/service-postgres/libs/go/internal/rowscopefixture"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Keep this under TestRowScope: qualify-controlplane.py requires every selected
// row-scope test to run against its real Postgres fixture, without skips.
//
// A second setting beside the tenant, read by a restrictive policy, with the
// three values an application gives it: one owner, the empty string (only
// unowned rows) and "*" (every owner, no writes). Each pool holds one
// connection, so every transaction below reuses the one before it.
func TestRowScopeExtraSettingsConfineThroughARestrictivePolicy(t *testing.T) {
	const owner = "app.owner_principal"
	sandbox := rowscopefixture.Open(t)
	sandbox.Migrate(t, "item")
	sandbox.Exec(t, sandbox.Owner,
		`ALTER TABLE item ADD COLUMN owner text NOT NULL DEFAULT ''`,
		// current_setting without missing_ok: an uninstalled setting is an
		// error, not a silently empty reading.
		`CREATE POLICY owner_scope ON item AS RESTRICTIVE FOR ALL
			USING (current_setting('`+owner+`') = '*' OR owner = current_setting('`+owner+`'))
			WITH CHECK (current_setting('`+owner+`') <> '*' AND owner = current_setting('`+owner+`'))`)
	sandbox.Exec(t, sandbox.Fixture, `INSERT INTO item (tenant, scope, principal, shared, body, owner) VALUES
		('t1','s1','agent:s1',false,'inst-42','installation:42'),
		('t1','s1','agent:s1',false,'inst-7','installation:7'),
		('t1','s1','agent:s1',false,'unowned',''),
		('t2','s1','agent:s1',false,'other-tenant','installation:42')`)
	ctx := spikeContext(t)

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
	reader, writer := pool(sandbox.ReadOnly), pool(sandbox.ReadWrite)
	store := func(settings map[string]string) *postgres.Store {
		t.Helper()
		binding := postgres.Binding{Partition: "t1", Principal: "agent:s1", Reach: []string{"s1"}, Mode: postgres.Privileged,
			Access: postgres.ReadWrite, Settings: settings}
		s, err := postgres.NewStore(reader, writer, postgres.FixedBinder(binding), sandbox.Roles(), postgres.WithExtraSettings(owner))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	leftOnConnection := func(p *pgxpool.Pool) string {
		t.Helper()
		var value *string
		if err := p.QueryRow(ctx, `SELECT current_setting($1, true)`, owner).Scan(&value); err != nil {
			t.Fatal(err)
		}
		if value == nil {
			return ""
		}
		return *value
	}
	insert := func(s *postgres.Store, rowOwner string) error {
		return s.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
			_, err := tx.Exec(ctx, `INSERT INTO item (tenant, scope, principal, shared, body, owner) VALUES ('t1','s1','agent:s1',false,'new',$1)`, rowOwner)
			return err
		})
	}

	installation, unowned, everyone := store(map[string]string{owner: "installation:42"}), store(map[string]string{owner: ""}), store(map[string]string{owner: "*"})
	for name, test := range map[string]struct {
		store *postgres.Store
		want  string
	}{
		"installation": {installation, "inst-42"},
		"unowned":      {unowned, "unowned"},
		"everyone":     {everyone, "inst-42,inst-7,unowned"},
		// A Binding that carries no value for the declared setting is
		// installed empty: it reads what the empty string reads, never what
		// the previous transaction on this connection had.
		"missing": {store(nil), "unowned"},
	} {
		// The setting from the transaction before must not survive into it.
		if err := installation.Read(ctx, func(context.Context, postgres.ReadTx) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if got := readBodies(t, test.store); got != test.want {
			t.Fatalf("%s read %q, want %q", name, got, test.want)
		}
		if left := leftOnConnection(reader); left != "" {
			t.Fatalf("%s: the read left %q on the pooled connection", name, left)
		}
	}

	// A write transaction carries the setting too: inside it, and through the
	// policy's check.
	if err := installation.Write(ctx, func(ctx context.Context, tx postgres.WriteTx) error {
		if got := scalar[string](t, ctx, tx, `SELECT current_setting($1)`, owner); got != "installation:42" {
			t.Fatalf("the write transaction carries %q", got)
		}
		if got := bodies(t, ctx, tx, "item"); got != "inst-42" {
			t.Fatalf("the write transaction reads %q", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := insert(installation, "installation:42"); err != nil {
		t.Fatalf("the installation could not insert its own row: %v", err)
	}
	if left := leftOnConnection(writer); left != "" {
		t.Fatalf("the write left %q on the pooled connection", left)
	}
	for name, test := range map[string]struct {
		store    *postgres.Store
		rowOwner string
	}{
		"another owner's row":         {installation, "installation:7"},
		"background work":             {everyone, "*"},
		"background work as an owner": {everyone, "installation:42"},
	} {
		if err := insert(test.store, test.rowOwner); sqlState(err) != insufficientPrivilege {
			t.Fatalf("%s: insert => %v, want SQLSTATE %s", name, err, insufficientPrivilege)
		}
	}
	if got := bodies(t, ctx, sandbox.Connect(t, sandbox.Fixture), "item"); got != "inst-42,inst-7,new,other-tenant,unowned" {
		t.Fatalf("the table holds %q", got)
	}
}
