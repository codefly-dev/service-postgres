//go:build controlplaneintegration

package controlplane

import (
	"context"
	"testing"

	"github.com/lib/pq"
)

// A legacy named reader must survive the transition to the agent's managed
// read-only credential. Both readers delegate the same SELECT-only role;
// neither gains the primary writer's authority or direct table privileges.
// The shape is the one #271 reported: a reader login and a maintenance login
// beside the primary pair, the reader sharing the managed reader's role.
func TestPasswordAccessRetainsLegacyReaderDuringDelegation(t *testing.T) {
	bootstrap := fixtureDB(t, "postgres", "postgres")
	fixtureSQL(t, bootstrap, "CREATE DATABASE password_readers")
	owner := fixtureDB(t, "password_readers", "postgres")
	fixtureSQL(t, owner, `
 CREATE ROLE password_app_reader NOLOGIN;
 CREATE ROLE password_app_writer NOLOGIN;
 CREATE ROLE password_app_maintenance NOLOGIN;
 CREATE TABLE records(value text);
 INSERT INTO records VALUES ('present');
 GRANT USAGE ON SCHEMA public TO password_app_reader, password_app_writer, password_app_maintenance;
 GRANT SELECT ON records TO password_app_reader;
 GRANT SELECT, INSERT ON records TO password_app_writer;
 GRANT SELECT, INSERT ON records TO password_app_maintenance;
 `)
	access := PasswordAccess{Database: "password_readers", OwnerRole: "postgres", Schemas: []string{"public"},
		ReadOnlyRole: "password_managed_reader", ReadOnlyPassword: "fixture-reader",
		ReadWriteRole: "password_managed_writer", ReadWritePassword: "fixture-writer",
		ReadWriteRoles: []string{"password_app_writer"},
		Logins: []PasswordLogin{
			{Role: "password_legacy_reader", Password: "fixture-legacy", ReadWriteRoles: []string{"password_app_reader"}},
			{Role: "password_maintenance", Password: "fixture-maintenance", ReadWriteRoles: []string{"password_app_maintenance"}},
		}}
	reconcile := func(a PasswordAccess) error {
		tx, err := owner.BeginTx(t.Context(), nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := ReconcilePasswordAccess(t.Context(), tx, a); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := reconcile(access); err != nil {
		t.Fatal(err)
	}
	access.ReconcileReadOnlyRoleMemberships = true
	access.ReadOnlyRoles = []string{"password_app_reader"}
	for i := 0; i < 2; i++ {
		if err := reconcile(access); err != nil {
			t.Fatalf("reader transition %d: %v", i, err)
		}
	}
	fixtureSQL(t, owner, "CREATE TABLE later(value text)")
	writers := map[string]string{access.ReadWriteRole: "password_app_writer", access.Logins[1].Role: "password_app_maintenance"}
	for _, login := range []string{access.ReadOnlyRole, access.ReadWriteRole, access.Logins[0].Role, access.Logins[1].Role} {
		db := fixtureDB(t, "password_readers", login)
		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(t.Context(), "SET ROLE NONE"); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"records", "later"} {
			if _, err := conn.ExecContext(t.Context(), "SELECT * FROM "+pq.QuoteIdentifier(table)); err == nil {
				t.Fatalf("%s has direct SELECT on %s", login, table)
			}
		}
		role, writer := writers[login]
		if !writer {
			role = "password_app_reader"
		}
		if _, err := conn.ExecContext(t.Context(), "SET ROLE "+pq.QuoteIdentifier(role)); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := conn.QueryRowContext(t.Context(), "SELECT count(*) FROM records").Scan(&count); err != nil || count < 1 {
			t.Fatalf("%s cannot read: %d %v", login, count, err)
		}
		_, err = conn.ExecContext(t.Context(), "INSERT INTO records VALUES ('new')")
		if (err == nil) != writer {
			t.Fatalf("%s write: %v", login, err)
		}
		// Each login reaches its own roles only: no reader assumes a writer,
		// and no writer assumes another login's role.
		for _, other := range []string{"password_app_reader", "password_app_writer", "password_app_maintenance"} {
			if other == role {
				continue
			}
			if _, err := conn.ExecContext(t.Context(), "SET ROLE "+pq.QuoteIdentifier(other)); err == nil {
				t.Fatalf("%s assumed %s", login, other)
			}
		}
	}
	// Existing read-only validation still rejects writable roles and rolls back.
	fixtureSQL(t, owner, "GRANT INSERT ON records TO password_app_reader")
	if err := reconcile(access); err == nil {
		t.Fatal("accepted a writable reader role")
	}
	fixtureSQL(t, owner, "REVOKE INSERT ON records FROM password_app_reader")
	if err := reconcile(access); err != nil {
		t.Fatal(err)
	}
}
