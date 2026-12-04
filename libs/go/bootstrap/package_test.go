package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefly-dev/service-postgres/libs/go/schemaplan"
)

func packageFixture(t *testing.T, sql string) (string, schemaplan.Plan, Binding) {
	t.Helper()
	dir := t.TempDir()
	h := sha256.Sum256([]byte(sql))
	l := schemaplan.Lineage{Label: "application", Ledger: "schema_migrations_application", Stage: "00-application", Files: []schemaplan.File{{Name: "001_table.up.sql", Digest: "sha256:" + hex.EncodeToString(h[:])}}}
	l.Digest = l.ContentDigest()
	p := schemaplan.Plan{ContractVersion: schemaplan.ContractVersion, Database: "bootstrap_proof", Lineages: []schemaplan.Lineage{l}, Access: schemaplan.Access{ReaderGrants: schemaplan.ReaderGrantsDirect, ReadOnlyRole: "bootstrap_ro", ReadWriteRole: "bootstrap_rw", Schemas: []string{"public"}}}
	p.Digest = p.ContentDigest()
	b := Binding{OwnerRole: "bootstrap_owner", ReadOnlyPrincipals: []string{"bootstrap_reader"}, ReadWritePrincipals: []string{"bootstrap_writer"}}
	os.MkdirAll(filepath.Join(dir, "sources", l.Stage), 0700)
	os.WriteFile(filepath.Join(dir, "sources", l.Stage, l.Files[0].Name), []byte(sql), 0600)
	writePlan(t, dir, p, &b)
	return dir, p, b
}
func writePlan(t *testing.T, dir string, p schemaplan.Plan, b *Binding) {
	t.Helper()
	p.Digest = p.ContentDigest()
	data, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(data)
	b.PlanSHA256 = hex.EncodeToString(h[:])
	b.PlanDigest = p.Digest
	if e = os.WriteFile(filepath.Join(dir, "plan.json"), data, 0600); e != nil {
		t.Fatal(e)
	}
}

func TestPackageRejectsDriftAndAmbiguousInputs(t *testing.T) {
	for _, kind := range []string{"changed-bytes", "extra-file", "symlink", "traversal", "duplicate-ledger", "duplicate-version", "owner-is-group", "principal-is-group", "missing-principals", "wrong-pin", "group-login-association", "unknown-field"} {
		t.Run(kind, func(t *testing.T) {
			dir, p, b := packageFixture(t, "CREATE TABLE example(id integer);")
			file := filepath.Join(dir, "sources", "00-application", "001_table.up.sql")
			switch kind {
			case "changed-bytes":
				os.WriteFile(file, []byte("SELECT 'private sentinel';"), 0600)
			case "extra-file":
				os.WriteFile(filepath.Join(filepath.Dir(file), "002_unexpected.up.sql"), []byte("SELECT 1"), 0600)
			case "symlink":
				os.Remove(file)
				os.Symlink("/etc/passwd", file)
			case "traversal":
				p.Lineages[0].Stage = "../elsewhere"
				writePlan(t, dir, p, &b)
			case "duplicate-ledger":
				p.Lineages = append(p.Lineages, p.Lineages[0])
				writePlan(t, dir, p, &b)
			case "duplicate-version":
				f := p.Lineages[0].Files[0]
				f.Name = "1_duplicate.up.sql"
				p.Lineages[0].Files = append(p.Lineages[0].Files, f)
				p.Lineages[0].Digest = p.Lineages[0].ContentDigest()
				os.WriteFile(filepath.Join(filepath.Dir(file), f.Name), []byte("CREATE TABLE example(id integer);"), 0600)
				writePlan(t, dir, p, &b)
			case "owner-is-group":
				b.OwnerRole = p.Access.ReadOnlyRole
			case "principal-is-group":
				b.ReadWritePrincipals = []string{p.Access.ReadOnlyRole}
			case "missing-principals":
				b.ReadOnlyPrincipals, b.ReadWritePrincipals = nil, nil
			case "wrong-pin":
				b.PlanSHA256 = strings.Repeat("0", 64)
			case "group-login-association":
				b.ReadOnlyPrincipals = b.ReadWritePrincipals
			case "unknown-field":
				data, _ := os.ReadFile(filepath.Join(dir, "plan.json"))
				data = append([]byte(`{"password":"private sentinel",`), data[1:]...)
				os.WriteFile(filepath.Join(dir, "plan.json"), data, 0600)
				h := sha256.Sum256(data)
				b.PlanSHA256 = hex.EncodeToString(h[:])
			}
			_, tmp, e := snapshot(dir, b, false)
			if tmp != "" {
				os.RemoveAll(tmp)
			}
			if e == nil {
				t.Fatal("accepted unsafe package")
			}
			if strings.Contains(e.Error(), "private sentinel") {
				t.Fatal("sensitive contents leaked")
			}
		})
	}
}

// A binding with writers and no readers is the common managed shape: the
// environment mints a login per consumer, and a store whose consumers all write
// has none to put in the read-only group. Only a binding naming nobody at all is
// refused.
func TestPackageAcceptsABindingWithWritersOnly(t *testing.T) {
	dir, _, b := packageFixture(t, "CREATE TABLE example(id integer);")
	b.ReadOnlyPrincipals = nil
	_, tmp, e := snapshot(dir, b, false)
	if tmp != "" {
		os.RemoveAll(tmp)
	}
	if e != nil {
		t.Fatalf("a binding with a writer and no reader was refused: %v", e)
	}
	b.ReadOnlyPrincipals, b.ReadWritePrincipals = []string{"bootstrap_reader"}, nil
	if _, tmp, e = snapshot(dir, b, false); e != nil {
		t.Fatalf("a binding with a reader and no writer was refused: %v", e)
	} else if tmp != "" {
		os.RemoveAll(tmp)
	}
}

func TestSnapshotRetainsVerifiedBytes(t *testing.T) {
	dir, _, b := packageFixture(t, "SELECT 1;")
	_, tmp, e := snapshot(dir, b, false)
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(tmp)
	os.WriteFile(filepath.Join(dir, "sources", "00-application", "001_table.up.sql"), []byte("SELECT 2;"), 0600)
	data, e := os.ReadFile(filepath.Join(tmp, "00-application", "001_table.up.sql"))
	if e != nil || string(data) != "SELECT 1;" {
		t.Fatal("verified snapshot changed")
	}
}

// A package is read by what its plan states: direct grants name no reader
// role, a delegation names roles the binding does not already hold, and a plan
// stating neither mode, or another contract version, is refused by name before
// any identity is compared.
func TestReaderGrantsPackages(t *testing.T) {
	// Stated only to be refused: the two versions this contract once also had,
	// and one it never did.
	const (
		onceV2      = "codefly.dev/postgres-schema-plan/v2"                  // version-guard:allow refused by name
		onceV3      = "codefly.dev/postgres-schema-plan/v3"                  // version-guard:allow refused by name
		neverIssued = "codefly.dev/postgres-schema-plan/v999-not-a-contract" // version-guard:allow refused by name
	)
	for _, version := range []string{schemaplan.ContractVersion, onceV2, onceV3, neverIssued} {
		for _, grants := range []string{schemaplan.ReaderGrantsDirect, schemaplan.ReaderGrantsDelegated, "", "unknown"} {
			for _, roles := range [][]string{nil, {"app_reader"}, {"bootstrap_rw"}, {"app_reader", "app_reader"}} {
				dir, p, b := packageFixture(t, "SELECT 1;")
				p.ContractVersion, p.Access.ReaderGrants, p.Access.ReadOnlyRoles = version, grants, roles
				writePlan(t, dir, p, &b)
				_, tmp, err := snapshot(dir, b, false)
				if tmp != "" {
					os.RemoveAll(tmp)
				}
				valid := version == schemaplan.ContractVersion &&
					((grants == schemaplan.ReaderGrantsDirect && roles == nil) ||
						(grants == schemaplan.ReaderGrantsDelegated && (roles == nil || len(roles) == 1 && roles[0] == "app_reader")))
				if (err == nil) != valid {
					t.Fatalf("version %s grants %q roles %v: %v", version, grants, roles, err)
				}
				switch {
				case grants == "":
					if !strings.Contains(err.Error(), "access.reader-grants is not stated") {
						t.Fatalf("version %s, the format before reader grants were stated: %v", version, err)
					}
				case version != schemaplan.ContractVersion && grants != "unknown" && !(grants == schemaplan.ReaderGrantsDirect && roles != nil):
					if !strings.Contains(err.Error(), "state the contract version as "+schemaplan.ContractVersion) {
						t.Fatalf("version %s grants %q: %v", version, grants, err)
					}
				}
			}
		}
	}
}

func TestConnectionIsExplicitAndPasswordless(t *testing.T) {
	_, p, b := packageFixture(t, "SELECT 1;")
	for _, dsn := range []string{"postgres://bootstrap_owner:secret@127.0.0.1/bootstrap_proof?sslmode=disable", "postgres://bootstrap_owner@127.0.0.1/bootstrap_proof?password=secret&sslmode=disable", "postgres://other@127.0.0.1/bootstrap_proof?sslmode=disable", "postgres://bootstrap_owner@127.0.0.1/wrong?sslmode=disable", "postgres://bootstrap_owner@127.0.0.1/bootstrap_proof?sslmode=disable&options=secret", "postgres://bootstrap_owner@127.0.0.1/bootstrap_proof?sslmode=disable&sslmode=require"} {
		_, e := connection(Options{Binding: b, Connection: dsn}, p)
		if e == nil || strings.Contains(e.Error(), "secret") {
			t.Fatal("accepted or exposed invalid connection")
		}
	}
	_, e := Run(context.Background(), Options{Timeout: time.Second, LockTimeout: time.Hour})
	if e == nil {
		t.Fatal("invalid budgets accepted")
	}
}

func TestPrivateSocketConnection(t *testing.T) {
	_, p, b := packageFixture(t, "SELECT 1;")
	good := "postgres://bootstrap_owner@/bootstrap_proof?host=/private/proxy&sslmode=disable"
	dsn, e := connection(Options{Binding: b, Connection: good, LockTimeout: time.Second, StatementTimeout: time.Second}, p)
	if e != nil || !strings.Contains(dsn, "port=5432") {
		t.Fatal("private socket binding rejected:", e)
	}
	for _, dsn := range []string{
		"postgres://bootstrap_owner@remote/bootstrap_proof?host=/private/proxy&sslmode=disable",
		"postgres://bootstrap_owner@remote/bootstrap_proof?host=&sslmode=disable",
		"postgres://bootstrap_owner@remote,other/bootstrap_proof?sslmode=disable",
		"postgres://bootstrap_owner@/bootstrap_proof?host=relative&sslmode=disable",
		"postgres://bootstrap_owner@/bootstrap_proof?host=/private/proxy,remote&sslmode=disable",
		"postgres://bootstrap_owner@/bootstrap_proof?host=/private/proxy&sslmode=require",
	} {
		if _, e = connection(Options{Binding: b, Connection: dsn}, p); e == nil {
			t.Fatal("ambiguous socket accepted")
		}
	}
}

func TestManagedOwnerIgnoresAmbientCredentialsAndServices(t *testing.T) {
	for key, value := range map[string]string{
		"PGPASSWORD": "private sentinel", "PGPASSFILE": "/missing/passfile",
		"PGSERVICE": "ambient-service", "PGSERVICEFILE": "/missing/service-file",
		"PGSSLCERT": "/missing/client-certificate", "PGSSLKEY": "/missing/client-key",
		"PGSSLROOTCERT": "/missing/trust-root", "PGSSLPASSWORD": "private sentinel",
		"PGOPTIONS": "-c role=unintended-owner", "PGPORT": "6543",
	} {
		t.Setenv(key, value)
	}
	_, p, b := packageFixture(t, "SELECT 1;")
	o := Options{Binding: b, Connection: "postgres://bootstrap_owner@127.0.0.1/bootstrap_proof?sslmode=require", LockTimeout: time.Second, StatementTimeout: time.Second}
	dsn, e := connection(o, p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := managedConfig(dsn, o); e == nil {
		t.Fatal("ambient service selector accepted")
	}
	t.Setenv("PGSERVICE", "")
	cfg, e := managedConfig(dsn, o)
	if e != nil {
		t.Fatal("inherited ambient credential input:", e)
	}
	if cfg.Password != "" || cfg.Port != 5432 || cfg.User != "bootstrap_owner" || cfg.Database != "bootstrap_proof" || cfg.TLSConfig == nil || len(cfg.TLSConfig.Certificates) != 0 || cfg.RuntimeParams["role"] != "" || cfg.RuntimeParams["search_path"] != "public" {
		t.Fatal("ambient configuration crossed the managed owner boundary")
	}
}

func TestNamedBindingRequiresDedicatedPrincipalAndAttestedRoles(t *testing.T) {
	_, plan, binding := packageFixture(t, "")
	plan.Access.NamedLogins = []schemaplan.NamedLogin{{Name: "maintenance", Group: "maintenance_group", Roles: []string{"worker_role"}}}
	original := plan.ContentDigest()
	plan.Access.NamedLogins[0].Roles[0] = "another_worker_role"
	if original == plan.ContentDigest() {
		t.Fatal("named role change did not change digest")
	}
	for _, principal := range []string{"", binding.OwnerRole, binding.ReadWritePrincipals[0], plan.Access.ReadOnlyRole, "maintenance_group", "another_worker_role"} {
		binding.NamedPrincipals = map[string]string{"maintenance": principal}
		if validateBinding(plan, binding, false) == nil {
			t.Fatalf("accepted principal %q", principal)
		}
	}
	binding.NamedPrincipals = map[string]string{"maintenance": "external_maintenance"}
	if err := validateBinding(plan, binding, false); err != nil {
		t.Fatal(err)
	}
}
