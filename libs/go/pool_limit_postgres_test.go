package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func assertPoolLimit(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if pool.Config().MaxConns != 2 {
		t.Fatalf("maximum = %d, want 2", pool.Config().MaxConns)
	}
	first, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	second, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Release()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	extra, err := pool.Acquire(ctx)
	if extra != nil {
		extra.Release()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("acquisition beyond the maximum: %v", err)
	}
	second.Release()
	if err := pool.Ping(t.Context()); err != nil {
		t.Fatalf("released capacity was not reusable: %v", err)
	}
}

// The controlplane runner supplies a disposable loopback fixture. Nothing here
// proves a hosted mesh or IAM exchange: the connector is the existing fake.
func TestPoolLimitPostgres(t *testing.T) {
	dsn := os.Getenv("SESSION_POLICY_TEST_DSN")
	if dsn == "" {
		t.Skip("SESSION_POLICY_TEST_DSN is required")
	}
	endpoint, err := url.Parse(dsn)
	if err != nil || (endpoint.Hostname() != "127.0.0.1" && endpoint.Hostname() != "localhost" && endpoint.Hostname() != "::1") {
		t.Fatal("pool regression requires a loopback fixture")
	}
	cleanProfileEnvironment(t)
	q := endpoint.Query()
	q.Set("sslmode", "disable")
	endpoint.RawQuery = q.Encode()
	for _, transport := range []ConnectionTransport{LocalLoopback, MeshProtected} {
		t.Run(string(transport), func(t *testing.T) {
			pool, closePool, err := OpenPool(t.Context(), endpoint.String(), ConnectionProfile{Transport: transport}, WithMaxConnections(2))
			if err != nil {
				t.Fatal(err)
			}
			defer closePool()
			assertPoolLimit(t, pool)
		})
	}
	admin, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	prefix := fmt.Sprintf("pool-%d", time.Now().UnixNano())
	reader, writer, role := prefix+"-r@test-project.iam", prefix+"-w@test-project.iam", prefix+"-jobs"
	readRole := prefix + "-read"
	for _, name := range []string{reader, writer, role, readRole} {
		attrs := " LOGIN NOINHERIT"
		if name == role || name == readRole {
			attrs = " NOLOGIN"
		}
		if _, err := admin.Exec(t.Context(), "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+attrs); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := admin.Exec(context.Background(), "DROP ROLE "+pgx.Identifier{name}.Sanitize()); err != nil {
				t.Error(err)
			}
		}()
	}
	if _, err := admin.Exec(t.Context(), "GRANT "+pgx.Identifier{role}.Sanitize()+" TO "+pgx.Identifier{writer}.Sanitize()+" WITH INHERIT FALSE, SET TRUE"); err != nil {
		t.Fatal(err)
	}
	connection := func(login string) string {
		u := *endpoint
		u.User = url.User(login)
		return u.String()
	}
	for _, connector := range []bool{false, true} {
		t.Run(fmt.Sprintf("constructors/connector=%t", connector), func(t *testing.T) {
			profile := ConnectionProfile{Transport: LocalLoopback}
			ro, rw := connection(reader), connection(writer)
			options := []Option{WithMaxConnections(2)}
			if connector {
				withFakeConnector(t, &fakeCloudSQLDialer{forward: endpoint.Host}, reader)
				profile = connectorProfile()
				ro = (&url.URL{Scheme: "postgres", User: url.User(reader), Path: endpoint.Path}).String()
				rw = (&url.URL{Scheme: "postgres", User: url.User(writer), Path: endpoint.Path}).String()
				options = append(options, WithExternalIdentity(IssuerGCPCloudSQL))
			}
			pool, closePool, err := OpenPool(t.Context(), ro, profile, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer closePool()
			assertPoolLimit(t, pool)
			closePool()
			options = append(options, WithConnectionProfiles(profile, profile), WithMaintenanceConnectionProfile(profile))
			factory, closeFactory, err := Open(t.Context(), ro, rw, fakeAuthenticator{principal: testPrincipal{tenant: "t", user: "u"}}, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFactory()
			assertPoolLimit(t, factory.reader.(poolBeginner).pool)
			assertPoolLimit(t, factory.writer.(poolBeginner).pool)
			store, closeStore, err := OpenStore(t.Context(), ro, rw, FixedBinder(Binding{Partition: "t", Principal: "service:test", Reach: []string{"test"}, Mode: Privileged, Access: ReadWrite}), Roles{PrivilegedRead: readRole, PrivilegedWrite: role}, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer closeStore()
			assertPoolLimit(t, store.reader.(poolBeginner).pool)
			assertPoolLimit(t, store.writer.(poolBeginner).pool)
			maintenance, closeMaintenance, err := OpenMaintenance(t.Context(), rw, role, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer closeMaintenance()
			assertPoolLimit(t, maintenance.backend.(poolBeginner).pool)
		})
	}
}

// The native connection-profile runner provides the real Unix socket.
func TestConnectionProfilePoolLimitProxyPostgres(t *testing.T) {
	dsn, socket := os.Getenv("CONNECTION_PROFILE_TEST_DSN"), os.Getenv("CONNECTION_PROFILE_TEST_SOCKET")
	if dsn == "" || socket == "" {
		t.Skip("native connection-profile fixture is required")
	}
	cleanProfileEnvironment(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"host": {socket}, "port": {u.Port()}, "sslmode": {"disable"}, "passfile": {"/dev/null"}}
	u.Host, u.User, u.RawQuery = "", url.User(u.User.Username()), q.Encode()
	pool, closePool, err := OpenPool(t.Context(), u.String(), ConnectionProfile{Transport: LocalIdentityProxy}, WithMaxConnections(2))
	if err != nil {
		t.Fatal(err)
	}
	defer closePool()
	assertPoolLimit(t, pool)
}
