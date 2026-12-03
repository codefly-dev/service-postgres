package postgres

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// localIdentityProxy stands in for a local identity proxy such as the Cloud
// SQL Auth Proxy: a Unix socket in a directory of its own, named as libpq
// names one, forwarding each connection's bytes to the fixture server. Only
// the socket is the proxy's shape; it authenticates nothing.
func localIdentityProxy(t *testing.T, upstream string) (directory string, port string) {
	t.Helper()
	// Short and under /tmp: a socket path is limited to about 100 bytes.
	directory, err := os.MkdirTemp("/tmp", "pgproxy")
	if err != nil {
		t.Fatal(err)
	}
	port = "5432"
	listener, err := net.Listen("unix", filepath.Join(directory, ".s.PGSQL."+port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
		os.RemoveAll(directory)
	})
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer client.Close()
				server, err := net.Dial("tcp", upstream)
				if err != nil {
					return
				}
				defer server.Close()
				done := make(chan struct{}, 2)
				go func() { io.Copy(server, client); done <- struct{}{} }()
				go func() { io.Copy(client, server); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return directory, port
}

func applicationName(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var name string
	if err := pool.QueryRow(t.Context(), `SELECT current_setting('application_name')`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

// The controlplane runner supplies a disposable loopback fixture. The local
// identity proxy is a byte-forwarding Unix socket and the connector is the
// existing fake: what is proven is that the library sets and keeps the label
// on every constructor and transport, not a hosted proxy's identity exchange.
func TestApplicationNamePostgres(t *testing.T) {
	dsn := os.Getenv("SESSION_POLICY_TEST_DSN")
	if dsn == "" {
		t.Skip("SESSION_POLICY_TEST_DSN is required")
	}
	endpoint, err := url.Parse(dsn)
	if err != nil || (endpoint.Hostname() != "127.0.0.1" && endpoint.Hostname() != "localhost" && endpoint.Hostname() != "::1") {
		t.Fatal("application-name regression requires a loopback fixture")
	}
	cleanProfileEnvironment(t)
	q := endpoint.Query()
	q.Set("sslmode", "disable")
	endpoint.RawQuery = q.Encode()
	const label = "outbox-relay"
	for _, transport := range []ConnectionTransport{LocalLoopback, MeshProtected} {
		t.Run(string(transport), func(t *testing.T) {
			pool, closePool, err := OpenPool(t.Context(), endpoint.String(), ConnectionProfile{Transport: transport}, WithApplicationName(label))
			if err != nil {
				t.Fatal(err)
			}
			defer closePool()
			if got := applicationName(t, pool); got != label {
				t.Fatalf("application_name = %q", got)
			}
		})
	}
	admin, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	prefix := fmt.Sprintf("name-%d", time.Now().UnixNano())
	reader, writer, role, readRole := prefix+"-r@test-project.iam", prefix+"-w@test-project.iam", prefix+"-jobs", prefix+"-read"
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
	socket, socketPort := localIdentityProxy(t, endpoint.Host)
	database := endpoint.Path
	for _, transport := range []ConnectionTransport{LocalIdentityProxy, CloudSQLConnector} {
		t.Run("constructors/"+string(transport), func(t *testing.T) {
			connection := func(login string) string {
				u := &url.URL{Scheme: "postgres", User: url.User(login), Path: database}
				if transport == LocalIdentityProxy {
					u.RawQuery = url.Values{"host": {socket}, "port": {socketPort}, "sslmode": {"disable"}, "passfile": {"/dev/null"}}.Encode()
				}
				return u.String()
			}
			profile := ConnectionProfile{Transport: LocalIdentityProxy}
			options := []Option{WithApplicationName(label)}
			if transport == CloudSQLConnector {
				withFakeConnector(t, &fakeCloudSQLDialer{forward: endpoint.Host}, reader)
				profile = connectorProfile()
				options = append(options, WithExternalIdentity(IssuerGCPCloudSQL))
			}
			ro, rw := connection(reader), connection(writer)
			pool, closePool, err := OpenPool(t.Context(), ro, profile, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer closePool()
			if got := applicationName(t, pool); got != label {
				t.Fatalf("OpenPool application_name = %q", got)
			}
			closePool()
			options = append(options, WithConnectionProfiles(profile, profile), WithMaintenanceConnectionProfile(profile))
			factory, closeFactory, err := Open(t.Context(), ro, rw, fakeAuthenticator{principal: testPrincipal{tenant: "t", user: "u"}}, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFactory()
			for _, pool := range []*pgxpool.Pool{factory.reader.(poolBeginner).pool, factory.writer.(poolBeginner).pool} {
				if got := applicationName(t, pool); got != label {
					t.Fatalf("Open application_name = %q", got)
				}
			}
			store, closeStore, err := OpenStore(t.Context(), ro, rw, FixedBinder(Binding{Partition: "t", Principal: "service:test", Reach: []string{"test"}, Mode: Privileged, Access: ReadWrite}), Roles{PrivilegedRead: readRole, PrivilegedWrite: role}, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer closeStore()
			for _, pool := range []*pgxpool.Pool{store.reader.(poolBeginner).pool, store.writer.(poolBeginner).pool} {
				if got := applicationName(t, pool); got != label {
					t.Fatalf("OpenStore application_name = %q", got)
				}
			}
			maintenance, closeMaintenance, err := OpenMaintenance(t.Context(), rw, role, options...)
			if err != nil {
				t.Fatal(err)
			}
			defer closeMaintenance()
			writes, err := maintenance.Writer(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			// Inside a library-owned transaction, as the application role.
			if err := writes.InTransaction(t.Context(), func(ctx context.Context, tx WriteTx) error {
				var name, current string
				if err := tx.QueryRow(ctx, `SELECT current_setting('application_name'), current_user`).Scan(&name, &current); err != nil {
					return err
				}
				if name != label || current != role {
					return fmt.Errorf("maintenance application_name = %q as %q", name, current)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			// A URL carrying the label is still refused where the profile
			// refuses it, even when it agrees with the option.
			if transport == LocalIdentityProxy {
				if _, _, err := OpenPool(t.Context(), ro+"&application_name="+label, profile, options...); !errors.Is(err, ErrConnectionProfile) {
					t.Fatalf("proxy URL with application_name: %v", err)
				}
			}
		})
	}
}
