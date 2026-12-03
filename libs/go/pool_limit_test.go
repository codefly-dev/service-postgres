package postgres

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMaxConnectionsOption(t *testing.T) {
	for _, maximum := range []int32{0, -1} {
		if _, err := configured(WithMaxConnections(maximum)); err == nil {
			t.Fatalf("accepted maximum %d", maximum)
		}
	}
	c, err := configured(WithMaxConnections(8))
	if err != nil {
		t.Fatal(err)
	}
	for _, minimum := range []pgxpool.Config{{MinConns: 9}, {MinIdleConns: 9}} {
		if err := c.applyPoolLimit(&minimum); err == nil {
			t.Fatal("accepted a minimum above the maximum")
		}
	}
	parsed := &pgxpool.Config{MaxConns: 12, MinConns: 2, MinIdleConns: 1}
	if err := (config{}).applyPoolLimit(parsed); err != nil || parsed.MaxConns != 12 {
		t.Fatalf("default changed parsed maximum: %+v, %v", parsed, err)
	}
	if err := c.applyPoolLimit(parsed); err != nil || parsed.MaxConns != 8 || parsed.MinConns != 2 || parsed.MinIdleConns != 1 {
		t.Fatalf("option did not override only the maximum: %+v, %v", parsed, err)
	}
}

func TestMaxConnectionsKeepsProfileValidation(t *testing.T) {
	cleanProfileEnvironment(t)
	c, err := configured(WithMaxConnections(8))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		profile ConnectionProfile
		url     string
	}{
		{ConnectionProfile{Transport: LocalLoopback}, "postgres://reader@127.0.0.1/runtime?sslmode=disable"},
		{ConnectionProfile{Transport: MeshProtected}, "postgres://reader@store.invalid/runtime?sslmode=disable"},
		{ConnectionProfile{Transport: LocalIdentityProxy}, "postgres://reader@/runtime?host=/tmp/runtime-pool-test&port=5432&sslmode=disable&passfile=/dev/null"},
		{ConnectionProfile{Transport: VerifiedTLS}, "postgres://reader@store.invalid/runtime?sslmode=verify-full&pool_max_conns=12"},
		{connectorProfile(), "postgres://reader@/runtime"},
	} {
		t.Run(string(tc.profile.Transport), func(t *testing.T) {
			parsed, err := ParseConnection(tc.url, tc.profile, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.applyPoolLimit(parsed); err != nil || parsed.MaxConns != 8 {
				t.Fatalf("maximum = %d: %v", parsed.MaxConns, err)
			}
			// Pool sizing grants no extra authority to URL parameters.
			separator := "&"
			if tc.profile.Transport == CloudSQLConnector {
				separator = "?"
			}
			if _, _, err := OpenPool(t.Context(), tc.url+separator+"role=ungranted", tc.profile, WithMaxConnections(8)); err == nil {
				t.Fatal("pool sizing accepted an ungranted startup role")
			}
		})
	}
}
