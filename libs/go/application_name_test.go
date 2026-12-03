package postgres

import (
	"strings"
	"testing"
)

func TestApplicationNameOptionValidation(t *testing.T) {
	for name, value := range map[string]string{
		"empty":            "",
		"spaces only":      "   ",
		"leading space":    " worker",
		"trailing space":   "worker ",
		"too long":         strings.Repeat("w", 64),
		"newline":          "worker\nother",
		"carriage return":  "worker\r",
		"NUL":              "worker\x00",
		"tab":              "worker\tqueue",
		"DEL":              "worker\x7f",
		"non-ASCII":        "wörker",
		"non-ASCII at max": strings.Repeat("w", 62) + "é",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := configured(WithApplicationName(value)); err == nil {
				t.Fatalf("accepted application name %q", value)
			}
		})
	}
	for _, value := range []string{"w", "outbox-relay", "billing worker:queue/1", strings.Repeat("w", 63)} {
		c, err := configured(WithApplicationName(value))
		if err != nil || c.applicationName != value {
			t.Fatalf("refused application name %q: %v", value, err)
		}
	}
}

func TestApplicationNameIsAppliedAfterProfileValidation(t *testing.T) {
	cleanProfileEnvironment(t)
	c, err := configured(WithApplicationName("outbox-relay"), WithMaxConnections(3))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		profile ConnectionProfile
		url     string
	}{
		{ConnectionProfile{}, "postgres://reader@127.0.0.1/runtime"},
		{ConnectionProfile{Transport: LocalLoopback}, "postgres://reader@127.0.0.1/runtime?sslmode=disable"},
		{ConnectionProfile{Transport: MeshProtected}, "postgres://reader@store.invalid/runtime?sslmode=disable"},
		{ConnectionProfile{Transport: LocalIdentityProxy}, "postgres://reader@/runtime?host=/tmp/runtime-name-test&port=5432&sslmode=disable&passfile=/dev/null"},
		{ConnectionProfile{Transport: VerifiedTLS}, "postgres://reader@store.invalid/runtime?sslmode=verify-full"},
		{connectorProfile(), "postgres://reader@/runtime"},
	} {
		t.Run(string(tc.profile.Transport), func(t *testing.T) {
			parsed, err := ParseConnection(tc.url, tc.profile, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.applyPoolOptions(parsed); err != nil {
				t.Fatal(err)
			}
			if got := parsed.ConnConfig.RuntimeParams["application_name"]; got != "outbox-relay" || parsed.MaxConns != 3 {
				t.Fatalf("application_name = %q, maximum = %d", got, parsed.MaxConns)
			}
			// The option grants a URL nothing: where the profile refuses the
			// parameter, it is still refused, whether or not it agrees.
			if tc.profile.Transport != "" && tc.profile.Transport != VerifiedTLS && tc.profile.Transport != CloudSQLConnector {
				separator := "&"
				if !strings.Contains(tc.url, "?") {
					separator = "?"
				}
				if _, err := ParseConnection(tc.url+separator+"application_name=outbox-relay", tc.profile, false); err == nil {
					t.Fatal("profile accepted application_name in its URL")
				}
				if _, _, err := OpenPool(t.Context(), tc.url+separator+"application_name=outbox-relay", tc.profile, WithApplicationName("outbox-relay")); err == nil {
					t.Fatal("the option let a URL carry application_name")
				}
			}
		})
	}
}

func TestApplicationNameMustAgreeWithAnAllowedURLValue(t *testing.T) {
	cleanProfileEnvironment(t)
	for _, tc := range []struct {
		profile ConnectionProfile
		url     string
	}{
		{ConnectionProfile{Transport: VerifiedTLS}, "postgres://reader@store.invalid/runtime?sslmode=verify-full&application_name=deployment"},
		{connectorProfile(), "postgres://reader@/runtime?application_name=deployment"},
	} {
		t.Run(string(tc.profile.Transport), func(t *testing.T) {
			parsed, err := ParseConnection(tc.url, tc.profile, false)
			if err != nil {
				t.Fatal(err)
			}
			conflicting, err := configured(WithApplicationName("outbox-relay"))
			if err != nil {
				t.Fatal(err)
			}
			if err := conflicting.applyPoolOptions(parsed); err == nil {
				t.Fatal("a conflicting URL application_name was overridden silently")
			}
			agreeing, err := configured(WithApplicationName("deployment"))
			if err != nil {
				t.Fatal(err)
			}
			if err := agreeing.applyPoolOptions(parsed); err != nil || parsed.ConnConfig.RuntimeParams["application_name"] != "deployment" {
				t.Fatalf("agreeing name: %v", err)
			}
		})
	}
	// Without the option a parsed name is untouched.
	parsed, err := ParseConnection("postgres://reader@store.invalid/runtime?sslmode=verify-full&application_name=deployment", ConnectionProfile{Transport: VerifiedTLS}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := (config{}).applyPoolOptions(parsed); err != nil || parsed.ConnConfig.RuntimeParams["application_name"] != "deployment" {
		t.Fatalf("default changed the parsed name: %v", err)
	}
}

func TestApplicationNameRefusedBeforeAnyPoolOpens(t *testing.T) {
	cleanProfileEnvironment(t)
	invalid := WithApplicationName("bad\nname")
	url := "postgres://reader@127.0.0.1:1/runtime?sslmode=disable"
	if _, _, err := OpenPool(t.Context(), url, ConnectionProfile{Transport: LocalLoopback}, invalid); err == nil || !strings.Contains(err.Error(), "application name") {
		t.Fatalf("OpenPool: %v", err)
	}
	if _, _, err := OpenMaintenance(t.Context(), url, "app_worker", invalid); err == nil || !strings.Contains(err.Error(), "application name") {
		t.Fatalf("OpenMaintenance: %v", err)
	}
	if _, _, err := Open(t.Context(), url, "postgres://writer@127.0.0.1:1/runtime?sslmode=disable", fakeAuthenticator{}, invalid); err == nil || !strings.Contains(err.Error(), "application name") {
		t.Fatalf("Open: %v", err)
	}
}
