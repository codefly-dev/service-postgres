package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestUserAliasInstallFailureNeverCallsWork(t *testing.T) {
	failed := errors.New("setting installation failed")
	backend := &fakeBeginner{tx: &fakeTransaction{execError: failed}}
	store := newTestStore(t, backend, backend, FixedBinder(strictBinding()), testRoles,
		WithUserSettingAliases("app.previous_partition"))
	err := store.Write(context.Background(), func(context.Context, WriteTx) error {
		t.Fatal("work called after scope installation failed")
		return nil
	})
	if !errors.Is(err, failed) || backend.tx.committed || backend.tx.rollbackCalls != 1 {
		t.Fatalf("failed bind did not roll back: %v, %+v", err, backend.tx)
	}
}

func TestUserAliasesValidateFinalConfiguration(t *testing.T) {
	for _, names := range [][]string{
		{""}, {"role"}, {"app..tenant"}, {"app.tenant;reset role"},
		{"app.tenant", "APP.TENANT"}, {"CODEFLY.CURRENT_TENANT_ID"},
		{"codefly.current_user_id"}, {"codefly.current_scopes"},
		{"codefly.current_principal"}, {"codefly.current_actor"}, {"codefly.current_write_scopes"},
	} {
		if _, err := configured(WithUserSettingAliases(names...)); err == nil {
			t.Errorf("accepted invalid aliases %q", names)
		}
	}
	for _, other := range []Option{
		WithScopeSettings("app.tenant", "app.user"),
		WithScopeSettings("app.partition", "app.tenant"),
		WithBindingSettings("app.tenant", "app.principal", "app.actor"),
		WithBindingSettings("app.reach", "app.tenant", "app.actor"),
		WithBindingSettings("app.reach", "app.principal", "app.tenant"),
		WithWriteReachSetting("app.tenant"),
		WithTenantSettingAliases("app.tenant"),
	} {
		for _, opts := range [][]Option{
			{other, WithUserSettingAliases("APP.TENANT")},
			{WithUserSettingAliases("APP.TENANT"), other},
		} {
			if _, err := configured(opts...); err == nil {
				t.Error("option order hid a user alias collision")
			}
		}
	}
}

func TestUserAliasOptionOwnsItsNames(t *testing.T) {
	names := []string{"app.tenant"}
	option := WithUserSettingAliases(names...)
	names[0] = "app.changed"
	first, err := configured(option)
	if err != nil {
		t.Fatal(err)
	}
	first.userSettingAliases[0] = "app.changed_again"
	second, err := configured(option)
	if err != nil || !reflect.DeepEqual(second.userSettingAliases, []string{"app.tenant"}) {
		t.Fatalf("option reused mutable storage: %+v, %v", second.userSettingAliases, err)
	}
	cleared, err := configured(option, WithUserSettingAliases())
	if err != nil || len(cleared.userSettingAliases) != 0 {
		t.Fatalf("empty option did not clear aliases: %+v, %v", cleared.userSettingAliases, err)
	}
}

func TestUserAliasesInstalledByEveryBoundary(t *testing.T) {
	for _, boundary := range []string{"store", "store tenant", "store user", "factory", "maintenance"} {
		t.Run(boundary, func(t *testing.T) {
			backend := &fakeBeginner{tx: &fakeTransaction{}}
			opts := []Option{WithUserSettingAliases("app.old_user", "app.older_user")}
			ctx := context.Background()
			var reader *Reader
			var err error
			wantUser := "dana"
			switch boundary {
			case "store", "store tenant", "store user":
				binding := strictBinding()
				if boundary != "store" {
					binding.Partition = ""
					binding.RequestScope = &RequestScope{UserID: wantUser}
					if boundary == "store tenant" {
						binding.RequestScope = &RequestScope{TenantID: "p1"}
						wantUser = ""
					}
				}
				store := newTestStore(t, backend, backend, FixedBinder(binding), testRoles, opts...)
				reader, err = store.Reader(ctx)
			case "factory":
				factory, e := newFactory(backend, backend, fakeAuthenticator{principal: testPrincipal{tenant: "p1", user: wantUser}}, opts...)
				if e != nil {
					t.Fatal(e)
				}
				reader, err = factory.Reader(ctx)
			case "maintenance":
				c, e := configured(opts...)
				if e != nil {
					t.Fatal(e)
				}
				maintenance := &Maintenance{backend: backend, config: c}
				reader, err = maintenance.Reader(ctx)
				wantUser = ""
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := reader.InTransaction(ctx, func(context.Context, ReadTx) error {
				if len(backend.tx.executions) != 1 {
					t.Fatal("scope not installed in one statement before callback")
				}
				call := backend.tx.executions[0]
				if strings.Count(call.statement, "set_config") != (len(call.arguments)+1)/2 {
					t.Fatal("setting parameters do not match SQL")
				}
				want := []any{"app.old_user", wantUser, "app.older_user", wantUser}
				if !reflect.DeepEqual(call.arguments[len(call.arguments)-4:], want) {
					t.Fatalf("aliases = %v, want %v", call.arguments, want)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
