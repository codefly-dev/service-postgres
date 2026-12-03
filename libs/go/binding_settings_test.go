package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const ownerSetting = "app.owner_principal"

func TestExtraSettingsDeclarationIsValidated(t *testing.T) {
	for _, names := range [][]string{
		{""}, {"role"}, {"app..owner"}, {"app.owner;reset role"},
		{"app.owner", "APP.OWNER"}, {"app.owner", "app.owner"},
		{"codefly.current_tenant_id"}, {"CODEFLY.CURRENT_USER_ID"}, {"codefly.current_scopes"},
		{"codefly.current_principal"}, {"codefly.current_actor"}, {"codefly.current_write_scopes"},
	} {
		if _, err := configured(WithExtraSettings(names...)); err == nil {
			t.Errorf("accepted invalid extra settings %q", names)
		}
	}
	// Collisions are judged on the final configuration, whatever the order.
	for _, options := range [][]Option{
		{WithExtraSettings("app.tenant"), WithScopeSettings("app.tenant", "app.user")},
		{WithBindingSettings("app.reach", "app.principal", "app.actor"), WithExtraSettings("app.principal")},
		{WithExtraSettings("app.write"), WithWriteReachSetting("app.write")},
		{WithExtraSettings("app.previous"), WithTenantSettingAliases("app.previous")},
	} {
		if _, err := configured(options...); err == nil {
			t.Errorf("accepted an extra setting that collides: %#v", options)
		}
	}
	names := []string{ownerSetting, "app.region"}
	c, err := configured(WithExtraSettings("app.replaced"), WithExtraSettings(names...))
	if err != nil {
		t.Fatal(err)
	}
	names[0] = "app.changed"
	if !reflect.DeepEqual(c.extraSettings, []string{ownerSetting, "app.region"}) {
		t.Fatalf("declared = %q: a repeat replaces, and the caller's slice is copied", c.extraSettings)
	}
}

func TestBindingSettingsAreInstalledInTheBindingStatement(t *testing.T) {
	for _, owner := range []string{"installation:42", "", "*"} {
		binding := strictBinding()
		binding.Settings = map[string]string{ownerSetting: owner}
		reader, writer := &fakeBeginner{tx: &fakeTransaction{}}, &fakeBeginner{tx: &fakeTransaction{}}
		store := newTestStore(t, reader, writer, FixedBinder(binding), testRoles, WithExtraSettings(ownerSetting, "app.region"))
		if err := store.Read(context.Background(), func(context.Context, ReadTx) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if err := store.Write(context.Background(), func(context.Context, WriteTx) error { return nil }); err != nil {
			t.Fatal(err)
		}
		for name, backend := range map[string]*fakeBeginner{"read": reader, "write": writer} {
			executions := backend.tx.executions
			if len(executions) != 1 {
				t.Fatalf("%s: the binding took %d statements", name, len(executions))
			}
			arguments := executions[0].arguments
			// The thirteen built-in arguments, then each declared name in
			// order: a missing one is installed empty.
			if want := []any{ownerSetting, owner, "app.region", ""}; !reflect.DeepEqual(arguments[13:], want) {
				t.Fatalf("%s owner=%q: extra arguments %#v, want %#v", name, owner, arguments[13:], want)
			}
			if statement := executions[0].statement; strings.Count(statement, ", true)") != 9 || !strings.HasSuffix(statement, "set_config($14, $15, true), set_config($16, $17, true)") {
				t.Fatalf("%s: the extra settings are not transaction-local in the binding statement: %s", name, statement)
			}
		}
	}
}

func TestBindingSettingsFailClosedBeforeDatabaseAccess(t *testing.T) {
	for name, test := range map[string]struct {
		options  []Option
		settings map[string]string
		want     error
	}{
		"undeclared":           {[]Option{WithExtraSettings(ownerSetting)}, map[string]string{"app.other": "x"}, ErrUndeclaredSetting},
		"none declared":        {nil, map[string]string{ownerSetting: "x"}, ErrUndeclaredSetting},
		"a built-in by name":   {[]Option{WithExtraSettings(ownerSetting)}, map[string]string{"codefly.current_tenant_id": "p2"}, ErrUndeclaredSetting},
		"a NUL in the value":   {[]Option{WithExtraSettings(ownerSetting)}, map[string]string{ownerSetting: "a\x00b"}, ErrInvalidSettingValue},
		"declared differently": {[]Option{WithExtraSettings(ownerSetting)}, map[string]string{"APP.OWNER_PRINCIPAL": "x"}, ErrUndeclaredSetting},
	} {
		binding := strictBinding()
		binding.Settings = test.settings
		backend := &fakeBeginner{tx: &fakeTransaction{}}
		store := newTestStore(t, backend, backend, FixedBinder(binding), testRoles, test.options...)
		err := store.Read(context.Background(), func(context.Context, ReadTx) error {
			t.Fatalf("%s: work ran", name)
			return nil
		})
		if !errors.Is(err, test.want) || !errors.Is(err, ErrUnauthorized) || backend.beginCalls != 0 {
			t.Fatalf("%s: %v after %d transactions, want %v", name, err, backend.beginCalls, test.want)
		}
		if _, err := store.Capability(binding); !errors.Is(err, test.want) {
			t.Fatalf("%s: capability minted: %v", name, err)
		}
	}
	if errors.Is(ErrUndeclaredSetting, ErrInvalidSettingValue) || errors.Is(ErrInvalidSettingValue, ErrUndeclaredSetting) {
		t.Fatal("the two setting errors are not distinct")
	}
}

func TestCapabilityAndFixedBinderSettingsAreImmutableAfterMinting(t *testing.T) {
	backend := &fakeBeginner{tx: &fakeTransaction{}}
	nobody := BinderFunc(func(context.Context) (Binding, error) { return Binding{}, errors.New("no call") })
	store := newTestStore(t, backend, backend, nobody, testRoles, WithExtraSettings(ownerSetting))
	recorded := strictBinding()
	recorded.Settings = map[string]string{ownerSetting: "installation:42"}
	capability, err := store.Capability(recorded)
	if err != nil {
		t.Fatal(err)
	}
	recorded.Settings[ownerSetting] = "*"
	ctx := capability.Context(context.Background())
	if err := store.Read(ctx, func(context.Context, ReadTx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := backend.tx.executions[0].arguments[14]; got != "installation:42" {
		t.Fatalf("the capability replayed %q after its caller changed the map", got)
	}

	fixed := strictBinding()
	fixed.Settings = map[string]string{ownerSetting: "installation:7"}
	binder := FixedBinder(fixed)
	fixed.Settings[ownerSetting] = "*"
	first, err := binder.Bind(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	first.Settings[ownerSetting] = "*"
	second, _ := binder.Bind(context.Background())
	if second.Settings[ownerSetting] != "installation:7" {
		t.Fatalf("FixedBinder shares its settings: %q", second.Settings[ownerSetting])
	}
}

func TestMaintenanceAndAsRoleClearTheExtraSettings(t *testing.T) {
	tx := &fakeTransaction{}
	writer := roleMaintenance(t, tx, WithExtraSettings(ownerSetting))
	if err := writer.InTransaction(context.Background(), func(ctx context.Context, outer WriteTx) error {
		return AsRole(ctx, outer, "app_jobs", Scope{Tenant: "org-1"}, func(context.Context, WriteTx) error { return nil })
	}); err != nil {
		t.Fatal(err)
	}
	// role, scope, switch, restore
	if len(tx.executions) != 4 {
		t.Fatalf("executions: %#v", tx.executions)
	}
	for _, execution := range tx.executions[1:] {
		arguments := execution.arguments
		if got := arguments[len(arguments)-2:]; !reflect.DeepEqual(got, []any{ownerSetting, ""}) {
			t.Fatalf("%s did not clear the extra setting: %#v", execution.statement, arguments)
		}
	}
}

func TestFactoryClearsTheExtraSettings(t *testing.T) {
	backend := &fakeBeginner{tx: &fakeTransaction{}}
	factory, err := newFactory(backend, backend, fakeAuthenticator{principal: testPrincipal{tenant: "tenant-a", user: "user-a"}}, WithExtraSettings(ownerSetting))
	if err != nil {
		t.Fatal(err)
	}
	writer, err := factory.Writer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.InTransaction(context.Background(), func(context.Context, WriteTx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := backend.tx.executions[0].arguments; !reflect.DeepEqual(got[4:], []any{ownerSetting, ""}) {
		t.Fatalf("factory installed %#v", got)
	}
}
