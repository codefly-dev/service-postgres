package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestStoreExplicitRequestScopes(t *testing.T) {
	for name, scope := range map[string]RequestScope{
		"tenant": {TenantID: "t1"},
		"user":   {UserID: "u1"},
		"both":   {TenantID: "t1", UserID: "u1"},
		"opaque": {TenantID: " t1 ", UserID: " u1 "},
	} {
		t.Run(name, func(t *testing.T) {
			for _, write := range []bool{false, true} {
				beginner := &fakeBeginner{tx: &fakeTransaction{}}
				binding := strictBinding()
				binding.Partition = ""
				binding.Principal = "service:accounts"
				binding.RequestScope = &scope
				store := newTestStore(t, beginner, beginner, FixedBinder(binding), AccessRoles("app_x"))
				var err error
				if write {
					err = store.Write(context.Background(), func(context.Context, WriteTx) error { return nil })
				} else {
					err = store.Read(context.Background(), func(context.Context, ReadTx) error { return nil })
				}
				if err != nil {
					t.Fatal(err)
				}
				args := beginner.tx.executions[0].arguments
				if args[1] != scope.TenantID || args[3] != scope.UserID || args[7] != "service:accounts" {
					t.Fatalf("scope projected as %#v", args)
				}
				role := "app_x_strict_read"
				if write {
					role = "app_x_strict_write"
				}
				if args[10] != role {
					t.Fatalf("role = %v, want %s", args[10], role)
				}
			}
		})
	}
}

func TestStoreExplicitRequestScopeValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*Binding)
		want   error
	}{
		"empty":                           {func(b *Binding) { b.RequestScope = &RequestScope{} }, ErrNoRequestScope},
		"partition also named":            {func(b *Binding) { b.Partition = "t2" }, ErrConflictingScope},
		"whitespace partition also named": {func(b *Binding) { b.Partition = " " }, ErrConflictingScope},
		"missing principal":               {func(b *Binding) { b.Principal = "" }, ErrNoPrincipal},
		"missing reach":                   {func(b *Binding) { b.Reach = nil }, ErrNoReach},
		"missing mode":                    {func(b *Binding) { b.Mode = 0 }, ErrUnknownMode},
		"missing access":                  {func(b *Binding) { b.Access = 0 }, ErrUnknownAccess},
	} {
		t.Run(name, func(t *testing.T) {
			binding := strictBinding()
			binding.Partition = ""
			binding.RequestScope = &RequestScope{UserID: "u1"}
			tc.change(&binding)
			beginner := &fakeBeginner{tx: &fakeTransaction{}}
			store := newTestStore(t, beginner, beginner, FixedBinder(binding), testRoles)
			if _, err := store.Reader(context.Background()); !errors.Is(err, tc.want) {
				t.Fatalf("reader: %v, want %v", err, tc.want)
			}
			if _, err := store.Writer(context.Background()); !errors.Is(err, tc.want) {
				t.Fatalf("writer: %v, want %v", err, tc.want)
			}
			if _, err := store.Capability(binding); !errors.Is(err, tc.want) {
				t.Fatalf("capability: %v, want %v", err, tc.want)
			}
			if beginner.beginCalls != 0 {
				t.Fatal("invalid scope reached the database")
			}
		})
	}
}

func TestStoreCopiesExplicitRequestScope(t *testing.T) {
	for _, source := range []string{"fixed binder", "capability", "resolved reader"} {
		t.Run(source, func(t *testing.T) {
			binding := strictBinding()
			binding.Partition = ""
			binding.RequestScope = &RequestScope{UserID: "original"}
			beginner := &fakeBeginner{tx: &fakeTransaction{}}
			binder := FixedBinder(binding)
			store := newTestStore(t, beginner, beginner, binder, testRoles)
			ctx := context.Background()
			var reader *Reader
			var err error
			switch source {
			case "fixed binder":
				// Neither the caller's pointer nor a previously returned value
				// can change the next call's fixed authority.
				first, _ := binder.Bind(ctx)
				first.RequestScope.UserID = "changed return"
			case "capability":
				var capability *Capability
				capability, err = store.Capability(binding)
				if err != nil {
					t.Fatal(err)
				}
				ctx = capability.Context(ctx)
			case "resolved reader":
				store = newTestStore(t, beginner, beginner, BinderFunc(func(context.Context) (Binding, error) { return binding, nil }), testRoles)
				reader, err = store.Reader(ctx)
				if err != nil {
					t.Fatal(err)
				}
			}
			binding.RequestScope.UserID = "changed input"
			if reader == nil {
				reader, err = store.Reader(ctx)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := reader.InTransaction(ctx, func(context.Context, ReadTx) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if got := beginner.tx.executions[0].arguments[3]; got != "original" {
				t.Fatalf("retained scope changed to %v", got)
			}
		})
	}
}

func TestStoreRequestScopeAdvisoryLockIdentity(t *testing.T) {
	for name, scope := range map[string]*RequestScope{
		"ordinary": nil,
		"tenant":   {TenantID: "t1"},
		"user":     {UserID: "u1"},
		"both":     {TenantID: "t1", UserID: "u1"},
	} {
		t.Run(name, func(t *testing.T) {
			binding := strictBinding()
			binding.RequestScope = scope
			if scope != nil {
				binding.Partition = ""
			}
			beginner := &fakeBeginner{tx: &fakeTransaction{}}
			store := newTestStore(t, beginner, beginner, FixedBinder(binding), testRoles)
			if err := store.Write(context.Background(), func(ctx context.Context, tx WriteTx) error {
				return tx.ScopedAdvisoryLock(ctx, "record", "key")
			}); err != nil {
				t.Fatal(err)
			}
			args := beginner.tx.executions[1].arguments
			setting := "codefly.current_tenant_id"
			if name == "user" {
				setting = "codefly.current_user_id"
			}
			if args[0] != setting || args[3] != (name == "user") {
				t.Fatalf("lock scope = %#v", args)
			}
		})
	}
}
