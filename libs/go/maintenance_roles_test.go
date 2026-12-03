package postgres

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestMaintenanceRolesOptionValidation(t *testing.T) {
	for name, roles := range map[string][]string{
		"empty":     {""},
		"spaces":    {" app_jobs"},
		"too long":  {strings.Repeat("r", 64)},
		"NUL":       {"app\x00jobs"},
		"none":      {"NONE"},
		"duplicate": {"app_jobs", "app_jobs"},
	} {
		if _, err := configured(WithMaintenanceRoles(roles...)); err == nil {
			t.Fatalf("%s: accepted %q", name, roles)
		}
	}
	declared := []string{"app_jobs", "app_audit"}
	c, err := configured(WithMaintenanceRoles(declared...))
	if err != nil || !reflect.DeepEqual(c.maintenanceRoles, declared) {
		t.Fatalf("declared roles: %v %v", c.maintenanceRoles, err)
	}
	declared[0] = "changed"
	if c.maintenanceRoles[0] != "app_jobs" {
		t.Fatal("the option kept the caller's slice")
	}
	if _, _, err := OpenMaintenance(context.Background(), "postgres://user@localhost/db", "app_control", WithMaintenanceRoles("app_control")); err == nil {
		t.Fatal("accepted the maintenance role as a further role")
	}
}

func roleMaintenance(t *testing.T, tx *fakeTransaction, options ...Option) *Writer {
	t.Helper()
	c, err := configured(append([]Option{WithMaintenanceRoles("app_jobs"), WithTenantSettingAliases("app.tenant"), WithUserSettingAliases("app.user")}, options...)...)
	if err != nil {
		t.Fatal(err)
	}
	m := &Maintenance{backend: &fakeBeginner{tx: tx}, config: c, applicationRole: "app_control"}
	writer, err := m.Writer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return writer
}

func TestAsRoleSwitchesAndRestoresInsideOneTransaction(t *testing.T) {
	for _, fail := range []bool{false, true} {
		tx := &fakeTransaction{}
		writer := roleMaintenance(t, tx)
		failure := errors.New("enqueue failed")
		err := writer.InTransaction(context.Background(), func(ctx context.Context, outer WriteTx) error {
			if _, err := outer.Exec(ctx, "UPDATE installation SET state = 'pending'"); err != nil {
				return err
			}
			err := AsRole(ctx, outer, "app_jobs", Scope{Tenant: "org-1"}, func(ctx context.Context, inner WriteTx) error {
				if _, err := inner.Exec(ctx, "SELECT enqueue_job_message()"); err != nil {
					return err
				}
				if fail {
					return failure
				}
				return nil
			})
			if err != nil {
				return err
			}
			_, err = outer.Exec(ctx, "UPDATE installation SET state = 'queued'")
			return err
		})
		if fail != errors.Is(err, failure) || tx.committed == fail {
			t.Fatalf("fail=%t: %v committed=%t", fail, err, tx.committed)
		}
		got := tx.executions
		// role, scope, before, switch, inside, restore, [after]
		want := 6
		if !fail {
			want = 7
		}
		if len(got) != want {
			t.Fatalf("fail=%t executions: %#v", fail, got)
		}
		transition := `SELECT set_config('role', $1, true), set_config($2, $3, true), set_config($4, $5, true), set_config($6, $7, true), set_config($8, $9, true)`
		if got[3].statement != transition || !reflect.DeepEqual(got[3].arguments, []any{"app_jobs", "codefly.current_tenant_id", "org-1", "codefly.current_user_id", "", "app.tenant", "org-1", "app.user", ""}) {
			t.Fatalf("switch: %#v", got[3])
		}
		if got[5].statement != transition || !reflect.DeepEqual(got[5].arguments, []any{"app_control", "codefly.current_tenant_id", "", "codefly.current_user_id", "", "app.tenant", "", "app.user", ""}) {
			t.Fatalf("restore: %#v", got[5])
		}
	}
}

func TestAsRoleRefusals(t *testing.T) {
	tx := &fakeTransaction{}
	writer := roleMaintenance(t, tx)
	var kept WriteTx
	var outerKept WriteTx
	err := writer.InTransaction(context.Background(), func(ctx context.Context, outer WriteTx) error {
		outerKept = outer
		before := len(tx.executions)
		if err := AsRole(ctx, outer, "app_undeclared", Scope{}, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrRoleTransition) {
			t.Fatalf("undeclared role: %v", err)
		}
		if err := AsRole(ctx, outer, "app_control", Scope{}, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrRoleTransition) {
			t.Fatalf("own role is not a declared one: %v", err)
		}
		if len(tx.executions) != before {
			t.Fatal("a refused transition sent SQL")
		}
		err := AsRole(ctx, outer, "app_jobs", Scope{}, func(ctx context.Context, inner WriteTx) error {
			kept = inner
			if err := AsRole(ctx, inner, "app_jobs", Scope{}, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrRoleTransition) {
				t.Fatalf("nested on the inner handle: %v", err)
			}
			if err := AsRole(ctx, outer, "app_jobs", Scope{}, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrRoleTransition) {
				t.Fatalf("nested on the outer handle: %v", err)
			}
			if _, err := inner.Exec(ctx, "SET ROLE app_control"); !errors.Is(err, ErrTransactionControl) {
				t.Fatalf("user SQL inside fn is unchecked: %v", err)
			}
			// A savepoint inside keeps the transition's handle.
			return Savepoint(ctx, inner, func(context.Context, WriteTx) error { return nil })
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kept.Exec(ctx, "SELECT 1"); !errors.Is(err, ErrRoleTransition) {
			t.Fatalf("inner handle used after its transition: %v", err)
		}
		if err := kept.QueryRow(ctx, "SELECT 1").Scan(); !errors.Is(err, ErrRoleTransition) {
			t.Fatalf("inner QueryRow after its transition: %v", err)
		}
		// A second, sequential transition is allowed.
		return AsRole(ctx, outer, "app_jobs", Scope{User: "u"}, func(context.Context, WriteTx) error { return nil })
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := AsRole(context.Background(), outerKept, "app_jobs", Scope{}, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrRoleTransition) {
		t.Fatalf("transition after the callback returned: %v", err)
	}
}

func TestAsRoleOnlyOnOpenedMaintenance(t *testing.T) {
	c, err := configured(WithMaintenanceRoles("app_jobs"))
	if err != nil {
		t.Fatal(err)
	}
	// NewMaintenance names no role of its own to restore.
	m := &Maintenance{backend: &fakeBeginner{tx: &fakeTransaction{}}, config: c}
	writer, err := m.Writer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	err = writer.InTransaction(context.Background(), func(ctx context.Context, tx WriteTx) error {
		return AsRole(ctx, tx, "app_jobs", Scope{}, func(context.Context, WriteTx) error { return nil })
	})
	if !errors.Is(err, ErrRoleTransition) {
		t.Fatalf("NewMaintenance transition: %v", err)
	}
	if err := AsRole(context.Background(), fakeWriteTx{}, "app_jobs", Scope{}, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrUnsupportedTransaction) {
		t.Fatalf("foreign WriteTx: %v", err)
	}
}

type fakeWriteTx struct{ WriteTx }

func TestAsRoleFailedRestoreBreaksTheTransaction(t *testing.T) {
	restoreFailure := errors.New("connection lost")
	tx := &fakeTransaction{}
	writer := roleMaintenance(t, tx)
	err := writer.InTransaction(context.Background(), func(ctx context.Context, outer WriteTx) error {
		err := AsRole(ctx, outer, "app_jobs", Scope{}, func(context.Context, WriteTx) error {
			tx.onExec = func(string) error { return restoreFailure }
			return nil
		})
		if !errors.Is(err, restoreFailure) || !errors.Is(err, ErrRoleTransition) {
			t.Fatalf("restore failure: %v", err)
		}
		tx.onExec = nil
		if _, err := outer.Exec(ctx, "SELECT 1"); !errors.Is(err, ErrRoleTransition) {
			t.Fatalf("statement after a failed restore: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAsRoleRestoresAfterPanic(t *testing.T) {
	tx := &fakeTransaction{}
	writer := roleMaintenance(t, tx)
	func() {
		defer func() { _ = recover() }()
		_ = writer.InTransaction(context.Background(), func(ctx context.Context, outer WriteTx) error {
			return AsRole(ctx, outer, "app_jobs", Scope{}, func(context.Context, WriteTx) error { panic("boom") })
		})
	}()
	last := tx.executions[len(tx.executions)-1]
	if last.arguments[0] != "app_control" {
		t.Fatalf("not restored after panic: %#v", last)
	}
}
