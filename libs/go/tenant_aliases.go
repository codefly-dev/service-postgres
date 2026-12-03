package postgres

import (
	"fmt"
	"strings"
)

// WithTenantSettingAliases installs the transaction's tenant into additional
// setting names while policies migrate between names. Store uses the Binding's
// Partition (or RequestScope.TenantID), Factory the authenticated tenant, and
// Maintenance clears every alias.
// All settings are transaction-local and installed before the callback runs.
//
// Names must be distinct from each other and from every scope/binding setting,
// ignoring case as Postgres does. Validation uses the final configuration, so
// option order cannot hide a collision. Repeating this option replaces its list;
// an empty list removes aliases. The caller's slice is copied.
func WithTenantSettingAliases(names ...string) Option {
	aliases := append([]string(nil), names...)
	return func(configuration *config) error {
		configuration.tenantSettingAliases = append([]string(nil), aliases...)
		return nil
	}
}

// WithUserSettingAliases mirrors the bound user into additional setting names
// during a policy rename. An absent user, including tenant-only RequestScope
// and Maintenance, clears every alias. Names and option replacement follow
// WithTenantSettingAliases; aliases of either dimension must never collide.
func WithUserSettingAliases(names ...string) Option {
	aliases := append([]string(nil), names...)
	return func(configuration *config) error {
		configuration.userSettingAliases = append([]string(nil), aliases...)
		return nil
	}
}

func (c config) validateScopeAliases() error {
	used := make(map[string]bool)
	for _, name := range []string{c.tenantSetting, c.userSetting, c.reachSetting,
		c.principalSetting, c.actorSetting, c.writeReachSetting} {
		used[strings.ToLower(name)] = true
	}
	for _, name := range append(append([]string(nil), c.tenantSettingAliases...), c.userSettingAliases...) {
		if err := validateSettingName(name); err != nil {
			return fmt.Errorf("scope setting alias: %w", err)
		}
		key := strings.ToLower(name)
		if used[key] {
			return fmt.Errorf("scope setting alias %q is used twice", name)
		}
		used[key] = true
	}
	for _, name := range c.extraSettings {
		if err := validateSettingName(name); err != nil {
			return fmt.Errorf("extra setting: %w", err)
		}
		key := strings.ToLower(name)
		if used[key] {
			return fmt.Errorf("extra setting %q is used twice or is a built-in setting", name)
		}
		used[key] = true
	}
	return nil
}

// Keep aliases and the declared extra settings in the same statement as the
// canonical scope and bind both names and values as parameters. No alias can
// supply an independently chosen identity, and an extra setting the scope
// carries no value for is installed empty, never left to the connection.
func (s transactionScope) withScopeAliases(statement string, args []any) (string, []any) {
	for _, name := range s.tenantSettingAliases {
		n := len(args)
		statement += fmt.Sprintf(", set_config($%d, $%d, true)", n+1, n+2)
		args = append(args, name, s.tenantID)
	}
	for _, name := range s.userSettingAliases {
		n := len(args)
		statement += fmt.Sprintf(", set_config($%d, $%d, true)", n+1, n+2)
		args = append(args, name, s.userID)
	}
	for _, name := range s.extraSettings {
		n := len(args)
		statement += fmt.Sprintf(", set_config($%d, $%d, true)", n+1, n+2)
		args = append(args, name, s.extraValues[name])
	}
	return statement, args
}
