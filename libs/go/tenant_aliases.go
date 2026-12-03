package postgres

import (
	"fmt"
	"strings"
)

// WithTenantSettingAliases installs the transaction's tenant into additional
// setting names while policies migrate between names. Store uses the Binding's
// Partition, Factory the authenticated tenant, and Maintenance clears every alias.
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

func (c config) validateTenantAliases() error {
	used := make(map[string]bool)
	for _, name := range []string{c.tenantSetting, c.userSetting, c.reachSetting,
		c.principalSetting, c.actorSetting, c.writeReachSetting} {
		used[strings.ToLower(name)] = true
	}
	for _, name := range c.tenantSettingAliases {
		if err := validateSettingName(name); err != nil {
			return fmt.Errorf("tenant setting alias: %w", err)
		}
		key := strings.ToLower(name)
		if used[key] {
			return fmt.Errorf("tenant setting alias %q is used twice", name)
		}
		used[key] = true
	}
	return nil
}

// Keep aliases in the same statement as the canonical scope and bind both names
// and values as parameters. No alias can supply an independently chosen tenant.
func (s transactionScope) withTenantAliases(statement string, args []any) (string, []any) {
	for _, name := range s.tenantSettingAliases {
		n := len(args)
		statement += fmt.Sprintf(", set_config($%d, $%d, true)", n+1, n+2)
		args = append(args, name, s.tenantID)
	}
	return statement, args
}
