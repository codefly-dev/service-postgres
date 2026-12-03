package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Open constructs an authenticated database boundary from Codefly's distinct
// reader and writer connection capabilities. Raw pools remain private; the
// returned closer is safe to invoke more than once.
func Open(
	ctx context.Context,
	readOnlyConnection string,
	readWriteConnection string,
	authenticator Authenticator,
	options ...Option,
) (*Factory, func(), error) {
	if ctx == nil {
		return nil, nil, errors.New("scoped Postgres context is required")
	}
	readerPool, writerPool, closePools, configuration, err := openCapabilityPools(ctx, readOnlyConnection, readWriteConnection, options...)
	if err != nil {
		return nil, nil, err
	}
	factory, err := NewFactory(readerPool, writerPool, authenticator, options...)
	if err != nil {
		closePools()
		return nil, nil, profileConnectionError(configuration.readerProfile, profileConnectionError(configuration.writerProfile, err))
	}
	return factory, closePools, nil
}

// openCapabilityPools opens and pings the distinct reader and writer pools
// every request-time boundary is built on. The caller owns both, and closes
// them with the returned closer, which also closes what dials them.
func openCapabilityPools(ctx context.Context, readOnlyConnection, readWriteConnection string, options ...Option) (*pgxpool.Pool, *pgxpool.Pool, func(), config, error) {
	configuration, err := configured(options...)
	if err != nil {
		return nil, nil, nil, config{}, err
	}
	if configuration.writerProfile.Transport == CloudSQLConnector {
		return openConnectorCapabilityPools(ctx, readOnlyConnection, readWriteConnection, configuration)
	}
	if err := resolveExternalIdentity(ctx, &configuration); err != nil {
		return nil, nil, nil, config{}, err
	}
	if configuration.operationTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, configuration.operationTimeout)
		defer cancel()
	}
	readerConfig, writerConfig, err := capabilityConfigsWithProfiles(readOnlyConnection, readWriteConnection, configuration)
	if err != nil {
		return nil, nil, nil, config{}, err
	}
	if configuration.accessTokenProvider != nil {
		installAccessTokenProvider(readerConfig, configuration.accessTokenProvider)
		installAccessTokenProvider(writerConfig, configuration.accessTokenProvider)
	}
	return openValidatedPools(ctx, readerConfig, writerConfig, func() {}, func() {}, configuration)
}

// openConnectorCapabilityPools is openCapabilityPools through the Cloud SQL
// connector: each capability gets the dialer of its own login, and the two
// logins are distinct exactly as they are on every other transport. The
// workload's own login needs no grant; the other is reached with its borrowed
// token, which is the deployment's roles/iam.serviceAccountTokenCreator grant
// on that account.
func openConnectorCapabilityPools(ctx context.Context, readOnlyConnection, readWriteConnection string, configuration config) (*pgxpool.Pool, *pgxpool.Pool, func(), config, error) {
	if err := checkCloudSQLIdentity(configuration); err != nil {
		return nil, nil, nil, config{}, err
	}
	if strings.TrimSpace(readOnlyConnection) == "" || strings.TrimSpace(readWriteConnection) == "" {
		return nil, nil, nil, config{}, errors.New("distinct read-only and read-write Postgres connections are required")
	}
	if configuration.operationTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, configuration.operationTimeout)
		defer cancel()
	}
	readerConfig, closeReaderDialer, err := cloudSQLPoolConfig(ctx, readOnlyConnection, configuration.readerProfile)
	if err != nil {
		return nil, nil, nil, config{}, fmt.Errorf("read-only Postgres capability: %w", err)
	}
	writerConfig, closeWriterDialer, err := cloudSQLPoolConfig(ctx, readWriteConnection, configuration.writerProfile)
	if err != nil {
		closeReaderDialer()
		return nil, nil, nil, config{}, fmt.Errorf("read-write Postgres capability: %w", err)
	}
	if err := distinctLogins(readerConfig, writerConfig); err != nil {
		closeReaderDialer()
		closeWriterDialer()
		return nil, nil, nil, config{}, err
	}
	return openValidatedPools(ctx, readerConfig, writerConfig, closeReaderDialer, closeWriterDialer, configuration)
}

// openValidatedPools installs each capability's session policy, then opens and
// pings both pools. closeReader and closeWriter release what dials each one;
// they run with the pools' closer, or here on a failure.
func openValidatedPools(ctx context.Context, readerConfig, writerConfig *pgxpool.Config, closeReader, closeWriter func(), configuration config) (*pgxpool.Pool, *pgxpool.Pool, func(), config, error) {
	for _, pool := range []*pgxpool.Config{readerConfig, writerConfig} {
		if err := configuration.applyPoolOptions(pool); err != nil {
			closeReader()
			closeWriter()
			return nil, nil, nil, config{}, err
		}
	}
	installConnectionValidation(readerConfig, configuration, connectionValidation{
		capability: "read-only", policy: configuration.readerPolicy,
	})
	installConnectionValidation(writerConfig, configuration, connectionValidation{
		capability: "read-write", policy: configuration.writerPolicy,
	})
	readerPool, err := pgxpool.NewWithConfig(ctx, readerConfig)
	if err != nil {
		closeReader()
		closeWriter()
		return nil, nil, nil, config{}, profileConnectionError(configuration.readerProfile, fmt.Errorf("open read-only Postgres capability: %w", err))
	}
	writerPool, err := pgxpool.NewWithConfig(ctx, writerConfig)
	if err != nil {
		readerPool.Close()
		closeReader()
		closeWriter()
		return nil, nil, nil, config{}, profileConnectionError(configuration.writerProfile, fmt.Errorf("open read-write Postgres capability: %w", err))
	}
	var once sync.Once
	closePools := func() {
		once.Do(func() {
			readerPool.Close()
			writerPool.Close()
			closeReader()
			closeWriter()
		})
	}
	if err := readerPool.Ping(ctx); err != nil {
		closePools()
		return nil, nil, nil, config{}, profileConnectionError(configuration.readerProfile, fmt.Errorf("ping read-only Postgres capability: %w", err))
	}
	if err := writerPool.Ping(ctx); err != nil {
		closePools()
		return nil, nil, nil, config{}, profileConnectionError(configuration.writerProfile, fmt.Errorf("ping read-write Postgres capability: %w", err))
	}
	return readerPool, writerPool, closePools, configuration, nil
}

// distinctLogins refuses a reader and a writer that log in as one role: the
// reader's login is what keeps a read from writing, whatever SQL it sends.
func distinctLogins(readerConfig, writerConfig *pgxpool.Config) error {
	readerUser := strings.TrimSpace(readerConfig.ConnConfig.User)
	writerUser := strings.TrimSpace(writerConfig.ConnConfig.User)
	if readerUser == "" || writerUser == "" || readerUser == writerUser {
		return errors.New("read-only and read-write Postgres capabilities must use distinct database roles")
	}
	return nil
}

func capabilityConfigs(readOnlyConnection, readWriteConnection string) (*pgxpool.Config, *pgxpool.Config, error) {
	return capabilityConfigsWithProfiles(readOnlyConnection, readWriteConnection, config{})
}

func capabilityConfigsWithProfiles(readOnlyConnection, readWriteConnection string, c config) (*pgxpool.Config, *pgxpool.Config, error) {
	if strings.TrimSpace(readOnlyConnection) == "" || strings.TrimSpace(readWriteConnection) == "" {
		return nil, nil, errors.New("distinct read-only and read-write Postgres connections are required")
	}
	readerConfig, err := ParseConnection(readOnlyConnection, c.readerProfile, c.accessTokenProvider != nil)
	if err != nil {
		return nil, nil, fmt.Errorf("parse read-only Postgres capability: %w", err)
	}
	writerConfig, err := ParseConnection(readWriteConnection, c.writerProfile, c.accessTokenProvider != nil)
	if err != nil {
		return nil, nil, fmt.Errorf("parse read-write Postgres capability: %w", err)
	}
	if err := distinctLogins(readerConfig, writerConfig); err != nil {
		return nil, nil, err
	}
	if c.distinctProxySockets && c.readerProfile.Transport == LocalIdentityProxy && c.writerProfile.Transport == LocalIdentityProxy && readerConfig.ConnConfig.Host == writerConfig.ConnConfig.Host {
		return nil, nil, ErrConnectionProfile
	}
	return readerConfig, writerConfig, nil
}
