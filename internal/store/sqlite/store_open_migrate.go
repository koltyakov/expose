// Package sqlite implements the expose data store backed by a SQLite database.
// It manages API keys, domains, tunnels, connect tokens, and server settings.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// ErrHostnameInUse is returned when the requested hostname is already allocated
// by another key or tunnel type and cannot be claimed by the caller.
var ErrHostnameInUse = errors.New("hostname already in use")
var ErrStoreClosed = errors.New("sqlite store closed")

// Store wraps a SQLite database connection for all expose persistence operations.
type Store struct {
	db                *sql.DB
	reservedHostnames atomic.Value // immutable map[string]struct{}, configured before serving

	resolveAPIKeyIDStmt      *sql.Stmt
	activeTunnelCountStmt    *sql.Stmt
	getAPIKeyTunnelLimitStmt *sql.Stmt
	isHostnameActiveStmt     *sql.Stmt
	findRouteByHostStmt      *sql.Stmt

	writeRequests        chan storeWriteRequest
	touchRequests        chan storeTouchRequest
	writerStop           chan struct{}
	writerDone           chan struct{}
	writerGate           sync.RWMutex
	closing              bool
	closeOnce            sync.Once
	closeErr             error
	operationCount       atomic.Int64
	operationNanos       atomic.Int64
	operationMaxNanos    atomic.Int64
	touchMu              sync.Mutex
	lastDomainTouch      map[string]time.Time
	touchMinInterval     time.Duration
	touchCleanupInterval time.Duration
	nextTouchCleanupAt   time.Time
	touchFlushInterval   time.Duration
}

type OperationalStats struct {
	OpenConnections   int
	InUseConnections  int
	IdleConnections   int
	WriteQueueDepth   int
	TouchQueueDepth   int
	OperationCount    int64
	OperationNanos    int64
	OperationMaxNanos int64
}

func (s *Store) OperationalStats() OperationalStats {
	if s == nil || s.db == nil {
		return OperationalStats{}
	}
	dbStats := s.db.Stats()
	return OperationalStats{
		OpenConnections:   dbStats.OpenConnections,
		InUseConnections:  dbStats.InUse,
		IdleConnections:   dbStats.Idle,
		WriteQueueDepth:   len(s.writeRequests),
		TouchQueueDepth:   len(s.touchRequests),
		OperationCount:    s.operationCount.Load(),
		OperationNanos:    s.operationNanos.Load(),
		OperationMaxNanos: s.operationMaxNanos.Load(),
	}
}

func (s *Store) observeOperation(start time.Time) {
	if s == nil {
		return
	}
	nanos := time.Since(start).Nanoseconds()
	s.operationCount.Add(1)
	s.operationNanos.Add(nanos)
	for current := s.operationMaxNanos.Load(); nanos > current; current = s.operationMaxNanos.Load() {
		if s.operationMaxNanos.CompareAndSwap(current, nanos) {
			break
		}
	}
}

const defaultTouchMinInterval = 30 * time.Second
const defaultTouchCleanupInterval = 5 * time.Minute
const defaultConnectTokenPurgeLimit = 1000
const defaultWriteQueueSize = 4096
const defaultTouchQueueSize = 4096
const defaultTouchFlushInterval = 250 * time.Millisecond

const defaultMaxOpenConns = 10
const defaultMaxIdleConns = 10

const resolveAPIKeyIDQuery = `SELECT id FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL`
const activeTunnelCountByKeyQuery = `SELECT COUNT(1) FROM tunnels WHERE api_key_id = ? AND state = ?`
const isHostnameActiveQuery = `SELECT 1 FROM domains WHERE hostname = ? AND status = ? LIMIT 1`
const findRouteByHostQuery = `
SELECT
 d.id, d.api_key_id, d.type, d.hostname, d.status, d.created_at, d.last_seen_at,
 t.id, t.api_key_id, t.domain_id, t.state, t.is_temporary, t.client_meta, t.access_user, t.access_mode, t.access_password_hash, t.waf_ignore_paths, t.connected_at, t.disconnected_at
FROM domains d
JOIN tunnels t ON t.id = (
	SELECT id
	FROM tunnels
	WHERE domain_id = d.id
	ORDER BY connected_at DESC, id DESC
	LIMIT 1
)
WHERE d.hostname = ?
LIMIT 1`

// OpenOptions controls SQLite connection pool sizing.
type OpenOptions struct {
	MaxOpenConns int
	MaxIdleConns int
}

// Open creates or opens the SQLite database at path, runs migrations, and
// enables WAL mode for improved concurrent read performance.
func Open(path string) (*Store, error) {
	return OpenWithOptions(path, OpenOptions{})
}

// OpenWithOptions creates or opens the SQLite database at path with tunable
// connection pool settings, runs migrations, and enables WAL mode.
func OpenWithOptions(path string, opts OpenOptions) (*Store, error) {
	if err := ensureParentDir(path); err != nil {
		return nil, err
	}
	if err := secureDatabaseFile(path); err != nil {
		return nil, fmt.Errorf("secure sqlite database: %w", err)
	}
	// Append per-connection PRAGMAs to the DSN so every pooled connection gets them.
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	dsn := path + sep + "_pragma=foreign_keys(1)&_pragma=synchronous(normal)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Default is conservative (1/1), but can be raised for read-heavy workloads.
	maxOpenConns := opts.MaxOpenConns
	if maxOpenConns <= 0 {
		maxOpenConns = defaultMaxOpenConns
	}
	maxIdleConns := opts.MaxIdleConns
	if maxIdleConns <= 0 {
		maxIdleConns = defaultMaxIdleConns
	}
	if maxIdleConns > maxOpenConns {
		maxIdleConns = maxOpenConns
	}

	db.SetMaxOpenConns(maxOpenConns)
	db.SetMaxIdleConns(maxIdleConns)

	// journal_mode is database-wide; set it once here.
	// foreign_keys, synchronous, and busy_timeout are per-connection and are handled via DSN _pragma parameters.
	pragmas := []string{
		"PRAGMA journal_mode=WAL",
	}
	for _, pragma := range pragmas {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("sqlite setup (%s): %w", pragma, err)
		}
	}
	now := time.Now().UTC()
	s := &Store{
		db:                   db,
		lastDomainTouch:      make(map[string]time.Time),
		touchMinInterval:     defaultTouchMinInterval,
		touchCleanupInterval: defaultTouchCleanupInterval,
		nextTouchCleanupAt:   now.Add(defaultTouchCleanupInterval),
		touchFlushInterval:   defaultTouchFlushInterval,
		writeRequests:        make(chan storeWriteRequest, defaultWriteQueueSize),
		touchRequests:        make(chan storeTouchRequest, defaultTouchQueueSize),
		writerStop:           make(chan struct{}),
		writerDone:           make(chan struct{}),
	}
	if err := s.Migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	go s.runWriterLoop()
	if err := s.prepareStatements(context.Background()); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.writerGate.Lock()
		s.closing = true
		close(s.writerStop)
		s.writerGate.Unlock()
		<-s.writerDone

		stmtErr := s.closePreparedStatements()
		s.closeErr = errors.Join(stmtErr, s.db.Close())
	})
	return s.closeErr
}

func (s *Store) prepareStatements(ctx context.Context) error {
	var err error
	if s.resolveAPIKeyIDStmt, err = s.db.PrepareContext(ctx, resolveAPIKeyIDQuery); err != nil {
		return fmt.Errorf("prepare resolve api key query: %w", err)
	}
	if s.activeTunnelCountStmt, err = s.db.PrepareContext(ctx, activeTunnelCountByKeyQuery); err != nil {
		closeErr := s.closePreparedStatements()
		return errors.Join(fmt.Errorf("prepare active tunnel count query: %w", err), closeErr)
	}
	if s.getAPIKeyTunnelLimitStmt, err = s.db.PrepareContext(ctx, getAPIKeyTunnelLimitQuery); err != nil {
		closeErr := s.closePreparedStatements()
		return errors.Join(fmt.Errorf("prepare api key tunnel limit query: %w", err), closeErr)
	}
	if s.isHostnameActiveStmt, err = s.db.PrepareContext(ctx, isHostnameActiveQuery); err != nil {
		closeErr := s.closePreparedStatements()
		return errors.Join(fmt.Errorf("prepare hostname active query: %w", err), closeErr)
	}
	if s.findRouteByHostStmt, err = s.db.PrepareContext(ctx, findRouteByHostQuery); err != nil {
		closeErr := s.closePreparedStatements()
		return errors.Join(fmt.Errorf("prepare find route query: %w", err), closeErr)
	}
	return nil
}

func (s *Store) closePreparedStatements() error {
	var err error
	err = errors.Join(err, closeStmt(&s.resolveAPIKeyIDStmt))
	err = errors.Join(err, closeStmt(&s.activeTunnelCountStmt))
	err = errors.Join(err, closeStmt(&s.getAPIKeyTunnelLimitStmt))
	err = errors.Join(err, closeStmt(&s.isHostnameActiveStmt))
	err = errors.Join(err, closeStmt(&s.findRouteByHostStmt))
	return err
}

func closeStmt(stmt **sql.Stmt) error {
	if stmt == nil || *stmt == nil {
		return nil
	}
	return (*stmt).Close()
}

type schemaMigration struct {
	version int
	name    string
	apply   func(context.Context, *sql.Tx) error
}

var schemaMigrations = []schemaMigration{
	{version: 1, name: "base_schema", apply: applyBaseSchemaMigration},
	{version: 2, name: "tunnels_access_password_hash", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "tunnels", "access_password_hash", `ALTER TABLE tunnels ADD COLUMN access_password_hash TEXT NULL`)
	}},
	{version: 3, name: "tunnels_access_user", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "tunnels", "access_user", `ALTER TABLE tunnels ADD COLUMN access_user TEXT NULL`)
	}},
	{version: 4, name: "tunnels_access_mode", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "tunnels", "access_mode", `ALTER TABLE tunnels ADD COLUMN access_mode TEXT NULL`)
	}},
	{version: 5, name: "api_keys_tunnel_limit", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "api_keys", "tunnel_limit", `ALTER TABLE api_keys ADD COLUMN tunnel_limit INTEGER NOT NULL DEFAULT -1`)
	}},
	{version: 6, name: "temporary_domain_activity_index", apply: applyTemporaryDomainActivityMigration},
	{version: 7, name: "tunnels_waf_ignore_paths", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "tunnels", "waf_ignore_paths", `ALTER TABLE tunnels ADD COLUMN waf_ignore_paths TEXT NULL`)
	}},
	{version: 8, name: "published_sites", apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE published_sites (
			id TEXT PRIMARY KEY, api_key_id TEXT NOT NULL, hostname TEXT NOT NULL UNIQUE,
			created_at DATETIME NOT NULL, expires_at DATETIME NULL
		); CREATE INDEX idx_published_sites_key ON published_sites(api_key_id);`)
		return err
	}},
	{version: 9, name: "published_site_source", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "published_sites", "source_id", `ALTER TABLE published_sites ADD COLUMN source_id TEXT NOT NULL DEFAULT ''`)
	}},
	{version: 10, name: "published_site_content", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "published_sites", "content_id", `ALTER TABLE published_sites ADD COLUMN content_id TEXT NOT NULL DEFAULT ''`)
	}},
	{version: 11, name: "published_site_visitors", apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE published_site_visitors (
			site_id TEXT NOT NULL REFERENCES published_sites(id) ON DELETE CASCADE,
			fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32),
			PRIMARY KEY (site_id, fingerprint)
		) WITHOUT ROWID`)
		return err
	}},
	{version: 12, name: "published_site_ws", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "published_sites", "ws", `ALTER TABLE published_sites ADD COLUMN ws INTEGER NOT NULL DEFAULT 0`)
	}},
	{version: 13, name: "tunnel_domain_activity", apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
UPDATE domains AS d
SET last_seen_at = MAX(
	d.created_at,
	COALESCE(d.last_seen_at, d.created_at),
	COALESCE((SELECT MAX(t.connected_at) FROM tunnels t WHERE t.domain_id = d.id), d.created_at),
	COALESCE((SELECT MAX(t.disconnected_at) FROM tunnels t WHERE t.domain_id = d.id), d.created_at)
)
WHERE d.type = 'permanent_subdomain';

CREATE INDEX idx_domains_tunnel_last_seen ON domains(last_seen_at)
WHERE type IN ('temporary_subdomain', 'permanent_subdomain');

DROP TRIGGER trg_tunnels_update_domain_activity;
CREATE TRIGGER trg_tunnels_update_domain_activity
AFTER UPDATE OF state, connected_at, disconnected_at ON tunnels
BEGIN
	UPDATE domains
	SET last_seen_at = MAX(
		created_at,
		COALESCE(last_seen_at, created_at),
		COALESCE(NEW.connected_at, created_at),
		COALESCE(NEW.disconnected_at, created_at)
	)
	WHERE id = NEW.domain_id;
END;`)
		return err
	}},
	{version: 14, name: "published_site_owner_source", apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE INDEX idx_published_sites_owner_source ON published_sites(api_key_id, source_id)`)
		return err
	}},
	// Drop indexes no query needs; each costs a write on every insert and
	// update of its table. hostname and key_hash already have UNIQUE
	// autoindexes; tunnels(domain_id) and domains(type, status) are prefixes
	// of composite indexes; no query leads with domains(type, status, ...),
	// and the inactive-domain purge uses idx_domains_tunnel_last_seen.
	// ListExposures filters domains by owner, which had no index.
	// TestHotQueryPlansUseIndexes pins the resulting plans.
	{version: 15, name: "index_cleanup", apply: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
DROP INDEX IF EXISTS idx_domains_temp_inactive_last_seen;
DROP INDEX IF EXISTS idx_domains_type_status;
DROP INDEX IF EXISTS idx_domains_hostname;
DROP INDEX IF EXISTS idx_api_keys_hash;
DROP INDEX IF EXISTS idx_tunnels_domain_id;
CREATE INDEX IF NOT EXISTS idx_domains_api_key ON domains(api_key_id);`)
		return err
	}},
	// Service admin keys may manage operator-owned resources such as the
	// base-domain (root) site. Existing keys stay ordinary.
	{version: 16, name: "api_keys_admin", apply: func(ctx context.Context, tx *sql.Tx) error {
		return ensureColumn(ctx, tx, "api_keys", "is_admin", `ALTER TABLE api_keys ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0`)
	}},
}

func applyTemporaryDomainActivityMigration(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
UPDATE domains AS d
SET last_seen_at = MAX(
	d.created_at,
	COALESCE(d.last_seen_at, d.created_at),
	COALESCE((SELECT MAX(t.connected_at) FROM tunnels t WHERE t.domain_id = d.id), d.created_at),
	COALESCE((SELECT MAX(t.disconnected_at) FROM tunnels t WHERE t.domain_id = d.id), d.created_at)
)
WHERE d.type = 'temporary_subdomain';

CREATE INDEX IF NOT EXISTS idx_domains_temp_inactive_last_seen
ON domains(type, status, last_seen_at);

CREATE TRIGGER IF NOT EXISTS trg_tunnels_update_domain_activity
AFTER UPDATE OF state, connected_at, disconnected_at ON tunnels
WHEN NEW.is_temporary = 1
BEGIN
	UPDATE domains
	SET last_seen_at = MAX(
		created_at,
		COALESCE(last_seen_at, created_at),
		COALESCE(NEW.connected_at, created_at),
		COALESCE(NEW.disconnected_at, created_at)
	)
	WHERE id = NEW.domain_id;
END;`)
	return err
}

// Migrate creates all required tables and indexes if they do not already exist.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	applied_at DATETIME NOT NULL
)`); err != nil {
		return err
	}
	for _, migration := range schemaMigrations {
		if err := applySchemaMigration(ctx, s.db, migration); err != nil {
			return fmt.Errorf("schema migration %d (%s): %w", migration.version, migration.name, err)
		}
	}
	return nil
}

func applyBaseSchemaMigration(ctx context.Context, tx *sql.Tx) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS api_keys (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	key_hash TEXT NOT NULL UNIQUE,
	created_at DATETIME NOT NULL,
	revoked_at DATETIME NULL,
	tunnel_limit INTEGER NOT NULL DEFAULT -1
);
CREATE TABLE IF NOT EXISTS domains (
	id TEXT PRIMARY KEY,
	api_key_id TEXT NOT NULL,
	type TEXT NOT NULL,
	hostname TEXT NOT NULL UNIQUE,
	status TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	last_seen_at DATETIME NULL
);
CREATE TABLE IF NOT EXISTS tunnels (
	id TEXT PRIMARY KEY,
	api_key_id TEXT NOT NULL,
	domain_id TEXT NOT NULL,
	state TEXT NOT NULL,
	is_temporary INTEGER NOT NULL,
	client_meta TEXT NULL,
	access_user TEXT NULL,
	access_mode TEXT NULL,
	access_password_hash TEXT NULL,
	waf_ignore_paths TEXT NULL,
	connected_at DATETIME NULL,
	disconnected_at DATETIME NULL
);
CREATE TABLE IF NOT EXISTS connect_tokens (
	token TEXT PRIMARY KEY,
	tunnel_id TEXT NOT NULL,
	expires_at DATETIME NOT NULL,
	used_at DATETIME NULL
);
CREATE TABLE IF NOT EXISTS server_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domains_hostname ON domains(hostname);
CREATE INDEX IF NOT EXISTS idx_tunnels_state ON tunnels(state);
CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_domains_type_status ON domains(type, status);
CREATE INDEX IF NOT EXISTS idx_tunnels_domain_id ON tunnels(domain_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_domain_state ON tunnels(domain_id, state);
CREATE INDEX IF NOT EXISTS idx_tunnels_api_key_state ON tunnels(api_key_id, state);
CREATE INDEX IF NOT EXISTS idx_tunnels_domain_connected_at ON tunnels(domain_id, connected_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_connect_tokens_tunnel_id ON connect_tokens(tunnel_id);
CREATE INDEX IF NOT EXISTS idx_connect_tokens_expires_at ON connect_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_connect_tokens_used_at ON connect_tokens(used_at);
`
	_, err := tx.ExecContext(ctx, ddl)
	return err
}

func applySchemaMigration(ctx context.Context, db *sql.DB, migration schemaMigration) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	applied, err := schemaMigrationApplied(ctx, tx, migration.version)
	if err != nil {
		return err
	}
	if applied {
		return tx.Commit()
	}
	if err := migration.apply(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)`, migration.version, migration.name, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

func schemaMigrationApplied(ctx context.Context, tx *sql.Tx, version int) (bool, error) {
	var applied int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM schema_migrations WHERE version = ?`, version).Scan(&applied)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return false, err
}

func ensureColumn(ctx context.Context, tx *sql.Tx, table, column, ddl string) error {
	hasColumn, err := tableHasColumn(ctx, tx, table, column)
	if err != nil {
		return err
	}
	if hasColumn {
		return nil
	}
	_, err = tx.ExecContext(ctx, ddl)
	return err
}

func tableHasColumn(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	query := fmt.Sprintf("PRAGMA table_info(%s)", quoteSQLiteIdent(table))
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var (
			cid          int
			name         string
			columnType   string
			notNull      int
			defaultValue sql.NullString
			primaryKey   int
		)
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return false, err
		}
		if strings.EqualFold(strings.TrimSpace(name), strings.TrimSpace(column)) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func quoteSQLiteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
