// Package store persists scans, discovered assets, and findings in a
// MySQL/MariaDB database.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

type Store struct {
	db *retryingDB
	// liveInsertBytes bounds one multi-row live_requests INSERT, sized
	// from the server's own max_allowed_packet (see liveInsertBudget).
	liveInsertBytes int
	// disk stops Live Browser bodies being stored when the database's
	// drive runs low (see lowDiskFreeBytes).
	disk diskGuard
	// bodies caps Live Browser body bytes per scan (see defaultLiveBodyBudget).
	bodies bodyBudget
}

// sortableTimeLayout is time.RFC3339Nano with the fractional-seconds
// field forced to a fixed 9-digit width ("000000000") instead of
// RFC3339Nano's own variable-width "999999999" (which strips trailing
// zeros). Every timestamp this package WRITES uses this layout instead
// of time.RFC3339Nano directly.
//
// Found live: two timestamps a few nanoseconds apart, in real
// chronological order, can format to DIFFERENT-LENGTH strings under
// RFC3339Nano -- a value whose nanosecond component happens to end in
// one or more zeros loses those digits entirely (".5" instead of
// ".500000000") -- which breaks plain lexicographic string comparison
// (used directly in SQL, e.g. DeleteFindingsSince's own
// "created_at >= ?") for exactly the pairs of timestamps closest
// together in time. That's precisely the case Resume's interrupted-
// attempt cleanup cutoff depends on getting right: a finding
// persisted a few milliseconds before phase_started_at was stamped
// could sort AFTER it as a string even though it happened first,
// wrongly deleting a finding from an already-completed earlier phase
// instead of only the interrupted attempt's own.
//
// Parsing is unaffected and stays as time.Parse(time.RFC3339Nano, ...)
// everywhere in this package: it reads both the old variable-width
// strings already sitting in any existing database and the new fixed-
// width ones identically.
const sortableTimeLayout = "2006-01-02T15:04:05.000000000Z07:00"

func formatTime(t time.Time) string {
	return t.UTC().Format(sortableTimeLayout)
}

// hashURL returns the hex SHA-256 of url, used as scan_targets' dedup
// key -- see the CREATE TABLE comment on scan_targets for why a hash
// rather than the url itself.
func hashURL(url string) string {
	sum := sha256.Sum256([]byte(url))
	return hex.EncodeToString(sum[:])
}

var validDBName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// Open opens (creating the database and schema if necessary) the
// MySQL/MariaDB database identified by dsn, a github.com/go-sql-driver/
// mysql DSN, e.g. "root:@tcp(127.0.0.1:3306)/bbtool" for a local
// MySQL/MariaDB (phpMyAdmin's usual default: root, no password).
func Open(dsn string) (*Store, error) {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse mysql DSN: %w", err)
	}
	dbName := cfg.DBName
	if dbName == "" {
		return nil, fmt.Errorf("mysql DSN %q: missing a database name (e.g. \"user:pass@tcp(host:3306)/bbtool\")", dsn)
	}
	// dbName is interpolated directly into a CREATE DATABASE statement
	// below (MySQL doesn't accept a database name as a bind parameter),
	// so it's restricted to a safe identifier rather than quoted as if
	// it were untrusted input -- it comes from BBTOOL_DB, which only the
	// person running this server controls.
	if !validDBName.MatchString(dbName) {
		return nil, fmt.Errorf("mysql DSN: database name %q must contain only letters, digits, and underscores", dbName)
	}
	if cfg.Params == nil {
		cfg.Params = map[string]string{}
	}
	if _, ok := cfg.Params["charset"]; !ok {
		cfg.Params["charset"] = "utf8mb4"
	}

	// Connect without selecting a database first, so a database that
	// doesn't exist yet (a fresh MySQL/MariaDB install with nothing set
	// up in phpMyAdmin beyond the server itself) gets created
	// automatically instead of every subsequent query failing with
	// "Unknown database".
	rootCfg := *cfg
	rootCfg.DBName = ""
	rootDB, err := sql.Open("mysql", rootCfg.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("open mysql server: %w", err)
	}
	if err := rootDB.Ping(); err != nil {
		rootDB.Close()
		return nil, fmt.Errorf("connecting to mysql at %s: %w (is MySQL/MariaDB running and reachable at that host/port, and are the credentials correct?)", cfg.Addr, err)
	}
	_, err = rootDB.Exec("CREATE DATABASE IF NOT EXISTS `" + dbName + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
	rootDB.Close()
	if err != nil {
		return nil, fmt.Errorf("creating database %q: %w", dbName, err)
	}

	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("open mysql: %w", err)
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("connecting to mysql database %q: %w", dbName, err)
	}
	// MySQL/MariaDB's InnoDB engine locks at the row level, so
	// concurrently-writing scan modules no longer serialize behind one
	// global lock the way SQLite's single-writer model forced them to
	// (that's what produced "database is locked" errors under a scan
	// with many modules persisting findings at once) -- a real
	// connection pool is both safe and the actual fix, not just a
	// workaround absorbing contention with a busy-timeout.
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(10)
	// Recycle connections well under MySQL/MariaDB's default
	// wait_timeout (8h) so a connection the server has silently closed
	// while idle is never handed back out of the pool as if it were
	// still good.
	db.SetConnMaxLifetime(5 * time.Minute)

	s := &Store{db: &retryingDB{DB: db}}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	s.liveInsertBytes = liveInsertBudget(db)
	s.disk.dir = localDataDir(db)
	s.bodies.limit = liveBodyBudget()
	return s, nil
}

func (s *Store) Close() error {
	return s.db.DB.Close()
}

// SetConnectivityHooks wires callbacks for when the underlying MySQL/
// MariaDB connection is first observed to be down (onUnavailable, e.g.
// the server was stopped) and when it's confirmed reachable again
// (onRestored) -- see retryingDB's own doc comment for what actually
// waits out the outage. Both may be called concurrently from whichever
// goroutine's query happens to notice the state change first; both are
// safe to call with nil (no-op).
func (s *Store) SetConnectivityHooks(onUnavailable func(error), onRestored func()) {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	s.db.onUnavailable = onUnavailable
	s.db.onRestored = onRestored
}

// IsUnavailable reports whether the MySQL/MariaDB connection is
// currently known to be down -- used by the SSE handler (scanEvents)
// so a client connecting MID-outage still sees the "database
// unavailable" alert immediately, instead of only ever finding out via
// the down->up transition event (which a subscriber that joined after
// that transition already happened would otherwise miss entirely).
func (s *Store) IsUnavailable() bool {
	return s.db.isDown()
}

// migrate creates every table (idempotent via IF NOT EXISTS) and, for
// schema changes made after a table's initial release, adds the new
// column/index the same way -- MySQL 8.0.29+ and MariaDB 10.2.1+ both
// support "ADD COLUMN IF NOT EXISTS" / "CREATE INDEX IF NOT EXISTS"
// directly, so unlike the old SQLite version of this file, no
// duplicate-column/duplicate-key error-string matching is needed: a
// later schema change is just another statement appended to this
// function.
func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS scans (
	id               VARCHAR(40) PRIMARY KEY,
	target_domain    TEXT NOT NULL,
	scope_json       LONGTEXT NOT NULL,
	status           VARCHAR(32) NOT NULL,
	phase            VARCHAR(64) NOT NULL DEFAULT '',
	phase_started_at VARCHAR(40) NOT NULL DEFAULT '',
	error            TEXT NOT NULL,
	created_at       VARCHAR(40) NOT NULL,
	completed_at     VARCHAR(40)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS assets (
	id            BIGINT PRIMARY KEY AUTO_INCREMENT,
	scan_id       VARCHAR(40) NOT NULL,
	subdomain     VARCHAR(255) NOT NULL,
	resolved_ips  TEXT NOT NULL,
	http_status   INT NOT NULL DEFAULT 0,
	title         TEXT NOT NULL,
	tech_json     LONGTEXT NOT NULL,
	final_url     TEXT NOT NULL,
	ports_json    LONGTEXT NOT NULL,
	created_at    VARCHAR(40) NOT NULL,
	UNIQUE KEY uniq_scan_subdomain (scan_id, subdomain),
	KEY idx_assets_scan (scan_id),
	CONSTRAINT fk_assets_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		// evidence/raw_request/description are LONGTEXT (up to ~4GB each,
		// vs. a plain TEXT's 64KB) -- this is the table that actually held
		// the "large data" (sqlmap dumps, full raw HTTP requests/
		// responses, big evidence blobs) that made SQLite struggle.
		`CREATE TABLE IF NOT EXISTS findings (
	id            BIGINT PRIMARY KEY AUTO_INCREMENT,
	scan_id       VARCHAR(40) NOT NULL,
	asset_id      BIGINT,
	source        VARCHAR(128) NOT NULL,
	title         TEXT NOT NULL,
	severity      VARCHAR(32) NOT NULL,
	description   LONGTEXT NOT NULL,
	evidence      LONGTEXT NOT NULL,
	url           TEXT NOT NULL,
	exploited     TINYINT(1) NOT NULL DEFAULT 0,
	raw_request   LONGTEXT NOT NULL,
	created_at    VARCHAR(40) NOT NULL,
	KEY idx_findings_scan (scan_id),
	CONSTRAINT fk_findings_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
	CONSTRAINT fk_findings_asset FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		// url is unbounded TEXT (a form-derived or fuzzed URL can carry an
		// arbitrarily long query string) so it can't itself sit in a
		// PRIMARY KEY/UNIQUE index -- url_hash (a SHA-256 computed in Go,
		// see hashURL) stands in for it there instead.
		`CREATE TABLE IF NOT EXISTS scan_targets (
	scan_id  VARCHAR(40) NOT NULL,
	url      LONGTEXT NOT NULL,
	url_hash CHAR(64) NOT NULL,
	PRIMARY KEY (scan_id, url_hash),
	CONSTRAINT fk_scan_targets_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		// scan_host_progress records that scan_id's phase has FULLY
		// finished processing host -- see MarkHostPhaseDone's own doc
		// comment for why this exists (letting Resume skip already-
		// completed hosts within a phase, instead of only skipping whole
		// phases already completed).
		`CREATE TABLE IF NOT EXISTS scan_host_progress (
	scan_id      VARCHAR(40) NOT NULL,
	phase        VARCHAR(64) NOT NULL,
	host         VARCHAR(255) NOT NULL,
	completed_at VARCHAR(40) NOT NULL,
	PRIMARY KEY (scan_id, phase, host),
	CONSTRAINT fk_shp_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		// scan_logs persists every live "Activity" line a scan ever
		// logged -- before this table existed, o.log() only ever
		// published to the in-memory SSE hub, so a scan's whole activity
		// history vanished the instant its page was closed/refreshed,
		// and a resumed scan's Activity view started completely blank
		// even though the scan itself picked back up mid-progress. id
		// (not created_at) is the sort key the API/frontend page through,
		// since two lines logged in the same millisecond are otherwise
		// unorderable.
		// finding_screenshots holds at most one PNG proof-of-execution
		// screenshot per finding (xssverify's real headless-browser
		// confirmation) -- LONGBLOB for the same reason findings' own
		// text columns are LONGTEXT: a screenshot is real binary data,
		// not metadata that belongs squeezed into a size-limited column.
		`CREATE TABLE IF NOT EXISTS finding_screenshots (
	id            BIGINT PRIMARY KEY AUTO_INCREMENT,
	finding_id    BIGINT NOT NULL,
	mime_type     VARCHAR(50) NOT NULL DEFAULT 'image/png',
	data          LONGBLOB NOT NULL,
	created_at    VARCHAR(40) NOT NULL,
	UNIQUE KEY uniq_finding_screenshot (finding_id),
	CONSTRAINT fk_finding_screenshots_finding FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		// crawl_progress records the authenticated-crawl's own BFS
		// frontier for one (scan, host) -- every page already fully
		// processed (status='visited': navigated, onPageLoaded's checks
		// run, its own links discovered) and every page discovered but
		// not yet reached (status='queued'), in discovery order
		// (position). See authcrawl.CrawlResumeState's own doc comment
		// for why this exists: MarkHostPhaseDone/scan_host_progress above
		// only ever tracks a host as done or not-done as a whole, so a
		// scan cancelled or hung partway through one host's crawl (a
		// real, live-confirmed case, 2026-09-28: a hang on one page of a
		// large multi-app host) restarted that ENTIRE host's crawl from
		// its root on resume -- silently redoing every page already
		// crawled before the interruption, including whatever
		// domxss/uploadtest testing already ran against them. url is
		// unbounded TEXT (same reasoning as scan_targets), so url_hash
		// (SHA-256, computed in Go) stands in for it in the primary key.
		`CREATE TABLE IF NOT EXISTS crawl_progress (
	scan_id    VARCHAR(40) NOT NULL,
	host       VARCHAR(255) NOT NULL,
	url_hash   CHAR(64) NOT NULL,
	url        LONGTEXT NOT NULL,
	status     VARCHAR(16) NOT NULL,
	position   BIGINT NOT NULL DEFAULT 0,
	created_at VARCHAR(40) NOT NULL,
	PRIMARY KEY (scan_id, host, url_hash),
	KEY idx_crawl_progress_lookup (scan_id, host, status, position),
	CONSTRAINT fk_crawl_progress_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		// page_progress records that scanID's phase has FULLY finished
		// every check it runs against ONE page (host+url), independent
		// of crawl_progress (which only ever tracks authcrawl's own BFS
		// crawl, not the vuln phase's per-page check battery -- blindsqli/
		// cmdinjection/storedxss/reflectedxss/hpp/ssti/lfirce/csrf/... --
		// which iterates the SAME already-known page list a completely
		// different way and needs its own, separate granularity). Found
		// live (2026-09-29, a real scan against server.vulnapp.id):
		// scan_host_progress's own all-or-nothing tracking meant
		// resuming a scan mid-way through the vuln phase's own per-page
		// battery for one host (which can easily take many minutes per
		// page across a dozen+ check types) silently redid EVERY page
		// already fully checked, not just the one genuinely interrupted
		// mid-flight -- the identical class of gap crawl_progress closes
		// for authcrawl, generalized to whichever phase needs it next
		// (phase is a real column, not implied) rather than being
		// hardcoded to one.
		`CREATE TABLE IF NOT EXISTS page_progress (
	scan_id    VARCHAR(40) NOT NULL,
	phase      VARCHAR(64) NOT NULL,
	host       VARCHAR(255) NOT NULL,
	url_hash   CHAR(64) NOT NULL,
	url        LONGTEXT NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	PRIMARY KEY (scan_id, phase, host, url_hash),
	KEY idx_page_progress_lookup (scan_id, phase, host),
	CONSTRAINT fk_page_progress_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		`CREATE TABLE IF NOT EXISTS scan_logs (
	id         BIGINT PRIMARY KEY AUTO_INCREMENT,
	scan_id    VARCHAR(40) NOT NULL,
	message    LONGTEXT NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	KEY idx_scan_logs_scan (scan_id, id),
	CONSTRAINT fk_scan_logs_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		// check_progress is page_progress's finer-grained sibling: one
		// row per INDIVIDUAL check (blindsqli, cmdinjection, hpp, ssti,
		// storedxss, reflectedxss, lfirce, ssrf, xxe, log4shell,
		// hostheader, cachedeception, smuggling, nextjsog, nosqli,
		// sqliauthbypass, bizlogic, racecheck, ...) actually completed
		// against one page, rather than page_progress's own "every check
		// for this page is done" all-or-nothing unit. Exists specifically
		// to support the per-page Skip/Start-Again control: a page
		// skipped PARTWAY through its own battery has whatever checks
		// already ran recorded here individually, so "Start Again" only
		// re-runs whatever's left, not the whole page from scratch.
		// page_progress itself is unaffected -- it's only ever set once
		// ALL of a page's checks (including any that were skipped and
		// later resumed) genuinely finish.
		`CREATE TABLE IF NOT EXISTS check_progress (
	scan_id    VARCHAR(40) NOT NULL,
	phase      VARCHAR(64) NOT NULL,
	host       VARCHAR(255) NOT NULL,
	url_hash   CHAR(64) NOT NULL,
	check_name VARCHAR(64) NOT NULL,
	url        LONGTEXT NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	PRIMARY KEY (scan_id, phase, host, url_hash, check_name),
	KEY idx_check_progress_lookup (scan_id, phase, host, url_hash),
	CONSTRAINT fk_check_progress_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

		// page_skip records that a person explicitly asked, via the Live
		// Activity UI's own per-page Skip control, for NO further
		// vulnerability testing to happen against one page -- or, if the
		// skipped URL is itself a directory (ends in "/"), against
		// anything discovered under it either -- for the rest of this
		// scan. Checked between EVERY individual check in the
		// formchecks per-page battery and every domxss/upload sub-test
		// in the authcrawl crawl (not just once at the top of the page),
		// so a Skip clicked mid-battery/mid-crawl takes effect promptly:
		// whatever checks already completed (see check_progress) stay
		// recorded and their findings stay real, but every check not yet
		// reached simply never runs. This is one-way and permanent for
		// the rest of the scan -- there is no "Start Again" control, and
		// no code path ever deletes a row from this table.
		`CREATE TABLE IF NOT EXISTS page_skip (
	scan_id    VARCHAR(40) NOT NULL,
	host       VARCHAR(255) NOT NULL,
	url_hash   CHAR(64) NOT NULL,
	url        LONGTEXT NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	PRIMARY KEY (scan_id, host, url_hash),
	CONSTRAINT fk_page_skip_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
	}
	stmts = append(stmts, liveRequestsDDL)
	stmts = append(stmts, liveBodyUsageDDL)
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	// Added after the assets table's initial release. Checked via
	// information_schema rather than "ADD COLUMN IF NOT EXISTS", which
	// MariaDB supports but plain MySQL does not.
	if err := s.ensureColumn("assets", "tech_detail_json", "LONGTEXT NULL"); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	return nil
}

func (s *Store) ensureColumn(table, column, def string) error {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?`, table, column).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := s.db.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " " + def)
	return err
}

// ---- Scans ----

type Scan struct {
	ID           string     `json:"id"`
	TargetDomain string     `json:"targetDomain"`
	ScopeJSON    string     `json:"scopeJson"`
	Status       string     `json:"status"`
	Phase        string     `json:"phase"`
	Error        string     `json:"error,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
	CompletedAt  *time.Time `json:"completedAt,omitempty"`
	// PhaseStartedAt is when the CURRENT phase (Phase, above) last
	// started -- distinct from CreatedAt, which never changes across a
	// cancel/resume cycle. Exposed via the API so the dashboard can show
	// accurate "time in this phase" the instant a scan's detail page
	// loads, instead of only after the next live phase-change SSE event
	// fires -- without this, reopening or refreshing the page while a
	// scan sits mid-phase showed 0s elapsed (or, worse, let a viewer
	// mistake CreatedAt -- which CAN be hours old across several earlier
	// cancel/resume cycles -- for how long the CURRENT run has actually
	// been active. nil for a scan created before this column existed or
	// one that never made it past being created.
	PhaseStartedAt *time.Time `json:"phaseStartedAt,omitempty"`
}

const (
	StatusPending   = "pending"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
	// StatusError: the scan ran to the end but part of it failed (a tool
	// crashed/errored or could not run), so results are missing. The
	// scan's error field holds the full report. Never "completed".
	StatusError = "error"
)

func (s *Store) CreateScan(ctx context.Context, sc Scan) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO scans (id, target_domain, scope_json, status, phase, error, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sc.ID, sc.TargetDomain, sc.ScopeJSON, sc.Status, sc.Phase, sc.Error, formatTime(sc.CreatedAt))
	return err
}

// UpdateScanPhase records phase as the scan's current phase and stamps
// phase_started_at with now -- Resume reads that timestamp back (via
// GetScanPhaseStartedAt) to know the cutoff for cleaning up findings
// left behind by an interrupted attempt of that same phase, before
// re-running it.
func (s *Store) UpdateScanPhase(ctx context.Context, id, phase string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET phase = ?, phase_started_at = ? WHERE id = ?`,
		phase, formatTime(time.Now()), id)
	return err
}

// UpdateScanScope overwrites id's stored scope_json -- used by the
// "edit settings & resume" flow to persist an edited configuration
// onto the SAME scan record before continuing it, as opposed to
// Rescan (which leaves the original scan/scope untouched and creates
// a brand new scan record).
func (s *Store) UpdateScanScope(ctx context.Context, id, scopeJSON string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET scope_json = ? WHERE id = ?`, scopeJSON, id)
	return err
}

// GetScanPhaseStartedAt returns when id's current phase (scans.phase)
// last started. Returns the zero Time if the scan has no recorded
// phase start yet (a scan created before this column existed, or one
// that never got past being created).
func (s *Store) GetScanPhaseStartedAt(ctx context.Context, id string) (time.Time, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT phase_started_at FROM scans WHERE id = ?`, id).Scan(&raw)
	if err != nil {
		return time.Time{}, err
	}
	if raw == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, nil
	}
	return t, nil
}

// DeleteFindingsSince removes every NON-EXPLOITED finding recorded for
// scanID at or after since -- used by Resume to clean up findings an
// interrupted attempt of the phase being re-run already persisted, so
// resuming doesn't leave duplicates behind. Findings from phases that
// already fully completed (and are therefore skipped, not re-run) are
// untouched, since since is that phase's own start time, not an
// earlier one.
//
// exploited = 0 is a hard, permanent guard, not a tunable default: a
// finding this project already independently confirmed (Exploited:
// true -- real proof, not a guess, per this whole codebase's own
// confirmation discipline) is never invalidated by the SCAN later
// getting interrupted. Found live: resuming a single-host scan
// cancelled mid-"vuln"-phase wiped a real, already-confirmed SQL
// injection and reflected XSS finding, because the host hadn't been
// marked fully done for that phase yet -- the cleanup logic below
// treated "phase not finished for this host" as "every finding this
// phase produced for this host must be wrong," which doesn't follow:
// a confirmed vulnerability found by check #3 of 10 is exactly as real
// whether or not checks #4-10 ever got to run. The accepted cost is a
// possible duplicate if the same check re-confirms the same thing on
// re-run -- far preferable to silently destroying a real finding.
func (s *Store) DeleteFindingsSince(ctx context.Context, scanID string, since time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM findings WHERE scan_id = ? AND created_at >= ? AND exploited = 0`,
		scanID, formatTime(since))
	return err
}

// DeleteFindingsSinceExcept behaves exactly like DeleteFindingsSince
// (including its exploited = 0 guard -- see that doc comment), except
// it additionally preserves any NON-EXPLOITED finding attached to one
// of keepAssetIDs. Used by Resume for a phase with per-host progress
// tracking (see MarkHostPhaseDone): a host already marked done there
// is about to be SKIPPED on this resume, not regenerated, so deleting
// its findings would destroy them with nothing to replace them --
// this cleans up only the genuinely-incomplete host(s) whose attempt
// actually got interrupted. A finding with no asset at all (host-less
// domain-level checks like tickettrick, or a systemFinding) is still
// deleted -- those checks re-run unconditionally on every entry to
// their phase, so their old instance from the interrupted attempt IS a
// genuine future duplicate.
func (s *Store) DeleteFindingsSinceExcept(ctx context.Context, scanID string, since time.Time, keepAssetIDs []int64) error {
	if len(keepAssetIDs) == 0 {
		return s.DeleteFindingsSince(ctx, scanID, since)
	}
	placeholders := make([]string, len(keepAssetIDs))
	args := make([]any, 0, len(keepAssetIDs)+2)
	args = append(args, scanID, formatTime(since))
	for i, id := range keepAssetIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}
	query := `DELETE FROM findings WHERE scan_id = ? AND created_at >= ? AND exploited = 0 AND (asset_id IS NULL OR asset_id NOT IN (` +
		strings.Join(placeholders, ",") + `))`
	_, err := s.db.ExecContext(ctx, query, args...)
	return err
}

// AddScanTarget records url as an extra vulnerability-scan target
// discovered for scanID (a form-derived URL, a BOLA-role crawled page,
// an API-schema-derived endpoint, ...) -- persisted so a resumed scan
// that skips the phase which discovered it doesn't lose it from the
// eventual nuclei target list. Silently no-ops on a duplicate (same
// scan_id+url), which is expected: a resumed scan re-adds whatever a
// re-run phase rediscovers.
func (s *Store) AddScanTarget(ctx context.Context, scanID, url string) error {
	_, err := s.db.ExecContext(ctx, `INSERT IGNORE INTO scan_targets (scan_id, url, url_hash) VALUES (?, ?, ?)`,
		scanID, url, hashURL(url))
	return err
}

// ListScanTargets returns every extra target recorded for scanID via
// AddScanTarget, in no particular order.
func (s *Store) ListScanTargets(ctx context.Context, scanID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT url FROM scan_targets WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// MarkHostPhaseDone records that scanID's phase has FULLY finished
// processing host -- every check that phase runs against that host,
// not a partial attempt. Call this once, at the very end of a host's
// per-host work, right before moving on to the next host.
//
// Why this exists: before it, Resume only skipped whole PHASES already
// completed -- a scan interrupted partway through authcrawl's host
// list (say, 8 of 14 hosts already fully crawled) restarted the ENTIRE
// phase from host 1 on resume, silently redoing all 8 already-finished
// hosts' logins/crawls/DOM-XSS-testing from scratch. Found live, on a
// project that resumed the same scans many times over one long day.
// Idempotent (REPLACE INTO): re-marking an already-done host is a
// harmless no-op, which matters because a host CAN legitimately finish
// more than once across the life of a scan_id if it's ever reprocessed
// (e.g. an edit-and-resume that intentionally clears this phase's
// progress via ClearHostPhaseProgress below).
func (s *Store) MarkHostPhaseDone(ctx context.Context, scanID, phase, host string) error {
	_, err := s.db.ExecContext(ctx,
		`REPLACE INTO scan_host_progress (scan_id, phase, host, completed_at) VALUES (?, ?, ?, ?)`,
		scanID, phase, host, formatTime(time.Now()))
	return err
}

// CompletedHostsForPhase returns the set of hosts MarkHostPhaseDone has
// already recorded as fully finished for scanID+phase -- a resumed
// phase filters its own host list against this before starting, so it
// only (re)processes hosts NOT already in this set.
func (s *Store) CompletedHostsForPhase(ctx context.Context, scanID, phase string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host FROM scan_host_progress WHERE scan_id = ? AND phase = ?`, scanID, phase)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		out[host] = true
	}
	return out, rows.Err()
}

// ClearHostPhaseProgress wipes every MarkHostPhaseDone record for
// scanID+phase -- used only by the "edit settings & resume" flow when
// the edit actually affects this phase (earliestAffectedPhase pulled
// resumeFrom back to it): a host already marked done under the OLD
// settings (say, no credentials) must be reprocessed under the NEW
// ones (credentials just added) rather than being skipped as if
// nothing changed. A plain resume with no edits never calls this --
// that's the whole point of tracking progress in the first place.
// UnmarkHostPhaseDone undoes MarkHostPhaseDone for one host, so a resume
// processes it again.
func (s *Store) UnmarkHostPhaseDone(ctx context.Context, scanID, phase, host string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scan_host_progress WHERE scan_id = ? AND phase = ? AND host = ?`, scanID, phase, host)
	return err
}

// DeleteSystemNotes removes scanID's "system" findings with exactly
// these titles.
func (s *Store) DeleteSystemNotes(ctx context.Context, scanID string, titles []string) error {
	for _, t := range titles {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM findings WHERE scan_id = ? AND source = 'system' AND title = ?`, scanID, t); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ClearHostPhaseProgress(ctx context.Context, scanID, phase string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scan_host_progress WHERE scan_id = ? AND phase = ?`, scanID, phase)
	return err
}

// ---- Crawl progress (page-level authcrawl resume) ----

// MarkCrawlVisited records that url (part of scanID's crawl of host) has
// been FULLY processed -- navigated to, every onPageLoaded check already
// run against it, and its own links already discovered/enqueued. A
// resumed crawl skips anything recorded here entirely: it is never
// re-navigated to and never re-run through onPage/onPageLoaded, which is
// exactly what makes this a real, page-granular resume rather than the
// coarser all-or-nothing host tracking scan_host_progress provides.
// REPLACE INTO (not INSERT) deliberately: url may already be present as
// status='queued' (discovered but not yet visited) from an earlier
// attempt, and visiting it now must overwrite that row, not conflict
// with it -- same primary key either way (scan_id, host, url_hash).
func (s *Store) MarkCrawlVisited(ctx context.Context, scanID, host, url string) error {
	_, err := s.db.ExecContext(ctx,
		`REPLACE INTO crawl_progress (scan_id, host, url_hash, url, status, position, created_at) VALUES (?, ?, ?, ?, 'visited', 0, ?)`,
		scanID, host, hashURL(url), url, formatTime(time.Now()))
	return err
}

// MarkCrawlQueued records that url (part of scanID's crawl of host) has
// been discovered (a link found on some already-processed page) but not
// yet visited -- position preserves BFS discovery order so a resumed
// crawl's frontier comes back in the same order it would have been
// processed in originally. INSERT IGNORE deliberately: if url is
// already present -- as 'queued' from being discovered twice (a link
// repeated across several pages, the common case), or as 'visited'
// because processing raced ahead of this particular persistence call --
// this must be a silent no-op, never downgrading an already-'visited'
// row back to 'queued'.
func (s *Store) MarkCrawlQueued(ctx context.Context, scanID, host, url string, position int) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT IGNORE INTO crawl_progress (scan_id, host, url_hash, url, status, position, created_at) VALUES (?, ?, ?, ?, 'queued', ?, ?)`,
		scanID, host, hashURL(url), url, position, formatTime(time.Now()))
	return err
}

// CrawlResumeState returns everything a resumed crawl of scanID+host
// needs to pick back up exactly where an earlier, interrupted attempt
// left off: the set of pages already fully processed (visited, to skip
// entirely) and the pending frontier (queued, in original discovery
// order, to seed the BFS queue with instead of starting over from just
// the host's root). Both come back empty (never nil for queue, so a
// caller's `len(queue) > 0` check behaves the same as "never crawled
// before") when host has no recorded progress at all.
func (s *Store) CrawlResumeState(ctx context.Context, scanID, host string) (visited map[string]bool, queue []string, err error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT url, status FROM crawl_progress WHERE scan_id = ? AND host = ? ORDER BY status, position`,
		scanID, host)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	visited = map[string]bool{}
	for rows.Next() {
		var u, status string
		if err := rows.Scan(&u, &status); err != nil {
			return nil, nil, err
		}
		if status == "visited" {
			visited[u] = true
		} else {
			queue = append(queue, u)
		}
	}
	return visited, queue, rows.Err()
}

// HostsWithCrawlProgress returns every host in scanID with ANY recorded
// crawl_progress (fully done or only partway through) -- used by Resume
// to know which hosts' authcrawl-phase findings must survive its own
// interrupted-attempt cleanup: unlike scan_host_progress's all-or-
// nothing tracking, a host with partial page-level progress will NOT
// have its already-visited pages reprocessed on this resume (see
// CrawlResumeState), so their findings are not stale leftovers to purge
// -- they're the real, permanent result of work that will never run
// again. Only the single page that was genuinely in-flight at
// interruption time (never marked visited) gets reprocessed, and any
// duplicate finding that produces is the same accepted tradeoff
// DeleteFindingsSince's own doc comment already documents project-wide.
func (s *Store) HostsWithCrawlProgress(ctx context.Context, scanID string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT host FROM crawl_progress WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		out[host] = true
	}
	return out, rows.Err()
}

// ClearCrawlProgress wipes scanID+host's recorded crawl_progress --
// called once a host's authcrawl work is FULLY done (right alongside
// MarkHostPhaseDone), since scan_host_progress's own coarser tracking
// takes over from there and the page-level detail no longer serves any
// purpose (a fully-done host is skipped wholesale on any future resume,
// never re-crawled at all, page-level or otherwise).
func (s *Store) ClearCrawlProgress(ctx context.Context, scanID, host string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM crawl_progress WHERE scan_id = ? AND host = ?`, scanID, host)
	return err
}

// ClearAllCrawlProgress wipes EVERY host's recorded crawl_progress for
// scanID -- unlike ClearCrawlProgress (one host, called when that host's
// own work finishes normally), this is for the "edit settings & resume"
// flow: an edit that forces authcrawl to be redone (new credentials, a
// scope change, ...) must actually redo it for every host that isn't
// otherwise protected by scan_host_progress, not silently skip pages a
// stale pre-edit row still claims are already fully crawled.
func (s *Store) ClearAllCrawlProgress(ctx context.Context, scanID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM crawl_progress WHERE scan_id = ?`, scanID)
	return err
}

// ---- Page progress (page-level resume for a phase's own per-page work) ----

// MarkPageProgress records that scanID's phase has FULLY finished every
// check it runs against url (part of host) -- see page_progress's own
// migration comment for why this is a general, phase-parameterized
// mechanism rather than something specific to any one phase. REPLACE
// INTO: re-marking an already-done page (e.g. a later resume of the
// same interrupted attempt) is a harmless no-op.
func (s *Store) MarkPageProgress(ctx context.Context, scanID, phase, host, url string) error {
	_, err := s.db.ExecContext(ctx,
		`REPLACE INTO page_progress (scan_id, phase, host, url_hash, url, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		scanID, phase, host, hashURL(url), url, formatTime(time.Now()))
	return err
}

// CompletedPagesForPhase returns the set of page URLs MarkPageProgress
// has already recorded as fully done for scanID+phase+host -- a resumed
// phase filters its own per-page loop against this before starting, so
// it only (re)processes pages NOT already in this set.
func (s *Store) CompletedPagesForPhase(ctx context.Context, scanID, phase, host string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT url FROM page_progress WHERE scan_id = ? AND phase = ? AND host = ?`, scanID, phase, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, rows.Err()
}

// HostsWithPageProgress returns every host in scanID+phase with ANY
// recorded page_progress -- the page_progress counterpart to
// HostsWithCrawlProgress, used by Resume to know which hosts' findings
// for this phase must survive its own interrupted-attempt cleanup (see
// that function's own doc comment for the identical reasoning, applied
// to a different phase's own per-page work instead of authcrawl's BFS
// crawl).
func (s *Store) HostsWithPageProgress(ctx context.Context, scanID, phase string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT host FROM page_progress WHERE scan_id = ? AND phase = ?`, scanID, phase)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		out[host] = true
	}
	return out, rows.Err()
}

// ClearPageProgress wipes scanID+phase+host's recorded page_progress --
// called once that host's work for phase is FULLY done (right alongside
// MarkHostPhaseDone), for the identical reason ClearCrawlProgress clears
// crawl_progress: scan_host_progress's own coarser tracking takes over
// from there, and the page-level detail no longer serves any purpose.
func (s *Store) ClearPageProgress(ctx context.Context, scanID, phase, host string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM page_progress WHERE scan_id = ? AND phase = ? AND host = ?`, scanID, phase, host)
	return err
}

// ClearAllPageProgress is ClearAllCrawlProgress's counterpart for
// page_progress -- wipes every host's recorded progress for scanID+phase
// at once, for the identical "edit settings & resume" reasoning.
func (s *Store) ClearAllPageProgress(ctx context.Context, scanID, phase string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM page_progress WHERE scan_id = ? AND phase = ?`, scanID, phase)
	return err
}

// ---- Check progress (per-check granularity within one page, for Skip/Start-Again) ----

// MarkCheckProgress records that ONE individual check (e.g. "blindsqli",
// "cmdinjection") has fully finished against url -- see check_progress's
// own migration comment for why this exists alongside (not instead of)
// page_progress.
func (s *Store) MarkCheckProgress(ctx context.Context, scanID, phase, host, url, checkName string) error {
	_, err := s.db.ExecContext(ctx,
		`REPLACE INTO check_progress (scan_id, phase, host, url_hash, check_name, url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		scanID, phase, host, hashURL(url), checkName, url, formatTime(time.Now()))
	return err
}

// CompletedChecksForPage returns the set of check names MarkCheckProgress
// has already recorded as done for scanID+phase+host+url -- a resumed
// (or Start-Again'd) page's own battery consults this per check, so it
// only (re)runs whichever checks aren't already in this set.
func (s *Store) CompletedChecksForPage(ctx context.Context, scanID, phase, host, url string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT check_name FROM check_progress WHERE scan_id = ? AND phase = ? AND host = ? AND url_hash = ?`,
		scanID, phase, host, hashURL(url))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

// ClearCheckProgressForPage wipes every recorded check_progress row for
// scanID+phase+host+url -- called once that page's own page_progress is
// marked done (the per-check detail no longer serves any purpose once
// the whole page is finished) and available for a caller that wants a
// clean slate before re-running a page's full battery from scratch.
func (s *Store) ClearCheckProgressForPage(ctx context.Context, scanID, phase, host, url string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM check_progress WHERE scan_id = ? AND phase = ? AND host = ? AND url_hash = ?`,
		scanID, phase, host, hashURL(url))
	return err
}

// ---- Page skip (per-page Skip/Start-Again control) ----

// MarkPageSkipped records that a person asked, via the Live Activity
// UI's own per-page Skip control, for no further vulnerability testing
// against url for the rest of this scan -- see page_skip's own migration
// comment for exactly how this interacts with check_progress/page_progress.
func (s *Store) MarkPageSkipped(ctx context.Context, scanID, host, url string) error {
	_, err := s.db.ExecContext(ctx,
		`REPLACE INTO page_skip (scan_id, host, url_hash, url, created_at) VALUES (?, ?, ?, ?, ?)`,
		scanID, host, hashURL(url), url, formatTime(time.Now()))
	return err
}

// SkippedPagesForHost returns the set of page URLs currently marked
// skipped for scanID+host -- loaded once when a host's formchecks
// battery starts, so the per-check loop can consult an in-memory copy
// instead of a DB round trip before every single check (see
// Orchestrator's own in-memory skip-state cache for the live,
// mid-battery version of this same check).
func (s *Store) SkippedPagesForHost(ctx context.Context, scanID, host string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT url FROM page_skip WHERE scan_id = ? AND host = ?`, scanID, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, rows.Err()
}

// AllSkippedPages returns every page URL currently marked skipped for
// scanID, across every host -- what the Live Activity view's own
// initial page load hydrates its Skip/Start-Again button state from
// (the live SSE "page-skip" event covers every change from that point
// on, but a browser refresh needs this to know what's already skipped
// without waiting for a fresh event). A URL is unique to its own host
// already (it's an absolute URL), so the caller never needs the host
// half of page_skip's key just to answer "is this exact URL skipped".
func (s *Store) AllSkippedPages(ctx context.Context, scanID string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT url FROM page_skip WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, rows.Err()
}

// LogEntry is one persisted "Activity" line -- the same {message, at}
// shape the live SSE "log" event already carries, so the frontend can
// treat a page's initial history load and its ongoing live stream as
// the same type.
type LogEntry struct {
	Message string `json:"message"`
	At      int64  `json:"at"` // unix ms
}

// AddLog persists one Activity line for scanID. Called from the same
// place that publishes the live SSE "log" event, so the two can never
// drift apart -- see Orchestrator.logRaw.
func (s *Store) AddLog(ctx context.Context, scanID, message string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO scan_logs (scan_id, message, created_at) VALUES (?, ?, ?)`,
		scanID, message, formatTime(at))
	return err
}

// ListLogs returns Activity lines recorded for scanID, in the order
// they were logged -- used both to repopulate a scan's Activity view on
// page load/reload (previously always empty until the next live event)
// and, most importantly, across a cancel/resume cycle, where the whole
// point is picking a scan back up without losing the story of what
// already happened to it.
//
// limit <= 0 means "every line, no cap" (what every pre-existing
// caller/test here still means by ListLogs). limit > 0 returns at most
// the MOST RECENT `limit` lines, oldest-first within that window --
// found live (2026-10-04, a slice.bank.in scan whose own crawler-trap
// bug, since fixed, had piled up ~6 million scan_logs rows for one
// scan): an uncapped query here builds the entire multi-million-row
// result set in memory and JSON-marshals all of it, which a scan this
// large never finishes within any caller's request timeout, so the
// scan became permanently unviewable even after the underlying
// explosion bug was fixed -- a one-off bad scan's log volume shouldn't
// be able to make that scan's own page un-openable forever.
func (s *Store) ListLogs(ctx context.Context, scanID string, limit int) ([]LogEntry, error) {
	query := `SELECT message, created_at FROM scan_logs WHERE scan_id = ? ORDER BY id ASC`
	args := []any{scanID}
	if limit > 0 {
		query = `SELECT message, created_at FROM (SELECT message, created_at, id FROM scan_logs WHERE scan_id = ? ORDER BY id DESC LIMIT ?) AS recent ORDER BY id ASC`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LogEntry
	for rows.Next() {
		var message, createdAt string
		if err := rows.Scan(&message, &createdAt); err != nil {
			return nil, err
		}
		t, err := time.Parse(time.RFC3339Nano, createdAt)
		if err != nil {
			continue
		}
		out = append(out, LogEntry{Message: message, At: t.UnixMilli()})
	}
	return out, rows.Err()
}

func (s *Store) UpdateScanStatus(ctx context.Context, id, status, errMsg string) error {
	if status == StatusCompleted || status == StatusFailed || status == StatusCancelled || status == StatusError {
		_, err := s.db.ExecContext(ctx,
			`UPDATE scans SET status = ?, error = ?, completed_at = ? WHERE id = ?`,
			status, errMsg, formatTime(time.Now()), id)
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET status = ?, error = ? WHERE id = ?`, status, errMsg, id)
	return err
}

// MarkScanErrored turns a finished "completed" scan into StatusError with
// report as its error, keeping its original completion time.
func (s *Store) MarkScanErrored(ctx context.Context, id, report string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET status = ?, error = ? WHERE id = ? AND status = ?`,
		StatusError, report, id, StatusCompleted)
	return err
}

// RecoverInterruptedScans marks any scan left in "pending" or "running"
// as failed. Those states only make sense while an orchestrator
// goroutine is actively driving the scan; if the process restarted
// (crash, redeploy, dev iteration), no such goroutine exists any more
// and the scan would otherwise sit "running" forever with a dead SSE
// stream. Call this once at startup, before serving any requests.
func (s *Store) RecoverInterruptedScans(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scans SET status = ?, error = ?, completed_at = ? WHERE status IN (?, ?)`,
		StatusFailed, "interrupted: the server restarted while this scan was in progress",
		formatTime(time.Now()), StatusPending, StatusRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteScan permanently removes a scan and everything derived from
// it (assets, findings) via the schema's own ON DELETE CASCADE
// foreign keys. found is false if no scan with that id existed, so the
// caller can tell "already gone" apart from a real error.
func (s *Store) DeleteScan(ctx context.Context, id string) (found bool, err error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *Store) GetScan(ctx context.Context, id string) (Scan, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, target_domain, scope_json, status, phase, error, created_at, completed_at, phase_started_at FROM scans WHERE id = ?`, id)
	return scanRowToScan(row)
}

// FindActiveScanByDomain returns an already-running or pending scan
// for domain, if one exists -- used to block starting/resuming a
// second concurrent scan against the same target (same-domain scans
// running at once double the load on both this machine's resources
// and the target itself, with no coordination between them). Domain
// comparison is case-insensitive; found reports whether one exists.
func (s *Store) FindActiveScanByDomain(ctx context.Context, domain string) (sc Scan, found bool, err error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, target_domain, scope_json, status, phase, error, created_at, completed_at, phase_started_at FROM scans
		 WHERE LOWER(target_domain) = LOWER(?) AND status IN ('running', 'pending')
		 ORDER BY created_at DESC LIMIT 1`, domain)
	sc, err = scanRowToScan(row)
	if err == sql.ErrNoRows {
		return Scan{}, false, nil
	}
	if err != nil {
		return Scan{}, false, err
	}
	return sc, true, nil
}

func (s *Store) ListScans(ctx context.Context) ([]Scan, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, target_domain, scope_json, status, phase, error, created_at, completed_at, phase_started_at FROM scans ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Scan{} // never nil: the API serializes this straight to JSON and the frontend expects an array
	for rows.Next() {
		sc, err := scanRowToScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRowToScan(row rowScanner) (Scan, error) {
	var sc Scan
	var createdAt string
	var completedAt sql.NullString
	var phaseStartedAt string
	if err := row.Scan(&sc.ID, &sc.TargetDomain, &sc.ScopeJSON, &sc.Status, &sc.Phase, &sc.Error, &createdAt, &completedAt, &phaseStartedAt); err != nil {
		return Scan{}, err
	}
	sc.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	if completedAt.Valid {
		t, err := time.Parse(time.RFC3339Nano, completedAt.String)
		if err == nil {
			sc.CompletedAt = &t
		}
	}
	if phaseStartedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, phaseStartedAt); err == nil {
			sc.PhaseStartedAt = &t
		}
	}
	return sc, nil
}

// ---- Assets ----

type Asset struct {
	ID          int64  `json:"id"`
	ScanID      string `json:"scanId"`
	Subdomain   string `json:"subdomain"`
	ResolvedIPs string `json:"resolvedIps"`
	HTTPStatus  int    `json:"httpStatus"`
	Title       string `json:"title"`
	TechJSON    string `json:"techJson"`
	// TechDetailJSON is the display-grade fingerprint: a JSON array of
	// {name, version, source} with every version that was detected.
	// TechJSON stays the bare-name list internal checks match against.
	TechDetailJSON string    `json:"techDetailJson"`
	FinalURL       string    `json:"finalUrl"`
	PortsJSON      string    `json:"portsJson"`
	CreatedAt      time.Time `json:"createdAt"`
}

// UpsertAsset inserts a discovered subdomain, or updates it in place if
// probing has already recorded a row for it (e.g. live-probe results
// arriving after the initial subfinder insert).
func (s *Store) UpsertAsset(ctx context.Context, a Asset) (int64, error) {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO assets (scan_id, subdomain, resolved_ips, http_status, title, tech_json, tech_detail_json, final_url, ports_json, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE
	resolved_ips = CASE WHEN VALUES(resolved_ips) != '' THEN VALUES(resolved_ips) ELSE resolved_ips END,
	http_status  = CASE WHEN VALUES(http_status) != 0 THEN VALUES(http_status) ELSE http_status END,
	title        = CASE WHEN VALUES(title) != '' THEN VALUES(title) ELSE title END,
	tech_json    = CASE WHEN VALUES(tech_json) != '[]' THEN VALUES(tech_json) ELSE tech_json END,
	tech_detail_json = CASE WHEN VALUES(tech_detail_json) IS NOT NULL AND VALUES(tech_detail_json) != '[]' THEN VALUES(tech_detail_json) ELSE tech_detail_json END,
	final_url    = CASE WHEN VALUES(final_url) != '' THEN VALUES(final_url) ELSE final_url END,
	ports_json   = CASE WHEN VALUES(ports_json) != '[]' THEN VALUES(ports_json) ELSE ports_json END
`, a.ScanID, a.Subdomain, a.ResolvedIPs, a.HTTPStatus, a.Title, a.TechJSON, nullIfEmpty(a.TechDetailJSON), a.FinalURL, a.PortsJSON, formatTime(time.Now()))
	if err != nil {
		return 0, err
	}
	// Always look the row up explicitly rather than trusting
	// res.LastInsertId(): on a conflict that takes the DO UPDATE branch,
	// MySQL's LAST_INSERT_ID() reflects that branch's own quirky rules
	// (0, or the row's id, depending on whether any column actually
	// changed) rather than reliably naming the existing row, which then
	// risks a bogus findings.asset_id foreign key.
	var id int64
	err = s.db.QueryRowContext(ctx, `SELECT id FROM assets WHERE scan_id = ? AND subdomain = ?`, a.ScanID, a.Subdomain).Scan(&id)
	return id, err
}

func nullIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func (s *Store) ListAssets(ctx context.Context, scanID string) ([]Asset, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, scan_id, subdomain, resolved_ips, http_status, title, tech_json, COALESCE(tech_detail_json, '[]'), final_url, ports_json, created_at FROM assets WHERE scan_id = ? ORDER BY subdomain`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Asset{} // never nil: the API serializes this straight to JSON and the frontend expects an array
	for rows.Next() {
		var a Asset
		var createdAt string
		if err := rows.Scan(&a.ID, &a.ScanID, &a.Subdomain, &a.ResolvedIPs, &a.HTTPStatus, &a.Title, &a.TechJSON, &a.TechDetailJSON, &a.FinalURL, &a.PortsJSON, &createdAt); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAssetTechDetail returns one asset's stored tech_detail_json (the
// display-grade fingerprint), or "[]" if the row has none yet. Used to
// merge late-arriving JS-bundle library versions into the fingerprint
// the probe phase already recorded, without re-deriving the rest of it.
func (s *Store) GetAssetTechDetail(ctx context.Context, scanID, host string) (string, error) {
	var td sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT tech_detail_json FROM assets WHERE scan_id = ? AND subdomain = ?`, scanID, host).Scan(&td)
	if err != nil {
		return "", err
	}
	if !td.Valid || td.String == "" {
		return "[]", nil
	}
	return td.String, nil
}

// ---- Findings ----

type Finding struct {
	ID          int64  `json:"id"`
	ScanID      string `json:"scanId"`
	AssetID     *int64 `json:"assetId,omitempty"`
	Source      string `json:"source"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	URL         string `json:"url,omitempty"`
	Exploited   bool   `json:"exploited"`
	// RawRequest is the exact raw HTTP/1.1 request text (internal/
	// rawreq.Capture) that produced this finding, when the module that
	// found it was wired up to capture one -- "" for findings from
	// modules that aren't (yet), or that don't correspond to a single
	// HTTP request at all (e.g. a passive header-analysis finding).
	// Lets the "Send to Repeater" button replay the exact request into
	// Burp via its MCP server.
	RawRequest string `json:"rawRequest,omitempty"`
	// HasScreenshot reports whether a proof-of-execution screenshot
	// (see finding_screenshots/InsertFindingScreenshot) is attached --
	// the frontend fetches the actual image bytes separately, via its
	// own endpoint, only when this is true.
	HasScreenshot bool      `json:"hasScreenshot"`
	CreatedAt     time.Time `json:"createdAt"`
}

func (s *Store) InsertFinding(ctx context.Context, f Finding) (int64, error) {
	// Exact-duplicate suppression (scan-wide). Several checks legitimately
	// re-run against the same target across one scan -- the documented-API-
	// endpoint battery re-executes once per crawled page, a leaked secret/
	// token can appear in many JS bundles, a header weakness repeats on
	// every path -- and a BYTE-IDENTICAL finding (same source, title, URL,
	// severity, evidence, description AND exploited flag) adds no
	// information, only noise in the client's report. Found systemically
	// across historical scans (one AWS key ID reported 116x, one endpoint's
	// "no rate limiting" 8x, a confirmed injection 7x). The URL is part of
	// the identity, so two DIFFERENT pages that each genuinely load the same
	// vulnerable script, or the same class of bug at two distinct URLs, stay
	// two findings by design -- this only ever collapses findings a human
	// could not tell apart. Best-effort and index-backed (idx_findings_scan):
	// on the rare concurrent-insert race both rows may still land, which is
	// no worse than the pre-dedup behaviour, and a query error never blocks
	// recording the finding.
	var existingID int64
	derr := s.db.QueryRowContext(ctx, `
SELECT id FROM findings
WHERE scan_id = ? AND source = ? AND title = ? AND url = ? AND severity = ? AND exploited = ?
  AND evidence = ? AND description = ?
LIMIT 1`,
		f.ScanID, f.Source, f.Title, f.URL, f.Severity, f.Exploited, f.Evidence, f.Description).Scan(&existingID)
	if derr == nil && existingID != 0 {
		return existingID, nil // an identical finding is already recorded for this scan
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO findings (scan_id, asset_id, source, title, severity, description, evidence, url, exploited, raw_request, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ScanID, f.AssetID, f.Source, f.Title, f.Severity, f.Description, f.Evidence, f.URL, f.Exploited, f.RawRequest, formatTime(time.Now()))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateFindingResult updates an EXISTING finding row in place (severity/
// description/evidence/exploited), rather than inserting a new row --
// used by the automatic sqlmap hand-to-hand exploitation trigger to
// embed its real result directly into the SAME finding row a scan
// already produced, instead of creating a separate, disconnected
// "sqlmap:hoh-exploit" row the way the manual HtoH-E button does.
// Returns sql.ErrNoRows if id doesn't exist, so a caller can tell "the
// finding was deleted/never existed" apart from a real DB error.
func (s *Store) UpdateFindingResult(ctx context.Context, id int64, severity, description, evidence string, exploited bool) error {
	res, err := s.db.ExecContext(ctx, `
UPDATE findings SET severity = ?, description = ?, evidence = ?, exploited = ? WHERE id = ?`,
		severity, description, evidence, exploited, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SystemNote is one operational "system" finding (title + description).
type SystemNote struct {
	ScanID      string
	Title       string
	Description string
}

// ListSystemNotes returns the "system" findings of the scans with the
// given status (scanID "" = every such scan), oldest first -- cheap
// enough to run over all scans (no raw requests or evidence loaded).
func (s *Store) ListSystemNotes(ctx context.Context, scanID, status string) ([]SystemNote, error) {
	query := `SELECT f.scan_id, f.title, f.description FROM findings f JOIN scans sc ON sc.id = f.scan_id
WHERE f.source = 'system' AND sc.status = ?`
	args := []any{status}
	if scanID != "" {
		query += ` AND f.scan_id = ?`
		args = append(args, scanID)
	}
	query += ` ORDER BY f.created_at, f.id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SystemNote
	for rows.Next() {
		var n SystemNote
		if err := rows.Scan(&n.ScanID, &n.Title, &n.Description); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) ListFindings(ctx context.Context, scanID, severity string) ([]Finding, error) {
	query := `SELECT f.id, f.scan_id, f.asset_id, f.source, f.title, f.severity, f.description, f.evidence, f.url, f.exploited, f.raw_request, f.created_at,
	EXISTS(SELECT 1 FROM finding_screenshots fs WHERE fs.finding_id = f.id)
FROM findings f WHERE f.scan_id = ?`
	args := []any{scanID}
	if severity != "" {
		query += ` AND f.severity = ?`
		args = append(args, severity)
	}
	query += ` ORDER BY f.created_at`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Finding{} // never nil: the API serializes this straight to JSON and the frontend expects an array
	for rows.Next() {
		var f Finding
		var assetID sql.NullInt64
		var createdAt string
		// hasScreenshot is scanned into an int64 rather than straight
		// into f.HasScreenshot (bool): unlike findings.exploited (a
		// TINYINT(1) COLUMN, which this package already scans directly
		// into a bool elsewhere), this is a computed EXISTS(...)
		// expression, and driver-level type inference for a computed
		// boolean-ish column is less predictable than for a real column
		// -- scanning the definitely-numeric form and converting
		// explicitly avoids trusting that inference.
		var hasScreenshot int64
		if err := rows.Scan(&f.ID, &f.ScanID, &assetID, &f.Source, &f.Title, &f.Severity, &f.Description, &f.Evidence, &f.URL, &f.Exploited, &f.RawRequest, &createdAt, &hasScreenshot); err != nil {
			return nil, err
		}
		if assetID.Valid {
			v := assetID.Int64
			f.AssetID = &v
		}
		f.HasScreenshot = hasScreenshot != 0
		f.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
		out = append(out, f)
	}
	return out, rows.Err()
}

// GlobalStats is a read-only aggregate across every scan ever run --
// purely a dashboard summary (History.tsx's stat tiles + severity
// breakdown), never used to drive any scan behavior.
type GlobalStats struct {
	TotalScans         int            `json:"totalScans"`
	RunningScans       int            `json:"runningScans"`
	CompletedScans     int            `json:"completedScans"`
	TotalAssets        int            `json:"totalAssets"`
	TotalFindings      int            `json:"totalFindings"`
	ExploitedCount     int            `json:"exploitedCount"`
	FindingsBySeverity map[string]int `json:"findingsBySeverity"`
}

func (s *Store) GetGlobalStats(ctx context.Context) (GlobalStats, error) {
	var g GlobalStats
	g.FindingsBySeverity = map[string]int{}

	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM scans),
		(SELECT COUNT(*) FROM scans WHERE status = ?),
		(SELECT COUNT(*) FROM scans WHERE status = ?),
		(SELECT COUNT(*) FROM assets),
		(SELECT COUNT(*) FROM findings),
		(SELECT COUNT(*) FROM findings WHERE exploited = 1)`,
		StatusRunning, StatusCompleted,
	).Scan(&g.TotalScans, &g.RunningScans, &g.CompletedScans, &g.TotalAssets, &g.TotalFindings, &g.ExploitedCount)
	if err != nil {
		return GlobalStats{}, err
	}

	rows, err := s.db.QueryContext(ctx, `SELECT severity, COUNT(*) FROM findings GROUP BY severity`)
	if err != nil {
		return GlobalStats{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var sev string
		var count int
		if err := rows.Scan(&sev, &count); err != nil {
			return GlobalStats{}, err
		}
		g.FindingsBySeverity[sev] = count
	}
	return g, rows.Err()
}

// InsertFindingScreenshot attaches a proof-of-execution screenshot to
// an existing finding -- at most one per finding (see UNIQUE KEY
// uniq_finding_screenshot); a second call for the same finding
// overwrites rather than accumulating duplicates.
func (s *Store) InsertFindingScreenshot(ctx context.Context, findingID int64, mimeType string, data []byte) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO finding_screenshots (finding_id, mime_type, data, created_at) VALUES (?, ?, ?, ?)
ON DUPLICATE KEY UPDATE mime_type = VALUES(mime_type), data = VALUES(data), created_at = VALUES(created_at)`,
		findingID, mimeType, data, formatTime(time.Now()))
	return err
}

// InsertFindingScreenshotIfAbsent attaches data only when the finding has
// no screenshot yet -- for automatic evidence captures, which must never
// replace a proof-of-execution screenshot a module already stored.
// inserted=false when one already existed.
func (s *Store) InsertFindingScreenshotIfAbsent(ctx context.Context, findingID int64, mimeType string, data []byte) (inserted bool, err error) {
	res, err := s.db.ExecContext(ctx, `
INSERT IGNORE INTO finding_screenshots (finding_id, mime_type, data, created_at) VALUES (?, ?, ?, ?)`,
		findingID, mimeType, data, formatTime(time.Now()))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// GetFindingScreenshot returns the screenshot attached to findingID,
// if any -- found=false (not an error) when the finding has none.
func (s *Store) GetFindingScreenshot(ctx context.Context, findingID int64) (data []byte, mimeType string, found bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT data, mime_type FROM finding_screenshots WHERE finding_id = ?`, findingID).Scan(&data, &mimeType)
	if err == sql.ErrNoRows {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	return data, mimeType, true, nil
}
