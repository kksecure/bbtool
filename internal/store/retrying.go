package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

// ErrDatabaseUnavailable is returned immediately (never after an
// indefinite hang) by a query made on a plain, synchronous context --
// a REST API request driven directly by a person's browser action --
// while MySQL/MariaDB is down. See backgroundRetryKey's own doc
// comment for why this project deliberately does NOT make every caller
// wait out an outage: a scan's own background persistence should, a
// page load someone is actively sitting in front of should not.
var ErrDatabaseUnavailable = errors.New("database is currently unavailable (the MySQL/MariaDB connection is down) -- please wait a moment and try again")

// backgroundRetryKey marks a context as belonging to a long-running
// background operation (a scan's own orchestration, started via
// Orchestrator.start) that should PAUSE and wait out a MySQL/MariaDB
// outage rather than fail fast -- see retryingDB.awaitHealthy.
//
// Found live: the very first version of this outage-resilience feature
// applied that same indefinite wait to EVERY query without
// distinction, including the plain synchronous ones a browser tab's
// own page-load REST calls make -- stopping MySQL to test it made a
// simple "open this scan" request hang until the frontend's own 20s
// client-side timeout fired with a generic, unhelpful error, instead
// of failing fast with a clear one. A scan's background persistence
// (nobody is sitting watching one specific HTTP request/response cycle
// for it -- pausing it invisibly and resuming it is exactly the
// desired behavior) and a person's live browser request (they ARE
// sitting there, waiting on a response) need opposite handling, so
// this key distinguishes them: AllowBackgroundRetry is applied exactly
// once, to the root context every scan's orchestrator goroutine runs
// under, and inherited by everything that context derives (every
// persistFinding*/log call the scan makes) -- everything else (an API
// handler's r.Context()) stays fail-fast by default.
type backgroundRetryKey struct{}

// AllowBackgroundRetry marks ctx (and every context derived from it)
// as eligible to block and wait out a MySQL/MariaDB outage instead of
// failing fast -- see backgroundRetryKey's own doc comment for exactly
// which contexts this should and shouldn't be applied to.
func AllowBackgroundRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, backgroundRetryKey{}, true)
}

func allowsBackgroundRetry(ctx context.Context) bool {
	v, _ := ctx.Value(backgroundRetryKey{}).(bool)
	return v
}

// dbRetryInterval is how often a call waiting out a MySQL/MariaDB
// outage re-checks connectivity (a single lightweight PingContext) --
// frequent enough that a scan resumes within a few seconds of the
// database actually coming back, cheap enough to poll indefinitely.
const dbRetryInterval = 3 * time.Second

// retryingDB wraps *sql.DB so a MySQL/MariaDB outage (the server
// stopped, a network drop, ...) pauses the calling scan instead of
// failing it outright the instant the connection drops -- see the two
// concerns this was built for: (1) a scan silently losing findings it
// couldn't insert during a brief outage, and (2) the same outage
// surfacing as a confusing, unrelated-looking error instead of a clear
// "the database is unavailable" signal. onUnavailable/onRestored (see
// Store.SetConnectivityHooks) fire exactly once per transition, so the
// caller (the orchestrator, via cmd/server/main.go's wiring) can
// broadcast a live alert that appears the moment an outage starts and
// clears the moment it's confirmed resolved.
//
// Deliberately embeds *sql.DB rather than reimplementing its full
// surface: every method this package doesn't explicitly override below
// (Close, SetMaxOpenConns, migrate's own one-off Exec call, ...) is
// promoted straight through unchanged. Only the three methods every
// query in this package actually goes through -- ExecContext,
// QueryContext, QueryRowContext -- are overridden.
type retryingDB struct {
	*sql.DB

	mu            sync.Mutex
	down          bool
	onUnavailable func(error)
	onRestored    func()
}

// isDown reports the last-known connectivity state without any I/O --
// the fast-path check every override below makes first, so a healthy
// database (the overwhelming common case) pays nothing beyond one
// mutex lock per call.
func (r *retryingDB) isDown() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.down
}

// markDown flags the connection as down and fires onUnavailable, but
// only on the actual healthy->down transition -- every later call made
// while still down must never re-fire the alert.
func (r *retryingDB) markDown(cause error) {
	r.mu.Lock()
	wasDown := r.down
	r.down = true
	hook := r.onUnavailable
	r.mu.Unlock()
	if !wasDown && hook != nil {
		hook(cause)
	}
}

// markUp is markDown's mirror image for the down->healthy transition.
func (r *retryingDB) markUp() {
	r.mu.Lock()
	wasDown := r.down
	r.down = false
	hook := r.onRestored
	r.mu.Unlock()
	if wasDown && hook != nil {
		hook()
	}
}

// awaitHealthy blocks until a real ping succeeds, retrying every
// dbRetryInterval, or ctx is cancelled (a scan being stopped/the
// process shutting down must never be stuck waiting on a database that
// may never come back). cause is nil when this is a pre-emptive wait
// (isDown() was already true going in, from an earlier call's
// detection) rather than a fresh detection -- markDown handles either
// case identically (only the first call in a given outage actually
// fires the hook).
func (r *retryingDB) awaitHealthy(ctx context.Context, cause error) {
	r.markDown(cause)
	for {
		pingCtx, cancel := context.WithTimeout(ctx, dbRetryInterval)
		err := r.DB.PingContext(pingCtx)
		cancel()
		if err == nil {
			r.markUp()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(dbRetryInterval):
		}
	}
}

// isConnError reports whether err looks like the connection itself
// failed (server unreachable/stopped, network dropped) rather than an
// ordinary query-level failure (bad SQL, a constraint violation, a
// context deadline on an otherwise-healthy connection) -- deliberately
// conservative: misclassifying a real query bug as "the database is
// down" would make that bug retry forever instead of surfacing.
func isConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, mysql.ErrInvalidConn) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"connection refused", "no connection could be made", "dial tcp",
		"broken pipe", "bad connection", "invalid connection",
		"connection reset", "server has gone away",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func (r *retryingDB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	background := allowsBackgroundRetry(ctx)
	if r.isDown() {
		if !background {
			return nil, ErrDatabaseUnavailable
		}
		r.awaitHealthy(ctx, nil)
	}
	res, err := r.DB.ExecContext(ctx, query, args...)
	if isConnError(err) {
		if !background {
			r.markDown(err)
			return res, ErrDatabaseUnavailable
		}
		r.awaitHealthy(ctx, err)
		if ctx.Err() == nil {
			res, err = r.DB.ExecContext(ctx, query, args...)
		}
	}
	return res, err
}

func (r *retryingDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	background := allowsBackgroundRetry(ctx)
	if r.isDown() {
		if !background {
			return nil, ErrDatabaseUnavailable
		}
		r.awaitHealthy(ctx, nil)
	}
	rows, err := r.DB.QueryContext(ctx, query, args...)
	if isConnError(err) {
		if !background {
			r.markDown(err)
			return rows, ErrDatabaseUnavailable
		}
		r.awaitHealthy(ctx, err)
		if ctx.Err() == nil {
			rows, err = r.DB.QueryContext(ctx, query, args...)
		}
	}
	return rows, err
}

// QueryRowContext can only pre-emptively wait, never retry after the
// fact: unlike ExecContext/QueryContext, *sql.Row carries its error
// internally (surfaced only when the caller calls Scan) via a private
// struct this package has no way to construct, so there's no way to
// hand back a "retried" *sql.Row (or a synthetic ErrDatabaseUnavailable)
// the normal way. On a non-background context this simply skips the
// pre-emptive wait and delegates straight through -- exactly this
// package's pre-outage-resilience behavior, i.e. no regression, just no
// improvement either: the caller's later Scan() call fails fast with
// the real driver error on its own, which is the important property
// (never hangs), even without the friendlier ErrDatabaseUnavailable
// wrapping. Only a background context gets the pre-emptive wait.
func (r *retryingDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if r.isDown() && allowsBackgroundRetry(ctx) {
		r.awaitHealthy(ctx, nil)
	}
	return r.DB.QueryRowContext(ctx, query, args...)
}
