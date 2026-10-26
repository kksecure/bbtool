package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"testing"
)

// TestIsConnError_MatchesConnectionFailures locks in the classifier
// stripTaintedValue/awaitHealthy depend on: it must catch every real
// connection-lost shape this project has actually hit (a stopped
// MySQL/MariaDB server, a dropped network) while leaving an ordinary
// query-level error alone -- misclassifying the latter would make a
// real bug retry forever instead of surfacing.
func TestIsConnError_MatchesConnectionFailures(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"bad conn sentinel", driver.ErrBadConn, true},
		{"net.OpError (dial failure)", &net.OpError{Op: "dial", Err: errors.New("connection refused")}, true},
		{"connection refused text", fmt.Errorf("dial tcp 127.0.0.1:3306: connectex: No connection could be made because the target machine actively refused it"), true},
		{"mysql server has gone away", errors.New("Error 2006: MySQL server has gone away"), true},
		{"broken pipe", errors.New("write: broken pipe"), true},
		{"ordinary duplicate key error", errors.New("Error 1062: Duplicate entry '1' for key 'PRIMARY'"), false},
		{"ordinary syntax error", errors.New("Error 1064: You have an error in your SQL syntax"), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isConnError(c.err); got != c.want {
				t.Errorf("isConnError(%v) = %v, want %v", c.err, got, c.want)
			}
		})
	}
}

// TestRetryingDB_HooksFireOnlyOnTransition locks in the exact contract
// Store.SetConnectivityHooks depends on: onUnavailable must fire once
// when the connection first goes down (never again while still down,
// so a sustained outage doesn't spam repeated alerts for every failed
// query), and onRestored must fire once when it comes back.
func TestRetryingDB_HooksFireOnlyOnTransition(t *testing.T) {
	var downCount, upCount int
	r := &retryingDB{
		onUnavailable: func(error) { downCount++ },
		onRestored:    func() { upCount++ },
	}

	r.markDown(errors.New("first failure"))
	r.markDown(errors.New("second failure while already down"))
	r.markDown(errors.New("third failure while already down"))
	if downCount != 1 {
		t.Errorf("onUnavailable fired %d times, want exactly 1", downCount)
	}
	if !r.isDown() {
		t.Error("expected isDown() to report true after markDown")
	}

	r.markUp()
	r.markUp() // a second, redundant markUp must not double-fire
	if upCount != 1 {
		t.Errorf("onRestored fired %d times, want exactly 1", upCount)
	}
	if r.isDown() {
		t.Error("expected isDown() to report false after markUp")
	}

	// A second outage after recovery must fire onUnavailable again --
	// this isn't a one-shot latch, it must track every transition.
	r.markDown(errors.New("second outage"))
	if downCount != 2 {
		t.Errorf("onUnavailable fired %d times across two outages, want 2", downCount)
	}
}

// TestRetryingDB_NonBackgroundContextFailsFast is the regression test
// for the real bug a live MySQL stop surfaced: a plain request context
// (no AllowBackgroundRetry -- exactly what api.go's r.Context() is)
// must fail FAST with ErrDatabaseUnavailable the moment the connection
// is known down, never block waiting for it to come back. The
// underlying database here is actually healthy the whole time (marking
// r.down=true directly, bypassing any real outage) specifically so a
// slow/hanging result would prove this test is broken, not that MySQL
// itself was unreachable.
func TestRetryingDB_NonBackgroundContextFailsFast(t *testing.T) {
	st := openTestStore(t)
	st.db.markDown(errors.New("simulated outage"))

	ctx := context.Background() // deliberately NOT AllowBackgroundRetry
	if _, err := st.db.ExecContext(ctx, "SELECT 1"); !errors.Is(err, ErrDatabaseUnavailable) {
		t.Errorf("ExecContext: expected ErrDatabaseUnavailable, got %v", err)
	}
	if _, err := st.db.QueryContext(ctx, "SELECT 1"); !errors.Is(err, ErrDatabaseUnavailable) {
		t.Errorf("QueryContext: expected ErrDatabaseUnavailable, got %v", err)
	}
}

// TestRetryingDB_BackgroundContextWaitsThenRecovers is
// TestRetryingDB_NonBackgroundContextFailsFast's counterpart: a
// background context (AllowBackgroundRetry, exactly what every scan's
// own root context carries -- see Orchestrator.start) must pre-emptively
// wait out a known-down connection instead of failing immediately. The
// underlying database is actually healthy, so the very first ping
// inside that wait succeeds and the real query then proceeds normally
// -- this proves the recovery path (isDown() -> ping -> markUp ->
// continue), not a real multi-second outage.
func TestRetryingDB_BackgroundContextWaitsThenRecovers(t *testing.T) {
	st := openTestStore(t)
	st.db.markDown(errors.New("simulated outage"))

	ctx := AllowBackgroundRetry(context.Background())
	var one int
	if err := st.db.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		t.Fatalf("expected the background context to recover and complete the query, got %v", err)
	}
	if one != 1 {
		t.Errorf("expected 1, got %d", one)
	}
	if st.db.isDown() {
		t.Error("expected isDown() to be false after the ping-based recovery")
	}
}
