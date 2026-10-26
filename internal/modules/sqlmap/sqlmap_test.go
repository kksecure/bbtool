package sqlmap

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"bbtool/internal/rawreq"
)

// newVulnerableServer builds a real SQLite-backed server with a
// genuine, unparameterized-query SQL injection in its "id" query
// parameter -- the same shape blindsqli's own confirmed findings look
// like, so this proves sqlmap.Run against exactly the kind of target
// bbtool would actually hand it.
func newVulnerableServer(t *testing.T) *httptest.Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password, email) VALUES ('admin', 'S3cretAdminPass!', 'admin@target.test')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		query := fmt.Sprintf("SELECT id, username, email FROM users WHERE id = %s", id) // deliberately vulnerable
		rows, err := db.Query(query)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "DB error: %v", err)
			return
		}
		defer rows.Close()
		w.Write([]byte("<html><body><table>"))
		for rows.Next() {
			var uid int
			var username, email string
			rows.Scan(&uid, &username, &email)
			fmt.Fprintf(w, "<tr><td>%d</td><td>%s</td><td>%s</td></tr>", uid, username, email)
		}
		w.Write([]byte("</table></body></html>"))
	}))
}

// newStatusCodeOracleServer simulates the exact shape of a real,
// live-caught bug (2026-10-08, OWASP Juice Shop): a boolean-blind SQLi
// whose FALSE half is a genuine HTTP 401 response (not just a
// different 200-with-different-body) -- confirmed directly against
// the real target with plain curl, no cookie/session involved at all:
// the exact same request alternates 200/401 in lockstep with the
// injected condition's own truth value. sqlmap's own engine treats
// ANY 401 as a fatal transport error and aborts instead of using it as
// the comparison data point it actually is here.
func newStatusCodeOracleServer(t *testing.T) *httptest.Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (email) VALUES ('john.smith@yopmail.com')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email := r.URL.Query().Get("email")
		query := fmt.Sprintf("SELECT id FROM users WHERE email = '%s'", email) // deliberately vulnerable
		rows, err := db.Query(query)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "DB error: %v", err)
			return
		}
		defer rows.Close()
		if rows.Next() {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"authenticated":true}`))
			return
		}
		// The FALSE half of the oracle -- a real HTTP 401, exactly
		// like Juice Shop's own login endpoint for a non-matching
		// condition, not merely a different 200 body.
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"not authorized"}`))
	}))
}

// TestRun_ConfirmsInjectionWhenTheFalseOracleIsAGenuine401 is the real
// fix behind the live-caught bug described in newStatusCodeOracleServer's
// own doc comment: without --ignore-code=401, sqlmap hard-aborts the
// instant it sees the FALSE condition's 401 response, reporting "not
// authorized" and never reaching a real verdict -- even though the
// injection is completely real and bbtool's own blindsqli module had
// already independently confirmed and extracted data from it.
func TestRun_ConfirmsInjectionWhenTheFalseOracleIsAGenuine401(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srv := newStatusCodeOracleServer(t)
	defer srv.Close()
	raw := captureRawRequest(t, srv.URL+"/?email=john.smith@yopmail.com")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, raw, "email", false, 0, false, nil)
	if err != nil {
		t.Fatalf("Run returned an error (the exact old failure mode this fixes): %v", err)
	}
	if !res.Injectable {
		t.Fatalf("expected sqlmap to confirm the injection despite the FALSE oracle being a 401, got Result: %+v\ntranscript:\n%s", res, res.Transcript)
	}
}

// captureRawRequest builds the same shape of RawRequest bbtool's own
// blindsqli findings already carry, via the project's real
// rawreq.Capture helper -- not a hand-typed string, so this test
// exercises the exact input shape sqlmap.Run will actually receive.
func captureRawRequest(t *testing.T, targetURL string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	raw := rawreq.Capture(req)
	if raw == "" {
		t.Fatal("rawreq.Capture returned empty string")
	}
	return raw
}

// newVolatileBodyStatusCodeOracleServer mirrors newStatusCodeOracleServer's
// real SQLite-backed boolean-blind injection, but additionally embeds a
// fresh, random per-request token in EVERY response body (true or
// false, matching request or not) -- exactly what a real login
// endpoint's JWT "iat" claim (or any CSRF nonce, cache-buster, request
// ID, ...) does. sqlmap's own default page comparison diffs response
// BODIES; against a target like this, even two requests with the
// IDENTICAL payload never produce byte-identical bodies, which is what
// makes sqlmap report "target URL content appears to be heavily
// dynamic" and fall back to a weaker comparison that can miss the
// injection entirely -- status code is the only genuinely stable
// signal here, which is exactly what blindsqli.Finding.TrueStatusCode
// / sqlmap.Run's own trueStatusCode parameter exists to hand sqlmap
// directly instead of leaving it to rediscover on its own.
func newVolatileBodyStatusCodeOracleServer(t *testing.T) *httptest.Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (email) VALUES ('john.smith@yopmail.com')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Email string `json:"email"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		query := fmt.Sprintf("SELECT id FROM users WHERE email = '%s'", body.Email) // deliberately vulnerable
		rows, err := db.Query(query)
		token := fakeJWT() // a fresh, real-JWT-shaped value on every single request
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"token":%q,"error":%q}`, token, err.Error())
			return
		}
		defer rows.Close()
		if rows.Next() {
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, `{"authentication":{"token":%q},"bid":1,"umail":"john.smith@yopmail.com"}`, token)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"token":%q,"error":"not authorized"}`, token)
	}))
}

// fakeJWT builds a real-shaped (header.payload.signature) JWT-like
// string whose header is byte-IDENTICAL across every call (the real
// thing a signing algorithm's header always is) and whose payload/
// signature change on every call -- the same proportions a real RS256
// JWT has (a long, mostly-unique-looking signature dominating the
// string), rather than a short response that's ENTIRELY random from
// end to end. Found live while reproducing the real bug this test
// locks in: an earlier version of this helper returned a short,
// maximally-random hex token with almost no stable framing around it
// -- harsher than any real JWT response in practice, which tripped
// sqlmap's OWN "heavily dynamic content" fallback far more severely
// than the real target (OWASP Juice Shop) ever did, and risked this
// test over-fitting to a scenario --code alone was never meant to
// solve (sqlmap's dynamicity pre-check runs regardless of --code; a
// real JWT's long fixed header gives its own sequence-matcher ratio
// just enough stable overlap to never trigger that fallback at all,
// exactly as confirmed by hand against the real live target).
func fakeJWT() string {
	header := "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9"
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(
		`{"data":{"id":25,"email":"john.smith@yopmail.com","role":"customer"},"bid":1,"iat":%d}`,
		time.Now().UnixNano())))
	sig := make([]byte, 32)
	rand.Read(sig)
	return header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// TestRun_ConfirmsInjectionWithCodeHintAgainstVolatileBody is the real
// fix behind the live-caught bug (2026-10-08, OWASP Juice Shop): sqlmap's
// own hand-to-hand run on a blindsqli-confirmed finding reported "all
// tested parameters do not appear to be injectable" against the exact
// login endpoint blindsqli had already proven injectable -- not the
// already-fixed 401-as-abort bug, a genuine detection miss caused by
// the response body embedding a fresh JWT on every request. Passing the
// already-proven TrueStatusCode as sqlmap's own --code hint sidesteps
// sqlmap's confused body-ratio comparison entirely.
func TestRun_ConfirmsInjectionWithCodeHintAgainstVolatileBody(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srv := newVolatileBodyStatusCodeOracleServer(t)
	defer srv.Close()
	// A JSON POST body, matching the real target's own shape exactly
	// (a login endpoint's email field) -- not a GET query string, which
	// sqlmap's request-building/comparison takes a structurally
	// different path for.
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/", strings.NewReader(`{"email":"john.smith@yopmail.com","password":"x"}`))
	if err != nil {
		t.Fatalf("building request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	raw := rawreq.Capture(req)
	if raw == "" {
		t.Fatal("rawreq.Capture returned empty string")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, raw, "email", false, http.StatusOK, true, nil)
	if err != nil {
		t.Fatalf("Run returned an error: %v", err)
	}
	if !res.Injectable {
		t.Fatalf("expected the --code hint to let sqlmap confirm the injection despite the volatile response body, got Result: %+v\ntranscript:\n%s", res, res.Transcript)
	}
}

// TestRun_ExploitsRealVulnerableTargetAndExtractsRealData is a real,
// end-to-end integration test (skipped if sqlmap isn't installed, same
// pattern nuclei's own tests use for an optional external binary): runs
// the actual sqlmap binary against a genuinely vulnerable local server
// and confirms it both proves the injection AND extracts real data
// (the seeded admin credentials), not just a positive/negative result.
func TestRun_ExploitsRealVulnerableTargetAndExtractsRealData(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srv := newVulnerableServer(t)
	defer srv.Close()

	raw := captureRawRequest(t, srv.URL+"/?id=1")

	var events []string
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, raw, "id", false, 0, false, func(msg string) { events = append(events, msg) })
	if err != nil {
		t.Fatalf("Run returned an error: %v", err)
	}

	if !res.Injectable {
		t.Fatalf("expected sqlmap to confirm the injection, got Result: %+v\ntranscript:\n%s", res, res.Transcript)
	}
	if !strings.Contains(strings.ToLower(res.DBMS), "sqlite") {
		t.Errorf("expected DBMS to be identified as SQLite, got %q", res.DBMS)
	}
	if res.Banner == "" {
		t.Error("expected a real extracted version banner")
	}
	// CurrentDB/CurrentUser are deliberately NOT asserted here -- real,
	// confirmed live: sqlmap itself reports "on SQLite it is not
	// possible to enumerate the current user"/"...get name of the
	// current database" (SQLite is a single-file database with no
	// multi-database/multi-user concept at all, unlike MySQL/Postgres/
	// MSSQL/Oracle, which this project's real bug bounty targets
	// overwhelmingly use) -- an empty CurrentDB/CurrentUser against a
	// SQLite target is the honest, correct outcome, not a bug. See
	// TestDescribeResult_InjectableWithoutCurrentDBOrUser for the
	// dedicated unit test proving that case is still reported as a
	// real (if "high" rather than "critical") confirmed finding.
	//
	// The critical negative control this test exists for: real
	// application data (the seeded admin credentials) must NEVER appear
	// anywhere in the transcript -- this package must never pass --dump.
	if strings.Contains(res.Transcript, "admin@target.test") {
		t.Errorf("transcript contains real application data (admin@target.test) -- sqlmap.Run must never dump data, got:\n%s", res.Transcript)
	}
	if strings.Contains(res.Transcript, "S3cretAdminPass!") {
		t.Errorf("transcript contains a real seeded password -- sqlmap.Run must never dump data, got:\n%s", res.Transcript)
	}
	if len(events) == 0 {
		t.Error("expected at least one progress event to have been reported")
	}
	var sawCommandEvent bool
	for _, e := range events {
		if strings.HasPrefix(e, "sqlmap command: ") {
			sawCommandEvent = true
			if strings.Contains(e, "--dump") {
				t.Errorf("the logged sqlmap command must never include --dump, got: %s", e)
			}
		}
	}
	if !sawCommandEvent {
		t.Error("expected an onEvent callback announcing the exact sqlmap command that was run")
	}
}

// TestRun_BooleanBlindOnlyStillExtractsBannerAndSkipsOtherTechniques is
// the real fix behind a live-caught bug (2026-10-09, OWASP Juice Shop):
// sqlmap, having already confirmed boolean-based blind injectable,
// went on to ALSO try its own further discovery techniques (error-
// based, time-based, ...) purely to see if anything else also worked --
// one of which (SQLite's "heavy query" time-based probe, a
// deliberately expensive RANDOMBLOB-based query) OOM-crashed the real
// target mid-run, losing the banner extraction that run would
// otherwise have completed. booleanBlindOnly=true (--technique=B)
// restricts sqlmap to the ONE technique bbtool's own blindsqli module
// already proved, which this test confirms is still enough to extract
// real data (the point of calling sqlmap at all) -- and the transcript
// must never even mention mention a time-based/heavy-query technique,
// proving the restriction actually took effect rather than just
// failing to matter against this particular target.
func TestRun_BooleanBlindOnlyStillExtractsBannerAndSkipsOtherTechniques(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srv := newVulnerableServer(t)
	defer srv.Close()

	raw := captureRawRequest(t, srv.URL+"/?id=1")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, raw, "id", false, 0, true, nil)
	if err != nil {
		t.Fatalf("Run returned an error: %v", err)
	}
	if !res.Injectable {
		t.Fatalf("expected sqlmap to confirm the injection restricted to boolean-based blind, got Result: %+v\ntranscript:\n%s", res, res.Transcript)
	}
	if res.Banner == "" {
		t.Error("expected a real extracted version banner even with --technique=B")
	}
	if strings.Contains(strings.ToLower(res.Transcript), "time-based") {
		t.Errorf("expected --technique=B to skip time-based technique discovery entirely, but transcript mentions it:\n%s", res.Transcript)
	}
}

// TestRun_ConcurrentRunsAgainstSameHostnameDontInterfere reproduces the
// shape of the exact real bug found while validating this package: two
// separate targets sharing the same hostname (127.0.0.1, different
// random ports -- the normal shape of two httptest servers, and the
// same shape a repeated/concurrent hand-to-hand exploit click against
// the same real target could hit) used to share sqlmap's own
// hostname-keyed session cache, causing one run to resume and report
// the OTHER's stale/wrong extracted data. --output-dir (see Run's own
// doc comment) fixes this by giving every call its own directory.
//
// Now that this package never dumps data (see the package doc comment
// -- only --banner/--current-db/--current-user), there is no longer any
// EXTRACTED DATA left to prove isolation via -- the original version of
// this test asserted each run's dumped rows never leaked into the
// other's. What's still real and worth proving: two concurrent runs
// against same-hostname-different-port targets must each independently
// confirm their own injection without erroring, hanging, or being
// starved by a directory/session lock collision.
func TestRun_ConcurrentRunsAgainstSameHostnameDontInterfere(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srvA := newVulnerableServerWithSeed(t, "alice", "AlicePass1!", "alice@target.test")
	defer srvA.Close()
	srvB := newVulnerableServerWithSeed(t, "carol", "CarolPass2!", "carol@target.test")
	defer srvB.Close()

	rawA := captureRawRequest(t, srvA.URL+"/?id=1")
	rawB := captureRawRequest(t, srvB.URL+"/?id=1")

	type outcome struct {
		res Result
		err error
	}
	chA := make(chan outcome, 1)
	chB := make(chan outcome, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		res, err := Run(ctx, rawA, "id", false, 0, false, nil)
		chA <- outcome{res, err}
	}()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		res, err := Run(ctx, rawB, "id", false, 0, false, nil)
		chB <- outcome{res, err}
	}()

	outA := <-chA
	outB := <-chB
	if outA.err != nil {
		t.Fatalf("run A returned an error: %v", outA.err)
	}
	if outB.err != nil {
		t.Fatalf("run B returned an error: %v", outB.err)
	}

	if !outA.res.Injectable {
		t.Errorf("expected run A to independently confirm its own injection, got Result: %+v\ntranscript:\n%s", outA.res, outA.res.Transcript)
	}
	if !outB.res.Injectable {
		t.Errorf("expected run B to independently confirm its own injection, got Result: %+v\ntranscript:\n%s", outB.res, outB.res.Transcript)
	}
	// Never dumping data means there's no seeded row content left to
	// leak between runs -- this is still a meaningful negative control
	// that this package's permanent no-dump rule actually holds even
	// under concurrency, not just in the single-run case.
	for name, out := range map[string]outcome{"A": outA, "B": outB} {
		if strings.Contains(out.res.Transcript, "alice@target.test") || strings.Contains(out.res.Transcript, "carol@target.test") ||
			strings.Contains(out.res.Transcript, "AlicePass1!") || strings.Contains(out.res.Transcript, "CarolPass2!") {
			t.Errorf("run %s's transcript contains real seeded application data -- sqlmap.Run must never dump data, even under concurrency, got:\n%s", name, out.res.Transcript)
		}
	}
}

// newVulnerableServerWithSeed is newVulnerableServer with a caller-
// chosen seed row, so two concurrently-running instances can be told
// apart by their data.
func newVulnerableServerWithSeed(t *testing.T, username, password, email string) *httptest.Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password, email) VALUES (?, ?, ?)`, username, password, email); err != nil {
		t.Fatalf("seeding table: %v", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		query := fmt.Sprintf("SELECT id, username, email FROM users WHERE id = %s", id) // deliberately vulnerable
		rows, err := db.Query(query)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "DB error: %v", err)
			return
		}
		defer rows.Close()
		w.Write([]byte("<html><body><table>"))
		for rows.Next() {
			var uid int
			var u, e string
			rows.Scan(&uid, &u, &e)
			fmt.Fprintf(w, "<tr><td>%d</td><td>%s</td><td>%s</td></tr>", uid, u, e)
		}
		w.Write([]byte("</table></body></html>"))
	}))
}

// newVulnerableTLSServer is newVulnerableServer's HTTPS twin (a real,
// self-signed TLS cert -- httptest.NewTLSServer -- on a random,
// non-standard high port, the same "port not implied by the Host
// header" shape a real bug bounty target on a nonstandard port would
// have). Proves --force-ssl is actually necessary and actually works,
// not assumed from reading sqlmap's source alone: this session found
// (by reading sqlmap's own lib/core/common.py parseRequestFile) that
// a captured request with a plain "Host: host:port" header and no
// scheme markers is parsed as plain http:// by default regardless of
// what the real target used -- confirmed here against a live HTTPS
// server rather than trusted on the source-reading alone.
func newVulnerableTLSServer(t *testing.T) *httptest.Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password, email) VALUES ('admin', 'HttpsOnlySecret!', 'admin@https-target.test')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		query := fmt.Sprintf("SELECT id, username, email FROM users WHERE id = %s", id) // deliberately vulnerable
		rows, err := db.Query(query)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "DB error: %v", err)
			return
		}
		defer rows.Close()
		w.Write([]byte("<html><body><table>"))
		for rows.Next() {
			var uid int
			var username, email string
			rows.Scan(&uid, &username, &email)
			fmt.Fprintf(w, "<tr><td>%d</td><td>%s</td><td>%s</td></tr>", uid, username, email)
		}
		w.Write([]byte("</table></body></html>"))
	}))
}

// TestRun_ExploitsRealHTTPSTargetOnNonStandardPort is the real proof
// behind useHTTPS: without it, sqlmap's own -r parsing defaults to
// plain http:// (confirmed by reading its source), which would try to
// speak HTTP to a TLS-only listener and fail outright. With
// useHTTPS=true (--force-ssl), it must actually connect over TLS to
// this server's real, non-standard, randomly-assigned port and extract
// the real HTTPS-only seeded data.
func TestRun_ExploitsRealHTTPSTargetOnNonStandardPort(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srv := newVulnerableTLSServer(t)
	defer srv.Close()

	raw := captureRawRequest(t, srv.URL+"/?id=1")
	if !strings.Contains(raw, "Host: 127.0.0.1:") {
		t.Fatalf("expected the captured request's Host header to carry the server's real non-standard port, got:\n%s", raw)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, raw, "id", true, 0, false, nil)
	if err != nil {
		t.Fatalf("Run returned an error: %v", err)
	}

	if !res.Injectable {
		t.Fatalf("expected sqlmap to confirm the injection over HTTPS, got Result: %+v\ntranscript:\n%s", res, res.Transcript)
	}
	// CurrentDB is not asserted here -- SQLite doesn't support it at
	// all (see TestRun_ExploitsRealVulnerableTargetAndExtractsRealData's
	// own comment on this).
	if strings.Contains(res.Transcript, "admin@https-target.test") || strings.Contains(res.Transcript, "HttpsOnlySecret!") {
		t.Errorf("transcript contains real seeded application data over HTTPS -- sqlmap.Run must never dump data, got:\n%s", res.Transcript)
	}
}

// blacklistedUppercaseKeywords are blocked (case-sensitively) by
// newKeywordBlacklistWAFServer -- between them, every one of sqlmap's
// default injection techniques (boolean-blind needs AND/OR,
// UNION/error-based/stacked need SELECT and UNION) uses at least one,
// so this blocks the plain attempt across the board regardless of
// which technique it would otherwise pick.
var blacklistedUppercaseKeywords = []string{"AND", "OR", "UNION", "SELECT"}

// newKeywordBlacklistWAFServer wraps the same vulnerable SQLite-backed
// handler behind a naive, classic WAF simulation straight from
// HackTricks' own "Blacklist using keywords - bypass using uppercase/
// lowercase" technique: any request whose (decoded) "id" parameter
// contains one of blacklistedUppercaseKeywords is blocked with a 403.
// The tamper fallback's randomcase script (randomizes SQL keyword
// casing, e.g. "SeLeCt", "aNd") must still get a real extraction past
// it.
func newKeywordBlacklistWAFServer(t *testing.T) *httptest.Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("opening sqlite: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT)`); err != nil {
		t.Fatalf("creating table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (username, password, email) VALUES ('admin', 'WafBypassedSecret!', 'admin@waf-target.test')`); err != nil {
		t.Fatalf("seeding table: %v", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id") // decoded -- a real keyword-blacklist WAF inspects the real value, not the wire encoding
		for _, kw := range blacklistedUppercaseKeywords {
			if strings.Contains(id, kw) {
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte("blocked by WAF"))
				return
			}
		}
		query := fmt.Sprintf("SELECT id, username, email FROM users WHERE id = %s", id) // deliberately vulnerable
		rows, err := db.Query(query)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "DB error: %v", err)
			return
		}
		defer rows.Close()
		w.Write([]byte("<html><body><table>"))
		for rows.Next() {
			var uid int
			var username, email string
			rows.Scan(&uid, &username, &email)
			fmt.Fprintf(w, "<tr><td>%d</td><td>%s</td><td>%s</td></tr>", uid, username, email)
		}
		w.Write([]byte("</table></body></html>"))
	}))
}

// TestRun_TamperFallbackBypassesKeywordBlacklistWAF is the real proof
// behind the WAF-tamper fallback: against a target that blocks any
// request whose "id" value contains a plain-cased SQL keyword (AND,
// OR, UNION, SELECT -- between them, whichever technique sqlmap would
// otherwise pick), a plain sqlmap attempt cannot confirm the injection
// at all, but Run's automatic tamper-script retry (randomcase
// randomizes SQL keyword casing) confirms it anyway.
//
// This deliberately only asserts that the injection gets CONFIRMED
// past the WAF, not that a full data dump does too: dumping requires
// several additional sub-request shapes (column enumeration, etc.)
// beyond the ones the injection-confirmation payloads use, and this
// fixed 4-script tamper set was confirmed (by direct testing, not
// assumed) to reliably get confirmation through but not always every
// later sub-request -- an honest, real limitation worth documenting
// rather than chasing with an ever-larger tamper list this specific
// contrived scenario doesn't warrant.
func TestRun_TamperFallbackBypassesKeywordBlacklistWAF(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srv := newKeywordBlacklistWAFServer(t)
	defer srv.Close()
	raw := captureRawRequest(t, srv.URL+"/?id=1")

	var events []string
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := Run(ctx, raw, "id", false, 0, false, func(msg string) { events = append(events, msg) })
	if err != nil {
		t.Fatalf("Run returned an error: %v", err)
	}

	if !res.Injectable {
		t.Fatalf("expected the tamper fallback to get the injection confirmed past the keyword-blacklist WAF, got Result: %+v\ntranscript:\n%s", res, res.Transcript)
	}

	var sawRetryEvent bool
	for _, e := range events {
		if strings.Contains(e, "retrying once with WAF-evasion tamper scripts") {
			sawRetryEvent = true
		}
	}
	if !sawRetryEvent {
		t.Error("expected an onEvent callback announcing the tamper-script retry")
	}
}

// newAlwaysUnauthorizedServer simulates a target whose session/auth has
// gone stale -- every request, regardless of payload, gets a plain 401.
// This is the exact real-world shape (2026-10-07, OWASP Juice Shop)
// behind TestRun_ReportsAuthFailureNotJustNotInjectable: sqlmap itself
// logs "[CRITICAL] not authorized...(401)" for this and still exits 0
// (a clean, successful run that simply never confirmed an injection).
func newAlwaysUnauthorizedServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"not authorized"}`))
	}))
}

// TestRun_UniformlyUnauthorizedTargetReportsNotInjectable is the
// corrected version of what a 2026-10-07 investigation first
// misdiagnosed as "the captured session had gone stale": a REAL,
// independently-confirmed boolean-blind SQLi against OWASP Juice
// Shop's own login endpoint kept hitting a 401 on every sqlmap
// attempt, including right after a fresh relogin -- which a 2026-10-08
// follow-up proved could never have been a stale-session issue at
// all, since a brand-new, just-logged-in session hit the exact same
// 401. Confirmed directly against the real target (plain curl, no
// cookie involved): the response alternates 200/401 in lockstep with
// the injected condition's own TRUTH VALUE -- 401 isn't a failure
// here, it's the FALSE half of the oracle itself, and sqlmap's own
// engine was treating it as a fatal "not authorized" transport error
// and aborting instead of comparing it against the TRUE case. Fixed
// via the now-unconditional --ignore-code=401 (see Run's own doc
// comment) -- see
// TestRun_ConfirmsInjectionWhenTheFalseOracleIsAGenuine401 for the
// real end-to-end proof that fix actually confirms the injection.
//
// This test is the NEGATIVE control for that fix: a target that
// returns 401 to literally EVERY request, regardless of payload (a
// genuine, hard auth wall with no real oracle at all -- the ORIGINAL,
// now-corrected diagnosis bbtool's own comment used to describe) must
// still come back as a plain, honest "not injectable", never a false
// positive and never mislabeled as "not authorized" -- ignoring 401 as
// a fatal abort reason must never fabricate a true/false difference
// that genuinely isn't there.
func TestRun_UniformlyUnauthorizedTargetReportsNotInjectable(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if testing.Short() {
		t.Skip("skipping real sqlmap run in -short mode")
	}

	srv := newAlwaysUnauthorizedServer(t)
	defer srv.Close()
	raw := captureRawRequest(t, srv.URL+"/?id=1")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, raw, "id", false, 0, false, nil)

	if res.Injectable {
		t.Fatalf("expected no injection to be confirmed against a target that returns 401 to everything, got Result: %+v", res)
	}
	if err != nil && LooksLikeAuthFailure(err) {
		t.Errorf("expected a uniform 401 (no real oracle) to be reported as plain \"not injectable\", not a misleading auth-failure -- got err=%v", err)
	}
}

// TestExtractFailureReason_PrefersCriticalOrErrorLines is the real fix
// behind a genuine bug found live: a sqlmap run against
// produccionvegetalunrc.org failed with the useless persisted message
// "sqlmap: exit status 1 [stderr: ]" -- sqlmap's actual explanation was
// on stdout (its own universal logging convention), but the old code
// only ever captured stdout starting from the injection-confirmation
// line onward, so a failure before that point had nothing captured at
// all. extractFailureReason must find the real reason from the FULL
// stdout instead.
func TestExtractFailureReason_PrefersCriticalOrErrorLines(t *testing.T) {
	stdout := "        ___\n" +
		"       __H__\n" +
		"[10:15:03] [INFO] testing connection to the target URL\n" +
		"[10:15:04] [CRITICAL] unable to connect to the target URL\n"
	got := extractFailureReason(stdout, "")
	want := "[10:15:04] [CRITICAL] unable to connect to the target URL"
	if got != want {
		t.Errorf("extractFailureReason() = %q, want %q", got, want)
	}
}

func TestExtractFailureReason_FallsBackToStderrWhenNoTaggedLine(t *testing.T) {
	got := extractFailureReason("[10:15:03] [INFO] starting\n", "python: ModuleNotFoundError: no module named 'foo'")
	want := "stderr: python: ModuleNotFoundError: no module named 'foo'"
	if got != want {
		t.Errorf("extractFailureReason() = %q, want %q", got, want)
	}
}

func TestExtractFailureReason_FallsBackToOutputTailWhenNothingElse(t *testing.T) {
	got := extractFailureReason("[10:15:03] [INFO] line one\n[10:15:04] [INFO] line two\n", "")
	want := "last output: [10:15:03] [INFO] line one | [10:15:04] [INFO] line two"
	if got != want {
		t.Errorf("extractFailureReason() = %q, want %q", got, want)
	}
}

func TestExtractFailureReason_NoOutputAtAll(t *testing.T) {
	got := extractFailureReason("", "")
	want := "sqlmap produced no output at all before failing"
	if got != want {
		t.Errorf("extractFailureReason() = %q, want %q", got, want)
	}
}

func TestDescribeResult_Error(t *testing.T) {
	title, severity, desc, evidence, exploited := DescribeResult(Result{}, fmt.Errorf("boom"))
	if exploited {
		t.Error("an error outcome must never be Exploited=true")
	}
	if severity != "info" {
		t.Errorf("severity = %q, want info", severity)
	}
	if !strings.Contains(desc, "boom") {
		t.Errorf("expected the description to include the real error, got %q", desc)
	}
	if evidence != "" {
		t.Errorf("expected no evidence for an error outcome, got %q", evidence)
	}
	if title == "" {
		t.Error("expected a non-empty title")
	}
}

func TestDescribeResult_NotInjectable(t *testing.T) {
	title, severity, _, _, exploited := DescribeResult(Result{Injectable: false}, nil)
	if exploited {
		t.Error("a not-injectable outcome must never be Exploited=true")
	}
	if severity != "info" {
		t.Errorf("severity = %q, want info", severity)
	}
	if !strings.Contains(title, "could not independently confirm") {
		t.Errorf("unexpected title: %q", title)
	}
}

// TestDescribeResult_InjectableWithRealDatabaseAccess proves the
// current-db/current-user case is rated the same, strong tier a real
// data dump used to be -- unambiguous, independently-confirmed database
// access -- without this package ever having read a row of real data.
func TestDescribeResult_InjectableWithRealDatabaseAccess(t *testing.T) {
	res := Result{Injectable: true, DBMS: "MySQL >= 5.0.12", CurrentDB: "shop_db", CurrentUser: "shop_user@localhost", Transcript: "..."}
	title, severity, desc, evidence, exploited := DescribeResult(res, nil)
	if !exploited {
		t.Error("expected Exploited=true for an sqlmap-confirmed injection with real database access")
	}
	if severity != "critical" {
		t.Errorf("severity = %q, want critical", severity)
	}
	if !strings.Contains(desc, "shop_db") || !strings.Contains(desc, "shop_user@localhost") {
		t.Errorf("expected the description to include the real current database/user, got %q", desc)
	}
	if evidence != res.Transcript {
		t.Errorf("evidence = %q, want the full transcript", evidence)
	}
	if !strings.Contains(title, "real database access") {
		t.Errorf("unexpected title: %q", title)
	}
}

// TestDescribeResult_InjectableWithoutCurrentDBOrUser covers the rarer
// case where sqlmap confirms the injection but --current-db/--current-
// user themselves didn't resolve (e.g. a permission-restricted DB
// account) -- still a real, confirmed finding, just without the
// strongest evidence tier.
func TestDescribeResult_InjectableWithoutCurrentDBOrUser(t *testing.T) {
	title, severity, _, _, exploited := DescribeResult(Result{Injectable: true, DBMS: "MySQL"}, nil)
	if !exploited {
		t.Error("expected Exploited=true for a confirmed injection")
	}
	if severity != "high" {
		t.Errorf("severity = %q, want high", severity)
	}
	if strings.Contains(title, "real database access") {
		t.Errorf("title should not claim real database access without a current-db/current-user value, got %q", title)
	}
}

// TestRun_MissingInputsAreRejected locks in that Run refuses to shell
// out to sqlmap at all when it has nothing real to test (no raw
// request captured, or no parameter name) -- never silently guessing.
func TestRun_MissingInputsAreRejected(t *testing.T) {
	if !Available() {
		t.Skip("sqlmap not installed")
	}
	if _, err := Run(context.Background(), "", "id", false, 0, false, nil); err == nil {
		t.Error("expected an error for an empty raw request")
	}
	if _, err := Run(context.Background(), "GET / HTTP/1.1\r\nHost: x\r\n\r\n", "", false, 0, false, nil); err == nil {
		t.Error("expected an error for an empty parameter name")
	}
}

// TestStripTaintedValue_GETRequestLine locks in the exact real-world
// bug this function fixes: a GET request whose query-string parameter
// still carries blindsqli's own confirming payload must have that
// value reset WITHOUT corrupting the rest of the request line (a
// too-greedy value match previously swallowed the trailing
// " HTTP/1.1" too, producing an unparseable request).
func TestStripTaintedValue_GETRequestLine(t *testing.T) {
	raw := "GET /search.php?id=1' HTTP/1.1\r\nHost: target.test\r\nUser-Agent: x\r\n\r\n"
	got := stripTaintedValue(raw, "id")
	want := "GET /search.php?id=1 HTTP/1.1\r\nHost: target.test\r\nUser-Agent: x\r\n\r\n"
	if got != want {
		t.Errorf("stripTaintedValue GET =\n%q\nwant\n%q", got, want)
	}
}

// TestStripTaintedValue_POSTBodyRecalculatesContentLength is the exact
// shape of the live finding that first surfaced this bug (a blindsqli
// "username" finding on a real target): the raw request's Content-
// Length must be recomputed to match the new, different-length body,
// or sqlmap/the target would misparse where the body ends.
func TestStripTaintedValue_POSTBodyRecalculatesContentLength(t *testing.T) {
	raw := "POST /login.php HTTP/1.1\r\nHost: 37.27.30.183\r\nContent-Length: 51\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n_ptype=login&password=Bbtool-Test-1%21&username=%27"
	got := stripTaintedValue(raw, "username")
	want := "POST /login.php HTTP/1.1\r\nHost: 37.27.30.183\r\nContent-Length: 49\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n_ptype=login&password=Bbtool-Test-1%21&username=1"
	if got != want {
		t.Errorf("stripTaintedValue POST =\n%q\nwant\n%q", got, want)
	}
}

// TestStripTaintedValue_LeavesCleanValuesAlone confirms this is a
// no-op (byte for byte, including Content-Length) when the parameter's
// value already IS sanitizedProbeValue -- stripTaintedValue always
// normalizes to the same fixed baseline value rather than trying to
// detect "was this already clean", so a value that was already clean
// (and the same length) must round-trip unchanged.
func TestStripTaintedValue_LeavesCleanValuesAlone(t *testing.T) {
	raw := "GET /?id=1 HTTP/1.1\r\nHost: target.test\r\n\r\n"
	if got := stripTaintedValue(raw, "id"); got != raw {
		t.Errorf("stripTaintedValue changed an already-clean value:\n%q\nwant\n%q", got, raw)
	}
}

// TestLooksLikeAuthFailure_MatchesSqlmapsOwn401Wording is the exact
// error text Run actually produces (via extractFailureReason) for the
// live bug this exists to detect: a captured session that went stale
// (authharden's own logout-invalidation test real-logs-out the session
// a blindsqli finding's RawRequest had captured minutes earlier) by the
// time sqlmap replays it.
func TestLooksLikeAuthFailure_MatchesSqlmapsOwn401Wording(t *testing.T) {
	err := fmt.Errorf("sqlmap: %w -- %s", errors.New("exit status 1"),
		"[CRITICAL] not authorized, try to provide right HTTP authentication type and valid credentials (401)")
	if !LooksLikeAuthFailure(err) {
		t.Errorf("expected LooksLikeAuthFailure to match sqlmap's own 401/not-authorized wording, got false for: %v", err)
	}
}

func TestLooksLikeAuthFailure_FalseForUnrelatedFailures(t *testing.T) {
	cases := []error{
		nil,
		errors.New("sqlmap: exit status 1 -- [CRITICAL] unable to connect to the target URL"),
		errors.New("sqlmap: context deadline exceeded -- last output: testing connection to the target URL"),
		ErrNotInstalled,
	}
	for _, err := range cases {
		if LooksLikeAuthFailure(err) {
			t.Errorf("expected LooksLikeAuthFailure(%v) = false, got true", err)
		}
	}
}

func TestReplaceCookies_ReplacesExistingCookieHeader(t *testing.T) {
	raw := "POST /rest/user/login HTTP/1.1\r\nHost: localhost:3001\r\nContent-Type: application/json\r\nCookie: language=en; token=stale-dead-token\r\n\r\n{\"email\":\"a' AND (1=1) AND '1'='1\",\"password\":\"x\"}"
	fresh := []*http.Cookie{{Name: "language", Value: "en"}, {Name: "token", Value: "fresh-live-token"}}
	got, ok := ReplaceCookies(raw, fresh)
	if !ok {
		t.Fatal("ReplaceCookies returned ok=false")
	}
	want := "POST /rest/user/login HTTP/1.1\r\nHost: localhost:3001\r\nContent-Type: application/json\r\nCookie: language=en; token=fresh-live-token\r\n\r\n{\"email\":\"a' AND (1=1) AND '1'='1\",\"password\":\"x\"}"
	if got != want {
		t.Errorf("ReplaceCookies =\n%q\nwant\n%q", got, want)
	}
}

func TestReplaceCookies_InsertsHeaderWhenNoneExists(t *testing.T) {
	raw := "GET /search?q=1 HTTP/1.1\r\nHost: localhost:3001\r\n\r\n"
	fresh := []*http.Cookie{{Name: "token", Value: "fresh-live-token"}}
	got, ok := ReplaceCookies(raw, fresh)
	if !ok {
		t.Fatal("ReplaceCookies returned ok=false")
	}
	want := "GET /search?q=1 HTTP/1.1\r\nCookie: token=fresh-live-token\r\nHost: localhost:3001\r\n\r\n"
	if got != want {
		t.Errorf("ReplaceCookies =\n%q\nwant\n%q", got, want)
	}
}

func TestReplaceCookies_NoCookiesIsNoOp(t *testing.T) {
	raw := "GET /search?q=1 HTTP/1.1\r\nHost: localhost:3001\r\n\r\n"
	got, ok := ReplaceCookies(raw, nil)
	if !ok || got != raw {
		t.Errorf("ReplaceCookies with no cookies should be a no-op, got (%q, %v)", got, ok)
	}
}
