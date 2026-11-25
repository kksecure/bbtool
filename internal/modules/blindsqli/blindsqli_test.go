package blindsqli

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/modules/apischema"

	_ "modernc.org/sqlite"
)

// setupDB returns a real, in-memory SQLite database (standing in for a
// vulnerable target app's own backend, unrelated to bbtool's own MySQL/
// MariaDB store package) seeded with one table -- a genuine SQL engine,
// not a simulated oracle, so both the detection and extraction logic
// below run against real SQL injection.
func setupDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	// A single connection is required for an in-memory SQLite DB under
	// database/sql's connection pool -- otherwise a second pooled
	// connection sees its own separate, empty in-memory database.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER, name TEXT); INSERT INTO users VALUES (1,'alice'),(2,'bob')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func rowsToBody(rows *sql.Rows) string {
	defer rows.Close()
	var sb strings.Builder
	for rows.Next() {
		var id int
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			continue
		}
		fmt.Fprintf(&sb, "%d:%s\n", id, name)
	}
	return sb.String()
}

// vulnerableHandler builds its WHERE clause via raw string
// concatenation -- a real, textbook SQL injection vulnerability
// against a real database.
func vulnerableHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		rows, err := db.Query("SELECT id, name FROM users WHERE id = " + id)
		if err != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}
}

// safeHandler validates the id is a real integer, then uses a
// parameterized query -- the realistic "properly defended" fixture: a
// syntactically-injected id is rejected outright (400) long before it
// would ever reach SQL.
func safeHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		idNum, err := strconv.Atoi(id)
		if err != nil {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		rows, err := db.Query("SELECT id, name FROM users WHERE id = ?", idNum)
		if err != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}
}

func TestTest_VulnerableFixtureConfirmsInjection(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(vulnerableHandler(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?id=1", "", nil, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
	if !strings.Contains(f.Title, "Boolean-blind SQL injection confirmed") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if strings.Contains(f.Description, "extracted") {
		t.Errorf("did not expect extraction language when extract=false: %q", f.Description)
	}
	if f.RawRequest == "" {
		t.Error("expected a captured raw request (the TRUE-payload probe)")
	}
	if !strings.Contains(f.RawRequest, "1%3D1") { // url.Values.Encode()'s form of "1=1" inside the query string
		t.Errorf("expected the raw request to carry the TRUE payload, got: %q", f.RawRequest)
	}
}

func TestTest_SafeFixtureProducesNoFindings(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(safeHandler(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?id=1", "", nil, true, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a validated+parameterized endpoint, got %+v", findings)
	}
}

// gatedVulnerableHandler mirrors vulnerableHandler exactly, except the
// query only runs when a "Submit" parameter is present in the request at
// all (its value is never checked) -- the real shape confirmed live
// (2026-09-28) against a real DVWA target: `if(isset($_GET['Submit'])){
// ...the real, injectable query... }`. Without "Submit", it returns an
// empty body regardless of "id", identical to what the real target does.
func gatedVulnerableHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Submit") == "" {
			return // empty body, same as DVWA's own isset() gate
		}
		id := r.URL.Query().Get("id")
		rows, err := db.Query("SELECT id, name FROM users WHERE id = " + id)
		if err != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}
}

// TestTestForm_FormGatedBehindNamedSubmitButtonStillConfirms locks in a
// real, live-confirmed gap (2026-09-28, a real DVWA target): every
// baseline/payload request testForm sends used to silently omit the
// form's own submit-button name=value pair, so a form whose handler
// gates ALL processing on that name being present (an extremely common
// real-world PHP pattern, not DVWA-specific) got an identical (here,
// empty) response no matter what was injected -- indistinguishable from
// "not injectable" to every technique this package has, on a form that
// actually IS injectable the moment a real browser submits it normally.
func TestTestForm_FormGatedBehindNamedSubmitButtonStillConfirms(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(gatedVulnerableHandler(db))
	defer srv.Close()

	body := `<form method="GET"><input type="text" name="id" value="1"><input type="submit" name="Submit" value="Submit"></form>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/", body, nil, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected a finding against a form gated behind its own named submit button -- got none")
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got %+v", findings[0])
	}
}

func TestTest_ExtractionPullsRealSQLiteVersionBanner(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(vulnerableHandler(db))
	defer srv.Close()

	var realVersion string
	if err := db.QueryRow("SELECT sqlite_version()").Scan(&realVersion); err != nil {
		t.Fatal(err)
	}

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?id=1", "", nil, true, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "extracted real database version") {
		t.Fatalf("expected an extraction finding, got title %q, description %q", f.Title, f.Description)
	}
	if !strings.Contains(f.Description, "SQLite") {
		t.Errorf("expected the SQLite dialect to be identified, got %q", f.Description)
	}
	// The extracted banner is a genuine prefix of the real version
	// string pulled character-by-character via binary search -- not a
	// guess or a canned value.
	if !strings.HasPrefix(realVersion, extractedBannerFrom(f.Evidence)) || extractedBannerFrom(f.Evidence) == "" {
		t.Errorf("extracted banner %q is not a real prefix of the actual sqlite_version() %q", extractedBannerFrom(f.Evidence), realVersion)
	}
}

// extractedBannerFrom pulls the quoted banner substring back out of a
// Finding's Evidence field (format: "... | extracted banner: %q").
func extractedBannerFrom(evidence string) string {
	i := strings.LastIndex(evidence, "extracted banner: ")
	if i < 0 {
		return ""
	}
	s := evidence[i+len("extracted banner: "):]
	s = strings.Trim(s, `"`)
	return s
}

func TestTest_UnreachableTargetProducesNoFindings(t *testing.T) {
	findings := Test(context.Background(), newClient(context.Background()), "http://127.0.0.1:1/?id=1", "", nil, true, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against an unreachable target, got %+v", findings)
	}
}

// vulnerableJSONPUTHandler is vulnerableHandler's JSON-request-body
// twin -- the "name" injection point arrives as a PUT request's raw
// JSON body field (a string-context WHERE clause, matching the
// "test"-as-baseline synthetic value TestAPIEndpoint fills every OTHER
// body field with -- see its own doc comment) instead of a query-
// string parameter, the shape a real PUT/PATCH REST endpoint
// (documented via OpenAPI/Swagger/Postman, see apischema.Endpoint)
// uses and an HTML <form>-based Test() call can never reach at all.
func vulnerableJSONPUTHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		rows, err := db.Query("SELECT id, name FROM users WHERE name = '" + body["name"] + "'")
		if err != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}
}

func TestTestAPIEndpoint_VulnerableJSONBodyFieldConfirmsInjection(t *testing.T) {
	// Boolean-blind needs the SAME thing it always needs against any
	// injection point with no crawled "real" value to start from (the
	// exact login-form limitation blindsqli.go's own package doc
	// comment and this project's live incident history describe): the
	// TRUE/FALSE conditions this package appends only diverge from
	// each other when the untouched original value already matches a
	// real row. TestAPIEndpoint has no captured real value for a body
	// field (apischema deliberately never captures one -- see its own
	// package doc comment on why), so it falls back to a fixed
	// synthetic placeholder ("test") for every field -- this fixture's
	// seed data is deliberately chosen to contain a row matching that
	// exact placeholder, the JSON-body equivalent of testing a crawled
	// page's real "?id=16".
	db := setupDB(t)
	if _, err := db.Exec(`INSERT INTO users VALUES (3, 'test')`); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(vulnerableJSONPUTHandler(db))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/users/{id}", Method: "PUT", BodyFields: []string{"name"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
	if !strings.Contains(f.Title, "Boolean-blind SQL injection confirmed via field name") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if !strings.Contains(f.RawRequest, "PUT") {
		t.Errorf("expected the raw request to be a PUT, got: %q", f.RawRequest)
	}
}

func TestTestAPIEndpoint_GETMethodEndpointSkipped(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(vulnerableHandler(db))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/", Method: "GET", Params: []apischema.Param{{Name: "id", In: "query"}}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, false, nil)
	if len(findings) != 0 {
		t.Errorf("expected GET-method endpoints to be skipped (already covered by Test via apischema.FuzzableURLs), got %+v", findings)
	}
}

func TestTestAPIEndpoint_SafeJSONBodyFieldProducesNoFindings(t *testing.T) {
	db := setupDB(t)
	safeJSONHandler := func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		idNum, err := strconv.Atoi(body["id"])
		if err != nil {
			http.Error(w, "invalid id", http.StatusBadRequest)
			return
		}
		rows, err := db.Query("SELECT id, name FROM users WHERE id = ?", idNum)
		if err != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}
	srv := httptest.NewServer(http.HandlerFunc(safeJSONHandler))
	defer srv.Close()

	ep := apischema.Endpoint{Path: "/users/{id}", Method: "PATCH", BodyFields: []string{"id"}}
	findings := TestAPIEndpoint(context.Background(), newClient(context.Background()), srv.URL, ep, false, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a validated+parameterized JSON body endpoint, got %+v", findings)
	}
}

// secondOrderFixture reproduces DVWA's own real "SQL Injection"
// challenge at its High security level exactly: a settings-style POST
// endpoint ("/set-id", standing in for DVWA's own session-input.php)
// stores the submitted value into a server-side session (keyed by an
// ordinary cookie, standing in for PHP's $_SESSION['id']) and signals a
// DIFFERENT window to reload via window.opener.location.reload() --
// with NO SQL query run on this endpoint's own response at all -- while
// a completely separate "viewer" page ("/view", standing in for DVWA's
// own sqli/index.php at High) reads that same stored value straight
// into a real, unescaped SQL query. This is exactly the gap the
// direct-response-only path in testForm could never catch on its own:
// submitting to /set-id produces no oracle of its own; the vulnerable
// effect only shows up on a DIFFERENT page, on a LATER request.
func secondOrderFixture(t *testing.T) (setURL, viewURL string, client *http.Client) {
	t.Helper()
	db := setupDB(t)
	var mu sync.Mutex
	session := map[string]string{}

	mux := http.NewServeMux()
	mux.HandleFunc("/set-id", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil {
			c = &http.Cookie{Name: "sid", Value: "s1"}
			http.SetCookie(w, c)
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		mu.Lock()
		session[c.Value] = r.FormValue("id")
		mu.Unlock()
		w.Write([]byte("<html><body>Session ID: " + r.FormValue("id") + "<script>window.opener.location.reload(true);</script></body></html>"))
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		id := ""
		if c, err := r.Cookie("sid"); err == nil {
			mu.Lock()
			id = session[c.Value]
			mu.Unlock()
		}
		rows, qerr := db.Query("SELECT id, name FROM users WHERE id = '" + id + "' LIMIT 1")
		if qerr != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	jar, _ := cookiejar.New(nil)
	client = &http.Client{Jar: jar}
	return srv.URL + "/set-id", srv.URL + "/view", client
}

// TestTestForm_SecondOrderViaOpenerRefreshSignal locks in the fix for a
// real gap found live (2026-09-30, DVWA's own "SQL Injection" challenge
// at its High security level): its vulnerable page has NO form/input at
// all that runs the vulnerable query directly -- the one injectable
// field lives on a separate popup page whose own response signals the
// opener to reload, exactly this fixture's own shape. Proves Test finds
// and confirms it end to end via the opener-refresh-triggered second-
// order retry, checking the SEPARATE viewer page for the boolean-blind
// oracle the form's own direct response never has.
func TestTestForm_SecondOrderViaOpenerRefreshSignal(t *testing.T) {
	setURL, viewURL, client := secondOrderFixture(t)
	formHTML := `<html><body>
		<form action="#" method="POST">
			<input type="text" name="id">
			<input type="submit" name="Submit" value="Submit">
		</form>
	</body></html>`

	var attempts []string
	findings := Test(context.Background(), client, setURL, formHTML, []string{viewURL}, false, func(msg string) {
		attempts = append(attempts, msg)
	})
	if len(findings) != 1 {
		t.Fatalf("expected exactly one second-order finding, got %d: %+v (attempts: %v)", len(findings), findings, attempts)
	}
	if findings[0].URL != viewURL {
		t.Errorf("expected finding URL to be the viewer page %s, got %s", viewURL, findings[0].URL)
	}
}

// TestTestForm_NoSecondOrderRetryWithoutOpenerRefreshSignal proves the
// gating stays narrow: a form whose response does NOT signal a
// different window to reload never triggers the expensive second-order
// retry, even when otherPages is available -- this project's own "never
// false-positive, never waste requests on an ungrounded guess" standard.
func TestTestForm_NoSecondOrderRetryWithoutOpenerRefreshSignal(t *testing.T) {
	db := setupDB(t)
	var mu sync.Mutex
	session := map[string]string{}

	mux := http.NewServeMux()
	mux.HandleFunc("/set-id", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil {
			c = &http.Cookie{Name: "sid", Value: "s1"}
			http.SetCookie(w, c)
		}
		r.ParseForm()
		mu.Lock()
		session[c.Value] = r.FormValue("id")
		mu.Unlock()
		// Deliberately NO opener/parent/top.location signal here.
		w.Write([]byte("<html><body>Saved.</body></html>"))
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		id := ""
		if c, err := r.Cookie("sid"); err == nil {
			mu.Lock()
			id = session[c.Value]
			mu.Unlock()
		}
		rows, qerr := db.Query("SELECT id, name FROM users WHERE id = '" + id + "' LIMIT 1")
		if qerr != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	formHTML := `<html><body>
		<form action="#" method="POST">
			<input type="text" name="id">
			<input type="submit" name="Submit" value="Submit">
		</form>
	</body></html>`

	var attempts []string
	findings := Test(context.Background(), client, srv.URL+"/set-id", formHTML, []string{srv.URL + "/view"}, false, func(msg string) {
		attempts = append(attempts, msg)
	})
	if len(findings) != 0 {
		t.Fatalf("expected no findings without an opener-refresh signal, got %+v", findings)
	}
	for _, a := range attempts {
		if strings.Contains(a, "second-order") {
			t.Errorf("expected no second-order attempt without the opener-refresh signal, but saw: %q", a)
		}
	}
}

// TestSessionSignature_DetectsRotation locks in sessionSignature's own
// contract: it changes whenever the cookie jar's own contents for a
// target change, and stays the same otherwise -- the exact signal
// testSecondOrderField's own fetcher relies on to detect a mid-sequence
// session rotation.
func TestSessionSignature_DetectsRotation(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	target := "http://example.com/x"
	u, _ := url.Parse(target)

	sigNoCookie := sessionSignature(client, target, "")

	jar.SetCookies(u, []*http.Cookie{{Name: "PHPSESSID", Value: "abc"}})
	sigA := sessionSignature(client, target, "")
	if sigA == sigNoCookie {
		t.Error("expected the signature to change once a cookie is set")
	}

	sigAAgain := sessionSignature(client, target, "")
	if sigAAgain != sigA {
		t.Error("expected the signature to stay identical across two calls with no cookie change in between")
	}

	jar.SetCookies(u, []*http.Cookie{{Name: "PHPSESSID", Value: "xyz"}})
	sigB := sessionSignature(client, target, "")
	if sigB == sigA {
		t.Error("expected the signature to change when the cookie's own value rotates (e.g. a mid-scan auto-relogin)")
	}
}

// TestSessionSignature_ExcludesTheFieldUnderTest locks in a real gap
// found live (2026-09-30, DVWA's own real "SQL Injection (Blind)"
// challenge at its High security level): when the storage mechanism IS
// a cookie sharing the form field's own name (DVWA's own high.php does
// literally `setcookie('id', $_POST['id'])`), testSecondOrderField's
// own fetcher is SUPPOSED to change that one cookie's value on every
// single submit -- that IS the technique, not a session rotation.
// Without excluding it, sessionSignature would misreport every
// deliberate payload change as a false "rotation" and testForm would
// never confirm this real, published lab at all. A DIFFERENT cookie
// (standing in for a real session/auth identifier) changing must still
// be caught.
func TestSessionSignature_ExcludesTheFieldUnderTest(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	target := "http://example.com/x"
	u, _ := url.Parse(target)

	jar.SetCookies(u, []*http.Cookie{{Name: "PHPSESSID", Value: "abc"}, {Name: "id", Value: "1"}})
	sig1 := sessionSignature(client, target, "id")

	jar.SetCookies(u, []*http.Cookie{{Name: "PHPSESSID", Value: "abc"}, {Name: "id", Value: "1' AND (1=1) #"}})
	sig2 := sessionSignature(client, target, "id")
	if sig1 != sig2 {
		t.Error("expected the excluded field's own cookie changing to NOT affect the signature")
	}

	jar.SetCookies(u, []*http.Cookie{{Name: "PHPSESSID", Value: "rotated"}, {Name: "id", Value: "1' AND (1=1) #"}})
	sig3 := sessionSignature(client, target, "id")
	if sig3 == sig2 {
		t.Error("expected a DIFFERENT cookie (the real session identifier) changing to still be caught")
	}
}

// TestTestForm_SecondOrderDiscardsAttemptsAcrossASessionRotation locks
// in a real gap found live (2026-09-30, a real DVWA target): DVWA's own
// session expired and bbtool's own auto-relogin transparently swapped
// in a fresh session cookie mid-scan, MULTIPLE times, right in the
// middle of blindsqli's own second-order submit-then-check sequence --
// the value got submitted under the OLD (now-dead) session, but the
// check then read back under a BRAND NEW session that never received
// it, silently producing a "not vulnerable" false negative against a
// target this package's own earlier, session-stable diagnostic had
// already proven genuinely vulnerable. This fixture rotates the session
// cookie to a brand new value on EVERY single request (a pathological,
// worst-case version of that same real instability) -- proving
// testSecondOrderField's own session-signature check discards every
// such attempt (via the fetcher's own error return) rather than ever
// comparing data written under one session against a read from another.
func TestTestForm_SecondOrderDiscardsAttemptsAcrossASessionRotation(t *testing.T) {
	db := setupDB(t)
	var mu sync.Mutex
	session := map[string]string{}
	var cookieCounter int

	mux := http.NewServeMux()
	mux.HandleFunc("/set-id", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookieCounter++
		newSID := fmt.Sprintf("s%d", cookieCounter)
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: newSID})
		r.ParseForm()
		mu.Lock()
		session[newSID] = r.FormValue("id")
		mu.Unlock()
		w.Write([]byte("<html><body>Session ID: " + r.FormValue("id") + "<script>window.opener.location.reload(true);</script></body></html>"))
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		id := ""
		if c, err := r.Cookie("sid"); err == nil {
			mu.Lock()
			id = session[c.Value]
			mu.Unlock()
		}
		rows, qerr := db.Query("SELECT id, name FROM users WHERE id = '" + id + "' LIMIT 1")
		if qerr != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	formHTML := `<html><body>
		<form action="#" method="POST">
			<input type="text" name="id">
			<input type="submit" name="Submit" value="Submit">
		</form>
	</body></html>`

	var attempts []string
	findings := Test(context.Background(), client, srv.URL+"/set-id", formHTML, []string{srv.URL + "/view"}, false, func(msg string) {
		attempts = append(attempts, msg)
	})
	if len(findings) != 0 {
		t.Fatalf("expected no findings when every request rotates the session (every attempt's write and read straddle different sessions), got %+v", findings)
	}
	sawDiscard := false
	for _, a := range attempts {
		if strings.Contains(a, "second-order") {
			sawDiscard = true
			break
		}
	}
	if !sawDiscard {
		t.Error("expected the second-order path to have been attempted at all (it's what should be discarding these rotated-session attempts)")
	}
}

// dvwaBlindLowHandler reproduces DVWA's own real "SQL Injection (Blind)"
// challenge at its Low security level exactly (per the published
// writeup this task is grounded in: github.com/dev-angelist/
// Writeups-and-Walkthroughs/blob/main/dvwa/sqli-blind.md, and the exact
// query/response shape its own referenced exploit script --
// github.com/LeonardoE95/DVWA/blob/main/src/sqli_blind/low.py -- proves
// against a live target): a GET-method form, `SELECT first_name,
// last_name FROM users WHERE user_id = '$id'` (single-quoted string
// context, no escaping at all), and a genuinely BLIND oracle -- the
// response never echoes the query's own result data back, only a
// boolean "exists"/"missing" outcome, additionally signaled via a real
// HTTP status difference (200 vs 404) DVWA's own low.php sets
// explicitly. This is this package's own general boolean-blind
// technique's exact target shape -- no DVWA-specific code needed, this
// fixture exists purely to LOCK IN that the existing, already-shipped
// technique (status-code + response-length differential across
// TRUE/FALSE/baseline) actually confirms this real, published lab
// shape end to end.
func dvwaBlindLowHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Submit") == "" {
			w.Write([]byte(`<html><body><form action="#" method="GET"><input type="text" size="15" name="id"><input type="submit" name="Submit" value="Submit"></form></body></html>`))
			return
		}
		id := r.URL.Query().Get("id")
		rows, err := db.Query("SELECT id, name FROM users WHERE id = '" + id + "'")
		exists := false
		if err == nil {
			exists = rows.Next()
			rows.Close()
		}
		if exists {
			w.Write([]byte("<pre>User ID exists in the database.</pre>"))
		} else {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("<pre>User ID is MISSING from the database.</pre>"))
		}
	}
}

func TestTest_DVWABlindSQLiLowShapeConfirmsInjection(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(dvwaBlindLowHandler(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?id=1&Submit=Submit", "", nil, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected at least one finding confirming DVWA's real Low-level blind SQLi shape, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a confirmed boolean-blind SQLi")
	}
}

// dvwaBlindMediumHandler reproduces DVWA's own Medium-level shape: a
// POST-method form (a <select> of numeric IDs, not free text, but the
// server-side handler itself places ZERO trust in that -- it reads
// $_POST['id'] directly, so any value works regardless of what the
// dropdown offered), `mysqli_real_escape_string`'d but placed into the
// query WITHOUT surrounding quotes at all (`WHERE user_id = $id`,
// numeric context) -- escaping a quote character that was never going
// to appear in a numeric-context breakout in the first place is a
// well-documented, real no-op defense, not a DVWA-specific quirk.
func dvwaBlindMediumHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Write([]byte(`<html><body><form action="#" method="POST"><select name="id"><option value="1">1</option></select><input type="submit" name="Submit" value="Submit"></form></body></html>`))
			return
		}
		r.ParseForm()
		if r.FormValue("Submit") == "" {
			w.Write([]byte(`<html><body><form action="#" method="POST"><select name="id"><option value="1">1</option></select><input type="submit" name="Submit" value="Submit"></form></body></html>`))
			return
		}
		id := r.FormValue("id")
		rows, err := db.Query("SELECT id, name FROM users WHERE id = " + id)
		exists := false
		if err == nil {
			exists = rows.Next()
			rows.Close()
		}
		if exists {
			w.Write([]byte("<pre>User ID exists in the database.</pre>"))
		} else {
			w.Write([]byte("<pre>User ID is MISSING from the database.</pre>"))
		}
	}
}

func TestTest_DVWABlindSQLiMediumShapeConfirmsInjection(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(dvwaBlindMediumHandler(db))
	defer srv.Close()

	body := `<html><body><form action="#" method="POST"><select name="id"><option value="1">1</option></select><input type="submit" name="Submit" value="Submit"></form></body></html>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/", body, nil, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected at least one finding confirming DVWA's real Medium-level blind SQLi shape, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a confirmed boolean-blind SQLi")
	}
}

// TestTest_DVWABlindSQLiHighShapeConfirmsInjectionViaCookieSecondOrder
// reproduces DVWA's own High-level shape exactly (confirmed live
// 2026-09-30 against the real, equivalent non-blind SQLi challenge's
// identical delivery mechanism, and per the published writeup's own
// description of this blind variant: "clicking on first page, we
// obtain a redirect to a second page to submit... [our value]"): the
// vulnerable page itself has NO form of its own at all -- the
// injectable field lives on a popup page (found via the SAME
// popUp('...') custom-helper-function onclick pattern this package's
// own authcrawl fix already discovers), whose own POST response sets a
// real Set-Cookie (not a session variable this time -- DVWA's own real
// high.php literally does `setcookie('id', $_POST['id'])`) and signals
// the opener to reload via window.opener.location.reload(). Proves
// this package's own EXISTING second-order machinery (built for the
// non-blind SQLi High lab, entirely general -- see
// testSecondOrderField's own doc comment) generalizes to a cookie-
// delivered value with ZERO extra code: Go's own http.Client cookie jar
// already carries a Set-Cookie response into every later request to a
// matching path automatically, so the "submit here, check there"
// pattern works identically whether the server stores the value in a
// session or hands it back as a cookie.
func TestTest_DVWABlindSQLiHighShapeConfirmsInjectionViaCookieSecondOrder(t *testing.T) {
	db := setupDB(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/cookie-input.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.ParseForm()
			// PHP's real setcookie() urlencode()s the value by default
			// (the non-"raw" variant DVWA's own high.php uses) -- a raw
			// SQLi payload's own quotes/spaces/semicolons would
			// otherwise not even be valid RFC 6265 cookie-value bytes.
			// $_COOKIE['id'] is handed back to PHP code already
			// url-decoded, so the viewer handler below decodes it right
			// back before ever touching SQL, matching that same
			// round trip.
			http.SetCookie(w, &http.Cookie{Name: "id", Value: url.QueryEscape(r.FormValue("id")), Path: "/"})
			w.Write([]byte("<html><body>Cookie ID set!<script>window.opener.location.reload(true);</script></body></html>"))
			return
		}
		w.Write([]byte(`<html><body><form action="#" method="POST"><input type="text" size="15" name="id"><input type="submit" name="Submit" value="Submit"></form></body></html>`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("id")
		exists := false
		if err == nil {
			decoded, uerr := url.QueryUnescape(c.Value)
			if uerr != nil {
				decoded = c.Value
			}
			rows, qerr := db.Query("SELECT id, name FROM users WHERE id = '" + decoded + "' LIMIT 1")
			if qerr == nil {
				exists = rows.Next()
				rows.Close()
			}
		}
		if exists {
			w.Write([]byte("<pre>User ID exists in the database.</pre>"))
		} else {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("<pre>User ID is MISSING from the database.</pre>"))
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	formHTML := `<html><body>
		<form action="#" method="POST">
			<input type="text" size="15" name="id">
			<input type="submit" name="Submit" value="Submit">
		</form>
	</body></html>`

	findings := Test(context.Background(), client, srv.URL+"/cookie-input.php", formHTML, []string{srv.URL + "/"}, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected at least one finding confirming DVWA's real High-level cookie-delivered blind SQLi shape, got none")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a confirmed boolean-blind SQLi")
	}
}

// nestedParenSearchHandler reproduces OWASP Juice Shop's own real
// /rest/products/search handler shape EXACTLY (routes/search.ts,
// confirmed live 2026-10-14): the filterable field is wrapped in an
// EXTRA enclosing pair of parentheses before being AND-ed with another
// condition (`WHERE ((name LIKE '%X%' OR description LIKE '%X%') AND
// deletedAt IS NULL)`) -- the real shape
// commentTerminatedParenCloseDepths exists to handle, confirmed live:
// this package's own standard payload set found nothing at all against
// the real target until a manually hand-crafted payload (closing both
// enclosing parens, then OR-ing in the condition and comment-
// terminating the rest) proved a real, confirmed, UNION-extractable
// injection existed all along.
func nestedParenSearchHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		query := "SELECT id, name, description FROM products WHERE ((name LIKE '%" + q + "%' OR description LIKE '%" + q + "%') AND deletedAt IS NULL) ORDER BY name"
		rows, err := db.Query(query)
		if err != nil {
			http.Error(w, "query error: "+err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		var sb strings.Builder
		for rows.Next() {
			var id int
			var name, desc string
			if err := rows.Scan(&id, &name, &desc); err != nil {
				continue
			}
			fmt.Fprintf(&sb, "%d:%s:%s\n", id, name, desc)
		}
		w.Write([]byte(sb.String()))
	}
}

// TestTest_NestedParenWHEREClauseConfirmsInjection locks in a real gap
// found live (2026-10-14) during an actual full scan against OWASP
// Juice Shop: its own /rest/products/search endpoint (routes/search.ts)
// wraps the filterable field in an extra enclosing paren before
// AND-ing in `deletedAt IS NULL` -- every plain AND-based context this
// package already had leaves that extra paren unbalanced, a hard SQL
// syntax error before the injected condition is ever evaluated, a
// genuine false negative. Confirmed only reachable by this package's
// NEW comment-terminated, paren-closing context family.
func TestTest_NestedParenWHEREClauseConfirmsInjection(t *testing.T) {
	db := setupDB(t)
	if _, err := db.Exec(`CREATE TABLE products (id INTEGER, name TEXT, description TEXT, deletedAt TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO products (id, name, description) VALUES (1,'Apple Juice','a classic'),(2,'Banana','yellow')`); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(nestedParenSearchHandler(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?q=nonexistentxyz", "", nil, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected at least one finding confirming the nested-paren WHERE clause shape (OWASP Juice Shop's own real /rest/products/search), got none -- the plain AND-based contexts alone cannot detect this shape, only the comment-terminated paren-closing contexts can")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a confirmed boolean-blind SQLi")
	}
}

// TestTest_EmptyObservedQueryValueStillConfirmsInjection locks in a
// second real bug found live (2026-10-14) alongside the nested-paren
// one above, against the identical real target: the crawler had
// discovered http://localhost:3001/rest/products/search?q= with an
// EMPTY observed "q" value, and testing with that literal empty value
// as the injection baseline let a single appended quote (error-based's
// most basic probe) pair up harmlessly across the field's own TWO
// occurrences in the real query template (`name LIKE '%q%' OR
// description LIKE '%q%'`) -- producing a clean, error-free response
// and completely masking a real, confirmed-exploitable injection that
// DOES show a real database error for literally any non-empty value.
// Confirmed directly against the real target before this fix: a bare
// "'" produced a clean 200/empty-result response when "q" was empty,
// but an immediate real SQLite error for "apple'".
func TestTest_EmptyObservedQueryValueStillConfirmsInjection(t *testing.T) {
	db := setupDB(t)
	if _, err := db.Exec(`CREATE TABLE products (id INTEGER, name TEXT, description TEXT, deletedAt TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO products (id, name, description) VALUES (1,'Apple Juice','a classic'),(2,'Banana','yellow')`); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(nestedParenSearchHandler(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?q=", "", nil, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected a confirmed finding even though the discovered page's own observed \"q\" value is empty -- a literal empty baseline must be replaced with a non-empty placeholder before testing, not used as-is")
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a confirmed SQL injection")
	}
}

// nestedParenSearchHandlerSuppressedErrors is nestedParenSearchHandler
// with one change: a broken query returns a GENERIC, no-SQL-text 500
// response (real production apps routinely catch the DB driver's own
// error and never expose it) -- isolating error-based SQLi out of the
// picture entirely, so a confirmed finding here can only have come
// from the boolean-blind/time-based paths, i.e. genuinely exercises
// this package's new comment-terminated, paren-closing context family
// rather than being incidentally confirmed by the simpler error-based
// technique (which also happens to fire against this exact nested-
// paren shape, since the fixture never escapes its own input at all).
func nestedParenSearchHandlerSuppressedErrors(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		query := "SELECT id, name, description FROM products WHERE ((name LIKE '%" + q + "%' OR description LIKE '%" + q + "%') AND deletedAt IS NULL) ORDER BY name"
		rows, err := db.Query(query)
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		var sb strings.Builder
		for rows.Next() {
			var id int
			var name, desc string
			if err := rows.Scan(&id, &name, &desc); err != nil {
				continue
			}
			fmt.Fprintf(&sb, "%d:%s:%s\n", id, name, desc)
		}
		w.Write([]byte(sb.String()))
	}
}

// TestTest_NestedParenWHEREClauseConfirmsViaBooleanBlindWhenErrorsSuppressed
// directly isolates and proves this package's NEW comment-terminated,
// paren-closing context family itself (not error-based incidentally
// also firing against the same unescaped fixture, see
// TestTest_NestedParenWHEREClauseConfirmsInjection above, which does
// NOT rule that out): against a target that suppresses its own DB
// error text, the plain AND-based contexts still can't produce a
// clean TRUE/FALSE split for this nested-paren shape (a hard SQL
// syntax error on every attempt, which this package's own boolean-
// blind loop correctly treats as "this context didn't work, try the
// next one" rather than a false confirmation) -- only the new
// contexts, which close out both enclosing parens before OR-ing in the
// condition and comment-terminating the rest, produce a real,
// genuinely different TRUE-vs-FALSE response.
func TestTest_NestedParenWHEREClauseConfirmsViaBooleanBlindWhenErrorsSuppressed(t *testing.T) {
	db := setupDB(t)
	if _, err := db.Exec(`CREATE TABLE products (id INTEGER, name TEXT, description TEXT, deletedAt TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO products (id, name, description) VALUES (1,'Apple Juice','a classic'),(2,'Banana','yellow')`); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(nestedParenSearchHandlerSuppressedErrors(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?q=nonexistentxyz", "", nil, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected a confirmed boolean-blind finding via the new comment-terminated, paren-closing context family, got none")
	}
	f := findings[0]
	if !f.Exploited {
		t.Error("expected Exploited=true")
	}
	if !strings.Contains(f.Title, "Boolean-blind") && !strings.Contains(f.Title, "Time-based") {
		t.Errorf("expected a boolean-blind or time-based finding (error-based is suppressed by this fixture), got title: %q", f.Title)
	}
}

// TestTest_NestedParenWHEREClauseInvertedOracleExtractsRealData proves
// sc.invertOracle's own bit-flip is applied correctly end to end, not
// just for the pass/fail confirmation decision: with extraction
// enabled, the oracle closure extraction's own binary search drives
// must itself return the right (non-inverted) true/false answer for
// each probed condition, or the "extracted" version banner would come
// out as scrambled garbage instead of SQLite's real version string.
func TestTest_NestedParenWHEREClauseInvertedOracleExtractsRealData(t *testing.T) {
	db := setupDB(t)
	if _, err := db.Exec(`CREATE TABLE products (id INTEGER, name TEXT, description TEXT, deletedAt TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO products (id, name, description) VALUES (1,'Apple Juice','a classic'),(2,'Banana','yellow')`); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(nestedParenSearchHandlerSuppressedErrors(db))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?q=nonexistentxyz", "", nil, true, nil)
	if len(findings) == 0 {
		t.Fatal("expected a confirmed finding with extraction enabled, got none")
	}
	f := findings[0]
	if !strings.Contains(f.Title, "extracted real database version") {
		t.Fatalf("expected extraction to succeed (title mentioning the extracted version), got title: %q, description: %q", f.Title, f.Description)
	}
	if !strings.Contains(f.Description, "3.") {
		t.Errorf("expected the extracted banner to look like a real SQLite version string (containing \"3.\"), got: %q", f.Description)
	}
}

func TestNonEmptyBaseline(t *testing.T) {
	if got := nonEmptyBaseline(""); got != sqlEmptyBaselinePlaceholder {
		t.Errorf("expected the placeholder for an empty value, got %q", got)
	}
	if got := nonEmptyBaseline("apple"); got != "apple" {
		t.Errorf("expected a non-empty value to pass through unchanged, got %q", got)
	}
}

// TestTestWithFetcher_TransientNoiseSplitRejectedByStabilityGate models
// the live asm.goallsecure.com/__l5e/trackevents false positive
// (2026-11-19): a telemetry ingest endpoint that validates its own JSON
// envelope and 400s every payload identically, but during the scan a
// short-lived response wobble made a bogus TRUE/FALSE split reproduce
// across BOTH confirmation rounds and got reported as a confirmed
// boolean-blind injection. Here the "false" side differs only for the
// first two false-condition requests (the two reproduction rounds),
// then the endpoint settles and answers every payload identically. The
// jitter-hostile stability gate must reject it -- a real SQL oracle is
// deterministic.
func TestTestWithFetcher_TransientNoiseSplitRejectedByStabilityGate(t *testing.T) {
	base := strings.Repeat("A", 100)
	var falseCalls int
	fetch := func(ctx context.Context, payload string) (int, string, string, error) {
		// Every FALSE condition carries the literal "1=2"; the TRUE
		// condition and the plain baseline never do.
		if strings.Contains(payload, "1=2") {
			falseCalls++
			if falseCalls <= 2 {
				return 500, "x", "", nil // transient "distinct" side -- reproduces across the 2 rounds
			}
		}
		return 400, base, "", nil // settled: identical to everything, no real split
	}
	f, ok := TestWithFetcher(context.Background(), "5", "field envelope_schema_version",
		"https://asm.example/__l5e/trackevents", true, fetch, nil)
	if ok {
		t.Fatalf("a transient, non-deterministic split must NOT confirm an oracle; got finding: %q", f.Title)
	}
}

func TestLooksLikeVersionBanner(t *testing.T) {
	real := []string{"8.0.35", "10.6.12-MariaDB", "5.7.44-log", "3.42.0", "PostgreSQL 15.2 on x86_64"}
	for _, s := range real {
		if !looksLikeVersionBanner(s) {
			t.Errorf("looksLikeVersionBanner(%q) = false, want true (real DB banner)", s)
		}
	}
	// "9;:ft1," is the exact garbage a flaky oracle binary-searched out
	// of asm.goallsecure.com -- has digits but no dotted version.
	garbage := []string{"9;:ft1,", "abcdef", "12", "x1y", "", "99999"}
	for _, s := range garbage {
		if looksLikeVersionBanner(s) {
			t.Errorf("looksLikeVersionBanner(%q) = true, want false (not a real banner)", s)
		}
	}
}

func TestExtractParamName(t *testing.T) {
	cases := []struct {
		title    string
		wantName string
		wantOK   bool
	}{
		{"Boolean-blind SQL injection confirmed via query parameter id", "id", true},
		{"Error-based SQL injection confirmed via field username", "username", true},
		{"Time-based blind SQL injection confirmed via query parameter search", "search", true},
		{`URL path segment 2 ("123")`, "", false},
		{"Missing HSTS header", "", false},
	}
	for _, tc := range cases {
		name, ok := ExtractParamName(tc.title)
		if ok != tc.wantOK || name != tc.wantName {
			t.Errorf("ExtractParamName(%q) = (%q, %v), want (%q, %v)", tc.title, name, ok, tc.wantName, tc.wantOK)
		}
	}
}
