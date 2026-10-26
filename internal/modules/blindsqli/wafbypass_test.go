package blindsqli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestObfuscatedFallback_DoubleURLEncodingBypassesQuoteBlockingWAF
// simulates a real, well-documented WAF-bypass scenario: a WAF/
// validator layer blocks a literal quote character in the request's
// SINGLY url-decoded value (what Go's own net/http, and most web
// stacks, hand application code by default) -- but the vulnerable
// application code ITSELF decodes the value a SECOND time before
// building the SQL query (a real pattern: a framework/library that
// stores a value pre-decoded once, then an app-level helper that
// unconditionally url-decodes "just in case" before use). A plain
// payload's quote character is visible after just one decode, so the
// WAF blocks it outright; a DOUBLE-url-encoded payload's quote is only
// a literal "%27"/"%22" TEXT after one decode (the WAF sees no quote at
// all and passes it through), but becomes a real quote after the app's
// own second decode -- reaching the database and breaking the query.
func TestObfuscatedFallback_DoubleURLEncodingBypassesQuoteBlockingWAF(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if strings.ContainsAny(name, `'"`) {
			http.Error(w, "blocked by WAF", http.StatusForbidden)
			return
		}
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			decoded = name
		}
		rows, err := db.Query("SELECT id, name FROM users WHERE name = '" + decoded + "'")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?name=alice", "", nil, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true, got %+v", f)
	}
	if !strings.Contains(f.Title, "Error-based SQL injection confirmed") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if !strings.Contains(f.Description, "WAF-bypass-style obfuscated payload") {
		t.Errorf("expected the description to note this required the obfuscated fallback, got: %s", f.Description)
	}
}

func TestObfuscatedFallback_NoFalsePositiveWhenDoubleDecodingDoesNotApply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if strings.ContainsAny(name, `'"`) {
			http.Error(w, "blocked by WAF", http.StatusForbidden)
			return
		}
		w.Write([]byte("ok: " + name))
	}))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?name=alice", "", nil, false, nil)
	for _, f := range findings {
		t.Errorf("expected no finding when the double-decoding bypass genuinely does not apply to this stack, got: %+v", f)
	}
}

// TestObfuscatedFallback_NeverAttemptedWhenPlainTechniqueAlreadyConfirms
// is the negative control proving the fallback is a LAST resort, not a
// second attempt tried regardless: against a target with no WAF at all
// (the plain single-quote payload confirms immediately), no request
// should ever carry an obfuscated marker ("%2527"/"%2522" double-
// encoding, or "/**/" comment-obfuscation).
func TestObfuscatedFallback_NeverAttemptedWhenPlainTechniqueAlreadyConfirms(t *testing.T) {
	db := setupDB(t)
	var sawObfuscatedMarker bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawQuery
		if strings.Contains(raw, "%2527") || strings.Contains(raw, "%2522") || strings.Contains(raw, "%2F**%2F") || strings.Contains(r.URL.String(), "/**/") {
			sawObfuscatedMarker = true
		}
		name := r.URL.Query().Get("name")
		rows, err := db.Query("SELECT id, name FROM users WHERE name = '" + name + "'")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}))
	defer srv.Close()

	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/?name=alice", "", nil, false, nil)
	if len(findings) == 0 {
		t.Fatal("expected the plain error-based technique to confirm against an unfiltered vulnerable target")
	}
	if sawObfuscatedMarker {
		t.Error("expected the obfuscated fallback to never be attempted once the plain technique already confirmed")
	}
}

func TestDeriveExecPayload_ObfuscatedErrorProbesUseDoubleEncoding(t *testing.T) {
	for _, ep := range obfuscatedErrorProbes {
		if !strings.HasPrefix(ep.breakVal, "%") {
			t.Errorf("expected obfuscated errorProbe %q to be percent-encoded text (so the fetcher's own Encode() double-encodes it), got %q", ep.name, ep.breakVal)
		}
	}
}

func TestObfuscatedTimingConditions_UseCommentObfuscation(t *testing.T) {
	for _, tc := range obfuscatedTimingConditions {
		cond := tc.cond(5)
		if strings.Contains(cond, " ") {
			t.Errorf("expected obfuscated timing condition %q to contain no literal spaces, got %q", tc.engine, cond)
		}
		if !strings.Contains(cond, "/**/") {
			t.Errorf("expected obfuscated timing condition %q to use comment-obfuscation, got %q", tc.engine, cond)
		}
	}
	suffix := obfuscatedMssqlStackedTimingSuffix(5)
	if strings.Contains(suffix, " ") {
		t.Errorf("expected the obfuscated MSSQL stacked suffix to contain no literal spaces, got %q", suffix)
	}
}
