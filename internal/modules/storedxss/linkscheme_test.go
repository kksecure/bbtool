package storedxss

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/htmlform"
)

var testMarkdownLinkRe = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)

// newFakeMarkdownGuestbook mirrors newFakeGuestbook's vulnerable-bool
// shape: renderMarkdown controls whether /view actually PARSES simple
// "[text](url)" markdown link syntax into a real <a href> (a rich-text
// formatter that doesn't restrict the URI scheme -- the real bug this
// technique targets), or just HTML-escapes the raw stored text
// verbatim (a plain-text field that never interprets markdown at all
// -- the critical false-positive case: the raw payload text would
// still appear in the response, but never as a real, clickable anchor,
// so this must NOT be reported).
func newFakeMarkdownGuestbook(t *testing.T, renderMarkdown bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		messages = append(messages, r.FormValue("message"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			if renderMarkdown {
				// A real formatter escapes ordinary text but renders a
				// recognized [text](url) link as a genuine anchor --
				// everything OUTSIDE the matched link syntax must still
				// be HTML-escaped, otherwise Test()'s own baseline
				// bare-marker check would find the raw marker surviving
				// verbatim (a real but DIFFERENT bug) and return before
				// ever reaching this technique's own escalation step.
				loc := testMarkdownLinkRe.FindStringSubmatchIndex(m)
				if loc == nil {
					fmt.Fprintf(w, "<p>%s</p>", htmlEscape(m))
					continue
				}
				before := htmlEscape(m[:loc[0]])
				text := htmlEscape(m[loc[2]:loc[3]])
				url := m[loc[4]:loc[5]]
				after := htmlEscape(m[loc[1]:])
				fmt.Fprintf(w, "<p>%s<a href=\"%s\">%s</a>%s</p>", before, url, text, after)
			} else {
				fmt.Fprintf(w, "<p>%s</p>", htmlEscape(m))
			}
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

func TestTestDangerousSchemeLink_ConfirmsWhenMarkdownRendersRealAnchor(t *testing.T) {
	srv := newFakeMarkdownGuestbook(t, true)
	defer srv.Close()

	findings := Test(context.Background(), nil, srv.URL+"/view", guestbookForm, nil, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	// nil verifier: the surviving javascript: anchor is strong structural
	// proof (High), but with no browser to simulate a victim click its
	// execution can never be OBSERVED, so Exploited must stay false.
	if f.Exploited {
		t.Errorf("expected Exploited=false without a verifier to simulate a click, got %+v", f)
	}
	if f.Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityHigh)
	}
	if !strings.Contains(f.Title, "unrestricted link URI scheme") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if !strings.HasPrefix(f.Evidence, "javascript:") {
		t.Errorf("expected evidence to be the javascript: target, got %q", f.Evidence)
	}
}

// TestTestDangerousSchemeLink_RealClickExecutionIsConfirmed locks in the
// click-execution path end to end: with a real verifier, the stored
// javascript: anchor (href = "javascript:" + ExecutionScriptJS(marker))
// is re-opened and a simulated real victim click fires its flag, so the
// finding is upgraded to Critical/Exploited:true with a real screenshot
// of the executed page -- this project's mandatory-screenshot policy for
// every confirmed finding.
func TestTestDangerousSchemeLink_RealClickExecutionIsConfirmed(t *testing.T) {
	srv := newFakeMarkdownGuestbook(t, true)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), nil, srv.URL+"/view", guestbookForm, nil, verifier, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	if !f.Exploited || f.Severity != SeverityCritical {
		t.Errorf("expected Critical/Exploited:true once a simulated click confirmed execution, got %q/%v", f.Severity, f.Exploited)
	}
	if len(f.Screenshot) == 0 {
		t.Error("expected a non-empty screenshot for the click-confirmed, Exploited:true finding")
	}
}

// TestTestDangerousSchemeLink_NoFalsePositiveWhenMarkdownNeverRendered
// is the critical guard: a plain-text field that never interprets
// markdown syntax at all still contains the raw "[marker](javascript:
// marker)" text verbatim in its (escaped) output -- a naive
// substring-anywhere-in-body check would false-positive here. Since
// this field also has no sanitizer running at all, Test's OWN baseline
// bare-tag check confirms first (that's a real, separate, genuine
// finding: the field doesn't escape input at all) -- so this test
// specifically checks that NONE of the reported findings are the
// dangerous-scheme-link technique, proving that check itself doesn't
// fire on inert text, without needing a field that's otherwise fully
// sanitizer-proof.
func TestTestDangerousSchemeLink_NoFalsePositiveWhenMarkdownNeverRendered(t *testing.T) {
	srv := newFakeMarkdownGuestbook(t, false)
	defer srv.Close()

	findings := Test(context.Background(), nil, srv.URL+"/view", guestbookForm, nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "unrestricted link URI scheme") {
			t.Errorf("expected no dangerous-scheme-link finding when markdown is never rendered into a real anchor (raw source stays inert text), got %+v", f)
		}
	}
}

// websiteForm mirrors the exact PortSwigger Web Security Academy lab
// found live missing coverage (2026-09-26): "Stored XSS into anchor
// href attribute with double quotes HTML-encoded", a comment form's
// dedicated "website" field.
var websiteForm = htmlform.Form{
	Action: "/post",
	Method: "POST",
	Inputs: []htmlform.Input{
		{Name: "website", Type: "text", Value: ""},
	},
}

// newFakeAuthorLinkGuestbook mirrors the lab's own real sink exactly:
// the "website" field's raw value is placed DIRECTLY into a template's
// own pre-existing <a href="..."> wrapper, no markdown/BBCode/rich-text
// conversion involved at all -- only the double-quote character is
// HTML-encoded (verified live against the real lab: a literal "<"/">"
// in the field survives completely unescaped, exactly like this
// fixture), which blocks any attribute-breakout but does nothing to
// restrict the URI scheme itself.
func newFakeAuthorLinkGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var websites []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		websites = append(websites, r.FormValue("website"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Comments</h1>")
		for _, site := range websites {
			fmt.Fprintf(w, `<p><a id="author" href="%s">commenter</a></p>`, strings.ReplaceAll(site, `"`, "&quot;"))
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

// TestTestDangerousSchemeLink_ConfirmsBareValuePlacedDirectlyIntoHref
// locks in the exact gap found live: none of the three original
// schemeLinkVariants ever try the bare, unwrapped payload, so a
// dedicated URL-type field (placed directly into an existing template
// anchor, needing no link syntax to become a real <a href> at all)
// previously got zero coverage from this technique no matter how
// vulnerable it actually was.
func TestTestDangerousSchemeLink_ConfirmsBareValuePlacedDirectlyIntoHref(t *testing.T) {
	srv := newFakeAuthorLinkGuestbook(t)
	defer srv.Close()

	findings := Test(context.Background(), nil, srv.URL+"/view", websiteForm, nil, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding, got %+v", findings)
	}
	f := findings[0]
	// nil verifier: structural proof (High), execution not observed, so
	// Exploited stays false.
	if f.Exploited {
		t.Errorf("expected Exploited=false without a verifier to simulate a click, got %+v", f)
	}
	if f.Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q", f.Severity, SeverityHigh)
	}
	if !strings.Contains(f.Title, "unrestricted link URI scheme") {
		t.Errorf("unexpected title: %q", f.Title)
	}
	if !strings.HasPrefix(f.Evidence, "javascript:") {
		t.Errorf("expected evidence to be the javascript: target, got %q", f.Evidence)
	}
}

func TestHrefContainsDangerousScheme_RequiresRealAnchorNotBareText(t *testing.T) {
	target := "javascript:bbtool-stored-abc123"
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"real anchor", `<p><a href="javascript:bbtool-stored-abc123">click</a></p>`, true},
		{"bare text, not an anchor", `<p>javascript:bbtool-stored-abc123</p>`, false},
		{"inside a script block", `<script>var x = "javascript:bbtool-stored-abc123";</script>`, false},
		{"escaped href quote", `<p>&lt;a href="javascript:bbtool-stored-abc123"&gt;</p>`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hrefContainsDangerousScheme(tc.body, "text/html", target); got != tc.want {
				t.Errorf("hrefContainsDangerousScheme(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}
