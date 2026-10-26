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
)

// naiveSanitize models a real, partially-working ALLOWLIST-based
// sanitizer, the way most real ones actually work: an unrecognized tag
// (like storedxss's own fake-tag baseline marker, or <script>) gets
// HTML-escaped away entirely, but a tag on the allowlist (permitted
// for legitimate rich content -- animations, collapsible sections,
// formulas, legacy marquee text) is kept, with only the handful of
// event-handler attributes most blocklists remember (onerror/onload/
// onclick) stripped from it. Like several real disclosed bugs
// (including HackerOne report #988272, the report this test package
// is built for), it never heard of the less common handler attributes
// the sanitizerBypassPayloads techniques target.
var anyTagRe = regexp.MustCompile(`<[^>]+>`)
var tagNameRe = regexp.MustCompile(`^</?([a-zA-Z][a-zA-Z0-9-]*)`)
var commonHandlerRe = regexp.MustCompile(`(?i)\s(onerror|onload|onclick)\s*=\s*"[^"]*"`)
var allowedTags = map[string]bool{
	"p": true, "b": true, "i": true,
	"svg": true, "animate": true, "set": true,
	"details": true, "summary": true, "marquee": true,
}

func naiveSanitize(s string) string {
	return anyTagRe.ReplaceAllStringFunc(s, func(tag string) string {
		m := tagNameRe.FindStringSubmatch(tag)
		if m == nil || !allowedTags[strings.ToLower(m[1])] {
			return htmlEscape(tag)
		}
		return commonHandlerRe.ReplaceAllString(tag, "")
	})
}

// newFakeSanitizingGuestbook is like newFakeGuestbook but runs
// naiveSanitize on stored messages instead of a binary
// escape/don't-escape choice -- a field with a real, partially-
// effective sanitizer, which is exactly the case Test's baseline bare-
// tag-marker check can't see past on its own.
func newFakeSanitizingGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		messages = append(messages, naiveSanitize(r.FormValue("message")))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			fmt.Fprintf(w, "<p>%s</p>", m)
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

func TestTest_EscalatesToSanitizerBypassWhenBaselineIsClean(t *testing.T) {
	srv := newFakeSanitizingGuestbook(t)
	defer srv.Close()

	// Sanity-check the baseline marker (an unrecognized fake tag name)
	// actually gets neutralized by the mock sanitizer's allowlist --
	// otherwise this test would trivially pass via the baseline check
	// instead of exercising the escalation path it's meant to test.
	if got := naiveSanitize("<bbtool-stored-test123>"); strings.Contains(got, "<bbtool-stored-test123>") {
		t.Fatalf("test setup issue: naiveSanitize let an unrecognized tag through unescaped: %q", got)
	}

	verifier := verifierOrSkip(t)
	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) == 0 {
		t.Fatal("expected the sanitizer-bypass escalation to find at least one confirmed technique, got none")
	}
	for _, f := range findings {
		if !f.Exploited {
			t.Errorf("expected Exploited=true (headless-execution-confirmed), got false for finding %q", f.Title)
		}
		if !strings.Contains(f.Title, "sanitizer bypass") {
			t.Errorf("expected the escalated finding's title to say so, got %q", f.Title)
		}
	}
}

// vulnerableOnlyToMalformedComment models a target that's specifically
// vulnerable to the "malformed-comment parser differential" technique
// and nothing else -- everything else gets HTML-escaped away. Used to
// prove this technique's confirmation logic can actually fire true
// against a genuinely vulnerable target, locking in the fix for a real
// dead-code bug: storedConfirmed's own generic HTML-comment-stripping
// pass used to delete this exact payload's entire text (matching from
// its own leading "<!--" all the way to its own trailing "-->" as if
// it were one ordinary comment) before the literal-match check ever
// ran, so this technique could never produce a finding on ANY target,
// vulnerable or not.
func newFakeMalformedCommentOnlyGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		msg := r.FormValue("message")
		if !strings.Contains(msg, "<!-->") {
			msg = htmlEscape(msg)
		}
		mu.Lock()
		messages = append(messages, msg)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			fmt.Fprintf(w, "<p>%s</p>", m)
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

func TestTest_MalformedCommentTechniqueNowActuallyFiresAgainstRealTarget(t *testing.T) {
	srv := newFakeMalformedCommentOnlyGuestbook(t)
	defer srv.Close()

	verifier := verifierOrSkip(t)
	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (the malformed-comment technique), got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "malformed-comment") {
		t.Errorf("expected the malformed-comment technique to be the one that fired, got title %q", findings[0].Title)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true for a headless-execution-confirmed onerror handler")
	}
}

// hrefJavascriptSchemeRe models a real, narrow scheme-blacklist: it
// catches a LITERAL "javascript:" substring inside an href value, but
// -- like the real disclosed bug this test locks in (HackerOne
// #982291) -- never decodes HTML entities first, so an entity-encoded
// scheme sails straight through unrecognized.
var hrefJavascriptSchemeRe = regexp.MustCompile(`(?i)href\s*=\s*"javascript:`)

// newFakeSchemeBlacklistOnlyGuestbook models a target vulnerable ONLY
// to the "HTML-entity-encoded javascript: scheme" technique: a real
// <a href="...">...</a> tag is let through unescaped UNLESS its href
// contains a literal "javascript:" substring (then the whole tag is
// escaped away); anything else (including the baseline bare-tag
// marker, and every other sanitizerBypassPayloads technique, none of
// which are shaped like a plain <a> tag) is always escaped away too.
func newFakeSchemeBlacklistOnlyGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		msg := r.FormValue("message")
		looksLikeAnchor := strings.HasPrefix(msg, "<a ") && strings.HasSuffix(msg, "</a>")
		if !looksLikeAnchor || hrefJavascriptSchemeRe.MatchString(msg) {
			msg = htmlEscape(msg)
		}
		mu.Lock()
		messages = append(messages, msg)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			fmt.Fprintf(w, "<p>%s</p>", m)
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

// onclickEscape models a real, common (but incomplete) escaper for a
// value stored into an onclick="react('VALUE')" handler: angle brackets
// and double quotes are properly HTML-encoded (defeating every tag-
// based sanitizer-bypass technique, which all rely on real markup
// surviving), but the string's OWN delimiter -- a single quote -- only
// gets a naive backslash prepended, the exact PortSwigger Web Security
// Academy "Stored XSS into onclick event ... single quotes and
// backslash escaped" lab shape.
func onclickEscape(s string) string {
	r := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", `\'`)
	return r.Replace(s)
}

// newFakeOnclickGuestbook stores a message into an onclick handler
// (onclickEscape'd) instead of plain HTML body text -- a context none
// of the tag/markup-based techniques above can ever confirm, since
// there's no way to inject a NEW element here at all; only a genuine
// JS-string-context breakout can.
func newFakeOnclickGuestbook(t *testing.T) *httptest.Server {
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
		// react() is a real, defined no-op here -- a genuine breakout of
		// the ARGUMENT closes and calls it (with whatever garbage string
		// content the escaper's own leading bytes happened to leave
		// behind) before the injected statement after it runs; an
		// UNDEFINED function there would throw ReferenceError on that
		// call and abort before ever reaching the injected code,
		// exactly the way a real page's OWN, real handler function
		// would NOT (a real app always defines whatever it calls).
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1><script>function react(x){}</script>")
		for i, m := range messages {
			fmt.Fprintf(w, `<button onclick="react('%s')">Reply %d</button>`, onclickEscape(m), i)
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

// TestTest_JSOnclickBackslashBypassFiresAgainstRealTarget locks in
// PortSwigger's "Stored XSS into onclick event with angle brackets and
// double quotes HTML-encoded and single quotes and backslash escaped"
// lab end to end, against a real headless browser. Every tag-based
// technique is defeated (angle brackets/double quotes are properly
// encoded); the plain single/double-quote-breakout JS-context variants
// are each defeated too (the naive escaper's own prepended backslash
// really does neutralize a bare "'" -- proving requireExecProof
// correctly suppresses jsConfirm's weak, wrongly-matching static
// substring hit for those, exactly as
// TestTest_ConfirmsReflectedXSSViaJSBackslashBypass's sibling test in
// reflectedxss proved for the reflected case); only the backslash-
// PREPENDED bypass (attacker supplies their OWN backslash, pairing with
// the escaper's own to leave the quote genuinely unescaped) can
// actually execute here.
func TestTest_JSOnclickBackslashBypassFiresAgainstRealTarget(t *testing.T) {
	srv := newFakeOnclickGuestbook(t)
	defer srv.Close()
	verifier := verifierOrSkip(t)

	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	var found *Finding
	for i := range findings {
		if findings[i].Exploited {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an Exploited:true finding via the backslash-prepended onclick bypass, got: %+v", findings)
	}
	if !strings.Contains(found.Title, "function-call-argument context, backslash-prepended single-quote bypass") {
		t.Errorf("expected the function-call-argument backslash-prepended single-quote bypass technique specifically to be the one that fired, got title %q", found.Title)
	}
}

// TestTest_EntityEncodedSchemeTechniqueFiresAgainstRealTarget locks in
// the new technique end to end: a target whose sanitizer blocks a
// literal "javascript:" scheme but never decodes HTML entities first
// must be flagged via the entity-encoded variant specifically, and
// nothing else.
func TestTest_EntityEncodedSchemeTechniqueFiresAgainstRealTarget(t *testing.T) {
	srv := newFakeSchemeBlacklistOnlyGuestbook(t)
	defer srv.Close()

	// A real verifier is deliberately used here (not nil): this locks in
	// that deriveExecPayload correctly recognizes this technique's
	// alert('marker') as sitting inside a javascript: href (click-
	// required, never auto-executing) and does NOT attempt headless
	// re-verification for it -- if that exclusion ever regressed, this
	// test would start failing (a headless page LOAD never clicks the
	// link, so a wrongly-attempted verification would always observe no
	// execution and downgrade this to Medium/Exploited:false).
	verifier := verifierOrSkip(t)
	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (the entity-encoded-scheme technique), got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "HTML-entity-encoded javascript") {
		t.Errorf("expected the entity-encoded-scheme technique to be the one that fired, got title %q", findings[0].Title)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true -- this bug class is structurally proven without needing execution verification")
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q (execution-verification doesn't apply to a click-required javascript: href)", findings[0].Severity, SeverityHigh)
	}
}

// TestTest_LiteralJavascriptSchemeStillGetsBlocked is the negative
// control: confirms the fixture's blacklist genuinely works against
// the UN-encoded scheme, so the positive test above is proving the
// entity-encoding bypass specifically, not just "any javascript:
// scheme gets through."
func TestTest_LiteralJavascriptSchemeStillGetsBlocked(t *testing.T) {
	msg := `<a href="javascript:alert(1)">x</a>`
	got := msg
	if hrefJavascriptSchemeRe.MatchString(msg) {
		got = htmlEscape(msg)
	}
	// htmlEscape only escapes &/</> (not quotes, matching this file's own
	// helper) -- so the real assertion is that no literal, UNESCAPED "<a"
	// tag survives (htmlEscape turns "<a" into "&lt;a"), not that the
	// substring 'href="javascript:' is gone entirely (it isn't -- the
	// quotes around it are never touched).
	if strings.Contains(got, "<a ") {
		t.Errorf("test setup issue: expected the literal javascript: scheme to be caught by the fixture's own blacklist (tag escaped away), got %q", got)
	}
}

// baseTagRe models a real, narrow allowlist mistake: a sanitizer that
// treats <base> as harmless document metadata (not an executable
// element) and never strips or neutralizes it, while escaping
// everything else (including storedxss's own baseline fake-tag
// marker, and every other sanitizerBypassPayloads technique).
var baseTagRe = regexp.MustCompile(`(?i)^<base\s+href="[^"]*">$`)

func newFakeBaseTagOnlyGuestbook(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var messages []string

	mux := http.NewServeMux()
	mux.HandleFunc("/post", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		msg := r.FormValue("message")
		if !baseTagRe.MatchString(msg) {
			msg = htmlEscape(msg)
		}
		mu.Lock()
		messages = append(messages, msg)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/view", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, "<html><body><h1>Guestbook</h1>")
		for _, m := range messages {
			fmt.Fprintf(w, "<p>%s</p>", m)
		}
		fmt.Fprint(w, "</body></html>")
	})
	return httptest.NewServer(mux)
}

// TestTest_BaseTagTechniqueFiresAgainstRealTarget locks in the new
// base-tag-injection technique end to end: a target that allowlists
// <base> as harmless metadata must be flagged via that technique
// specifically, and nothing else.
func TestTest_BaseTagTechniqueFiresAgainstRealTarget(t *testing.T) {
	srv := newFakeBaseTagOnlyGuestbook(t)
	defer srv.Close()

	// A real verifier is deliberately used here too: a <base> tag has no
	// code-execution mechanism at all, so deriveExecPayload must treat
	// it as non-verifiable and leave this at its original, unconditional
	// SeverityHigh/Exploited:true -- see the comment on the entity-
	// encoded-scheme test above for why exercising this with a real
	// verifier matters.
	verifier := verifierOrSkip(t)
	findings := Test(context.Background(), srv.Client(), srv.URL+"/post", guestbookForm, []string{srv.URL + "/view"}, verifier, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding (the base-tag technique), got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "base-tag injection") {
		t.Errorf("expected the base-tag technique to be the one that fired, got title %q", findings[0].Title)
	}
	if !findings[0].Exploited {
		t.Error("expected Exploited=true -- this bug class is structurally proven without needing execution verification")
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q (execution-verification doesn't apply to a <base> tag)", findings[0].Severity, SeverityHigh)
	}
}

func TestNaiveSanitize_StripsCommonHandlersButMissesUncommonOnes(t *testing.T) {
	// onerror on an allowlisted tag (svg, here as an <svg onerror=...>
	// misuse) is a handler the mock sanitizer does know to strip.
	if got := naiveSanitize(`<svg onerror="alert(1)"></svg>`); strings.Contains(got, "onerror") {
		t.Errorf("expected onerror to be stripped from an allowed tag, got %q", got)
	}
	// <script> isn't on the allowlist at all, so the whole tag (onerror
	// included) is escaped away rather than rendered as live markup.
	if got := naiveSanitize(`<script>alert(1)</script>`); strings.Contains(got, "<script") {
		t.Errorf("expected <script> to be escaped away, got %q", got)
	}
	// The gap this test package exists to catch: onbegin survives on an
	// allowlisted tag because the mock (like real disclosed sanitizer
	// bugs) only strips the common onerror/onload/onclick handlers.
	if got := naiveSanitize(`<svg><animate onbegin="alert(1)"></animate></svg>`); !strings.Contains(got, "onbegin") {
		t.Errorf("test setup issue: expected onbegin to survive naiveSanitize (that's the point), got %q", got)
	}
}
