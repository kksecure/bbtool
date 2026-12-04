package authcrawl

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"bbtool/internal/browserlaunch"
	"github.com/go-rod/rod"
)

// iconRevealedSearchBoxHTML mirrors OWASP Juice Shop's own
// mat-search-bar component exactly: an icon-only button (identified
// only by its aria-label and a child's text, no real button text) that
// toggles visibility of a form-less <input>, which fires its own
// client-side "handler" (here, writing the typed value into a result
// div, standing in for a real app's live-search XHR) on the native
// 'input' event.
const iconRevealedSearchBoxHTML = `<html><body>
<button aria-label="Open search" onclick="document.getElementById('box').style.cssText=''">
  <span class="icon">search</span>
</button>
<div id="box" style="display:none">
  <input id="q" type="text" placeholder="Search..." oninput="document.getElementById('result').innerText = this.value">
</div>
<div id="result"></div>
</body></html>`

const alreadyVisibleSearchBoxHTML = `<html><body>
<input id="q" type="search" oninput="document.getElementById('result').innerText = this.value">
<div id="result"></div>
</body></html>`

// iconRevealedNoAttributesSearchBoxHTML is byte-for-byte modeled on
// OWASP Juice Shop's own REAL rendered DOM (confirmed live, 2026-10-14,
// via a direct DOM dump against http://localhost:3001/ -- not the
// static component template, the actual browser-rendered markup): its
// real <input> carries NO name, id, placeholder, or aria-label at all
// -- it's identifiable only by CONTEXT (the one button whose own
// aria-label/icon text says "search" reveals it), never by any
// attribute of the input itself. This is the exact real-world case
// that originally slipped through: the reveal half worked (the
// trigger button WAS found and clicked), but the fill step's own
// strict name-hint match then found nothing to type into, silently.
const iconRevealedNoAttributesSearchBoxHTML = `<html><body>
<button aria-label="Open search" onclick="document.getElementById('box').style.cssText=''">
  <span class="icon">search</span>
</button>
<div id="box" style="display:none">
  <input type="text" oninput="document.getElementById('result').innerText = this.value">
</div>
<div id="result"></div>
</body></html>`

const noSearchBoxHTML = `<html><body>
<p>Nothing to search here.</p>
</body></html>`

// unrelatedNoAttributeInputHTML has a visible, attribute-less text
// input that is NOT a search box (e.g. a newsletter-signup email
// field with no name set yet) and -- critically -- no search-labeled
// reveal trigger anywhere on the page. The relaxed fallback must NEVER
// apply here: there's no "we just clicked something search-labeled"
// justification for grabbing an arbitrary input, so this must still
// report failure, the same as noSearchBoxHTML.
const unrelatedNoAttributeInputHTML = `<html><body>
<input type="text" oninput="document.getElementById('result').innerText = this.value">
<div id="result"></div>
</body></html>`

func newSearchBoxPage(t *testing.T, html string) (*rod.Browser, *rod.Page, func()) {
	t.Helper()
	bl := browserlaunch.New().Headless(true).Leakless(false)
	t.Cleanup(func() { browserlaunch.Release(bl) }) // deletes the temp profile after the test has closed the browser
	launchURL, err := browserlaunch.Launch(bl)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	browser := rod.New().ControlURL(launchURL)
	if err := browser.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(html))
	}))
	page := browser.MustPage(srv.URL)
	page.MustWaitStable()
	return browser, page, func() {
		page.Close()
		browser.Close()
		srv.Close()
	}
}

func TestTriggerSearchBox_RevealsIconTriggeredInput(t *testing.T) {
	browser, page, cleanup := newSearchBoxPage(t, iconRevealedSearchBoxHTML)
	defer cleanup()
	_ = browser

	ok := TriggerSearchBox(page, "bbtool-marker-xyz")
	if !ok {
		t.Fatal("expected TriggerSearchBox to report success")
	}
	res, err := page.Eval(`() => document.getElementById('result').innerText`)
	if err != nil {
		t.Fatalf("eval result: %v", err)
	}
	if got := res.Value.Str(); got != "bbtool-marker-xyz" {
		t.Errorf("expected the revealed input's own handler to have fired with the typed value, got %q", got)
	}
}

func TestTriggerSearchBox_RevealsAndFillsInputWithNoAttributesAtAll(t *testing.T) {
	_, page, cleanup := newSearchBoxPage(t, iconRevealedNoAttributesSearchBoxHTML)
	defer cleanup()

	ok := TriggerSearchBox(page, "bbtool-marker-noattr")
	if !ok {
		t.Fatal("expected TriggerSearchBox to report success against an input identifiable only by the reveal trigger, not its own attributes")
	}
	res, err := page.Eval(`() => document.getElementById('result').innerText`)
	if err != nil {
		t.Fatalf("eval result: %v", err)
	}
	if got := res.Value.Str(); got != "bbtool-marker-noattr" {
		t.Errorf("expected the revealed input's own handler to have fired with the typed value, got %q", got)
	}
}

func TestTriggerSearchBox_UsesAlreadyVisibleInput(t *testing.T) {
	_, page, cleanup := newSearchBoxPage(t, alreadyVisibleSearchBoxHTML)
	defer cleanup()

	ok := TriggerSearchBox(page, "bbtool-marker-abc")
	if !ok {
		t.Fatal("expected TriggerSearchBox to report success")
	}
	res, err := page.Eval(`() => document.getElementById('result').innerText`)
	if err != nil {
		t.Fatalf("eval result: %v", err)
	}
	if got := res.Value.Str(); got != "bbtool-marker-abc" {
		t.Errorf("expected the input's own handler to have fired with the typed value, got %q", got)
	}
}

func TestTriggerSearchBox_NoSearchBoxReturnsFalse(t *testing.T) {
	_, page, cleanup := newSearchBoxPage(t, noSearchBoxHTML)
	defer cleanup()

	if TriggerSearchBox(page, "bbtool-marker") {
		t.Error("expected TriggerSearchBox to report failure on a page with no search box at all")
	}
}

func TestTriggerSearchBox_RelaxedFallbackNeverAppliesWithoutARevealClick(t *testing.T) {
	_, page, cleanup := newSearchBoxPage(t, unrelatedNoAttributeInputHTML)
	defer cleanup()

	if TriggerSearchBox(page, "bbtool-marker") {
		t.Error("expected TriggerSearchBox to report failure: no search-labeled trigger was ever clicked, so an unrelated attribute-less input must never be grabbed")
	}
	res, err := page.Eval(`() => document.getElementById('result').innerText`)
	if err != nil {
		t.Fatalf("eval result: %v", err)
	}
	if got := res.Value.Str(); got != "" {
		t.Errorf("expected the unrelated input to be left untouched, got %q", got)
	}
}
