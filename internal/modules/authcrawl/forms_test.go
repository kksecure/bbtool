package authcrawl

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"bbtool/internal/browserlaunch"
	"github.com/go-rod/rod"

	"bbtool/internal/htmlform"
)

// jsRenderedFormHTML ships NO server-rendered <form> at all -- the page
// injects one via JS after load, the same way a React/Vue contact or
// search widget would. htmlform.Parse (which only ever sees the initial
// server HTML) is structurally incapable of seeing this; RenderedForms
// must read the live DOM instead.
const jsRenderedFormHTML = `<html><body>
<div id="root"></div>
<script>
document.getElementById('root').innerHTML =
	'<form action="/contact" method="post">' +
	'<input type="text" name="query">' +
	'<input type="hidden" name="csrf" value="tok123">' +
	'<textarea name="message"></textarea>' +
	'<select name="topic"><option value="a">A</option></select>' +
	'<input type="submit" name="go" value="Send">' +
	'</form>';
</script>
</body></html>`

func TestRenderedForms_ExtractsJSInjectedForm(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(jsRenderedFormHTML))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	forms := RenderedForms(page)
	if len(forms) != 1 {
		t.Fatalf("expected 1 rendered form, got %d: %+v", len(forms), forms)
	}
	f := forms[0]
	if f.Action != "/contact" {
		t.Errorf("expected action /contact, got %q", f.Action)
	}
	if f.Method != "post" {
		t.Errorf("expected method post, got %q", f.Method)
	}

	byName := map[string]htmlform.Input{}
	for _, in := range f.Inputs {
		byName[in.Name] = in
	}
	if in, ok := byName["query"]; !ok || in.Type != "text" {
		t.Errorf("expected a text input named query, got %+v (ok=%v)", in, ok)
	}
	if in, ok := byName["csrf"]; !ok || in.Type != "hidden" || in.Value != "tok123" {
		t.Errorf("expected hidden csrf=tok123, got %+v (ok=%v)", in, ok)
	}
	if in, ok := byName["message"]; !ok || in.Type != "textarea" {
		t.Errorf("expected a textarea input named message, got %+v (ok=%v)", in, ok)
	}
	if in, ok := byName["topic"]; !ok || in.Type != "select" {
		t.Errorf("expected a select input named topic, got %+v (ok=%v)", in, ok)
	}
	// Submit/button-type inputs are still extracted here, same as
	// htmlform.Parse -- excluding them from the eventual fuzz target is
	// formsToQueryURLs' job, not RenderedForms'.
	if in, ok := byName["go"]; !ok || in.Type != "submit" {
		t.Errorf("expected a submit input named go, got %+v (ok=%v)", in, ok)
	}
}

func TestRenderedForms_NoFormsReturnsNil(t *testing.T) {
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
	defer browser.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body><p>nothing here</p></body></html>"))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	if forms := RenderedForms(page); len(forms) != 0 {
		t.Errorf("expected no forms, got %+v", forms)
	}
}
