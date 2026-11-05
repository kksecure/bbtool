package php2shell

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCorroborateGenuinePHP_SessionWarning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A genuine PHP server with display_errors on, rejecting the
		// malformed PHPSESSID the probe sent.
		w.WriteHeader(200)
		w.Write([]byte(`<br /><b>Warning</b>:  PHP Request Startup: Session ID is too long or contains illegal characters. Only the A-Z, a-z, 0-9, "-", and "," characters are allowed in <b>Unknown</b> on line <b>0</b><br />`))
	}))
	defer srv.Close()

	c := CorroborateGenuinePHP(context.Background(), srv.Client(), srv.URL)
	if !c.GenuinePHP || !c.SessionSurface || !c.DisplayErrors {
		t.Errorf("expected GenuinePHP+SessionSurface+DisplayErrors, got %+v", c)
	}
	if !strings.Contains(c.Evidence, "session.upload_progress") {
		t.Errorf("evidence should name the session.upload_progress path, got %q", c.Evidence)
	}
}

func TestCorroborateGenuinePHP_SetsSessionCookieOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "abc123"})
		w.WriteHeader(200)
		w.Write([]byte(`<html>ok</html>`)) // display_errors off: no warning text
	}))
	defer srv.Close()

	c := CorroborateGenuinePHP(context.Background(), srv.Client(), srv.URL)
	if !c.GenuinePHP {
		t.Errorf("a PHPSESSID cookie should corroborate genuine PHP, got %+v", c)
	}
	if c.DisplayErrors {
		t.Errorf("no error text was leaked -- DisplayErrors must be false, got %+v", c)
	}
}

func TestCorroborateGenuinePHP_NonPHP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":true}`)) // a non-PHP (e.g. Node/CDN) endpoint
	}))
	defer srv.Close()

	c := CorroborateGenuinePHP(context.Background(), srv.Client(), srv.URL)
	if c.GenuinePHP {
		t.Errorf("a non-PHP endpoint must not corroborate genuine PHP, got %+v", c)
	}
}

func TestEnrichFinding_RaisesConfidenceButNeverExploited(t *testing.T) {
	f := &Finding{Title: "x", Severity: SeverityCritical, Description: "base.", Evidence: "ev", Exploited: false}
	Corroboration{GenuinePHP: true, DisplayErrors: true, SessionSurface: true, Evidence: "warning elicited"}.EnrichFinding(f)
	if f.Exploited {
		t.Error("corroboration must NEVER set Exploited=true")
	}
	if !strings.Contains(f.Description, "genuine live PHP") || !strings.Contains(f.Description, "display_errors") {
		t.Errorf("enriched description missing expected text: %q", f.Description)
	}

	g := &Finding{Title: "y", Description: "base.", Exploited: false}
	Corroboration{GenuinePHP: false}.EnrichFinding(g)
	if g.Exploited || !strings.Contains(g.Description, "could NOT confirm") {
		t.Errorf("negative corroboration should note it couldn't confirm, got %q", g.Description)
	}
}
