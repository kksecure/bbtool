package wpplugincve

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// newWPvividFixture reproduces the real plugin's own distinguishing
// behavior, verified directly against its shipped source
// (class-wpvivid-send-to-site.php): wpvivid_action=send_to_site_connect
// with no wpvivid_content field falls straight through to a bare
// die() with zero output, while any unrecognized action isn't
// intercepted at all and WordPress serves its normal page.
func newWPvividFixture(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("wpvivid_action") == wpvividSendToSiteAction {
			return // die() with nothing echoed
		}
		w.Write([]byte("<html><body>a real, normal homepage with real content</body></html>"))
	}))
}

func TestExploitWPvividSendToSiteReachability_Confirmed(t *testing.T) {
	srv := newWPvividFixture(t)
	defer srv.Close()

	f, ok := exploitWPvividSendToSiteReachability(t.Context(), srv.URL)
	if !ok {
		t.Fatal("expected a reachability finding against a live send_to_site_connect handler")
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- this entry only ever confirms reachability, never full exploitation")
	}
	if f.ConfirmabilityTier != TierExploitablePrimitive {
		t.Errorf("expected ConfirmabilityTier=%q, got %q", TierExploitablePrimitive, f.ConfirmabilityTier)
	}
}

func TestExploitWPvividSendToSiteReachability_NotPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every action -- real or bogus -- gets the SAME normal page:
		// WPvivid isn't installed, or this exact handler was removed.
		w.Write([]byte("<html><body>ordinary homepage, nothing intercepts this</body></html>"))
	}))
	defer srv.Close()

	_, ok := exploitWPvividSendToSiteReachability(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no finding when the real action responds identically to a bogus one")
	}
}
