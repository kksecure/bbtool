package wpplugincve

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// newGiveWPFixture reproduces the real plugin's own distinguishing
// behavior: the registered give_process_donation action answers with
// GiveWP's own validation-error output (distinct from WordPress' fixed
// generic "0" for any unregistered action), exactly as
// give_process_donation_form's own nonce-failure path
// (give_ajax_donation_errors + give_die()) does.
func newGiveWPFixture(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("action") == givewpAjaxAction {
			w.Write([]byte(`{"success":false,"data":{"errors":{"give-form-hash":"Missing form validation."}}}`))
			return
		}
		w.Write([]byte("0"))
	}))
}

func TestExploitGiveWPPOI_ReachabilityConfirmed(t *testing.T) {
	srv := newGiveWPFixture(t)
	defer srv.Close()

	f, ok := exploitGiveWPPOI(t.Context(), srv.URL)
	if !ok {
		t.Fatal("expected a reachability finding against a live give_process_donation action")
	}
	if f.Exploited {
		t.Error("expected Exploited=false -- this entry only ever confirms reachability, never full exploitation")
	}
	if f.ConfirmabilityTier != TierExploitablePrimitive {
		t.Errorf("expected ConfirmabilityTier=%q, got %q", TierExploitablePrimitive, f.ConfirmabilityTier)
	}
}

func TestExploitGiveWPPOI_NotPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every action -- real or bogus -- gets WordPress' own generic
		// unregistered-action response: GiveWP isn't installed at all,
		// or this exact action was removed/renamed.
		w.Write([]byte("0"))
	}))
	defer srv.Close()

	_, ok := exploitGiveWPPOI(t.Context(), srv.URL)
	if ok {
		t.Fatal("expected no finding when the real action responds identically to a bogus one")
	}
}
