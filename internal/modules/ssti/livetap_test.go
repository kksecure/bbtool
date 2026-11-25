package ssti

import (
	"context"
	"net/http/httptest"
	"reflect"
	"testing"

	"bbtool/internal/httpproxy"
	"bbtool/internal/livetap"
	"bbtool/internal/modules/authcrawl"
)

// TestTest_IdenticalFindingsThroughLiveTap runs the real SSTI check
// (including RCE escalation) over HTTPS once directly and once through
// a scan's Live Tap: the findings must be identical, and every request
// must be captured and attributed to this module by the tap.
func TestTest_IdenticalFindingsThroughLiveTap(t *testing.T) {
	plain := newFakeRCECapableTarget(t, true)
	defer plain.Close()
	srv := httptest.NewTLSServer(plain.Config.Handler)
	defer srv.Close()
	page := srv.URL + "/search?q=hello"

	// authcrawl.HTTPClient is the client scan.go actually hands this
	// check in the vuln phase (formClient).
	direct := Test(context.Background(), authcrawl.HTTPClient(context.Background(), nil, "", ""), page, "", false, nil)

	tap, err := livetap.Start("ssti-livetap-test", "")
	if err != nil {
		t.Fatal(err)
	}
	defer tap.Stop()
	ctx := httpproxy.WithTap(context.Background(), tap)
	tapped := Test(ctx, authcrawl.HTTPClient(ctx, nil, "", ""), page, "", false, nil)

	if len(direct) == 0 {
		t.Fatal("fixture should yield a finding directly")
	}
	// Payloads carry fresh random operands per run, so compare what the
	// check concluded, not the random numbers.
	type verdict struct {
		Title, Severity string
		Exploited       bool
	}
	norm := func(fs []Finding) (out []verdict) {
		for _, f := range fs {
			out = append(out, verdict{f.Title, string(f.Severity), f.Exploited})
		}
		return
	}
	if !reflect.DeepEqual(norm(direct), norm(tapped)) {
		t.Fatalf("findings differ through the tap:\n direct=%+v\n tapped=%+v", norm(direct), norm(tapped))
	}
	st := tap.Stats()
	if st.ByModule["ssti"] == 0 || st.ByModule["ssti"] != st.Total {
		t.Fatalf("tap should attribute every request to ssti, got %+v", st)
	}
	snap, _, cancel := tap.Subscribe()
	cancel()
	for _, s := range snap {
		if s.Tunnel || s.Status != 200 || s.Error != "" {
			t.Errorf("unexpected entry %+v", s)
		}
	}
}
