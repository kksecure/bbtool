package blindsqli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/livetap"
	"bbtool/internal/modules/authcrawl"
)

// TestTimingProbe_SameVerdictThroughLiveTap drives the real timing
// probe over real HTTPS through a scan's Live Tap, against a backend
// whose sleep genuinely scales (must confirm) and one with a fixed WAF
// throttle (must NOT confirm). The tap sits in the timing path, so this
// is the check most sensitive to any latency/buffering it adds.
func TestTimingProbe_SameVerdictThroughLiveTap(t *testing.T) {
	for _, tc := range []struct {
		name    string
		delay   func(n int) time.Duration
		confirm bool
	}{
		{"scaling sleep", func(n int) time.Duration { return time.Duration(n) * 80 * time.Millisecond }, true},
		{"fixed WAF throttle", func(int) time.Duration { return 250 * time.Millisecond }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if n, ok := extractSQLSleepSeconds(r.URL.Query().Get("q")); ok {
					time.Sleep(tc.delay(n))
				}
				_, _ = io.WriteString(w, "ok")
			}))
			defer srv.Close()

			tap, err := livetap.Start("blindsqli-livetap-"+tc.name, "")
			if err != nil {
				t.Fatal(err)
			}
			defer tap.Stop()
			ctx := httpproxy.WithTap(context.Background(), tap)
			client := authcrawl.HTTPClient(ctx, nil, "", "")
			get := func(ctx context.Context, payload string) (int, string, string, error) {
				resp, err := client.Get(srv.URL + "/?q=" + url.QueryEscape(payload))
				if err != nil {
					return 0, "", "", err
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(b), "", nil
			}
			_, ok := timingBlindSQLiProbe(ctx, get, "1", "q", srv.URL, 1, 40*time.Millisecond, 200*time.Millisecond, timingConditions, mssqlStackedTimingSuffix, nil)
			if ok != tc.confirm {
				t.Fatalf("confirmed=%v through the tap, want %v", ok, tc.confirm)
			}
			if tap.Stats().ByModule["blindsqli"] == 0 {
				t.Fatalf("tap did not attribute requests to blindsqli: %+v", tap.Stats())
			}
		})
	}
}
