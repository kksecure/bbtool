package wpxmlrpc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeConfirmer is a scripted oob.Confirmer for tests -- never talks
// to a real Burp instance.
type fakeConfirmer struct {
	confirmed bool
	detail    string
	err       error
	calls     int
}

func (f *fakeConfirmer) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	f.calls++
	if f.err != nil {
		return false, "", f.err
	}
	if err := send("fake-collab-host.oastify.com"); err != nil {
		return false, "", err
	}
	return f.confirmed, f.detail, nil
}

// newFakeWordPressXMLRPC simulates a real, unhardened WordPress
// xmlrpc.php: answers system.listMethods with a genuine method list
// (including pingback.ping/system.multicall), executes every bundled
// system.multicall entry independently, and -- when pingback.ping's
// sourceURI points at the reserved blackhole address -- sleeps to
// simulate a real blocking outbound-connection attempt, exactly like a
// genuinely SSRF-capable pingback implementation would.
func newFakeWordPressXMLRPC(t *testing.T, pingbackDelay time.Duration) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 8192)
		n, _ := r.Body.Read(body)
		req := string(body[:n])

		switch {
		case strings.Contains(req, "system.listMethods"):
			w.Write([]byte(`<?xml version="1.0"?><methodResponse><params><param><value><array><data>` +
				`<value><string>pingback.ping</string></value>` +
				`<value><string>system.multicall</string></value>` +
				`</data></array></value></param></params></methodResponse>`))
		case strings.Contains(req, "system.multicall"):
			count := strings.Count(req, "<methodName>system.listMethods</methodName>")
			var b strings.Builder
			b.WriteString(`<?xml version="1.0"?><methodResponse><params><param><value><array><data>`)
			for i := 0; i < count; i++ {
				b.WriteString(`<value><array><data><value><string>pingback.ping</string></value></data></array></value>`)
			}
			b.WriteString(`</data></array></value></param></params></methodResponse>`)
			w.Write([]byte(b.String()))
		case strings.Contains(req, "pingback.ping"):
			if strings.Contains(req, "240.0.0.1") {
				time.Sleep(pingbackDelay)
			}
			w.Write([]byte(`<?xml version="1.0"?><methodResponse><params><param><value><string>Pingback from ` +
				`http://example.com/ to http://example.com/post/ registered. Keep the web talking! :-)</string></value></param></params></methodResponse>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func withShortTimingGap(t *testing.T) {
	t.Helper()
	orig := minTimingGap
	minTimingGap = 40 * time.Millisecond
	t.Cleanup(func() { minTimingGap = orig })
}

func TestCheckAvailable_DetectsRealXMLRPC(t *testing.T) {
	srv := newFakeWordPressXMLRPC(t, 0)
	defer srv.Close()

	f, ok := CheckAvailable(context.Background(), srv.URL)
	if !ok {
		t.Fatal("expected xmlrpc.php to be detected as available")
	}
	if f.Severity != SeverityInfo {
		t.Errorf("got %+v", f)
	}
}

func TestCheckAvailable_NoFalsePositiveOnGenericServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>generic 200 for anything</body></html>"))
	}))
	defer srv.Close()

	_, ok := CheckAvailable(context.Background(), srv.URL)
	if ok {
		t.Error("expected no finding against a generic server that returns 200 for any path/body")
	}
}

func TestCheckMulticallAmplification_ConfirmsRealBatching(t *testing.T) {
	srv := newFakeWordPressXMLRPC(t, 0)
	defer srv.Close()

	f, ok := CheckMulticallAmplification(context.Background(), srv.URL)
	if !ok {
		t.Fatal("expected a confirmed multicall amplification finding")
	}
	if !f.Exploited || f.Severity != SeverityMedium {
		t.Errorf("got %+v", f)
	}
}

func TestCheckMulticallAmplification_NoFalsePositiveOnFaultOnlyResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 8192)
		n, _ := r.Body.Read(body)
		if !strings.Contains(string(body[:n]), "system.multicall") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Every bundled call rejected with a real XML-RPC fault --
		// batching itself doesn't actually work here.
		count := strings.Count(string(body[:n]), "<methodName>system.listMethods</methodName>")
		var b strings.Builder
		b.WriteString(`<?xml version="1.0"?><methodResponse><params><param><value><array><data>`)
		for i := 0; i < count; i++ {
			b.WriteString(`<value><struct><member><name>faultCode</name><value><int>405</int></value></member>` +
				`<member><name>faultString</name><value><string>Multicall disabled</string></value></member></struct></value>`)
		}
		b.WriteString(`</data></array></value></param></params></methodResponse>`)
		w.Write([]byte(b.String()))
	}))
	defer srv.Close()

	_, ok := CheckMulticallAmplification(context.Background(), srv.URL)
	if ok {
		t.Error("expected no finding when every bundled call comes back as an XML-RPC fault")
	}
}

func TestCheckPingbackTiming_DetectsReproducedDelay(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeWordPressXMLRPC(t, 80*time.Millisecond)
	defer srv.Close()

	f, ok := CheckPingbackTiming(context.Background(), srv.URL, srv.URL+"/post/", nil)
	if !ok {
		t.Fatal("expected a confirmed pingback timing finding")
	}
	// Exploited deliberately false, Medium not Critical -- same honest
	// hedge as log4shell's identical blackhole-timing technique.
	if f.Exploited || f.Severity != SeverityMedium {
		t.Errorf("expected Exploited=false, Medium severity, got %+v", f)
	}
}

func TestCheckPingbackTiming_OOBConfirmed_ReportsHighConfirmedFinding(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeWordPressXMLRPC(t, 80*time.Millisecond)
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: true, detail: "real DNS interaction from 203.0.113.5"}
	f, ok := CheckPingbackTiming(context.Background(), srv.URL, srv.URL+"/post/", confirmer)
	if !ok {
		t.Fatal("expected a confirmed finding")
	}
	if !f.Exploited || f.Severity != SeverityHigh {
		t.Errorf("expected Exploited=true, High severity on a real OOB confirmation, got %+v", f)
	}
	if !strings.Contains(f.Title, "CONFIRMED") {
		t.Errorf("expected the title to say CONFIRMED, got %q", f.Title)
	}
	if f.Evidence != confirmer.detail {
		t.Errorf("expected the real interaction detail as evidence, got %q", f.Evidence)
	}
	if confirmer.calls == 0 {
		t.Error("expected the confirmer to actually be called")
	}
}

func TestCheckPingbackTiming_OOBNotConfirmed_SuppressesFinding(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeWordPressXMLRPC(t, 80*time.Millisecond)
	defer srv.Close()

	confirmer := &fakeConfirmer{confirmed: false}
	_, ok := CheckPingbackTiming(context.Background(), srv.URL, srv.URL+"/post/", confirmer)
	if ok {
		t.Error("expected the timing hit to be suppressed (no real OOB interaction)")
	}
	if confirmer.calls == 0 {
		t.Error("expected the confirmer to actually be called")
	}
}

func TestCheckPingbackTiming_OOBProviderUnreachable_FallsBackToHedgedFinding(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeWordPressXMLRPC(t, 80*time.Millisecond)
	defer srv.Close()

	confirmer := &fakeConfirmer{err: errors.New("burp connection lost")}
	f, ok := CheckPingbackTiming(context.Background(), srv.URL, srv.URL+"/post/", confirmer)
	if !ok {
		t.Fatal("expected the honest timing-only hedge to still be reported")
	}
	if f.Exploited || f.Severity != SeverityMedium {
		t.Errorf("expected the same Medium/Exploited=false hedge as the no-confirmer case, got %+v", f)
	}
}

func TestCheckPingbackTiming_NoFindingWhenNothingDelays(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeWordPressXMLRPC(t, 0)
	defer srv.Close()

	_, ok := CheckPingbackTiming(context.Background(), srv.URL, srv.URL+"/post/", nil)
	if ok {
		t.Error("expected no finding against a server with no timing difference at all")
	}
}

// newVolatileBaselineWordPressXMLRPC simulates a target whose OWN
// latency is already too volatile to trust a timing signal against --
// every pingback.ping call (baseline AND blackhole alike) gets a
// jittery, alternating delay having nothing to do with sourceURI at
// all, wide enough to blow past baselineVarianceFloor but each
// individual sample still narrower than minTimingGap on its own.
func newVolatileBaselineWordPressXMLRPC(t *testing.T, jitterLow, jitterHigh time.Duration) *httptest.Server {
	t.Helper()
	callNum := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 8192)
		n, _ := r.Body.Read(body)
		req := string(body[:n])
		switch {
		case strings.Contains(req, "system.listMethods"):
			w.Write([]byte(`<?xml version="1.0"?><methodResponse><params><param><value><array><data>` +
				`<value><string>pingback.ping</string></value>` +
				`<value><string>system.multicall</string></value>` +
				`</data></array></value></param></params></methodResponse>`))
		case strings.Contains(req, "pingback.ping"):
			// Alternates low/high on every call, INCLUDING the two baseline
			// samples measureBaseline itself takes -- a coincidentally-fast
			// first baseline sample paired with a coincidentally-slow
			// second one is exactly the volatility baselineVarianceFloor
			// exists to catch before any blackhole delay is ever compared
			// against it.
			if callNum%2 == 0 {
				time.Sleep(jitterLow)
			} else {
				time.Sleep(jitterHigh)
			}
			callNum++
			w.Write([]byte(`<?xml version="1.0"?><methodResponse><params><param><value><string>Pingback registered.</string></value></param></params></methodResponse>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// TestCheckPingbackTiming_VolatileBaselineSuppressesFalseHit is the
// regression test for the single-baseline-sample blind spot this
// package used to have (see measureBaseline's own doc comment): a
// target whose two independent baseline samples already disagree by
// more than baselineVarianceFloor must be reported as no finding at
// all, not risk a coincidentally-fast baseline sample making an
// ordinary jittery delay look like a reproduced timing anomaly.
func TestCheckPingbackTiming_VolatileBaselineSuppressesFalseHit(t *testing.T) {
	withShortTimingGap(t)
	srv := newVolatileBaselineWordPressXMLRPC(t, 5*time.Millisecond, 200*time.Millisecond)
	defer srv.Close()

	_, ok := CheckPingbackTiming(context.Background(), srv.URL, srv.URL+"/post/", nil)
	if ok {
		t.Error("expected no finding when the target's own two baseline samples are already too volatile to trust")
	}
}

// TestCheckPingbackTiming_LargeReproducibleDelayStillDetected proves the
// baseline-variance-floor fix above didn't just make this check blind:
// a target with a genuinely stable baseline and a large, reproducible,
// baseline-independent delay specifically for the blackhole sourceURI
// must still be reported.
func TestCheckPingbackTiming_LargeReproducibleDelayStillDetected(t *testing.T) {
	withShortTimingGap(t)
	srv := newFakeWordPressXMLRPC(t, 80*time.Millisecond)
	defer srv.Close()

	f, ok := CheckPingbackTiming(context.Background(), srv.URL, srv.URL+"/post/", nil)
	if !ok {
		t.Fatal("expected a confirmed pingback timing finding against a stable baseline with a genuine, reproducible blackhole delay")
	}
	if f.Exploited || f.Severity != SeverityMedium {
		t.Errorf("expected Exploited=false, Medium severity, got %+v", f)
	}
}
