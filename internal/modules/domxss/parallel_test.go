package domxss

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

// TestRunAttempts_SameResultAsSerialLoop: whatever the timing, the winner
// is the lowest index that hits (what the serial loop returned), and
// every index below it was attempted.
func TestRunAttempts_SameResultAsSerialLoop(t *testing.T) {
	for run := 0; run < 50; run++ {
		var tried sync.Map
		opens := 0
		open := TabOpener(func() (*rod.Page, func(), bool) {
			opens++
			return &rod.Page{}, func() {}, true
		})
		f := runAttempts(&rod.Page{}, open, 20, func(_ *rod.Page, i int) *Finding {
			tried.Store(i, true)
			if i == 7 || i == 12 || i == 19 {
				return &Finding{Title: string(rune('a' + i))}
			}
			return nil
		})
		if f == nil || f.Title != string(rune('a'+7)) {
			t.Fatalf("run %d: want finding of index 7, got %+v", run, f)
		}
		for i := 0; i <= 7; i++ {
			if _, ok := tried.Load(i); !ok {
				t.Fatalf("run %d: index %d below the winner was never attempted", run, i)
			}
		}
		if opens != maxHelperTabs {
			t.Fatalf("opened %d helper tabs, want %d", opens, maxHelperTabs)
		}
	}
}

func TestRunAttempts_NoOpenerIsSerial(t *testing.T) {
	var calls int32
	f := runAttempts(&rod.Page{}, nil, 10, func(_ *rod.Page, i int) *Finding {
		atomic.AddInt32(&calls, 1)
		if i == 3 {
			return &Finding{Title: "hit"}
		}
		return nil
	})
	if f == nil || calls != 4 {
		t.Fatalf("serial path: want hit after exactly 4 calls, got %v after %d", f, calls)
	}
}

func TestRunAttempts_NoHelperAvailableStillTestsEverything(t *testing.T) {
	var calls int32
	open := TabOpener(func() (*rod.Page, func(), bool) { return nil, nil, false })
	f := runAttempts(&rod.Page{}, open, 9, func(_ *rod.Page, i int) *Finding {
		atomic.AddInt32(&calls, 1)
		return nil
	})
	if f != nil || calls != 9 {
		t.Fatalf("want all 9 attempts and no finding, got %v after %d", f, calls)
	}
}

// TestTestLocationSearch_HelperTabsFindLateSlotWithSessionCookie runs the
// real browser path with helper tabs: the vulnerable parameter is the LAST
// static candidate ("country"), and the page only reaches its sink for a
// logged-in session cookie -- proving helper tabs share the session and
// the late slot is still reached, with the right slot reported.
func TestTestLocationSearch_HelperTabsFindLateSlotWithSessionCookie(t *testing.T) {
	browser := newTestBrowser(t)
	const page = `<html><body><div id="out"></div><script>
var v = new URLSearchParams(location.search).get('country');
if (v && document.cookie.indexOf('sess=ok') >= 0) document.getElementById('out').innerHTML = v;
</script></body></html>`
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Write([]byte(page))
	}))
	defer srv.Close()

	main := browser.MustPage(srv.URL)
	defer main.Close()
	main.MustSetCookies(&proto.NetworkCookieParam{Name: "sess", Value: "ok", URL: srv.URL})
	main.MustNavigate(srv.URL).MustWaitStable()

	var opened int32
	open := TabOpener(func() (*rod.Page, func(), bool) {
		p, err := browser.Page(proto.TargetCreateTarget{})
		if err != nil {
			return nil, nil, false
		}
		atomic.AddInt32(&opened, 1)
		return p, func() { _ = p.Close() }, true
	})
	// A helper tab sees the session cookie set on the main tab.
	if h, release, ok := open(); ok {
		h.MustNavigate(srv.URL).MustWaitLoad()
		if c := h.MustEval(`() => document.cookie`).Str(); !strings.Contains(c, "sess=ok") {
			t.Fatalf("helper tab does not share the session cookie: %q", c)
		}
		release()
	}
	f := TestLocationSearch(main, srv.URL, open)
	if f == nil {
		t.Fatal("expected a location.search finding via the 'country' slot with helper tabs, got none")
	}
	if !strings.Contains(f.Description, "country=") {
		t.Errorf("finding must report the real vulnerable slot 'country', got: %s", f.Description)
	}
	if opened == 0 {
		t.Error("no helper tab was used")
	}
	if got := main.MustInfo().URL; strings.Contains(got, "country=") {
		t.Errorf("main tab not restored after the test, still on %s", got)
	}
}
