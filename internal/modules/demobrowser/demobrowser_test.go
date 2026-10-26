package demobrowser

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLaunch_ShowNavigatesToRealPage(t *testing.T) {
	var lastPath string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastPath = r.URL.Path
		mu.Unlock()
		w.Write([]byte("<html><body>demo page</body></html>"))
	}))
	defer srv.Close()

	d, err := Launch(context.Background())
	if err != nil {
		t.Skip("could not launch a real browser in this environment: " + err.Error())
	}
	defer d.Close()

	d.Show(context.Background(), srv.URL+"/page-one", nil)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := lastPath
		mu.Unlock()
		if got == "/page-one" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("expected the demo tab to navigate to /page-one, last observed path: %q", lastPath)
}

// TestDemo_ShowSerializesConcurrentCalls proves multiple goroutines
// (mirroring bbtool's own concurrent per-host vulnerability testing)
// can call Show on the same Demo at once without a data race or a
// panic -- each call is expected to just serialize onto the one tab
// via Demo's own mutex, never crash.
func TestDemo_ShowSerializesConcurrentCalls(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()

	d, err := Launch(context.Background())
	if err != nil {
		t.Skip("could not launch a real browser in this environment: " + err.Error())
	}
	defer d.Close()

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			d.Show(context.Background(), srv.URL+"/"+strings.Repeat("x", n+1), nil)
		}(i)
	}
	wg.Wait() // must return without a race/panic -- no other assertion needed
}

// TestShow_InjectsAuthClientCookies locks in a real bug found live
// (2026-09-14): reported as "the browser opens but the website doesn't"
// -- the demo tab is a fresh, cookie-less rod page wholly separate from
// bbtool's own authenticated *http.Client, so navigating it to an
// authenticated page landed on that site's login wall instead of the
// real page, which is exactly what a person watching would describe
// that way. Confirmed live against a real launched browser: without an
// authClient the tab shows the login wall; with one carrying the right
// session cookie, it shows the real page -- same fixture/assertion
// shape here, minus needing a real browser (skipped if one can't
// launch in this environment, same as this file's other Launch-based
// tests).
func TestShow_InjectsAuthClientCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value != "secret123" {
			w.Write([]byte("<title>Login Wall</title>"))
			return
		}
		w.Write([]byte("<title>Real Page</title>"))
	}))
	defer srv.Close()

	d, err := Launch(context.Background())
	if err != nil {
		t.Skip("could not launch a real browser in this environment: " + err.Error())
	}
	defer d.Close()

	jar, _ := cookiejar.New(nil)
	target, _ := url.Parse(srv.URL)
	jar.SetCookies(target, []*http.Cookie{{Name: "session", Value: "secret123"}})
	authClient := &http.Client{Jar: jar}

	d.Show(context.Background(), srv.URL+"/", authClient)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, err := d.page.Info()
		if err == nil && info.Title == "Real Page" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("expected the demo tab to show the authenticated page (title \"Real Page\"), not the login wall")
}

// TestShow_NoAuthClientHitsLoginWall is TestShow_InjectsAuthClientCookies's
// negative case: with no client at all (nil, the pre-fix behavior for
// every call site), the same authenticated page shows its login wall --
// pinning down exactly what was broken, not just that the fix works.
func TestShow_NoAuthClientHitsLoginWall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || c.Value != "secret123" {
			w.Write([]byte("<title>Login Wall</title>"))
			return
		}
		w.Write([]byte("<title>Real Page</title>"))
	}))
	defer srv.Close()

	d, err := Launch(context.Background())
	if err != nil {
		t.Skip("could not launch a real browser in this environment: " + err.Error())
	}
	defer d.Close()

	d.Show(context.Background(), srv.URL+"/", nil)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, err := d.page.Info()
		if err == nil && info.Title == "Login Wall" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("expected the demo tab to hit the login wall with no auth client -- if it now shows something else, this test's own premise may be stale")
}

// TestNilDemo_ShowAndCloseAreSafeNoOps proves every call site in
// scan.go can call demo.Show(...)/demo.Close() unconditionally on a
// nil *Demo (a scan that never opted into scope.EnableVisibleBrowserDemo)
// without needing its own nil check first.
func TestNilDemo_ShowAndCloseAreSafeNoOps(t *testing.T) {
	var d *Demo
	d.Show(context.Background(), "http://example.invalid/", nil) // must not panic
	d.Close()                                                    // must not panic
}
