package authcrawl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-rod/rod"
)

// TestCrawl_DiscoversJSOnlySidebarNav proves the crawler reaches a
// primary-nav destination that lives in a SIDEBAR (not a semantic <nav>)
// and is wired entirely in JS -- a <button> with no href and no onclick
// attribute, navigating via an addEventListener handler. This is the
// exact shape of a dashboard SPA's left-hand nav (e.g. arken.legal's
// Client Manager / Analytics), invisible to href/onclick-attribute
// reading; only the widened navButtonSelector click path can find it.
func TestCrawl_DiscoversJSOnlySidebarNav(t *testing.T) {
	if testBrowser == nil {
		t.Skip("no browser available")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// The nav lives in <aside> (a sidebar), the item is a <button>
		// with NO href and NO onclick attribute -- it navigates only via a
		// script-attached click listener, so href/onclick-attribute reads
		// and jsOpenerRe all miss it. Only a real click discovers /clients.
		w.Write([]byte(`<html><body>
			<aside class="sidebar">
				<button id="clients">Client Manager</button>
			</aside>
			<script>
				document.getElementById('clients').addEventListener('click', function(){
					window.location.assign('/clients');
				});
			</script>
		</body></html>`))
	})
	reachedClients := false
	mux.HandleFunc("/clients", func(w http.ResponseWriter, r *http.Request) {
		reachedClients = true
		w.Write([]byte(`<html><body>Clients page</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	foundInPages := false
	for _, p := range result.Pages {
		if strings.Contains(p, "/clients") {
			foundInPages = true
		}
	}
	if !reachedClients || !foundInPages {
		t.Errorf("expected the JS-only sidebar nav button to be click-discovered and /clients crawled (reached=%v, inPages=%v, pages=%v)", reachedClients, foundInPages, result.Pages)
	}
}

// TestCrawl_FollowsLinksStaysOnHostSkipsDangerous locks in the three
// safety properties that matter most for an authenticated crawl: it
// follows same-host links, it never follows an off-host link, and it
// never follows a logout/delete-shaped link.
func TestCrawl_FollowsLinksStaysOnHostSkipsDangerous(t *testing.T) {
	var hitLogout bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<a href="/about">About</a>
			<a href="/logout">Logout</a>
			<a href="https://evil.example/steal">External</a>
		</body></html>`))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>About page</body></html>`))
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		hitLogout = true
		w.Write([]byte(`<html><body>logged out</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	if hitLogout {
		t.Error("crawler followed the /logout link, it should have skipped it")
	}
	var sawAbout bool
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/about") {
			sawAbout = true
		}
		if strings.Contains(p, "evil.example") {
			t.Errorf("crawler followed an off-host link: %s", p)
		}
	}
	if !sawAbout {
		t.Errorf("expected /about to be crawled, got pages: %v", result.Pages)
	}
}

// TestCrawl_RetriesATransientNavigateFailure proves the fix for a real
// live gap (37.27.30.183): a page whose load fails transiently (here,
// the connection is abruptly closed with no response for the first
// navigateRetries attempts, simulating the brief server/WAF-level blip
// found live) used to be dropped from the crawl for good on the very
// first failure -- silently losing a real, reachable page (one of them
// was the scan's own deliberately-planted reflected-XSS page) for the
// rest of the entire scan, with no retry and no actionable log trace.
func TestCrawl_RetriesATransientNavigateFailure(t *testing.T) {
	var attempts int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/flaky">Flaky</a></body></html>`))
	})
	mux.HandleFunc("/flaky", func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&attempts, 1)
		if n <= navigateRetries {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("expected a hijackable ResponseWriter")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			conn.Close() // abrupt, no response at all -- a transient network-level failure
			return
		}
		w.Write([]byte(`<html><body>flaky page, finally loaded</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	var sawFlaky bool
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/flaky") {
			sawFlaky = true
		}
	}
	if !sawFlaky {
		t.Errorf("expected /flaky to be crawled after its transient failures were retried, got pages: %v", result.Pages)
	}
	if got := atomic.LoadInt32(&attempts); got < navigateRetries+1 {
		t.Errorf("expected at least %d attempts (the initial one plus %d retries), got %d", navigateRetries+1, navigateRetries, got)
	}
}

// TestIsDangerousURL locks in the exported guard scan.go's Wayback-
// Machine and JS-endpoint-mining merges rely on: neither of those
// sources goes through Crawl's own link-following (which already skips
// dangerous links inline), so this is what stops an archived or
// JS-bundle-referenced "/logout"-shaped URL from ever reaching the
// authenticated per-page vulnerability battery and actually logging the
// scan's own session out.
func TestIsDangerousURL(t *testing.T) {
	dangerous := []string{
		"https://example.com/logout",
		"https://example.com/api/session/logout",
		"https://example.com/sign-out",
		"https://example.com/account/signout?redirect=/",
		"https://example.com/account/delete",
		"https://example.com/user/deactivate",
	}
	for _, u := range dangerous {
		if !IsDangerousURL(u) {
			t.Errorf("expected IsDangerousURL(%q) to be true", u)
		}
	}
	safe := []string{
		"https://example.com/about",
		"https://example.com/products?category=outdoor",
		"https://example.com/blog/how-to-log-your-workouts",
	}
	for _, u := range safe {
		if IsDangerousURL(u) {
			t.Errorf("expected IsDangerousURL(%q) to be false", u)
		}
	}
}

// TestIsRealtimeTransportURL locks in a real, live-caught bug
// (2026-10-08, OWASP Juice Shop): a captured GET to Socket.IO's own
// "/socket.io/" transport-negotiation endpoint (query params supplied
// and consumed entirely by the Socket.IO/Engine.IO library itself,
// never reaching application code) was folded into hostPages the same
// as any real endpoint -- its "sid"/"t" params change on every single
// poll, so every reconnect became its own textually-distinct "page",
// each one triggering a full SSRF/blindsqli/cmdinjection/ssti battery.
// One real scan spent over 20% of its total vuln-phase logging on this
// single meaningless endpoint, stalling for 2+ hours before ever
// reaching the real, high-value login endpoint this battery exists to
// test.
func TestIsRealtimeTransportURL(t *testing.T) {
	transport := []string{
		"https://example.com/socket.io/?EIO=4&transport=polling&t=abc123",
		"https://example.com/socket.io/?EIO=4&transport=polling&sid=xyz&t=abc",
		"https://example.com/sockjs/info",
		"https://example.com/socket.io/?EIO=4&continue=ldap%3A%2F%2F127.0.0.1&sid=a&t=b",
	}
	for _, u := range transport {
		if !IsRealtimeTransportURL(u) {
			t.Errorf("expected IsRealtimeTransportURL(%q) to be true", u)
		}
	}
	realApp := []string{
		"https://example.com/rest/user/login",
		"https://example.com/rest/products/search?q=socket",
		"https://example.com/api/socket-settings", // "socket" as a substring, not the library's own path
	}
	for _, u := range realApp {
		if IsRealtimeTransportURL(u) {
			t.Errorf("expected IsRealtimeTransportURL(%q) to be false", u)
		}
	}
}

// TestCrawl_FollowsLinksAfterHostRedirect locks in a real, live-caught
// bug: a plain apex-domain-redirects-to-www response (very common on
// real sites -- produccionvegetalunrc.org does exactly this) landed the
// crawl on a different host than the one it started at. The host-check
// used to compare every discovered link against the ORIGINAL requested
// host forever, so once redirected, every single link on the (now
// different-host) page was rejected as "off-host" and the crawl got
// stuck on page 1 no matter how many real same-site links existed.
func TestCrawl_FollowsLinksAfterHostRedirect(t *testing.T) {
	muxB := http.NewServeMux()
	srvB := httptest.NewServer(muxB) // stands in for "www.example.com"
	defer srvB.Close()
	muxB.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/about">About</a></body></html>`))
	})
	muxB.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>About page</body></html>`))
	})

	muxA := http.NewServeMux()
	muxA.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srvB.URL+"/", http.StatusMovedPermanently)
	})
	srvA := httptest.NewServer(muxA) // stands in for "example.com" (the apex)
	defer srvA.Close()

	result := testBrowser.Crawl(context.Background(), srvA.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	var sawAbout bool
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/about") {
			sawAbout = true
		}
	}
	if !sawAbout {
		t.Errorf("expected /about to be crawled after the apex->www-style redirect, got pages: %v", result.Pages)
	}
}

// TestCrawl_SeedsLoginCookiesOntoNewPage locks in a real, live-caught
// bug: Crawl always opens a brand-new browser page/target, which does
// NOT inherit cookies from whatever page Login() ran on -- so without
// explicitly seeding loginCookies onto it first, an authenticated
// crawl silently ran unauthenticated, visiting only the public
// homepage/login page and never discovering any real logged-in page.
func TestCrawl_SeedsLoginCookiesOntoNewPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil && c.Value == "valid" {
			w.Write([]byte(`<html><body><a href="/dashboard">Dashboard</a></body></html>`))
			return
		}
		w.Write([]byte(`<html><body><a href="/login">Login</a></body></html>`))
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>Dashboard page</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cookies := []*http.Cookie{{Name: "session", Value: "valid"}}
	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, cookies, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	var sawDashboard bool
	for _, p := range result.Pages {
		if strings.Contains(p, "/dashboard") {
			sawDashboard = true
		}
	}
	if !sawDashboard {
		t.Errorf("crawl seeded with a login cookie never reached /dashboard (got pages: %v) -- "+
			"the cookie was not applied to the crawl's page", result.Pages)
	}
}

// TestCrawl_CollectsScriptSources ensures external <script src> tags
// are discovered from the rendered DOM and resolved to absolute URLs.
func TestCrawl_CollectsScriptSources(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><script src="/static/app.js"></script></body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write([]byte("console.log('hi')"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 5, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	var sawScript bool
	for _, s := range result.Scripts {
		if strings.HasSuffix(s, "/static/app.js") {
			sawScript = true
		}
	}
	if !sawScript {
		t.Errorf("expected /static/app.js among collected scripts, got: %v", result.Scripts)
	}
}

// TestCrawl_ScriptPagesTracksEveryReferencingPage locks in the
// reverse-index feature requested directly by the user: for a script
// shared across multiple pages of the same site (a common header/
// layout include), ScriptPages must list EVERY page that references
// it, not just the first one seen -- this is what lets a jslibs
// finding say where across the whole site a vulnerable library
// actually shows up, not just the one script file's own URL.
func TestCrawl_ScriptPagesTracksEveryReferencingPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><script src="/static/shared.js"></script><a href="/about">About</a><a href="/contact">Contact</a></body></html>`))
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><script src="/static/shared.js"></script>About page</body></html>`))
	})
	mux.HandleFunc("/contact", func(w http.ResponseWriter, r *http.Request) {
		// Deliberately does NOT reference shared.js -- must NOT show up
		// in ScriptPages["/static/shared.js"].
		w.Write([]byte(`<html><body>Contact page</body></html>`))
	})
	mux.HandleFunc("/static/shared.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Write([]byte("console.log('shared')"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	var scriptKey string
	for k := range result.ScriptPages {
		if strings.HasSuffix(k, "/static/shared.js") {
			scriptKey = k
			break
		}
	}
	if scriptKey == "" {
		t.Fatalf("expected /static/shared.js among ScriptPages' keys, got: %v", result.ScriptPages)
	}
	pages := result.ScriptPages[scriptKey]
	var sawHome, sawAbout, sawContact bool
	for _, p := range pages {
		if strings.HasSuffix(p, "/") && !strings.Contains(p, "/about") && !strings.Contains(p, "/contact") {
			sawHome = true
		}
		if strings.Contains(p, "/about") {
			sawAbout = true
		}
		if strings.Contains(p, "/contact") {
			sawContact = true
		}
	}
	if !sawHome || !sawAbout {
		t.Errorf("expected both the home page and /about (both reference shared.js) in ScriptPages, got: %v", pages)
	}
	if sawContact {
		t.Errorf("expected /contact (never references shared.js) NOT in ScriptPages, got: %v", pages)
	}
	if len(pages) != 2 {
		t.Errorf("expected exactly 2 referencing pages (home + about), got %d: %v", len(pages), pages)
	}
}

// TestCrawl_StartingFromADirectoryFindsItsOwnSubPages proves the exact
// mechanism scan.go now relies on: starting a Crawl from a discovered
// DIRECTORY (e.g. "/admin", found by webenum's own fuzzing/sensitive-
// path checks) rather than the homepage still discovers and returns
// every page reachable from there ("/admin/users", in this fixture) --
// requested directly by the user, who wanted a discovered directory to
// get crawled INTO, not just probed as a single URL.
func TestCrawl_StartingFromADirectoryFindsItsOwnSubPages(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><h1>Admin</h1><a href="/admin/users">Users</a></body></html>`))
	})
	mux.HandleFunc("/admin/users", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>User list</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/admin", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	var sawUsers bool
	for _, p := range result.Pages {
		if strings.Contains(p, "/admin/users") {
			sawUsers = true
		}
	}
	if !sawUsers {
		t.Errorf("expected crawling starting from /admin to discover /admin/users, got pages: %v", result.Pages)
	}
}

// TestCrawl_RespectsMaxPages ensures the page-count bound is honored
// even when far more pages are reachable.
func TestCrawl_RespectsMaxPages(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a></body></html>`))
	})
	mux.HandleFunc("/a", linkPage)
	mux.HandleFunc("/b", linkPage)
	mux.HandleFunc("/c", linkPage)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 2, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	if len(result.Pages) > 2 {
		t.Errorf("expected at most 2 pages, got %d: %v", len(result.Pages), result.Pages)
	}
}

func linkPage(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(`<html><body><a href="/x">x</a><a href="/y">y</a></body></html>`))
}

// TestCrawl_SinglePageModeStillFollowsItsOwnPopupLink locks in the fix
// for a real gap found live (2026-09-30, DVWA's own "SQL Injection"
// challenge at its High security level): scan.go's single-page mode
// passes maxPages=1, and BEFORE this fix that made it structurally
// impossible to ever reach a popup discovered on that one page -- the
// crawl loop's own `len(pages) < maxPages` condition stopped dequeuing
// ANYTHING once the single seed page was processed, popup or not.
// DVWA's own vulnerable page has no form/input of its own at all; the
// one injectable field lives on session-input.php, reached only via
// onclick="javascript:popUp('session-input.php')" -- exactly this
// test's own shape. Proves single-page mode (maxPages=1) still
// follows a popup discovered ON that one page, while an ORDINARY
// (non-popup) link on the same page stays unreached, keeping single-
// page mode's core scope guarantee intact.
func TestCrawl_SinglePageModeStillFollowsItsOwnPopupLink(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<a href="#" onclick="javascript:popUp('/popup.php');return false;">change your ID</a>
			<a href="/ordinary-link">ordinary link</a>
		</body></html>`))
	})
	mux.HandleFunc("/popup.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>popup leaf page</body></html>"))
	})
	mux.HandleFunc("/ordinary-link", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>ordinary leaf page</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/target", 1, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	got := map[string]bool{}
	for _, p := range result.Pages {
		got[p] = true
	}
	if !got[srv.URL+"/target"] {
		t.Errorf("expected the single seed page to be crawled, pages found: %v", result.Pages)
	}
	if !got[srv.URL+"/popup.php"] {
		t.Errorf("expected single-page mode to still follow its own popup link, pages found: %v", result.Pages)
	}
	if got[srv.URL+"/ordinary-link"] {
		t.Errorf("expected single-page mode to NOT follow an ordinary (non-popup) link, but it did: %v", result.Pages)
	}
}

// TestCrawl_ExpandsDropdownMenuRenderedOnlyAfterClick locks in a real
// gap: a dropdown/menu toggle (a "User ▾" button revealing "Update
// Profile"/"Update Password"/...) whose click handler is attached via
// addEventListener -- exactly how React/Vue actually wire up clicks,
// never as an HTML onclick="..." attribute -- and whose menu items
// don't exist in the DOM at all until that handler runs. Neither the
// plain <a href> pass nor the onclick-attribute pass can ever see
// this; only actually clicking the toggle open reveals it.
func TestCrawl_ExpandsDropdownMenuRenderedOnlyAfterClick(t *testing.T) {
	const dropdownHTML = `<html><body>
		<button id="toggle" aria-haspopup="true" aria-expanded="false">User</button>
		<script>
			document.getElementById('toggle').addEventListener('click', function () {
				this.setAttribute('aria-expanded', 'true');
				var menu = document.createElement('div');
				menu.innerHTML = '<a href="/profile">Update Profile</a><a href="/password">Update Password</a>';
				document.body.appendChild(menu);
			});
		</script>
	</body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(dropdownHTML))
	})
	for _, p := range []string{"/profile", "/password"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("<html><body>leaf page</body></html>"))
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 100, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	got := map[string]bool{}
	for _, p := range result.Pages {
		got[p] = true
	}
	for _, p := range []string{"/profile", "/password"} {
		if !got[srv.URL+p] {
			t.Errorf("expected the dropdown-revealed page %s to be crawled, pages found: %v", p, result.Pages)
		}
	}
}

// TestCrawl_NeverClicksADangerousLookingToggle ensures a toggle whose
// own visible text looks like a state-changing action (here: "Log
// Out") never gets clicked, even though it matches the menu-toggle
// selector -- it also carries aria-haspopup, as a real "account menu"
// toggle with a nested logout entry might.
// TestCrawl_ExpandsAJAXTabPanel locks in the broadened menuToggleSelector:
// a [role="tab"] control that swaps in its panel's content via a click
// handler (no navigation, no aria-expanded/aria-haspopup at all -- just
// the tab role itself) must still get its revealed links followed.
func TestCrawl_ExpandsAJAXTabPanel(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<button role="tab" id="tab2">Billing</button>
			<script>
				document.getElementById('tab2').addEventListener('click', function () {
					var panel = document.createElement('div');
					panel.innerHTML = '<a href="/billing-history">Billing History</a>';
					document.body.appendChild(panel);
				});
			</script>
		</body></html>`))
	})
	mux.HandleFunc("/billing-history", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>billing history page</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 100, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/billing-history") {
			return
		}
	}
	t.Errorf("expected the AJAX tab-revealed page to be crawled, pages found: %v", result.Pages)
}

// TestCrawl_ExpandsLoadMoreRevealedContent locks in the same broadened
// selector for a "Load More" button -- an extremely common real-world
// idiom (an infinite-scroll/paginated list revealing more items only
// after this exact click) with no ARIA markup and no href at all.
func TestCrawl_ExpandsLoadMoreRevealedContent(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<div class="article-list"></div>
			<button class="load-more-btn">Load More</button>
			<script>
				document.querySelector('.load-more-btn').addEventListener('click', function () {
					document.querySelector('.article-list').innerHTML = '<a href="/article-42">Article 42</a>';
				});
			</script>
		</body></html>`))
	})
	mux.HandleFunc("/article-42", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>article 42</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 100, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/article-42") {
			return
		}
	}
	t.Errorf("expected the Load-More-revealed page to be crawled, pages found: %v", result.Pages)
}

func TestCrawl_NeverClicksADangerousLookingToggle(t *testing.T) {
	var loggedOut bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<button id="toggle" aria-haspopup="true">Log Out</button>
			<script>
				document.getElementById('toggle').addEventListener('click', function () {
					fetch('/logout');
				});
			</script>
		</body></html>`))
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		loggedOut = true
		w.WriteHeader(200)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	if loggedOut {
		t.Error("expected a toggle whose text says 'Log Out' to never be clicked")
	}
}

// TestCrawl_ClicksSPANavButtonsWithNoHrefOrOnclickAttribute locks in a
// real gap found live (2026-10-01, a real production SPA target): its
// own primary bottom navigation is `<nav role="navigation"><button
// aria-label="Profile">...</button>...</nav>` -- real React Router
// client-side route changes triggered by a React SYNTHETIC click
// handler (addEventListener under the hood, exactly what this fixture
// reproduces -- never an HTML onclick="..." attribute, unlike every
// OTHER discovery mechanism in this file, jsOpenerTargets included,
// which all depend on SOME attribute text to scan). A <button> has no
// href at all for the plain href-extraction pass to see either. Only
// actually clicking it and observing that the URL genuinely changed
// (via pushState, no full page reload) reveals these destinations.
func TestCrawl_ClicksSPANavButtonsWithNoHrefOrOnclickAttribute(t *testing.T) {
	const spaHTML = `<html><body>
		<nav role="navigation" aria-label="Bottom Navigation">
			<button id="home" aria-label="Home">Home</button>
			<button id="profile" aria-label="Profile">Profile</button>
			<button id="history" aria-label="History">History</button>
		</nav>
		<script>
			document.getElementById('profile').addEventListener('click', function () {
				window.history.pushState({}, '', '/profile');
			});
			document.getElementById('history').addEventListener('click', function () {
				window.history.pushState({}, '', '/history');
			});
		</script>
	</body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(spaHTML))
	})
	for _, p := range []string{"/profile", "/history"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(spaHTML)) // a real SPA serves the SAME shell for every client-side route
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 100, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	got := map[string]bool{}
	for _, p := range result.Pages {
		got[p] = true
	}
	for _, p := range []string{"/profile", "/history"} {
		if !got[srv.URL+p] {
			t.Errorf("expected the SPA nav-button destination %s to be crawled, pages found: %v", p, result.Pages)
		}
	}
}

// TestCrawl_NeverClicksADangerousLookingNavButton proves the same
// dangerous-text guard menu toggles already get also applies to
// navigation-button clicking: a nav button whose own visible text looks
// like a state-changing action ("Log Out") must never be clicked, even
// though it lives inside a <nav> and has no href.
func TestCrawl_NeverClicksADangerousLookingNavButton(t *testing.T) {
	var loggedOut bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<nav role="navigation">
				<button id="logout">Log Out</button>
			</nav>
			<script>
				document.getElementById('logout').addEventListener('click', function () {
					fetch('/do-logout');
				});
			</script>
		</body></html>`))
	})
	mux.HandleFunc("/do-logout", func(w http.ResponseWriter, r *http.Request) {
		loggedOut = true
		w.WriteHeader(200)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	testBrowser.Crawl(context.Background(), srv.URL+"/", 100, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	if loggedOut {
		t.Error("expected the 'Log Out' nav button to never be clicked")
	}
}

// TestCrawl_FollowsJSOpenerLinks locks in the fix for a real gap found
// against a live site: a javascript: href or an onclick handler that
// opens another page (window.open, location.href/replace/assign, the
// document./self./top.location variants) on an <a> tag, or on any
// other element with no href at all, must be followed just like a
// plain <a href>.
func TestCrawl_FollowsJSOpenerLinks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<a href="/plain">Plain link</a>
			<a href="javascript:window.open('/js-href-opener')">JS href opener</a>
			<a href="javascript:void(0)" onclick="location.href='/onclick-anchor'">Onclick anchor</a>
			<button onclick="window.open('/onclick-button')">Onclick button</button>
			<div onclick="document.location='/onclick-div'">Onclick div</div>
		</body></html>`))
	})
	for _, p := range []string{"/plain", "/js-href-opener", "/onclick-anchor", "/onclick-button", "/onclick-div"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("<html><body>leaf page</body></html>"))
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 100, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	got := map[string]bool{}
	for _, p := range result.Pages {
		got[p] = true
	}
	for _, p := range []string{"/plain", "/js-href-opener", "/onclick-anchor", "/onclick-button", "/onclick-div"} {
		if !got[srv.URL+p] {
			t.Errorf("expected crawl to reach %s, pages found: %v", p, result.Pages)
		}
	}
}

// TestCrawl_FollowsCustomHelperFunctionOpenerLinks locks in the fix for
// a real gap found live (2026-09-30, DVWA's own "SQL Injection"
// challenge at its High security level): the vulnerable page itself has
// NO form or input at all -- the one injectable field lives behind
// exactly this shape, a custom-named JS helper (DVWA's own dvwaPage.js:
// `function popUp(URL) { window.open(URL, ...); }`) whose OWN
// window.open() call lives in a separate .js file entirely, invisible
// to jsOpenerRe's own narrower, name-specific pattern list. Also proves
// the false-positive this fix's own first attempt introduced (caught by
// TestCrawl_ModalCloseSelectorIgnoresUnrelatedCloseLabeledControl,
// elsewhere in this file) stays fixed: an ordinary fetch()/ajax-style
// call with a URL-shaped argument must never be treated as a navigation
// target.
func TestCrawl_FollowsCustomHelperFunctionOpenerLinks(t *testing.T) {
	var pinged bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<a href="#" onclick="javascript:popUp('/session-input.php');return false;">here to change your ID</a>
			<button onclick="fetch('/api/ping')">Refresh</button>
		</body></html>`))
	})
	mux.HandleFunc("/session-input.php", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>session input leaf page</body></html>"))
	})
	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		pinged = true
		w.WriteHeader(200)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 100, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	got := map[string]bool{}
	for _, p := range result.Pages {
		got[p] = true
	}
	if !got[srv.URL+"/session-input.php"] {
		t.Errorf("expected crawl to discover /session-input.php via the custom popUp() helper, pages found: %v", result.Pages)
	}
	if pinged {
		t.Error("expected fetch('/api/ping') to never be treated as a navigation target")
	}
}

// blockingModalHTML reproduces the real shape found live on a client's
// ems.dotsquares.com HR portal: a mandatory post-login popup ("Hi
// <name>, select your current project status") sitting on top of the
// dashboard, with its own close ("X") control plus real form controls
// (a radio button and a "GO" submit button) that must NEVER be
// touched. modalPing/formPing are hit via fetch() so the test can
// observe which controls actually got clicked without depending on
// any visual/CSS state.
const blockingModalHTML = `<html><body>
	<div id="modal" role="dialog" class="modal">
		<button aria-label="Close" onclick="document.getElementById('modal').remove(); fetch('/modal-close-ping')">X</button>
		<p>Hi Kamal Kumar Modi</p>
		<input type="radio" name="status" onclick="fetch('/form-touch-ping')">
		<button type="submit" onclick="fetch('/form-touch-ping')">GO</button>
	</div>
	<a href="/real-page">Real dashboard link</a>
</body></html>`

// TestCrawl_DismissesBlockingModalClickingOnlyItsCloseButton locks in
// the fix for the ems.dotsquares.com gap: a mandatory post-login modal
// overlay gets its close button clicked (proven via modalPing, since
// the crawler's own link-attribute reads would silently succeed
// through a visual overlay either way and wouldn't prove anything was
// actually dismissed) -- and its own form controls (radio, GO button)
// are NEVER touched, since submitting real data into someone's real
// account is a write this project must never make unprompted.
func TestCrawl_DismissesBlockingModalClickingOnlyItsCloseButton(t *testing.T) {
	var modalClosePings, formTouchPings int
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(blockingModalHTML))
	})
	mux.HandleFunc("/modal-close-ping", func(w http.ResponseWriter, r *http.Request) {
		modalClosePings++
		w.WriteHeader(200)
	})
	mux.HandleFunc("/form-touch-ping", func(w http.ResponseWriter, r *http.Request) {
		formTouchPings++
		w.WriteHeader(200)
	})
	mux.HandleFunc("/real-page", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>real dashboard page</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	if modalClosePings == 0 {
		t.Error("expected the modal's own close button to be clicked, it never was")
	}
	if formTouchPings != 0 {
		t.Errorf("expected the modal's radio/GO form controls to never be touched, got %d touch(es)", formTouchPings)
	}
}

// TestCrawl_ModalCloseSelectorIgnoresUnrelatedCloseLabeledControl is the
// false-positive guard: an element that merely has "close" in its own
// label/class but sits OUTSIDE any dialog/modal-shaped container (a
// "Close ticket" button on an ordinary page, say) must never be
// clicked -- only a close control genuinely scoped inside a dialog/
// modal/popup/overlay container is a real blocking-overlay dismissal.
func TestCrawl_ModalCloseSelectorIgnoresUnrelatedCloseLabeledControl(t *testing.T) {
	var pinged bool
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<button aria-label="Close" class="close-ticket-btn" onclick="fetch('/ping')">Close ticket</button>
		</body></html>`))
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		pinged = true
		w.WriteHeader(200)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	if pinged {
		t.Error("expected a close-labeled control outside any dialog/modal container to never be clicked")
	}
}

// TestCrawl_DismissesModalOnEveryPageVisit locks in the deliberate
// design choice (see dismissBlockingModal's doc comment): whether a
// site suppresses a dismissed modal for the rest of the session can't
// be known from source alone, so the crawler re-attempts dismissal on
// EVERY page, not just the first -- here every page independently
// renders its own blocking modal, and both must get their own close
// click.
func TestCrawl_DismissesModalOnEveryPageVisit(t *testing.T) {
	var closePings int
	mux := http.NewServeMux()
	modalPage := func(nextLink string) string {
		return `<html><body>
			<div id="modal" role="dialog" class="modal">
				<button aria-label="Close" onclick="document.getElementById('modal').remove(); fetch('/close-ping')">X</button>
			</div>
			<a href="` + nextLink + `">next</a>
		</body></html>`
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(modalPage("/second")))
	})
	mux.HandleFunc("/second", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(modalPage("/")))
	})
	mux.HandleFunc("/close-ping", func(w http.ResponseWriter, r *http.Request) {
		closePings++
		w.WriteHeader(200)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	if closePings < 2 {
		t.Errorf("expected the modal's close button to be clicked on both pages visited, got %d click(s)", closePings)
	}
}

// TestCrawl_PaginationAnchorNotClickedAsMenuToggle locks in the fix for
// a real bug: [class*="pagination" i] a used to be part of
// menuToggleSelector, so a plain, real pagination <a href> link -- one
// the normal href-extraction pass already reads and enqueues correctly
// -- got clicked a SECOND time as if it were a JS-only reveal
// mechanism, navigating this crawl's shared tab to /page2 out from
// under the DOM read that already ran against the original page. That
// produced a second, redundant real HTTP request to /page2 (once via
// the click-driven navigation, once via the normal queued href), on top
// of risking corrupted link resolution against a stale base URL.
func TestCrawl_PaginationAnchorNotClickedAsMenuToggle(t *testing.T) {
	var page2Requests int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a class="pagination-link" href="/page2">Next</a></body></html>`))
	})
	mux.HandleFunc("/page2", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&page2Requests, 1)
		w.Write([]byte(`<html><body>page 2</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	var sawPage2 bool
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/page2") {
			sawPage2 = true
		}
	}
	if !sawPage2 {
		t.Errorf("expected /page2 to still be crawled via the normal href-following path, got pages: %v", result.Pages)
	}
	if got := atomic.LoadInt32(&page2Requests); got != 1 {
		t.Errorf("expected /page2 to be requested exactly once (via normal link-following, never also clicked as a menu toggle), got %d requests", got)
	}
}

// TestCrawl_PaginationButtonStillClickedAsMenuToggle proves the sibling
// selector, [class*="pagination" i] button, was correctly KEPT: a
// button-shaped pagination control has no href at all for the normal
// href-extraction pass to ever find, so it still genuinely needs a
// click to reveal its content.
func TestCrawl_PaginationButtonStillClickedAsMenuToggle(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<div class="pagination">
				<button id="next-btn">Next</button>
			</div>
			<script>
				document.getElementById('next-btn').addEventListener('click', function () {
					var el = document.createElement('div');
					el.innerHTML = '<a href="/page3">Page 3</a>';
					document.body.appendChild(el);
				});
			</script>
		</body></html>`))
	})
	mux.HandleFunc("/page3", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><body>page 3</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/page3") {
			return
		}
	}
	t.Errorf("expected the pagination BUTTON's revealed link to still be followed (button selector kept), pages found: %v", result.Pages)
}

// TestCrawl_ExtraSeedCrossOriginSkipped locks in the fix for a real
// bug: extraSeeds used to be added to the crawl queue directly, with
// only fragment-based dedup -- bypassing enqueue's own host-scope
// check that every OTHER discovered link goes through. A cross-origin
// post-login redirect (a real, common pattern -- SSO/OAuth landing on a
// different app host, or a third-party identity provider entirely)
// must be silently skipped, exactly like an out-of-scope link
// discovered during the crawl itself would be.
func TestCrawl_ExtraSeedCrossOriginSkipped(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>home</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var otherHit bool
	otherMux := http.NewServeMux()
	otherMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		otherHit = true
		w.Write([]byte(`<html><body>other origin, out of scope</body></html>`))
	})
	otherSrv := httptest.NewServer(otherMux)
	defer otherSrv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{}, otherSrv.URL+"/")

	if otherHit {
		t.Error("expected the cross-origin extraSeed to never be navigated to")
	}
	for _, p := range result.Pages {
		if strings.Contains(p, otherSrv.URL) {
			t.Errorf("expected the cross-origin extraSeed to be excluded from Pages, got: %v", result.Pages)
		}
	}
}

// TestCrawl_ExtraSeedSameHostStillAdded is the positive control: the
// common case (a post-login redirect that stays on the same host, per
// extraSeeds' own doc comment on Crawl) must still be added normally.
func TestCrawl_ExtraSeedSameHostStillAdded(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>home, no links here</body></html>`))
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>dashboard, unreachable except via extraSeeds</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{}, srv.URL+"/dashboard")

	var sawDashboard bool
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/dashboard") {
			sawDashboard = true
		}
	}
	if !sawDashboard {
		t.Errorf("expected the same-host extraSeed to still be crawled, got pages: %v", result.Pages)
	}
}

// TestCrawl_ResumeSkipsAlreadyVisitedPages locks in the whole point of
// CrawlResumeState (see its own doc comment for the real, live-confirmed
// gap this closes): a page listed in resume.Visited must be skipped
// entirely -- never navigated to, never run through onPageLoaded -- and
// a page listed in resume.Queue (but not yet visited) must still be
// reached even though it's unlinked from startURL in this fixture (the
// only way Crawl could possibly reach it is via the seeded queue).
func TestCrawl_ResumeSkipsAlreadyVisitedPages(t *testing.T) {
	var loadedPages []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>home, no links here</body></html>`))
	})
	mux.HandleFunc("/already-done", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>should never be reached this run</body></html>`))
	})
	mux.HandleFunc("/pending", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>reachable ONLY via the resumed queue, unlinked from anywhere</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resume := CrawlResumeState{
		Visited: map[string]bool{srv.URL + "/": true, srv.URL + "/already-done": true},
		Queue:   []string{srv.URL + "/pending"},
	}
	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, func(livePage *rod.Page, loadedURL string) {
		loadedPages = append(loadedPages, loadedURL)
	}, ReloginCredentials{}, resume)

	for _, p := range loadedPages {
		if strings.HasSuffix(p, "/already-done") || p == srv.URL+"/" {
			t.Errorf("expected an already-visited page to be skipped entirely (never run through onPageLoaded), got it loaded: %s", p)
		}
	}
	var sawPending bool
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "/pending") {
			sawPending = true
		}
	}
	if !sawPending {
		t.Errorf("expected the resumed queue's own pending page to be crawled, got pages: %v", result.Pages)
	}
}

// TestCrawl_PersistsVisitedAndQueuedViaCallbacks locks in that
// OnVisited fires once a page's own onPageLoaded checks are DONE (not
// merely navigated to), and OnQueued fires for every newly-discovered
// link -- the two callbacks a caller (scan.go) uses to actually persist
// this progress to a DB, so this proves the raw signal they need is
// correct before any store-layer plumbing is involved at all.
func TestCrawl_PersistsVisitedAndQueuedViaCallbacks(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/child">child</a></body></html>`))
	})
	mux.HandleFunc("/child", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>child page</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var visitedOrder []string
	var queuedOrder []string
	onPageLoadedCalls := 0
	resume := CrawlResumeState{
		OnVisited: func(u string) { visitedOrder = append(visitedOrder, u) },
		OnQueued:  func(u string, pos int) { queuedOrder = append(queuedOrder, u) },
	}
	testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, func(livePage *rod.Page, loadedURL string) {
		onPageLoadedCalls++
		// At the moment onPageLoaded runs for a page, OnVisited must NOT
		// have fired for it yet -- it's the LAST thing Crawl does for a
		// page, after onPageLoaded and after link discovery.
		for _, v := range visitedOrder {
			if v == loadedURL {
				t.Errorf("OnVisited(%q) fired before onPageLoaded finished for it", loadedURL)
			}
		}
	}, ReloginCredentials{}, resume)

	if len(visitedOrder) != 2 {
		t.Fatalf("expected OnVisited called exactly twice (/ and /child), got %v", visitedOrder)
	}
	if visitedOrder[0] != srv.URL+"/" || visitedOrder[1] != srv.URL+"/child" {
		t.Errorf("expected visited order [/, /child], got %v", visitedOrder)
	}
	var sawChildQueued bool
	for _, u := range queuedOrder {
		if u == srv.URL+"/child" {
			sawChildQueued = true
		}
	}
	if !sawChildQueued {
		t.Errorf("expected OnQueued(/child, ...) to have fired, got %v", queuedOrder)
	}
	if onPageLoadedCalls != 2 {
		t.Errorf("expected onPageLoaded called exactly twice, got %d", onPageLoadedCalls)
	}
}

// TestRouteAwareKey_RouteShapedFragmentsAreDistinctPages locks in the
// fix for a real live gap (2026-10-07, OWASP Juice Shop, an Angular app
// using hash-mode routing): a fragment that itself looks like a path
// ("#/search", "#/contact") is a genuinely different client-side VIEW,
// not the same page merely scrolled to a different spot -- stripFragment's
// own unconditional behavior treated every hash-route of a SPA as an
// instant duplicate of whichever one was seen first, making it
// impossible for this crawler to ever discover more than one route of
// any hash-routed single-page app.
func TestRouteAwareKey_RouteShapedFragmentsAreDistinctPages(t *testing.T) {
	a := routeAwareKey("http://example.com/#/search")
	b := routeAwareKey("http://example.com/#/contact")
	if a == b {
		t.Errorf("expected #/search and #/contact to be distinct keys, both got %q", a)
	}
	if a == routeAwareKey("http://example.com/") {
		t.Errorf("expected #/search to be distinct from the bare root, both got %q", a)
	}
}

// TestRouteAwareKey_PlainAnchorsStayCollapsed confirms the fix is
// scoped correctly: a traditional in-page anchor (no leading "/", e.g.
// "#section2", "#top") is still treated as the SAME page it always
// was -- it scrolls to a position on identical content, not a
// different view, so collapsing it is still the right behavior.
func TestRouteAwareKey_PlainAnchorsStayCollapsed(t *testing.T) {
	root := routeAwareKey("http://example.com/")
	cases := []string{
		"http://example.com/#section2",
		"http://example.com/#top",
		"http://example.com/#",
	}
	for _, u := range cases {
		if got := routeAwareKey(u); got != root {
			t.Errorf("routeAwareKey(%q) = %q, want %q (same page as the bare root)", u, got, root)
		}
	}
}

// TestCrawl_VisitsDistinctHashRoutesOfASPA is the end-to-end version of
// TestRouteAwareKey_RouteShapedFragmentsAreDistinctPages: a single
// served page links to two hash-routes of itself (the exact shape a
// hash-mode Angular/Vue/React Router app's own nav links take -- no
// second HTTP endpoint at all, since the server returns identical HTML
// regardless of fragment). Before routeAwareKey existed, the second
// link was indistinguishable from "the page I'm already on" the moment
// the first one was visited, and Pages would contain only one entry.
func TestCrawl_VisitsDistinctHashRoutesOfASPA(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<a href="#/search">Search</a>
			<a href="#/contact">Contact</a>
		</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 10, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	var sawSearch, sawContact bool
	for _, p := range result.Pages {
		if strings.HasSuffix(p, "#/search") {
			sawSearch = true
		}
		if strings.HasSuffix(p, "#/contact") {
			sawContact = true
		}
	}
	if !sawSearch || !sawContact {
		t.Errorf("expected both #/search and #/contact to be crawled as distinct pages, got: %v", result.Pages)
	}
}

// authenticatedXHRPageHTML mirrors OWASP Juice Shop's own real
// RequestInterceptor shape exactly (frontend/src/app/Services/
// request.interceptor.ts, confirmed live 2026-10-14): a real fetch()
// call carrying an "Authorization: Bearer <token>" header the page's
// own JS attaches itself -- no server-side Set-Cookie involved at all,
// the identical real-world pattern a JWT-in-localStorage SPA uses.
const authenticatedXHRPageHTML = `<html><body>
<a href="/other">other page</a>
<script>
fetch('/api/whoami', { headers: { 'Authorization': 'Bearer real-captured-jwt' } });
</script>
</body></html>`

// TestCrawl_CapturesRealAuthorizationHeaderFromLiveXHR locks in a real
// gap found live (2026-10-14, OWASP Juice Shop): bbtool's own
// authenticated session-carrying (CrawlResult.Cookies) had no way to
// see or replicate a target whose real auth lives entirely in a
// request header its own frontend code attaches, not a cookie --
// silently leaving every later, non-browser-driven check running
// completely unauthenticated against exactly this (common, real-world)
// SPA shape.
func TestCrawl_CapturesRealAuthorizationHeaderFromLiveXHR(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(authenticatedXHRPageHTML))
	})
	mux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>other page, no links here</body></html>`))
	})
	mux.HandleFunc("/api/whoami", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"email":"tester@example.com"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 5, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	if result.CapturedAuthHeader != "Bearer real-captured-jwt" {
		t.Errorf("expected the real Authorization header value observed on a live XHR to be captured, got %q", result.CapturedAuthHeader)
	}
}

// TestCrawl_NoAuthorizationHeaderTrafficLeavesCapturedAuthHeaderEmpty
// is the negative control: a perfectly ordinary site with no
// Authorization-header-carrying traffic at all must never report a
// stray/fabricated captured value.
func TestCrawl_NoAuthorizationHeaderTrafficLeavesCapturedAuthHeaderEmpty(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/other">other</a></body></html>`))
	})
	mux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>other page, no links here</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	result := testBrowser.Crawl(context.Background(), srv.URL+"/", 5, nil, nil, nil, ReloginCredentials{}, CrawlResumeState{})

	if result.CapturedAuthHeader != "" {
		t.Errorf("expected no captured Authorization header for a site with no such traffic, got %q", result.CapturedAuthHeader)
	}
}

// TestCrawl_RedirectLandingAndFragmentAreOnePage: the start URL redirects
// to /home, and /home links to itself as "/home#main-content" and as
// plain "/home". Found live (globe.gov, 2026-12-04): the same
// homepage got the full in-browser battery 3 times. Each distinct page
// must reach onPageLoaded exactly once, and a genuinely different page
// (/other) and a hash ROUTE (#/route) must still be crawled.
func TestCrawl_RedirectLandingAndFragmentAreOnePage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/home", http.StatusMovedPermanently)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/home#main-content">skip</a><a href="/home">Home</a>` +
			`<a href="/other">Other</a><a href="/home#/route">Route</a></body></html>`))
	})
	mux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><a href="/">root</a>Other</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	loaded := map[string]int{}
	result := testBrowser.Crawl(context.Background(), srv.URL, 20, nil, nil, func(_ *rod.Page, u string) {
		loaded[routeAwareKey(u)]++
	}, ReloginCredentials{}, CrawlResumeState{})

	if n := loaded[srv.URL+"/home"]; n != 1 {
		t.Errorf("/home battery ran %d times, want 1 (loaded=%v pages=%v)", n, loaded, result.Pages)
	}
	if loaded[srv.URL+"/other"] != 1 {
		t.Errorf("/other must still be crawled once (loaded=%v)", loaded)
	}
	if loaded[srv.URL+"/home#/route"] != 1 {
		t.Errorf("hash route #/route must still be crawled as its own page (loaded=%v)", loaded)
	}
}

func TestRouteAwareKey_EmptyPathIsSlash(t *testing.T) {
	if a, b := routeAwareKey("https://WWW.globe.gov"), routeAwareKey("https://www.globe.gov/#main-content"); a != b {
		t.Errorf("%q != %q", a, b)
	}
	if a, b := routeAwareKey("https://x.com/#/a"), routeAwareKey("https://x.com/#/b"); a == b {
		t.Errorf("hash routes must stay distinct, both %q", a)
	}
}
