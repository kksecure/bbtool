// Package headerxss generically detects stored XSS via an arbitrary/
// custom HTTP request header value: an app that trusts a client-
// supplied header (most commonly one of several real-world
// conventions for "the client's real IP", since a server behind a
// reverse proxy/CDN commonly can't see the real socket address and
// instead trusts a header for it) and later stores/renders that value
// somewhere without HTML-escaping it.
//
// Confirmed live (2026-10-14) against OWASP Juice Shop's own real
// source: routes/saveLoginIp.ts stores req.headers['true-client-ip']
// unsanitized into the logged-in user's own DB record, which later
// gets embedded into their JWT and rendered via Angular's
// bypassSecurityTrustHtml + [innerHTML] on a dedicated page -- zero
// escaping anywhere in that chain. This is a generic, real-world
// vulnerability shape (CWE-79 via a header-based injection vector),
// not Juice-Shop-specific: any app logging/storing a header-supplied
// "client IP" for audit purposes and later displaying it has this
// exact bug.
//
// Same three-layer false-positive discipline storedxss.go's own
// package doc comment describes in detail, adapted for a header
// (rather than a form-field) injection point:
//  1. The marker is a fake, non-existent HTML tag name
//     ("<bbtool-hxss-XXXXXX>"), not a real script -- seeing it verbatim,
//     unescaped, anywhere later is already unambiguous proof of a
//     missing-escaping bug, without needing to execute anything.
//  2. This is a STORED/second-order check: the marker will never appear
//     in the immediate injection response, only (if at all) in an
//     already-known page checked afterward -- see TestHeaderValue's own
//     otherPages parameter, and storedxss.go's identical, honestly-
//     scoped single-pass limitation.
//  3. A confirmed marker alone only proves unescaped STORAGE, not real
//     execution (a CSP could block it, a sanitizer elsewhere could still
//     neutralize it) -- re-sent with a real execution probe
//     (xssverify.ExecutionScriptCandidates) and independently re-
//     verified in a real headless browser before ever claiming
//     SeverityCritical/Exploited:true; otherwise SeverityMedium/
//     Exploited:false, worded as needing manual review.
//
// A fourth check (not present in storedxss.go, added here because it's
// exactly what OWASP Juice Shop's own real case needs): the marker may
// never appear as a literal substring in ANY raw HTTP response at all
// -- Juice Shop's own /last-login-ip page decodes a JWT token from
// localStorage at RUNTIME and renders a field from it via
// bypassSecurityTrustHtml, so the raw HTML source the server sends
// never contains the marker in cleartext. verifier.ConfirmMarkerRendered
// (the same live-DOM check storedxss.go's own "Stored DOM XSS fallback"
// uses) catches this: a real headless browser loads the page and checks
// for a live DOM element matching the marker's own tag name, which
// exists regardless of HOW the client-side JS got the value there.
package headerxss

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"

	"bbtool/internal/modules/xssverify"
	"bbtool/internal/rawreq"
)

const (
	// SeverityCritical/SeverityMedium mirror storedxss.go's own split:
	// Critical when a real headless browser independently confirmed the
	// re-sent execution probe actually ran, Medium when the marker was
	// confirmed stored/rendered unescaped but execution couldn't be
	// independently confirmed.
	SeverityCritical = "critical"
	SeverityMedium   = "medium"
	// SeverityInfo is used when the client-supplied header value was
	// reflected unescaped but ONLY into a non-HTML response (a JSON API
	// body, debug output, ...) that a browser never parses as HTML -- that
	// is not cross-site scripting on its own, so it must never be reported
	// as "Stored XSS"; it is surfaced at this informational level instead.
	SeverityInfo = "info"

	// maxPagesToRecheck bounds how many already-known pages get
	// rechecked per header attempt -- storedxss.go's own identical
	// constant, kept separate (not imported) since these are two
	// independent packages with no shared internals by design.
	maxPagesToRecheck = 20
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
	// Screenshot is a PNG capture of the page at the moment xssverify
	// confirmed real JS execution (nil unless Exploited/Critical) --
	// visible proof of exploitation, not just a text claim, per this
	// project's own standing "mandatory screenshot for every confirmed
	// XSS" rule.
	Screenshot []byte
}

// candidateHeaders are real-world conventions for a reverse proxy/CDN
// to pass along "the client's real IP" to the origin server -- the
// realistic candidate space for a header an app might trust and
// store/log without sanitizing, across different proxy/CDN vendors
// (True-Client-IP is Cloudflare Enterprise/Akamai's own convention and
// the exact one OWASP Juice Shop's own real code uses; the other four
// are the next most common real-world equivalents). Deliberately not
// exhaustive -- bounded, polite request volume, same discipline as
// every other module in this project.
var candidateHeaders = []string{"True-Client-IP", "X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "X-Client-IP"}

func randomMarker() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "bbtool-hxss-fallback"
	}
	return "bbtool-hxss-" + hex.EncodeToString(b)
}

// sendHeaderValue sends one authenticated GET to targetURL with
// headerName set to headerValue -- client should already carry
// whatever session (cookie/JWT) this scan is using, so any
// authenticated-only storage path (e.g. "save my own last-login IP")
// is actually reached. The response body is discarded (bounded read,
// same budget every other module in this project uses) -- this
// function's only job is causing the real side effect of storing
// headerValue somewhere; TestHeaderValue's own later checks look for
// where (if anywhere) it resurfaces.
func sendHeaderValue(ctx context.Context, client *http.Client, targetURL, headerName, headerValue string) (status int, body string, contentType string, rawReq string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, "", "", "", err
	}
	req.Header.Set(headerName, headerValue)
	raw := rawreq.CaptureWithCookies(req, client.Jar)
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", raw, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, string(b), resp.Header.Get("Content-Type"), raw, nil
}

func fetchBody(ctx context.Context, client *http.Client, u string) (body string, contentType string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", "", err
	}
	return string(raw), resp.Header.Get("Content-Type"), nil
}

// markerConfirmed reports whether payload appears verbatim, unescaped
// (not HTML-entity-encoded -- a properly-escaping app turns
// "<bbtool-hxss-..." into "&lt;bbtool-hxss-...", which this substring
// check correctly never matches), anywhere in body -- the minimum bar
// for "the storage/transport path doesn't escape this value",
// regardless of whether body itself is HTML, JSON, or any other shape.
// The vulnerability can surface in a JSON API response just as validly
// as a rendered HTML page -- see this package's own doc comment for
// why an app that embeds the stored value into a JWT token (itself
// returned inside an ordinary JSON response somewhere) is exactly this
// shape, not a hypothetical one.
func markerConfirmed(body, payload string) bool {
	return strings.Contains(body, payload)
}

// looksLikeHTML reports whether a response a marker was found in is one a
// real browser would actually parse as HTML (and could therefore execute
// injected markup in) -- mirrors storedxss.looksLikeHTML exactly: trust an
// explicit Content-Type first, then fall back to sniffing the body for the
// usual HTML-document landmarks. A marker that survives unescaped only in
// a JSON/plain-text/debug response is NOT stored XSS, so this is the gate
// that keeps the "Stored XSS" title off that case (see TestHeaderValue's
// own emission).
func looksLikeHTML(contentType, body string) bool {
	if contentType != "" {
		return strings.Contains(strings.ToLower(contentType), "html")
	}
	lower := strings.ToLower(body)
	return strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype") || strings.Contains(lower, "<body")
}

// TestHeaderValue tries each of candidateHeaders as a header on one
// authenticated GET request to targetURL, then checks otherPages
// (already-crawled pages for this host, bounded to maxPagesToRecheck)
// for that attempt's own marker surviving unescaped -- either verbatim
// in the raw response body (a server-rendered page or a JSON API
// response), or as a real, live DOM element after loading the page in
// a real headless browser (verifier, nil-safe -- see this package's
// own doc comment for the exact real-world case, OWASP Juice Shop's
// /last-login-ip page, that needs this: client-side JS fetches/decodes
// the stored value via a separate mechanism -- here, a JWT in
// localStorage -- that the initial HTML response never contains at
// all).
//
// Returns at most one Finding (the first confirmed header+page
// combination is enough evidence) -- matching storedxss.Test's own
// "one confirmed location is enough" convention.
func TestHeaderValue(ctx context.Context, client *http.Client, targetURL string, otherPages []string, verifier *xssverify.Verifier, onAttempt func(string)) []Finding {
	checkPages := otherPages
	if len(checkPages) > maxPagesToRecheck {
		checkPages = checkPages[:maxPagesToRecheck]
	}

	for _, headerName := range candidateHeaders {
		if ctx.Err() != nil {
			return nil
		}
		marker := randomMarker()
		payload := "<" + marker + ">"

		if onAttempt != nil {
			onAttempt(fmt.Sprintf("trying header %s: %s at %s", headerName, payload, targetURL))
		}
		status, injectBody, injectContentType, injectRawReq, err := sendHeaderValue(ctx, client, targetURL, headerName, payload)
		if err != nil || status >= 400 {
			continue
		}

		// Found live (2026-10-14, OWASP Juice Shop): the injection
		// request's OWN immediate response can already contain the
		// stored value unescaped -- confirmed directly, `GET
		// /rest/saveLoginIp` echoes the updated user object (including
		// the just-stored lastLoginIp) back in its own response body,
		// no "check some OTHER already-known page" second-order step
		// needed at all for this specific case. Checking targetURL
		// itself FIRST (reusing the body already fetched above, no
		// extra request) catches this strictly-easier, higher-
		// confidence shape before falling through to the stored/
		// second-order check every OTHER candidate page still needs.
		checkTargets := append([]string{targetURL}, checkPages...)

		for i, checkURL := range checkTargets {
			if ctx.Err() != nil {
				return nil
			}
			var body, bodyContentType string
			var berr error
			if i == 0 {
				body = injectBody
				bodyContentType = injectContentType
			} else {
				if onAttempt != nil {
					onAttempt("checking " + checkURL + " for the stored header-value marker")
				}
				body, bodyContentType, berr = fetchBody(ctx, client, checkURL)
			}
			rawFoundSomewhere := berr == nil && markerConfirmed(body, payload)
			// The raw reflection only counts toward a "Stored XSS" claim if
			// it landed in a response a browser would actually parse as HTML.
			// A header value echoed unescaped into a JSON API body or debug
			// output is a real reflection, but NOT cross-site scripting --
			// that case is reported at the informational level below instead.
			rawFoundInHTML := rawFoundSomewhere && looksLikeHTML(bodyContentType, body)

			domConfirmed := false
			if !rawFoundSomewhere && verifier != nil {
				if onAttempt != nil {
					onAttempt("checking " + checkURL + " for the marker rendered in the live DOM (client-side JS, not just the raw HTTP response)")
				}
				domConfirmed = verifier.ConfirmMarkerRendered(ctx, checkURL, marker)
				if !domConfirmed {
					// Fall through to the reveal-click fallback exactly as
					// storedxss/apiendpoint.go does: a stored header value
					// (e.g. a persisted lastLoginIp) is routinely rendered
					// only behind a safe, read-only "view details"/"see more"
					// interaction, never on plain page load. The reveal
					// targeting is already allowlist- and dangerousActionWords-
					// guarded (see ConfirmMarkerRenderedAfterReveal), so this
					// adds no new FP surface.
					if onAttempt != nil {
						onAttempt("checking " + checkURL + " for the marker rendered live in the DOM after a safe, read-only reveal click (e.g. a product card opening a details view)")
					}
					domConfirmed = verifier.ConfirmMarkerRenderedAfterReveal(ctx, checkURL, marker)
				}
			}
			if !rawFoundSomewhere && !domConfirmed {
				continue
			}

			fetchNote := fmt.Sprintf("then fetching %s, found", checkURL)
			if i == 0 {
				// The injection request's OWN response already contained
				// it -- no separate fetch of a "later" page was needed or
				// performed, an even stronger/simpler signal than the
				// stored/second-order case every other checkURL covers.
				fetchNote = "that SAME request's own response already contained"
			}

			// A raw reflection that landed ONLY in a non-HTML response (a
			// JSON API body, debug output, ...) and was not separately
			// confirmed as a live DOM element is a real unescaped reflection,
			// but a browser never parses that response as HTML, so it is NOT
			// cross-site scripting on its own. Report it honestly at the
			// informational level -- never as "Stored XSS", never Exploited,
			// no execution verification attempted (there is nothing to
			// execute). This is the markerConfirmed-is-a-raw-substring-anywhere
			// false-positive gate.
			if !domConfirmed && !rawFoundInHTML {
				return []Finding{{
					Title:     fmt.Sprintf("Client-supplied %q header value reflected unescaped (non-HTML response)", headerName),
					Severity:  SeverityInfo,
					Exploited: false,
					Description: fmt.Sprintf(
						"Sending %s (a fake, non-existent HTML tag used purely as an unambiguous marker) as the %q header on a "+
							"request to %s, %s that exact tag verbatim and unescaped -- but in a response a browser never parses "+
							"as HTML (a JSON API body, debug output, or similar), so this is NOT cross-site scripting by itself. "+
							"It is still worth noting: the client-supplied header is 100%% attacker-controlled and echoed/stored "+
							"without escaping, so if any OTHER view ever renders this same value as HTML it would become stored XSS.",
						payload, headerName, targetURL, fetchNote),
					Evidence:   payload,
					URL:        checkURL,
					RawRequest: injectRawReq,
				}}
			}

			severity, exploited := SeverityMedium, false
			execNote := " This has NOT been independently confirmed to execute in a real browser: re-sending the header " +
				"with a real execution probe in place of the marker and reloading this page did not observe it run (a " +
				"Content-Security-Policy blocking inline scripts/event handlers is the most common reason, but a headless-" +
				"browser check being unavailable in this environment is another). The unescaped storage itself is still a " +
				"real bug worth fixing -- but treat this as unconfirmed until manually verified."
			var screenshot []byte

			if verifier != nil {
				if onAttempt != nil {
					onAttempt("re-verifying with a real headless browser at " + checkURL)
				}
				for _, execPayload := range xssverify.ExecutionScriptCandidates(marker) {
					if ctx.Err() != nil {
						break
					}
					if _, _, _, _, rerr := sendHeaderValue(ctx, client, targetURL, headerName, execPayload); rerr != nil {
						continue
					}
					if confirmed, shot := verifier.ConfirmGET(ctx, checkURL, marker); confirmed {
						screenshot = shot
						severity, exploited = SeverityCritical, true
						execNote = fmt.Sprintf(" Independently re-verified in a real headless browser: re-sending the %s "+
							"header with a real, minimal execution probe in place of the marker, then reloading %s, "+
							"actually EXECUTED JavaScript (confirmed via real DOM/window state, not just text matching) -- "+
							"this is a fully proven, real exploit. Manual PoC (resend this request with header %s: "+
							"<img src=x onerror=alert(document.cookie)>, then reload %s yourself -- a real alert() popup "+
							"confirms it).", headerName, checkURL, headerName, checkURL)
						break
					}
				}
				if !exploited {
					screenshot = verifier.Screenshot(ctx, checkURL)
				}
			}

			where := "a server-rendered HTML page"
			if domConfirmed && !rawFoundInHTML {
				where = "a live DOM element rendered by this page's own client-side JavaScript (the raw HTTP response never " +
					"contains it at all -- this page's own JS fetches and decodes the stored value separately, e.g. from a " +
					"JWT token, and inserts it into the DOM unsanitized)"
			}

			return []Finding{{
				Title:     fmt.Sprintf("Stored XSS via the %q HTTP request header", headerName),
				Severity:  severity,
				Exploited: exploited,
				Description: fmt.Sprintf(
					"Sending %s (a fake, non-existent HTML tag used purely as an unambiguous marker) as the %q header on a "+
						"request to %s, %s that exact tag verbatim and unescaped in %s. A server that "+
						"logs/stores a client-supplied header value (commonly done to record the \"real\" client IP behind a "+
						"reverse proxy/CDN) and later renders it anywhere without HTML-escaping has this exact bug -- the "+
						"header is 100%% attacker-controlled, so any later viewer of that stored value (an admin dashboard, "+
						"the same user's own account page, ...) is at risk.%s",
					payload, headerName, targetURL, fetchNote, where, execNote),
				Evidence:   payload,
				URL:        checkURL,
				RawRequest: injectRawReq,
				Screenshot: screenshot,
			}}
		}
	}
	return nil
}
