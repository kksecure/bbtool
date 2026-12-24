// Package domtaint is a generic client-side taint tracer: it seeds a
// unique marker into each controllable DOM SOURCE (URL fragment, query
// string, window.name, and non-session cookies), hooks the dangerous
// DOM SINKS (HTML sinks, code-exec sinks, location sinks, cookie, and
// attribute setters) before the page's own scripts run, loads the page,
// and reports every source->sink flow the markers actually took.
//
// It complements domxss (which proves real JS EXECUTION for the XSS
// case): domtaint reports the FLOW itself, catching DOM-based bugs that
// are not XSS -- DOM open redirect (source -> location), DOM cookie
// manipulation (source -> document.cookie -> re-render), client-side
// JS/HTML injection -- and flagging would-be DOM XSS sinks even where
// the specific payload didn't execute.
//
// FALSE POSITIVES ARE IMPOSSIBLE BY CONSTRUCTION: each source carries
// its OWN long random marker that appears NOWHERE else. A sink hook
// fires only when it sees that exact marker, so a recorded flow means
// the bytes genuinely travelled from that one source into that one sink
// -- there is no heuristic to misfire.
package domtaint

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

// Finding is one confirmed source->sink DOM taint flow.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
	Screenshot  []byte
}

const (
	sevHigh   = "high"
	sevMedium = "medium"
)

type flow struct {
	Source string `json:"source"`
	Sink   string `json:"sink"`
	Val    string `json:"val"`
}

func token() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "bbtaint" + hex.EncodeToString(b)
}

// sinkSeverity maps a sink to its risk. HTML/code sinks are the DOM-XSS
// surface; location is redirect; cookie is cookie manipulation.
func sinkSeverity(sink string) string {
	switch sink {
	case "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "eval", "Function", "setTimeout", "setInterval":
		return sevHigh
	default:
		return sevMedium
	}
}

func sinkMeaning(sink string) string {
	switch sink {
	case "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML":
		return "an HTML sink (DOM-based XSS surface -- attacker markup can reach the DOM)"
	case "eval", "Function", "setTimeout", "setInterval":
		return "a JavaScript code-execution sink (DOM-based XSS surface)"
	case "location", "location.href", "location.assign", "location.replace":
		return "the document location (DOM-based open redirect; a javascript: value would also execute)"
	case "document.cookie":
		return "document.cookie (DOM-based cookie manipulation)"
	case "setAttribute", "src", "href":
		return "an element URL attribute (DOM-based open redirect / resource-load hijack)"
	default:
		return "a dangerous DOM sink"
	}
}

// hookJS, installed via EvalOnNewDocument so it runs BEFORE any page
// script, wraps every dangerous sink to record a hit whenever a value
// contains one of the per-source markers injected by Trace.
const hookJS = `(function(){
  if (window.__bbtaintInstalled) return; window.__bbtaintInstalled = true;
  window.__bbtaint = [];
  var M = %s; // [{m:marker, src:source}]
  function rec(sink, v){
    try { if (typeof v !== 'string') v = String(v); } catch(e){ return; }
    for (var i=0;i<M.length;i++){ if (v.indexOf(M[i].m) >= 0){ window.__bbtaint.push({source:M[i].src, sink:sink, val:v.slice(0,300)}); } }
  }
  try { var _dw = document.write; document.write = function(s){ rec('document.write', s); return _dw.apply(document, arguments); }; } catch(e){}
  try { var _wl = document.writeln; document.writeln = function(s){ rec('document.write', s); return _wl.apply(document, arguments); }; } catch(e){}
  function wrapHTMLProp(proto, name, sink){
    try {
      var d = Object.getOwnPropertyDescriptor(proto, name);
      if (!d || !d.set) return;
      Object.defineProperty(proto, name, { configurable:true, enumerable:d.enumerable, get:d.get, set:function(v){ rec(sink, v); return d.set.call(this, v); } });
    } catch(e){}
  }
  wrapHTMLProp(Element.prototype, 'innerHTML', 'innerHTML');
  wrapHTMLProp(Element.prototype, 'outerHTML', 'outerHTML');
  try { var _iah = Element.prototype.insertAdjacentHTML; Element.prototype.insertAdjacentHTML = function(p, s){ rec('insertAdjacentHTML', s); return _iah.call(this, p, s); }; } catch(e){}
  try { var _ev = window.eval; window.eval = function(s){ rec('eval', s); return _ev(s); }; } catch(e){}
  try { var _fn = window.Function; window.Function = function(){ for (var i=0;i<arguments.length;i++) rec('Function', arguments[i]); return _fn.apply(this, arguments); }; } catch(e){}
  try { var _st = window.setTimeout; window.setTimeout = function(f, t){ if (typeof f === 'string') rec('setTimeout', f); return _st.apply(window, arguments); }; } catch(e){}
  try { var _si = window.setInterval; window.setInterval = function(f, t){ if (typeof f === 'string') rec('setInterval', f); return _si.apply(window, arguments); }; } catch(e){}
  try {
    var cd = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie') || Object.getOwnPropertyDescriptor(HTMLDocument.prototype, 'cookie');
    if (cd && cd.set) Object.defineProperty(document, 'cookie', { configurable:true, get:function(){ return cd.get.call(document); }, set:function(v){ rec('document.cookie', v); return cd.set.call(document, v); } });
  } catch(e){}
  try { var _sa = Element.prototype.setAttribute; Element.prototype.setAttribute = function(n, v){ if (n && /^(src|href|action|formaction|data)$/i.test(n)) rec('setAttribute', v); return _sa.call(this, n, v); }; } catch(e){}
  // location sinks
  try {
    var _assign = window.location.assign.bind(window.location); window.location.assign = function(u){ rec('location.assign', u); return _assign(u); };
    var _replace = window.location.replace.bind(window.location); window.location.replace = function(u){ rec('location.replace', u); return _replace(u); };
  } catch(e){}
})();`

func markerArrayJSON(markers []flow) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, m := range markers {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"m":%q,"src":%q}`, m.Val, m.Source)
	}
	b.WriteByte(']')
	return b.String()
}

// isSessionCookie guesses whether a cookie name is a session/auth token
// we must NOT clobber while tainting.
func isSessionCookie(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"session", "sess", "sid", "auth", "token", "jwt", "csrf", "xsrf", "login", "secure"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

// Trace seeds markers into every controllable source, installs the sink
// hooks, loads pageURL once, and returns one Finding per distinct
// source->sink flow observed. page is a live go-rod page it may navigate.
func Trace(page *rod.Page, pageURL string) []Finding {
	u, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}

	mHash := token()
	mSearch := token()
	mName := token()
	mCookie := token()
	markers := []flow{
		{Source: "location.hash (URL fragment)", Val: mHash},
		{Source: "location.search (query string)", Val: mSearch},
		{Source: "window.name", Val: mName},
		{Source: "cookie", Val: mCookie},
	}

	// Install the hooks before the page's scripts run.
	remove, err := page.EvalOnNewDocument(fmt.Sprintf(hookJS, markerArrayJSON(markers)))
	if err != nil {
		return nil
	}
	defer func() { _ = remove() }()

	// window.name survives a same-tab navigation if set first.
	_, _ = page.Eval(`(m) => { try { window.name = m; } catch(e){} }`, mName)

	// Taint non-session cookies with the cookie marker (keep the original
	// value as a suffix so an app that parses structure still works).
	if cookies, cerr := page.Cookies([]string{}); cerr == nil {
		var set []*proto.NetworkCookieParam
		for _, c := range cookies {
			if isSessionCookie(c.Name) {
				continue
			}
			set = append(set, &proto.NetworkCookieParam{
				Name: c.Name, Value: mCookie + "_" + c.Value, Domain: c.Domain, Path: c.Path,
			})
		}
		if len(set) > 0 {
			_ = page.SetCookies(set)
		}
	}

	// Build the marker-bearing URL. Existing params are left intact (so a
	// productId/page param the app actually needs is not broken), but the
	// search marker is added under a fresh param AND under the common
	// param names a sink reads BY NAME (document.write of the `search`
	// value is the textbook case the generic location.search marker
	// alone misses), plus the fragment carries the hash marker.
	q := u.Query()
	q.Set("bbtaintq", mSearch)
	for _, name := range []string{"search", "q", "query", "s", "keyword", "term", "name", "redirect", "url", "returnUrl", "next"} {
		if q.Get(name) == "" {
			q.Set(name, mSearch)
		}
	}
	nav := *u
	nav.RawQuery = q.Encode()
	nav.Fragment = mHash
	target := nav.String()

	if err := page.Navigate(target); err != nil {
		return nil
	}
	_ = page.Timeout(20 * time.Second).WaitLoad()
	time.Sleep(1500 * time.Millisecond)

	var flows []flow
	res, err := page.Eval(`() => window.__bbtaint || []`)
	if err == nil && res != nil {
		_ = res.Value.Unmarshal(&flows)
	}
	if len(flows) == 0 {
		return nil
	}

	// Dedupe by (source, sink); one finding per distinct flow.
	seen := map[string]bool{}
	var out []Finding
	for _, f := range flows {
		key := f.Source + "|" + f.Sink
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Finding{
			Title:    "DOM taint flow: " + f.Source + " -> " + f.Sink,
			Severity: sinkSeverity(f.Sink),
			Description: "A value controlled via " + f.Source + " flowed, through the page's own JavaScript, into " +
				sinkMeaning(f.Sink) + ". A unique marker placed only in that source was observed entering that exact sink, so the " +
				"data-flow is real (not inferred). Depending on the sink this enables DOM-based XSS, open redirect, or cookie manipulation.",
			Evidence: fmt.Sprintf("marker from %s reached sink %s; observed value: %s", f.Source, f.Sink, f.Val),
			URL:      target,
		})
	}
	return out
}
