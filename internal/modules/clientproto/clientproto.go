// Package clientproto detects CLIENT-SIDE prototype pollution: a page
// whose own JavaScript unsafely merges attacker-controlled URL input
// (query string or fragment) into an object, reaching Object.prototype.
// This is distinct from internal/modules/protopollution, which tests the
// SERVER merging a request BODY into a server-side object -- here the
// pollution happens entirely in the victim's browser, from a crafted URL
// alone (CWE-1321), the shape disclosed in dozens of bug-bounty reports
// against vulnerable client-side parsers (jQuery $.extend, lodash merge/
// set, and hand-rolled query-string/hash parsers).
//
// Confirmation is FP-safe BY DESIGN and never a guess: a unique random
// key and value are injected via a prototype-pollution source syntax in
// the URL, the page is loaded in a REAL headless browser, and the check
// passes only when a freshly-created empty object `({})` is observed to
// have inherited that exact key with that exact value. An ordinary,
// non-vulnerable app can never make `({})[randomKey] === randomValue`, so
// a pass is proof the page's own code mutated Object.prototype from the
// URL. The confirmed pollution primitive itself is the finding (every
// visitor who follows a crafted link has their Object.prototype polluted);
// escalation to DOM XSS or logic bypass is gadget-dependent and noted for
// manual follow-up, deliberately not attempted here.
package clientproto

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"strings"
)

const SeverityHigh = "high"

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	Screenshot  []byte
}

// prototypePollutionConfirmer is the one capability this package needs
// from xssverify.Verifier -- a real headless-browser load of a URL that
// reports whether `({})[key] === value` afterwards. Taking an interface
// (rather than importing the concrete type) keeps this package unit-
// testable with a fake and free of a hard go-rod dependency.
type prototypePollutionConfirmer interface {
	ConfirmObjectPrototypePollution(ctx context.Context, targetURL, key, value string) bool
	Screenshot(ctx context.Context, targetURL string) []byte
}

func randomToken(prefix string) string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		return prefix + "fallback"
	}
	return prefix + hex.EncodeToString(b)
}

// sourceSyntaxes are the real-world ways a crafted URL expresses a
// prototype-pollution source, each as a querystring fragment with %KEY%/
// %VAL% placeholders. Both the bracket (`__proto__[x]=y`) and dotted
// (`__proto__.x=y`) forms are tried, via both `__proto__` and
// `constructor.prototype`, because different vulnerable parsers accept
// different ones.
var sourceSyntaxes = []string{
	"__proto__[%KEY%]=%VAL%",
	"__proto__.%KEY%=%VAL%",
	"constructor[prototype][%KEY%]=%VAL%",
	"constructor.prototype.%KEY%=%VAL%",
}

// Test tries each prototype-pollution source syntax against pageURL,
// delivered BOTH in the query string and in the URL fragment (a vulnerable
// parser may read either location.search or location.hash), and returns a
// finding for the first one a real browser confirms actually polluted
// Object.prototype. verifier must be non-nil (this check has no non-
// browser fallback -- client-side pollution only happens when real JS
// runs). Returns at most one finding.
func Test(ctx context.Context, verifier prototypePollutionConfirmer, pageURL string, onAttempt func(string)) []Finding {
	if verifier == nil || pageURL == "" {
		return nil
	}
	base, err := url.Parse(pageURL)
	if err != nil || base.Scheme == "" {
		return nil
	}

	for _, syntax := range sourceSyntaxes {
		if ctx.Err() != nil {
			return nil
		}
		key := randomToken("bbpp")
		value := randomToken("v")
		frag := strings.ReplaceAll(strings.ReplaceAll(syntax, "%KEY%", key), "%VAL%", value)

		for _, loc := range []string{"query", "fragment"} {
			if ctx.Err() != nil {
				return nil
			}
			test := *base
			switch loc {
			case "query":
				if test.RawQuery == "" {
					test.RawQuery = frag
				} else {
					test.RawQuery = test.RawQuery + "&" + frag
				}
			case "fragment":
				test.Fragment = ""
				test.RawFragment = ""
				// Set the raw fragment directly so brackets/dots survive.
				u := test.String()
				test2 := u + "#" + frag
				if onAttempt != nil {
					onAttempt("trying client-side prototype pollution (" + loc + "): " + test2)
				}
				if verifier.ConfirmObjectPrototypePollution(ctx, test2, key, value) {
					return []Finding{makeFinding(test2, frag, loc, key, value, verifier.Screenshot(ctx, test2))}
				}
				continue
			}
			target := test.String()
			if onAttempt != nil {
				onAttempt("trying client-side prototype pollution (" + loc + "): " + target)
			}
			if verifier.ConfirmObjectPrototypePollution(ctx, target, key, value) {
				return []Finding{makeFinding(target, frag, loc, key, value, verifier.Screenshot(ctx, target))}
			}
		}
	}
	return nil
}

func makeFinding(target, payload, loc, key, value string, screenshot []byte) Finding {
	return Finding{
		Title:    "Client-side prototype pollution confirmed via URL " + loc,
		Severity: SeverityHigh,
		Description: "Loading " + target + " in a real browser caused the page's own client-side JavaScript to merge the " +
			"attacker-controlled URL " + loc + " into Object.prototype: a brand-new empty object was afterwards observed to inherit the injected property (" +
			key + " = " + value + "), which is impossible unless Object.prototype itself was polluted. This is a confirmed client-side prototype-pollution SOURCE (CWE-1321) -- any visitor who follows a crafted link has their Object.prototype polluted for the lifetime of that page. " +
			"Depending on which \"gadget\" the page's own libraries contain, this commonly escalates to DOM-based XSS (e.g. a sink that reads a polluted option like srcdoc/src/innerHTML), client-side logic/authorization bypass, or denial of service. Fix the unsafe merge/clone (reject __proto__/constructor/prototype keys, use Object.create(null) or a Map, freeze Object.prototype) and update any vulnerable parser library. Confirmed via real headless-browser execution, not reflection or pattern matching.",
		Evidence:   "payload (" + loc + "): " + payload + " -> a fresh ({}) object inherited " + key + "=" + value + " after load",
		URL:        target,
		Exploited:  true,
		Screenshot: screenshot,
	}
}
