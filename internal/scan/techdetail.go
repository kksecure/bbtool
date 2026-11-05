package scan

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"bbtool/internal/modules/webanalyze"
)

// TechDetail is one display-grade fingerprint entry for the asset Tech
// column: the product, its version when any source revealed one, and
// where it came from.
type TechDetail struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Source  string `json:"source"`
}

// productVersionRe matches "Product/1.2.3"-style tokens as they appear
// in Server / X-Powered-By / Via headers ("nginx/1.25.3",
// "Apache/2.4.41 (Ubuntu)", "PHP/8.1.2", "OpenSSL/1.1.1f").
var productVersionRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9_.+-]*)/(\d[A-Za-z0-9_.+-]*)`)

// versionTailRe matches "Product 1.2" (e.g. an X-Generator of
// "Drupal 10 (https://www.drupal.org)" or "WordPress 6.4.2").
var versionTailRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 _.+-]*?)\s+v?(\d[A-Za-z0-9_.+-]*)`)

// headerTech extracts every product (with version where present) that
// the version-bearing response headers disclose. A header value that
// carries no recognisable product token at all is kept verbatim, so a
// custom/obscure server banner is never silently dropped.
func headerTech(headers map[string]string) []TechDetail {
	var out []TechDetail
	for _, h := range []string{"Server", "X-Powered-By", "Via", "X-Generator"} {
		v := strings.TrimSpace(headers[h])
		if v == "" {
			continue
		}
		src := "header:" + h
		if ms := productVersionRe.FindAllStringSubmatch(v, -1); len(ms) > 0 {
			for _, m := range ms {
				out = append(out, TechDetail{Name: m[1], Version: m[2], Source: src})
			}
			continue
		}
		if m := versionTailRe.FindStringSubmatch(v); m != nil {
			out = append(out, TechDetail{Name: strings.TrimSpace(m[1]), Version: m[2], Source: src})
			continue
		}
		if h == "Via" {
			continue // a bare Via ("1.1 varnish") is proxy hop info, handled by the token regex when versioned
		}
		// Comma-separated multi-product X-Powered-By ("Express, Next.js").
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, TechDetail{Name: p, Source: src})
			}
		}
	}
	if v := strings.TrimSpace(headers["X-Aspnet-Version"]); v != "" {
		out = append(out, TechDetail{Name: "ASP.NET", Version: v, Source: "header:X-AspNet-Version"})
	}
	return out
}

// buildTechDetail merges every fingerprint source into one list without
// losing anything: webanalyze (Wappalyzer DB, carries versions), the
// version-bearing headers, and the bare names from webenum's own header/
// cookie signatures. Names are deduplicated case-insensitively ("nginx"
// vs "Nginx"); a versioned entry always beats an unversioned one for the
// same product, and two DIFFERENT versions of the same product are both
// kept (that disagreement is itself worth seeing).
func buildTechDetail(names []string, wa []webanalyze.TechMatch, headers map[string]string) []TechDetail {
	var all []TechDetail
	for _, m := range wa {
		all = append(all, TechDetail{Name: m.Name, Version: m.Version, Source: "webanalyze"})
	}
	all = append(all, headerTech(headers)...)
	for _, n := range names {
		all = append(all, TechDetail{Name: n, Source: "fingerprint"})
	}
	return dedupeTechDetail(all)
}

// dedupeTechDetail collapses a raw TechDetail list case-insensitively by
// product name: a versioned entry beats an unversioned one, and two
// DIFFERENT versions of the same product are both kept (that
// disagreement is itself worth seeing). Shared by buildTechDetail and
// mergeLibsIntoDetail so there is exactly one dedup discipline.
func dedupeTechDetail(all []TechDetail) []TechDetail {
	type entry struct {
		name     string
		versions []string
		source   string
	}
	var order []string
	byKey := map[string]*entry{}
	for _, t := range all {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		k := strings.ToLower(name)
		e, ok := byKey[k]
		if !ok {
			e = &entry{name: name, source: t.Source}
			byKey[k] = e
			order = append(order, k)
		}
		v := strings.TrimSpace(t.Version)
		if v == "" {
			continue
		}
		dup := false
		for _, have := range e.versions {
			if strings.EqualFold(have, v) {
				dup = true
				break
			}
		}
		if !dup {
			if len(e.versions) == 0 {
				e.source = t.Source // credit the source that actually revealed the version
			}
			e.versions = append(e.versions, v)
		}
	}

	out := make([]TechDetail, 0, len(order))
	for _, k := range order {
		e := byKey[k]
		if len(e.versions) == 0 {
			out = append(out, TechDetail{Name: e.name, Source: e.source})
			continue
		}
		for _, v := range e.versions {
			out = append(out, TechDetail{Name: e.name, Version: v, Source: e.source})
		}
	}
	return out
}

// laravelDetected reports whether a response's Set-Cookie list or page
// title reveals a Laravel application -- robustly, even when the default
// `laravel_session` cookie has been renamed (as real apps commonly do
// via SESSION_COOKIE / the app name). Three independent Laravel-specific
// signals, any one of which is sufficient and none of which any other
// framework legitimately produces:
//
//   - an encrypted-cookie envelope: a cookie whose value base64-decodes
//     to Laravel's own encryption payload JSON ({"iv":..,"value":..,
//     "mac":..}). This is the strongest tell and survives cookie
//     renaming -- it's a property of the VALUE, not the name.
//   - an `XSRF-TOKEN` cookie: Laravel's CSRF cookie name is a fixed
//     default and set on every framework-generated response.
//   - a `laravel_session` cookie, or a page <title> of exactly
//     "Laravel" (the framework's own default welcome page).
//
// All three are FP-safe by construction: the envelope JSON triple, the
// XSRF-TOKEN name, and the default welcome-page title are each unique to
// Laravel. Version is NOT inferable from any of these (the encrypted
// value exposes nothing) -- that comes only from an exposed composer
// lockfile (see webenum.LaravelFrameworkVersion), merged in separately.
func laravelDetected(cookies []string, title string) bool {
	if strings.EqualFold(strings.TrimSpace(title), "Laravel") {
		return true
	}
	for _, c := range cookies {
		name, value := splitSetCookie(c)
		ln := strings.ToLower(name)
		if ln == "xsrf-token" || strings.Contains(ln, "laravel_session") {
			return true
		}
		if isLaravelEncryptedCookie(value) {
			return true
		}
	}
	return false
}

// laravelPHPFooterRe / laravelVerOnlyRe match the Laravel default
// welcome page's own version banner. Laravel 8 and earlier print
// "Laravel vX.Y.Z (PHP vA.B.C)" bottom-right in the welcome page footer
// -- the one place a Laravel app's EXACT version (and the PHP runtime's)
// is exposed client-side, with no file exposure or debug mode needed.
// Modern (9+) welcome pages dropped it.
var laravelPHPFooterRe = regexp.MustCompile(`(?i)Laravel\s+v?([0-9]+\.[0-9]+\.[0-9]+)\s*\(\s*PHP\s+v?([0-9]+\.[0-9]+\.[0-9]+)\s*\)`)
var laravelVerOnlyRe = regexp.MustCompile(`(?i)Laravel\s+v([0-9]+\.[0-9]+\.[0-9]+)`)

// laravelWelcomeVersions extracts the Laravel (and, when present, PHP)
// version from a page body carrying the Laravel welcome-page footer
// banner. The matched string ("Laravel vX.Y.Z (PHP vA.B.C)") is the
// framework's own version banner, unambiguous enough to be FP-safe.
// Returns empty strings when no such banner is present.
func laravelWelcomeVersions(body string) (laravelVer, phpVer string) {
	if m := laravelPHPFooterRe.FindStringSubmatch(body); m != nil {
		return m[1], m[2]
	}
	if m := laravelVerOnlyRe.FindStringSubmatch(body); m != nil {
		return m[1], ""
	}
	return "", ""
}

// splitSetCookie pulls the name and raw value out of one Set-Cookie
// string ("name=value; Path=/; HttpOnly" -> "name", "value").
func splitSetCookie(c string) (name, value string) {
	c = strings.TrimSpace(c)
	if semi := strings.IndexByte(c, ';'); semi >= 0 {
		c = c[:semi]
	}
	if eq := strings.IndexByte(c, '='); eq >= 0 {
		return strings.TrimSpace(c[:eq]), strings.TrimSpace(c[eq+1:])
	}
	return strings.TrimSpace(c), ""
}

// isLaravelEncryptedCookie reports whether value is one of Laravel's own
// encrypted cookies: its value is a base64-encoded JSON object carrying
// the "iv", "value" and "mac" fields Laravel's Encrypter always emits.
// URL-unescaped first (cookie values are commonly %-encoded, e.g. a
// trailing "%3D"), and both standard and raw base64 are tried.
func isLaravelEncryptedCookie(value string) bool {
	if len(value) < 24 {
		return false
	}
	if un, err := url.QueryUnescape(value); err == nil {
		value = un
	}
	var decoded []byte
	if d, err := base64.StdEncoding.DecodeString(value); err == nil {
		decoded = d
	} else if d, err := base64.RawStdEncoding.DecodeString(value); err == nil {
		decoded = d
	} else {
		return false
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(decoded, &env); err != nil {
		return false
	}
	_, hasIV := env["iv"]
	_, hasValue := env["value"]
	_, hasMAC := env["mac"]
	return hasIV && hasValue && hasMAC
}

// jsLibDisplayName maps a Retire.js/npm component name to the display
// name the rest of the tech fingerprint already uses, so a JS-bundle
// detection of "nextjs 13.5.6" merges with (and upgrades, with its
// version) the bare "Next.js" an X-Powered-By header produced, instead
// of showing up as a separate second row.
func jsLibDisplayName(name string) string {
	switch strings.ToLower(name) {
	case "nextjs", "next":
		return "Next.js"
	case "react", "react-dom":
		return "React"
	case "jquery":
		return "jQuery"
	case "vue", "vuejs":
		return "Vue.js"
	case "angular", "angularjs":
		return "Angular"
	case "core-js", "corejs":
		return "core-js"
	case "bootstrap":
		return "Bootstrap"
	case "lodash":
		return "Lodash"
	default:
		return name
	}
}

// mergeLibsIntoDetail folds JS-bundle library versions into a host's
// already-computed tech detail (parsed from its stored tech_detail_json),
// upgrading a bare header/webanalyze entry to carry the exact version the
// bundle revealed. Returns the merged list; empty libs returns the
// existing list unchanged.
func mergeLibsIntoDetail(existing []TechDetail, libs []struct{ Name, Version string }) []TechDetail {
	if len(libs) == 0 {
		return existing
	}
	all := append([]TechDetail(nil), existing...)
	for _, l := range libs {
		all = append(all, TechDetail{Name: jsLibDisplayName(l.Name), Version: l.Version, Source: "js-bundle"})
	}
	return dedupeTechDetail(all)
}
