package webenum

import (
	"strings"

	"bbtool/internal/modules/probe"
)

// signature maps a substring found in a header value or cookie name to
// the technology it implies. This is intentionally small and easy to
// extend -- not a full Wappalyzer replacement.
type signature struct {
	needle string
	tech   string
}

var headerSignatures = []signature{
	{"php", "PHP"},
	{"asp.net", "ASP.NET"},
	{"express", "Express (Node.js)"},
	{"nginx", "nginx"},
	{"apache", "Apache HTTP Server"},
	{"iis", "Microsoft IIS"},
	{"cloudflare", "Cloudflare"},
	{"varnish", "Varnish"},
	{"gunicorn", "Gunicorn (Python)"},
	{"werkzeug", "Werkzeug (Flask)"},
	{"kestrel", "Kestrel (.NET)"},
	{"tomcat", "Apache Tomcat"},
	{"jetty", "Jetty"},
}

var cookieSignatures = []signature{
	{"phpsessid", "PHP"},
	{"jsessionid", "Java (Servlet container)"},
	{"laravel_session", "Laravel"},
	{"django", "Django"},
	{"wordpress", "WordPress"},
	{"wp-", "WordPress"},
	{"csrftoken", "Django"},
	{"aspnet", "ASP.NET"},
	{"connect.sid", "Express (Node.js)"},
	{"__cfduid", "Cloudflare"},
	{"cf_clearance", "Cloudflare"},
}

// fingerprint returns a deduplicated list of technologies inferred from
// response headers and cookies. Best-effort only.
func fingerprint(res probe.Result) []string {
	found := map[string]struct{}{}

	addMatches := func(haystack string, sigs []signature) {
		h := strings.ToLower(haystack)
		for _, sig := range sigs {
			if strings.Contains(h, sig.needle) {
				found[sig.tech] = struct{}{}
			}
		}
	}

	for _, h := range []string{"Server", "X-Powered-By", "Via", "X-Generator"} {
		if v, ok := res.Headers[h]; ok {
			addMatches(v, headerSignatures)
		}
	}
	for _, c := range res.Cookies {
		addMatches(c, cookieSignatures)
	}
	if strings.Contains(strings.ToLower(res.Title), "wordpress") || res.WordPress {
		found["WordPress"] = struct{}{}
	}

	out := make([]string, 0, len(found))
	for t := range found {
		out = append(out, t)
	}
	return out
}
