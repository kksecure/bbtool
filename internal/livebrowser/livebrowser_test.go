package livebrowser

import "testing"

func TestNormalizeURL(t *testing.T) {
	cases := map[string]string{
		"":                      "about:blank",
		"example.com":           "https://example.com",
		"example.com/a?b=1":     "https://example.com/a?b=1",
		"http://x.test/":        "http://x.test/",
		"localhost/index.html":  "http://localhost/index.html",
		"localhost:8080":        "http://localhost:8080",
		"127.0.0.1:9191/x":      "http://127.0.0.1:9191/x",
		"10.0.0.5":              "http://10.0.0.5",
		"about:blank":           "about:blank",
		"sql injection payload": "https://www.google.com/search?q=sql+injection+payload",
	}
	for in, want := range cases {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, want %q", in, got, want)
		}
	}
}
