package h2smuggling

import (
	"net/url"
	"testing"
)

func TestHostPort(t *testing.T) {
	cases := map[string]string{
		"https://x.com/":      "x.com:443",
		"http://x.com/":       "x.com:80",
		"https://x.com:8443/": "x.com:8443",
	}
	for in, want := range cases {
		u, _ := url.Parse(in)
		if got := hostPort(u); got != want {
			t.Errorf("hostPort(%q)=%q want %q", in, got, want)
		}
	}
}

func TestItoa(t *testing.T) {
	cases := map[int]string{0: "0", 200: "200", 404: "404", -5: "-5"}
	for in, want := range cases {
		if got := itoa(in); got != want {
			t.Errorf("itoa(%d)=%q want %q", in, got, want)
		}
	}
}

func TestMarkerUnique(t *testing.T) {
	if marker() == marker() {
		t.Error("marker() must produce a unique value each call")
	}
}
