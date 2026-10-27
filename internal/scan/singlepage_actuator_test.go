package scan

import "testing"

// TestSinglePageActuatorBase locks in the narrow exception that lets
// single-page mode still assess an actuator surface when the single
// page the user pointed at IS an actuator endpoint -- and, just as
// importantly, that it stays narrow: any other single-page URL must
// return ok=false so single-page mode's "touch nothing but this one
// page" rule is unaffected.
func TestSinglePageActuatorBase(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		wantBase string
		wantOK   bool
	}{
		{"actuator health at root", "https://h.example.com/actuator/health", "https://h.example.com", true},
		{"actuator env at root", "https://h.example.com/actuator/env", "https://h.example.com", true},
		{"bare actuator index", "https://h.example.com/actuator", "https://h.example.com", true},
		{"actuator under a path prefix", "https://h.example.com/svc/actuator/health", "https://h.example.com/svc", true},
		{"actuator under a deeper prefix", "https://h.example.com/a/b/actuator/env", "https://h.example.com/a/b", true},
		{"host with a port", "http://h.example.com:8081/actuator/health", "http://h.example.com:8081", true},
		{"case-insensitive segment", "https://h.example.com/ACTUATOR/health", "https://h.example.com", true},

		{"ordinary page", "https://h.example.com/login", "", false},
		{"root only", "https://h.example.com/", "", false},
		{"empty", "", "", false},
		{"no scheme", "h.example.com/actuator/health", "", false},
		// "actuator" has to be its own path SEGMENT -- a page that
		// merely contains the word must not trigger the exception.
		{"word inside a longer segment", "https://h.example.com/myactuator/health", "", false},
		{"word as a filename", "https://h.example.com/docs/actuator.html", "", false},
		{"word in a query string only", "https://h.example.com/page?x=actuator", "", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base, ok := singlePageActuatorBase(c.in)
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v (input %q)", ok, c.wantOK, c.in)
			}
			if base != c.wantBase {
				t.Errorf("base = %q, want %q (input %q)", base, c.wantBase, c.in)
			}
		})
	}
}

func TestHostOfURL(t *testing.T) {
	if got := hostOfURL("https://h.example.com:8443/actuator/health"); got != "h.example.com:8443" {
		t.Errorf("hostOfURL = %q, want host:port", got)
	}
	if got := hostOfURL("://bad"); got != "" {
		t.Errorf("expected empty host for an unparseable URL, got %q", got)
	}
}
