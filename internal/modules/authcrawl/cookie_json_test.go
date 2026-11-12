package authcrawl

import "testing"

func TestParseCookieText_JSONFormat(t *testing.T) {
	raw := `[
	  {"name":"session","value":"abc123","domain":"app.example.com","path":"/"},
	  {"name":"csrf","value":"xyz","domain":".example.com","path":"/"},
	  {"name":"","value":"skipme","domain":"x"}
	]`
	got := ParseCookieText(raw)
	if len(got) != 2 {
		t.Fatalf("expected 2 cookies from JSON (nameless skipped), got %d: %+v", len(got), got)
	}
	if got[0].Name != "session" || got[0].Value != "abc123" || got[0].Domain != "app.example.com" {
		t.Errorf("first cookie wrong: %+v", got[0])
	}
	if got[1].Name != "csrf" || got[1].Value != "xyz" {
		t.Errorf("second cookie wrong: %+v", got[1])
	}
}

func TestParseCookieText_PlainStillWorks(t *testing.T) {
	got := ParseCookieText("Cookie: a=1; b=2")
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" {
		t.Errorf("plain cookie header broke: %+v", got)
	}
}
