package wpplugincve

import "testing"

func TestExtractPluginSlug(t *testing.T) {
	cases := []struct {
		description string
		wantSlug    string
		wantTheme   bool
		wantOK      bool
	}{
		{`wpscan matched a known vulnerability against plugin "wp-file-manager": Unauthenticated Arbitrary File Upload.`, "wp-file-manager", false, true},
		{`wpscan matched a known vulnerability against plugin "wp-file-manager" version 6.9: Unauthenticated Arbitrary File Upload.`, "wp-file-manager", false, true},
		{`wpscan matched a known vulnerability against theme "twentyseventeen" version 1.2: Some XSS.`, "twentyseventeen", true, true},
		{`wpscan matched a known vulnerability against WordPress core 5.7: Some core issue.`, "", false, false},
	}
	for _, c := range cases {
		slug, isTheme, ok := ExtractPluginSlug(c.description)
		if ok != c.wantOK || slug != c.wantSlug || isTheme != c.wantTheme {
			t.Errorf("ExtractPluginSlug(%q) = (%q, %v, %v), want (%q, %v, %v)", c.description, slug, isTheme, ok, c.wantSlug, c.wantTheme, c.wantOK)
		}
	}
}

func TestExtractCVEs(t *testing.T) {
	evidence := "CVE-2020-25213\nwpvulndb:10327\nhttps://wpscan.com/vulnerability/xyz"
	got := ExtractCVEs(evidence)
	if len(got) != 1 || got[0] != "CVE-2020-25213" {
		t.Fatalf("ExtractCVEs(%q) = %v, want [CVE-2020-25213]", evidence, got)
	}
}

func TestExtractCVEs_Multiple(t *testing.T) {
	evidence := "CVE-2020-25213\nCVE-2020-25214"
	got := ExtractCVEs(evidence)
	if len(got) != 2 {
		t.Fatalf("ExtractCVEs(%q) = %v, want 2 entries", evidence, got)
	}
}

func TestMatchAndRun_NoCatalogEntry(t *testing.T) {
	f, ok := MatchAndRun(t.Context(), "https://example.com",
		`wpscan matched a known vulnerability against plugin "some-random-plugin": Some issue.`,
		"CVE-9999-99999")
	if ok || f.Title != "" {
		t.Fatalf("expected no match against an empty catalog, got: %+v, ok=%v", f, ok)
	}
}
