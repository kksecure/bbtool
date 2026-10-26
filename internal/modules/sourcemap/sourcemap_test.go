package sourcemap

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExtractURL_StandardHashComment(t *testing.T) {
	content := `console.log("hi");
//# sourceMappingURL=index-XYZ.js.map`
	got := ExtractURL(content, "https://shop.example.com/assets/index-XYZ.js")
	want := "https://shop.example.com/assets/index-XYZ.js.map"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestExtractURL_LegacyAtComment(t *testing.T) {
	content := `console.log("hi");
//@ sourceMappingURL=app.js.map`
	got := ExtractURL(content, "https://shop.example.com/assets/app.js")
	want := "https://shop.example.com/assets/app.js.map"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestExtractURL_AbsolutePath(t *testing.T) {
	content := "//# sourceMappingURL=/static/js/main.js.map"
	got := ExtractURL(content, "https://shop.example.com/assets/main.js")
	want := "https://shop.example.com/static/js/main.js.map"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestExtractURL_DataURIReturnedUnresolved(t *testing.T) {
	content := "//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ=="
	got := ExtractURL(content, "https://shop.example.com/assets/main.js")
	if got != "data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==" {
		t.Errorf("expected the data URI returned unresolved, got %q", got)
	}
}

func TestExtractURL_AbsentWhenNoComment(t *testing.T) {
	content := `console.log("hi");`
	if got := ExtractURL(content, "https://shop.example.com/assets/main.js"); got != "" {
		t.Errorf("expected no sourcemap URL, got %q", got)
	}
}

// TestParseAndOriginalSources_RealShapeRecoversConfigSecret locks in the
// real gap this whole package exists to close (found live, 2026-10-01):
// a hardcoded API_SECRET_KEY was only ever visible in config.ts's own
// ORIGINAL source, recovered via its sourcemap's sourcesContent -- never
// in the compiled/minified bundle alongside it.
func TestParseAndOriginalSources_RealShapeRecoversConfigSecret(t *testing.T) {
	mapJSON, _ := json.Marshal(map[string]any{
		"version": 3,
		"sources": []string{"config.ts", "utils.ts"},
		"sourcesContent": []string{
			`export const API_SECRET_KEY = "d1e8f3a9b7c6";`,
			`export function add(a: number, b: number) { return a + b; }`,
		},
		"mappings": "AAAA",
	})

	sm, ok := Parse(string(mapJSON))
	if !ok {
		t.Fatal("expected Parse to succeed on a well-formed sourcemap")
	}
	origs := OriginalSources(sm)
	if len(origs) != 2 {
		t.Fatalf("expected 2 original sources, got %d: %v", len(origs), origs)
	}
	got, ok := origs["config.ts"]
	if !ok {
		t.Fatal("expected config.ts to be present")
	}
	if got != `export const API_SECRET_KEY = "d1e8f3a9b7c6";` {
		t.Errorf("unexpected content for config.ts: %q", got)
	}
}

func TestParse_MissingSourcesContentForSomeFilesSkipsThemOnly(t *testing.T) {
	mapJSON, _ := json.Marshal(map[string]any{
		"version": 3,
		"sources": []string{"config.ts", "vendor-lib.ts"},
		"sourcesContent": []string{
			`export const API_SECRET_KEY = "d1e8f3a9b7c6";`,
			"", // third-party dependency, no embedded content
		},
	})
	sm, ok := Parse(string(mapJSON))
	if !ok {
		t.Fatal("expected Parse to succeed")
	}
	origs := OriginalSources(sm)
	if len(origs) != 1 {
		t.Fatalf("expected exactly 1 original source (the one with real content), got %d: %v", len(origs), origs)
	}
	if _, ok := origs["config.ts"]; !ok {
		t.Error("expected config.ts to be present")
	}
	if _, ok := origs["vendor-lib.ts"]; ok {
		t.Error("expected vendor-lib.ts (blank content) to be skipped")
	}
}

func TestParse_MalformedJSONFailsCleanly(t *testing.T) {
	if _, ok := Parse("<html>not json</html>"); ok {
		t.Error("expected ok=false for malformed JSON")
	}
}

func TestParse_NoSourcesFieldFailsCleanly(t *testing.T) {
	if _, ok := Parse(`{"version":3,"mappings":"AAAA"}`); ok {
		t.Error("expected ok=false when sources is empty/absent")
	}
}

// TestOriginalSources_FirstPartyNeverExcludedByCapInFavorOfThirdParty
// locks in a real gap found live (2026-10-01, a real target): its own
// sourcemap had far more node_modules entries with embedded content
// than application source files, and the OLD cap (first N by array
// index, regardless of which files were first-party vs vendor noise)
// meant WHICH real application file survived the cap depended entirely
// on where the build tool happened to place it in the array -- a
// coincidence, not a guarantee. This fixture deliberately puts every
// third-party entry FIRST in Sources (the worst case for the old
// position-based cap) to prove every first-party file still survives.
func TestOriginalSources_FirstPartyNeverExcludedByCapInFavorOfThirdParty(t *testing.T) {
	sm := SourceMap{}
	// Many more third-party entries than maxOriginalSources, all placed
	// BEFORE the one real application file.
	for i := 0; i < maxOriginalSources*2; i++ {
		sm.Sources = append(sm.Sources, "../../node_modules/some-lib/file.js")
		sm.SourcesContent = append(sm.SourcesContent, "// vendor code")
	}
	sm.Sources = append(sm.Sources, "src/config/api.config.ts")
	sm.SourcesContent = append(sm.SourcesContent, `export const API_SECRET_KEY = "d1e8f3a9b7c6";`)

	origs := OriginalSources(sm)
	content, ok := origs["src/config/api.config.ts"]
	if !ok {
		t.Fatal("expected the first-party file to survive the cap despite being last in Sources, behind many third-party entries")
	}
	if !strings.Contains(content, "API_SECRET_KEY") {
		t.Errorf("unexpected content: %q", content)
	}
}

func TestIsThirdPartySourcePath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"../../node_modules/prop-types/lib/ReactPropTypesSecret.js", true},
		{"node_modules/react/index.js", true},
		{"../../src/utils/authHelpers.ts", false},
		{"src/pages/Login.tsx", false},
		{"config.ts", false},
	}
	for _, tc := range cases {
		if got := IsThirdPartySourcePath(tc.path); got != tc.want {
			t.Errorf("IsThirdPartySourcePath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
