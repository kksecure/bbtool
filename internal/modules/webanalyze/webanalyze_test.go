package webanalyze

import (
	"reflect"
	"sort"
	"testing"
)

// TestParseLine_RealSchema uses the exact JSON shape verified directly
// against webanalyze's own upstream source (webanalyze.go's Result/
// Match structs, and cmd/webanalyze/main.go's json-output-writing code)
// -- not a guessed/simplified schema.
func TestParseLine_RealSchema(t *testing.T) {
	line := `{"hostname":"https://example.com","matches":[` +
		`{"app":{"cats":[1],"category_names":["CMS"],"website":"https://wordpress.org"},"app_name":"WordPress","matches":[["6.4"]],"version":"6.4"},` +
		`{"app":{"cats":[22],"category_names":["Web servers"]},"app_name":"nginx","matches":[[]],"version":""}` +
		`]}`

	got := parseLine(line)
	sort.Strings(got)
	want := []string{"WordPress", "nginx"}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseLine() = %v, want %v", got, want)
	}
}

func TestParseLine_NoMatches(t *testing.T) {
	line := `{"hostname":"https://example.com","matches":[]}`
	if got := parseLine(line); got != nil {
		t.Errorf("expected nil for a host with zero matches, got %v", got)
	}
}

func TestParseLine_UnparsableLineReturnsNilNotPanic(t *testing.T) {
	if got := parseLine("not json at all"); got != nil {
		t.Errorf("expected nil for an unparsable line, got %v", got)
	}
	if got := parseLine(""); got != nil {
		t.Errorf("expected nil for an empty line, got %v", got)
	}
}

// TestParseLine_SkipsEmptyAppName covers a real edge case in
// webanalyze's own output shape: a Match entry can carry an empty
// app_name (a category-only/implied entry) that shouldn't be reported
// as a real detected technology.
func TestParseLine_SkipsEmptyAppName(t *testing.T) {
	line := `{"hostname":"https://example.com","matches":[{"app":{},"app_name":"","matches":[],"version":""}]}`
	if got := parseLine(line); len(got) != 0 {
		t.Errorf("expected no names for an empty app_name entry, got %v", got)
	}
}

// TestParseLineDetailed_PreservesVersion locks in the 2026-09-28 fix:
// webanalyze's own JSON output already carries a "version" field per
// match, but nothing extracted it before this, so cvematch's real-CVE
// correlation never saw it.
func TestParseLineDetailed_PreservesVersion(t *testing.T) {
	line := `{"hostname":"https://example.com","matches":[` +
		`{"app":{"cats":[1],"category_names":["CMS"],"website":"https://wordpress.org"},"app_name":"WordPress","matches":[["6.4"]],"version":"6.4"},` +
		`{"app":{"cats":[22],"category_names":["Web servers"]},"app_name":"nginx","matches":[[]],"version":""}` +
		`]}`

	got := parseLineDetailed(line)
	want := []TechMatch{{Name: "WordPress", Version: "6.4"}, {Name: "nginx", Version: ""}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseLineDetailed() = %+v, want %+v", got, want)
	}
}

func TestAvailable_DoesNotPanic(t *testing.T) {
	_ = Available() // just confirm this runs cleanly on a system without the binary installed
}
