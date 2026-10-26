package scan

import (
	"strings"
	"testing"
)

// TestDescribeScriptAffectedPages locks in the sentence a jslibs
// finding's Description gets appended with, requested directly by the
// user: when a known-vulnerable script is confirmed, the finding
// should say every page across the site that actually loads it, not
// just the one script file's own URL.
func TestDescribeScriptAffectedPages(t *testing.T) {
	got := describeScriptAffectedPages([]string{"https://example.com/about", "https://example.com/"})
	want := " This script was seen loaded on 2 page(s) across this site during the crawl: https://example.com/, https://example.com/about."
	if got != want {
		t.Errorf("describeScriptAffectedPages() = %q, want %q", got, want)
	}
}

// TestDescribeScriptAffectedPages_Empty proves no sentence at all is
// appended when there's nothing to report (e.g. a script discovered
// some way other than this project's own crawl).
func TestDescribeScriptAffectedPages_Empty(t *testing.T) {
	if got := describeScriptAffectedPages(nil); got != "" {
		t.Errorf("expected an empty string for no pages, got %q", got)
	}
}

// TestDescribeScriptAffectedPages_TruncatesLongLists proves a shared
// site-wide script referenced by many pages still states the real
// total count and truncates the spelled-out list rather than making
// the finding unreadable -- nothing is silently hidden, the "+N more"
// suffix says exactly how many were left out.
func TestDescribeScriptAffectedPages_TruncatesLongLists(t *testing.T) {
	pages := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		pages = append(pages, "https://example.com/page"+string(rune('a'+i)))
	}

	got := describeScriptAffectedPages(pages)
	if !strings.Contains(got, "seen loaded on 20 page(s)") {
		t.Errorf("expected the real total count (20) to be stated, got %q", got)
	}
	if !strings.Contains(got, "+5 more") {
		t.Errorf("expected a \"+5 more\" suffix (20 pages, cap of 15 listed), got %q", got)
	}
}
