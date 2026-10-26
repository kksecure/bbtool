package scan

import (
	"testing"

	"bbtool/internal/modules/probe"
)

// TestDedupeSameWordPressSite locks in the rule: when multiple hosts
// all redirect to (or already are) the exact same final site --
// confirmed live against viezu.com, where viezu.com/www.viezu.com
// both finish at https://viezu.com/ and demo.viezu.com/
// www.demo.viezu.com both finish at https://demo.viezu.com/ -- wpscan
// should only run once per real site, not once per hostname alias.
func TestDedupeSameWordPressSite(t *testing.T) {
	items := []probeResult{
		{host: "viezu.com", res: probe.Result{FinalURL: "https://viezu.com/"}},
		{host: "www.viezu.com", res: probe.Result{FinalURL: "https://viezu.com/"}},
		{host: "demo.viezu.com", res: probe.Result{FinalURL: "https://demo.viezu.com/"}},
		{host: "www.demo.viezu.com", res: probe.Result{FinalURL: "https://demo.viezu.com/"}},
		{host: "blog.other.example", res: probe.Result{FinalURL: "https://blog.other.example/"}},
	}

	out := dedupeSameWordPressSite(items)

	if len(out) != 3 {
		t.Fatalf("expected 3 deduped hosts (viezu.com, demo.viezu.com, blog.other.example), got %d: %+v", len(out), out)
	}

	byHost := map[string]bool{}
	for _, item := range out {
		byHost[item.host] = true
	}
	if !byHost["viezu.com"] {
		t.Error("expected viezu.com (the shorter/apex form) to be kept over www.viezu.com")
	}
	if byHost["www.viezu.com"] {
		t.Error("www.viezu.com should have been dropped as a duplicate of viezu.com")
	}
	if !byHost["demo.viezu.com"] {
		t.Error("expected demo.viezu.com to be kept over www.demo.viezu.com")
	}
	if byHost["www.demo.viezu.com"] {
		t.Error("www.demo.viezu.com should have been dropped as a duplicate of demo.viezu.com")
	}
	if !byHost["blog.other.example"] {
		t.Error("blog.other.example has no duplicate and must be kept")
	}
}

func TestDedupeSameWordPressSite_NoDuplicatesLeavesListUnchanged(t *testing.T) {
	items := []probeResult{
		{host: "siteone.example", res: probe.Result{FinalURL: "https://siteone.example/"}},
		{host: "sitetwo.example", res: probe.Result{FinalURL: "https://sitetwo.example/"}},
	}

	out := dedupeSameWordPressSite(items)
	if len(out) != 2 {
		t.Errorf("expected both hosts kept (no duplicates), got %d: %+v", len(out), out)
	}
}

func TestDedupeSameWordPressSite_UnparseableFinalURLNeverDropped(t *testing.T) {
	items := []probeResult{
		{host: "siteone.example", res: probe.Result{FinalURL: "://not-a-url"}},
		{host: "sitetwo.example", res: probe.Result{FinalURL: "://not-a-url"}},
	}

	out := dedupeSameWordPressSite(items)
	if len(out) != 2 {
		t.Errorf("hosts with an unparseable final URL must never be treated as duplicates of each other, got %d: %+v", len(out), out)
	}
}
