package scan

import (
	"reflect"
	"testing"
)

// TestMergeTech_DeduplicatesAndPreservesFirstListOrder covers the
// combination of webenum.fingerprint's header/cookie-derived tech list
// with webanalyze's real-database-backed one -- overlapping names (both
// could independently detect e.g. "Cloudflare") must appear once, and
// names only one side found must still come through.
func TestMergeTech_DeduplicatesAndPreservesFirstListOrder(t *testing.T) {
	a := []string{"Cloudflare", "PHP"}
	b := []string{"Cloudflare", "WordPress", "React"}
	got := mergeTech(a, b)
	want := []string{"Cloudflare", "PHP", "WordPress", "React"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("mergeTech(%v, %v) = %v, want %v", a, b, got, want)
	}
}

func TestMergeTech_HandlesEmptyLists(t *testing.T) {
	if got := mergeTech(nil, nil); len(got) != 0 {
		t.Errorf("expected empty result for two nil lists, got %v", got)
	}
	if got := mergeTech([]string{"nginx"}, nil); !reflect.DeepEqual(got, []string{"nginx"}) {
		t.Errorf("expected [nginx] when the second list is empty, got %v", got)
	}
	if got := mergeTech(nil, []string{"nginx"}); !reflect.DeepEqual(got, []string{"nginx"}) {
		t.Errorf("expected [nginx] when the first list is empty, got %v", got)
	}
}
