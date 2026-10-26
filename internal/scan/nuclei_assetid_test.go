package scan

import (
	"strings"
	"testing"
)

// oldSubstringAssetIDLookup reproduces the pre-fix nuclei-finding asset-ID
// lookup (scan.go's callback used to do `strings.Contains(f.Host, host)`
// over a `range assetIDs.m` loop, taking the first map entry whose key is a
// substring of the finding's host). It exists only in this test to prove
// the bug it had: since Go's map iteration order is randomized per range,
// and a root domain's key ("example.com") is a substring of a subdomain's
// key ("shop.example.com"), the "first match" could nondeterministically be
// either one.
func oldSubstringAssetIDLookup(idx *assetIndex, host string) *int64 {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	for k, id := range idx.m {
		if strings.Contains(host, k) {
			v := id
			return &v
		}
	}
	return nil
}

// newExactAssetIDLookup mirrors the fixed lookup now in scan.go's nuclei
// finding callback: an exact map lookup, same as every other assetIDs.m
// call site in the file.
func newExactAssetIDLookup(idx *assetIndex, host string) *int64 {
	idx.mu.Lock()
	id, ok := idx.m[host]
	idx.mu.Unlock()
	if !ok {
		return nil
	}
	return &id
}

func TestNucleiAssetIDLookup_ExactMatchIsDeterministic(t *testing.T) {
	idx := &assetIndex{m: map[string]int64{
		"example.com":      1,
		"shop.example.com": 2,
	}}

	sawWrongOld := false
	for i := 0; i < 500; i++ {
		if got := oldSubstringAssetIDLookup(idx, "shop.example.com"); got != nil && *got == 1 {
			sawWrongOld = true
			break
		}
	}
	if !sawWrongOld {
		t.Fatalf("expected the old substring-Contains lookup to nondeterministically misattribute shop.example.com to example.com's asset ID (1) at least once across 500 tries -- if this never happens the bug reproduction is no longer meaningful")
	}

	for i := 0; i < 500; i++ {
		got := newExactAssetIDLookup(idx, "shop.example.com")
		if got == nil {
			t.Fatalf("iteration %d: exact lookup for shop.example.com found nothing", i)
		}
		if *got != 2 {
			t.Fatalf("iteration %d: exact lookup resolved shop.example.com to asset %d, want 2 (example.com's asset is 1)", i, *got)
		}
	}
}
