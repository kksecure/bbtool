package cvematch

import (
	"os"
	"testing"
)

// TestRealCheck_ExtractFromRealFile is a throwaway manual-validation
// helper: set BBTOOL_REAL_MANIFEST_PATH to a real package.json or
// package-lock.json on disk and run with -v to see what this package
// actually extracts from it. Skipped otherwise.
func TestRealCheck_ExtractFromRealFile(t *testing.T) {
	path := os.Getenv("BBTOOL_REAL_MANIFEST_PATH")
	if path == "" {
		t.Skip("set BBTOOL_REAL_MANIFEST_PATH to a real manifest file to exercise this")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	fps := ExtractFingerprintsFromPackageJSON(string(data))
	t.Logf("package.json: found %d fingerprints", len(fps))
	for _, fp := range fps {
		t.Logf("  %s @ %s (%s)", fp.Product, fp.Version, fp.Source)
	}
	fps2 := ExtractFingerprintsFromPackageLock(string(data))
	t.Logf("package-lock.json: found %d fingerprints", len(fps2))
	for _, fp := range fps2 {
		t.Logf("  %s @ %s (%s)", fp.Product, fp.Version, fp.Source)
	}
}
