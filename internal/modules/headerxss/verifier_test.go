package headerxss

import (
	"context"
	"os"
	"testing"

	"bbtool/internal/modules/xssverify"
)

// sharedVerifier mirrors storedxss's own verifier_test.go convention
// exactly: launched once for the whole test binary, nil (and every
// test needing a real browser skipped) if no browser could launch in
// this environment.
var sharedVerifier *xssverify.Verifier

func TestMain(m *testing.M) {
	v, err := xssverify.Launch(context.Background(), 2)
	if err == nil {
		sharedVerifier = v
	}
	code := m.Run()
	sharedVerifier.Close()
	os.Exit(code)
}

func verifierOrSkip(t *testing.T) *xssverify.Verifier {
	t.Helper()
	if sharedVerifier == nil {
		t.Skip("could not launch a real browser in this environment")
	}
	return sharedVerifier
}
