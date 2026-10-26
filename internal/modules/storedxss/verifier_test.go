package storedxss

import (
	"context"
	"os"
	"testing"

	"bbtool/internal/modules/xssverify"
)

// sharedVerifier is launched once for the whole test binary (real
// browser launches cost real time) and reused by every test that
// expects a genuinely-vulnerable, auto-executing fixture to come back
// Exploited:true with headless execution actually confirmed. Nil (and
// every such test skipped) if no browser could launch in this
// environment -- same graceful-degradation convention as
// reflectedxss_test.go/demobrowser_test.go's own Launch-or-skip
// pattern.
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
