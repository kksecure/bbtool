package authcrawl

import (
	"context"
	"fmt"
	"os"
	"testing"
)

// testBrowser is shared across every test in this package -- one
// headless Chromium process for the whole test run, not one per test,
// matching the production design (one shared browser per scan).
var testBrowser *Browser

func TestMain(m *testing.M) {
	b, err := Launch(context.Background(), 2, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "authcrawl: skipping browser-dependent tests, could not launch a browser: %v\n", err)
		os.Exit(0)
	}
	testBrowser = b
	code := m.Run()
	b.Close()
	os.Exit(code)
}
