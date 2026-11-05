package clientproto

import (
	"context"
	"strings"
	"testing"
)

// fakeConfirmer simulates a vulnerable (or safe) page: it "pollutes" only
// when the loaded URL actually carries a __proto__-style source for the
// given key, mimicking a real client-side-PP parser.
type fakeConfirmer struct {
	vulnerable bool
	sawURL     string
}

func (f *fakeConfirmer) ConfirmObjectPrototypePollution(ctx context.Context, targetURL, key, value string) bool {
	f.sawURL = targetURL
	if !f.vulnerable {
		return false
	}
	// A realistic parser pollutes only when the URL contains the key next
	// to a prototype source token.
	return strings.Contains(targetURL, key) && strings.Contains(targetURL, value) &&
		(strings.Contains(targetURL, "__proto__") || strings.Contains(targetURL, "prototype"))
}

func (f *fakeConfirmer) Screenshot(ctx context.Context, targetURL string) []byte { return []byte("png") }

func TestTest_ConfirmsVulnerablePage(t *testing.T) {
	f := &fakeConfirmer{vulnerable: true}
	got := Test(context.Background(), f, "https://example.com/app?x=1", nil)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding on a vulnerable page, got %d", len(got))
	}
	if !got[0].Exploited || got[0].Severity != SeverityHigh {
		t.Errorf("confirmed client-side PP must be High/Exploited, got %s/%v", got[0].Severity, got[0].Exploited)
	}
	if len(got[0].Screenshot) == 0 {
		t.Error("expected a proof screenshot to be attached")
	}
}

func TestTest_SafePageProducesNothing(t *testing.T) {
	f := &fakeConfirmer{vulnerable: false}
	if got := Test(context.Background(), f, "https://example.com/app", nil); len(got) != 0 {
		t.Errorf("a non-vulnerable page must produce no finding, got %+v", got)
	}
}

func TestTest_NilVerifierIsSafe(t *testing.T) {
	if got := Test(context.Background(), nil, "https://example.com/", nil); got != nil {
		t.Errorf("nil verifier must return nil, got %+v", got)
	}
}
