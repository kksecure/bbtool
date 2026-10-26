package zonetransfer

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func titles(findings []Finding) []string {
	out := make([]string, len(findings))
	for i, f := range findings {
		out[i] = f.Title
	}
	return out
}

func containsSubstr(list []string, substr string) bool {
	for _, s := range list {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}

func TestCheck_FindingWhenAXFRSucceeds(t *testing.T) {
	lookupNS := func(ctx context.Context, domain string) ([]string, error) {
		return []string{"ns1.example.com"}, nil
	}
	axfr := func(ctx context.Context, nsHost, zone string) (int, error) {
		return 42, nil
	}
	findings := check(context.Background(), "example.com", lookupNS, axfr)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %v", len(findings), titles(findings))
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityHigh {
		t.Errorf("got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Title, "ns1.example.com") {
		t.Errorf("expected the nameserver name in the title, got %q", findings[0].Title)
	}
}

func TestCheck_NoFindingWhenAXFRRefused(t *testing.T) {
	lookupNS := func(ctx context.Context, domain string) ([]string, error) {
		return []string{"ns1.example.com"}, nil
	}
	axfr := func(ctx context.Context, nsHost, zone string) (int, error) {
		return 0, errors.New("refused")
	}
	findings := check(context.Background(), "example.com", lookupNS, axfr)
	if len(findings) != 0 {
		t.Errorf("expected no finding when AXFR is refused, got %v", titles(findings))
	}
}

func TestCheck_NoFindingWhenNoRecordsCameBack(t *testing.T) {
	// A "successful" transfer with zero records is the same as no
	// finding -- there's nothing to have leaked.
	lookupNS := func(ctx context.Context, domain string) ([]string, error) {
		return []string{"ns1.example.com"}, nil
	}
	axfr := func(ctx context.Context, nsHost, zone string) (int, error) {
		return 0, nil
	}
	findings := check(context.Background(), "example.com", lookupNS, axfr)
	if len(findings) != 0 {
		t.Errorf("expected no finding for a zero-record transfer, got %v", titles(findings))
	}
}

func TestCheck_TriesEveryDistinctNameserverIndependently(t *testing.T) {
	lookupNS := func(ctx context.Context, domain string) ([]string, error) {
		return []string{"ns1.example.com", "ns2.example.com", "ns1.example.com"}, nil // duplicate on purpose
	}
	tried := map[string]bool{}
	axfr := func(ctx context.Context, nsHost, zone string) (int, error) {
		tried[nsHost] = true
		if nsHost == "ns2.example.com" {
			return 10, nil
		}
		return 0, errors.New("refused")
	}
	findings := check(context.Background(), "example.com", lookupNS, axfr)
	if len(tried) != 2 {
		t.Errorf("expected exactly 2 distinct nameservers tried (dedup), got %d: %v", len(tried), tried)
	}
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "ns2.example.com") {
		t.Errorf("expected exactly 1 finding for ns2, got %v", titles(findings))
	}
}

func TestCheck_NoFindingWhenNSLookupFails(t *testing.T) {
	lookupNS := func(ctx context.Context, domain string) ([]string, error) {
		return nil, errors.New("no such host")
	}
	axfr := func(ctx context.Context, nsHost, zone string) (int, error) {
		t.Fatal("axfr should never be called when the NS lookup itself failed")
		return 0, nil
	}
	findings := check(context.Background(), "example.com", lookupNS, axfr)
	if len(findings) != 0 {
		t.Errorf("expected no finding when NS lookup fails, got %v", titles(findings))
	}
}
