package ssrf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTestReferer_ConfirmsMetadataLeakViaRefererHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Referer") == "http://169.254.169.254/latest/meta-data/" {
			fmt.Fprint(w, fakeAWSMetadataBody)
			return
		}
		fmt.Fprint(w, "<html><body>normal page</body></html>")
	}))
	defer srv.Close()

	findings := TestReferer(context.Background(), srv.Client(), srv.URL+"/", nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].Title, "AWS") || !findings[0].Exploited {
		t.Errorf("expected an AWS metadata finding via Referer, got %+v", findings[0])
	}
}

func TestTestReferer_NoFindingWhenRefererIsIgnored(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>normal page, Referer never used server-side</body></html>")
	}))
	defer srv.Close()

	findings := TestReferer(context.Background(), srv.Client(), srv.URL+"/", nil, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings when Referer isn't acted on server-side, got %+v", findings)
	}
}
