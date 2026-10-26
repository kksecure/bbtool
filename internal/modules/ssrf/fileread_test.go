package ssrf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const fakePasswdBody = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

func TestTest_ConfirmsFileReadViaFileScheme(t *testing.T) {
	srv := newFakeURLFetcher(t, map[string]string{
		"file:///etc/passwd": fakePasswdBody,
	})
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	var found *Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "local file read") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a local-file-read finding, got %+v", findings)
	}
	if !found.Exploited || found.Severity != SeverityCritical {
		t.Errorf("expected Exploited=true, Critical severity, got %+v", found)
	}
}

func TestTest_FileReadNoFindingOnSafeApp(t *testing.T) {
	srv := newFakeURLFetcher(t, nil)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "local file read") {
			t.Errorf("expected no file-read finding against a safe app, got %+v", f)
		}
	}
}

func TestTest_ConfirmsFileReadViaBarePath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		if target == "/etc/passwd" {
			fmt.Fprint(w, fakePasswdBody)
			return
		}
		fmt.Fprint(w, "no such data")
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL+"/?url=http://example.com/harmless", nil, nil, nil)
	var found bool
	for _, f := range findings {
		if strings.Contains(f.Title, "local file read") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a file-read finding via bare path, got %+v", findings)
	}
}
