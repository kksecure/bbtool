package cloudstorage

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDetectBucketRefs_S3VirtualHosted(t *testing.T) {
	content := `<script src="https://my-app-assets.s3.amazonaws.com/bundle.js"></script>`
	refs := DetectBucketRefs(content)
	if len(refs) != 1 {
		t.Fatalf("expected 1 ref, got %d: %+v", len(refs), refs)
	}
	if refs[0].Provider != "AWS S3" || refs[0].Name != "my-app-assets" {
		t.Errorf("got %+v", refs[0])
	}
	if refs[0].RootURL != "https://my-app-assets.s3.amazonaws.com/" {
		t.Errorf("RootURL = %q", refs[0].RootURL)
	}
}

func TestDetectBucketRefs_S3PathStyleRegional(t *testing.T) {
	content := `background-image: url(https://s3-eu-west-1.amazonaws.com/legacy-bucket/logo.png)`
	refs := DetectBucketRefs(content)
	if len(refs) != 1 || refs[0].Name != "legacy-bucket" {
		t.Fatalf("expected legacy-bucket, got %+v", refs)
	}
}

func TestDetectBucketRefs_GCSAndAzure(t *testing.T) {
	content := `<img src="https://storage.googleapis.com/my-gcs-bucket/pic.jpg">
	            <a href="https://myaccount.blob.core.windows.net/mycontainer/file.pdf">doc</a>`
	refs := DetectBucketRefs(content)
	if len(refs) != 2 {
		t.Fatalf("expected 2 refs, got %d: %+v", len(refs), refs)
	}
	var sawGCS, sawAzure bool
	for _, r := range refs {
		if r.Provider == "Google Cloud Storage" && r.Name == "my-gcs-bucket" {
			sawGCS = true
		}
		if r.Provider == "Azure Blob Storage" && r.Name == "myaccount/mycontainer" {
			sawAzure = true
		}
	}
	if !sawGCS || !sawAzure {
		t.Errorf("expected both GCS and Azure refs, got %+v", refs)
	}
}

// TestDetectBucketRefs_DigitalOceanSpaces covers both URL shapes added
// 2026-10-23 (a project self-audit fork review): virtual-hosted
// (bucket.region.digitaloceanspaces.com) and path-style
// (region.digitaloceanspaces.com/bucket).
func TestDetectBucketRefs_DigitalOceanSpaces(t *testing.T) {
	content := `<script src="https://my-space.nyc3.digitaloceanspaces.com/bundle.js"></script>
	            <img src="https://ams3.digitaloceanspaces.com/legacy-space/pic.jpg">`
	refs := DetectBucketRefs(content)
	if len(refs) != 2 {
		t.Fatalf("expected 2 refs, got %d: %+v", len(refs), refs)
	}
	var sawVirtualHosted, sawPathStyle bool
	for _, r := range refs {
		if r.Provider != "DigitalOcean Spaces" {
			t.Errorf("expected provider %q, got %+v", "DigitalOcean Spaces", r)
			continue
		}
		if r.Name == "my-space" && r.RootURL == "https://my-space.nyc3.digitaloceanspaces.com/" {
			sawVirtualHosted = true
		}
		if r.Name == "legacy-space" && r.RootURL == "https://ams3.digitaloceanspaces.com/legacy-space/" {
			sawPathStyle = true
		}
	}
	if !sawVirtualHosted {
		t.Errorf("expected the virtual-hosted Space, got %+v", refs)
	}
	if !sawPathStyle {
		t.Errorf("expected the path-style Space, got %+v", refs)
	}
}

func TestDetectBucketRefs_Dedupe(t *testing.T) {
	content := strings.Repeat(`<script src="https://shared.s3.amazonaws.com/a.js"></script>`, 5)
	refs := DetectBucketRefs(content)
	if len(refs) != 1 {
		t.Errorf("expected exactly 1 deduped ref, got %d: %+v", len(refs), refs)
	}
}

func TestDetectBucketRefs_NoFalsePositiveOnUnrelatedURL(t *testing.T) {
	content := `<a href="https://example.com/products?ref=s3-sale">Sale</a>`
	refs := DetectBucketRefs(content)
	if len(refs) != 0 {
		t.Errorf("expected no refs for an unrelated URL, got %+v", refs)
	}
}

func TestCheckBucketExposure_PubliclyListableS3(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>leaky-bucket</Name>
  <Contents><Key>backup.sql</Key></Contents>
  <Contents><Key>customers.csv</Key></Contents>
</ListBucketResult>`))
	}))
	defer srv.Close()

	b := BucketRef{Provider: "AWS S3", Name: "leaky-bucket", RootURL: srv.URL + "/"}
	findings := CheckBucketExposure(context.Background(), srv.Client(), b)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if !findings[0].Exploited || findings[0].Severity != SeverityHigh {
		t.Errorf("got %+v", findings[0])
	}
	if !strings.Contains(findings[0].Description, "backup.sql") {
		t.Errorf("expected sample keys in description, got: %s", findings[0].Description)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected a captured raw request for the exposure check itself")
	}
}

func TestCheckBucketExposure_PrivateS3ReportsInfoOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code></Error>`))
	}))
	defer srv.Close()

	b := BucketRef{Provider: "AWS S3", Name: "private-bucket", RootURL: srv.URL + "/"}
	findings := CheckBucketExposure(context.Background(), srv.Client(), b)
	if len(findings) != 1 || findings[0].Severity != SeverityInfo || findings[0].Exploited {
		t.Fatalf("expected a single info-only, non-exploited finding, got: %+v", findings)
	}
}

func TestCheckBucketExposure_NonexistentBucketFlaggedAsTakeoverRisk(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code></Error>`))
	}))
	defer srv.Close()

	b := BucketRef{Provider: "AWS S3", Name: "dangling-bucket", RootURL: srv.URL + "/"}
	findings := CheckBucketExposure(context.Background(), srv.Client(), b)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if !strings.Contains(strings.ToLower(findings[0].Title), "does not exist") {
		t.Errorf("expected a takeover-risk finding, got: %+v", findings[0])
	}
	// FP fix: a name-only NoSuchBucket 404 must NOT be reported High
	// (registerability/live-load is unproven) -- it is capped Medium.
	if findings[0].Severity != SeverityMedium {
		t.Errorf("name-only NoSuchBucket 404 severity = %q, want %q", findings[0].Severity, SeverityMedium)
	}
	if findings[0].Exploited {
		t.Errorf("a name-only 404 must not be Exploited, got %+v", findings[0])
	}
}

func TestCheckBucketExposure_AzurePubliclyListable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults><Blobs><Blob><Name>secrets.json</Name></Blob></Blobs></EnumerationResults>`))
	}))
	defer srv.Close()

	b := BucketRef{Provider: "Azure Blob Storage", Name: "acct/container", RootURL: srv.URL + "/"}
	findings := CheckBucketExposure(context.Background(), srv.Client(), b)
	if len(findings) != 1 || !findings[0].Exploited {
		t.Fatalf("expected an exploited finding, got: %+v", findings)
	}
	if !strings.Contains(findings[0].Description, "secrets.json") {
		t.Errorf("expected the sample blob name in the description, got: %s", findings[0].Description)
	}
}

func TestCheckTLSEnforcement_PlainHTTPSucceedsIsFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	// httptest.Server is plain HTTP; treat its URL as if it were the
	// "https" root so CheckTLSEnforcement rewrites it back to the same
	// plain-HTTP URL it's actually serving.
	b := BucketRef{Provider: "AWS S3", Name: "b", RootURL: "https://" + strings.TrimPrefix(srv.URL, "http://") + "/"}
	findings := CheckTLSEnforcement(context.Background(), srv.Client(), b)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding when plain HTTP succeeds, got %d", len(findings))
	}
	if !findings[0].Exploited {
		t.Error("expected a real successful plain-HTTP response to be marked Exploited")
	}
}

func TestCheckAWSKeyLeakage_FindsAccessKeyID(t *testing.T) {
	content := `const config = { awsKey: "AKIAABCDEFGHIJKLMNOP", region: "us-east-1" };`
	findings := CheckAWSKeyLeakage(content, "https://example.com/app.js", "GET /app.js HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Evidence != "AKIAABCDEFGHIJKLMNOP" {
		t.Errorf("evidence = %q", findings[0].Evidence)
	}
	if findings[0].Exploited || findings[0].Severity != SeverityHigh {
		t.Errorf("expected Exploited=false (a bare key ID alone can't authenticate without its paired secret) at High severity, got %+v", findings[0])
	}
	if findings[0].RawRequest == "" {
		t.Error("expected the caller-supplied raw request to be threaded onto the finding")
	}
}

// TestCheckAWSKeyLeakage_IgnoresAWSDocPlaceholder locks in a real fix
// (2026-09-08): AWS's own canonical documentation placeholder access
// key matches the AKIA/ASIA shape exactly and appears verbatim in
// countless official SDK tutorials/sample code that legitimately ends
// up bundled into real JS/docs -- it grants access to nothing and must
// never be reported as a real exposed key.
func TestCheckAWSKeyLeakage_IgnoresAWSDocPlaceholder(t *testing.T) {
	content := `const config = { awsKey: "AKIAIOSFODNN7EXAMPLE", region: "us-east-1" };`
	findings := CheckAWSKeyLeakage(content, "https://example.com/app.js", "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected no findings for AWS's own doc placeholder key, got %+v", findings)
	}
}

func TestCheckAWSKeyLeakage_TemporaryKeyLabeled(t *testing.T) {
	content := `token=ASIAABCDEFGHIJKLMNOP`
	findings := CheckAWSKeyLeakage(content, "https://example.com/", "raw-request-placeholder")
	if len(findings) != 1 || !strings.Contains(findings[0].Description, "temporary") {
		t.Fatalf("expected the temporary/STS wording, got: %+v", findings)
	}
}

func TestCheckAWSKeyLeakage_NoFalsePositiveOnRandomText(t *testing.T) {
	content := `Just a normal page with some Base64-looking noise: QWxhZGRpbjpvcGVuIHNlc2FtZQ==`
	findings := CheckAWSKeyLeakage(content, "https://example.com/", "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected no findings, got: %+v", findings)
	}
}

// TestCheckAWSKeyLeakage_IgnoresPresignedURLCredential locks in a real
// fix (2026-09-08): a real false positive on
// staging.expertwitnessgateway.co.uk -- an <img> src carrying a
// standard AWS SigV4 pre-signed URL (X-Amz-Credential=<key>/.../
// X-Amz-Signature=...) is deliberately meant to be public, not a
// leaked credential.
func TestCheckAWSKeyLeakage_IgnoresPresignedURLCredential(t *testing.T) {
	content := `<img src="https://bucket.s3.eu-west-2.amazonaws.com/icon.png?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAWSTL7QZMTXEJHCGQ%2F20260908%2Feu-west-2%2Fs3%2Faws4_request&X-Amz-Date=20260908T111500Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature=abcdef1234567890" />`
	findings := CheckAWSKeyLeakage(content, "https://example.com/", "raw-request-placeholder")
	if len(findings) != 0 {
		t.Errorf("expected no findings for a key ID that's part of a real pre-signed URL, got %+v", findings)
	}
}

// TestCheckAWSKeyLeakage_StillFlagsHardcodedKeyNearUnrelatedText makes
// sure the pre-signed-URL exception doesn't overcorrect: a real
// hardcoded key with no X-Amz-Signature/X-Amz-Credential anywhere
// nearby must still be flagged.
func TestCheckAWSKeyLeakage_StillFlagsHardcodedKeyNearUnrelatedText(t *testing.T) {
	content := `const config = { awsKey: "AKIAABCDEFGHIJKLMNOP", region: "us-east-1" };`
	findings := CheckAWSKeyLeakage(content, "https://example.com/app.js", "raw-request-placeholder")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding for a real hardcoded key, got %d: %+v", len(findings), findings)
	}
}

func TestCheckAWSKeyLeakage_DedupesRepeatedKey(t *testing.T) {
	content := strings.Repeat("AKIAABCDEFGHIJKLMNOP ", 5)
	findings := CheckAWSKeyLeakage(content, "https://example.com/", "raw-request-placeholder")
	if len(findings) != 1 {
		t.Errorf("expected exactly 1 deduped finding, got %d", len(findings))
	}
}
