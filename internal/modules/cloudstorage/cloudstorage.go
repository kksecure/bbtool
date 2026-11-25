// Package cloudstorage detects cloud storage endpoints (AWS S3,
// Google Cloud Storage, Azure Blob Storage, DigitalOcean Spaces)
// referenced anywhere in a
// scanned page or script, and checks whatever is actually visible
// from outside the AWS/GCP/Azure account: public bucket listing,
// missing TLS enforcement, and a bucket reference that doesn't
// currently exist (a subdomain/asset takeover risk). It also flags
// AWS access keys found in the same content.
//
// This is deliberately narrow. Most of a real AWS security checklist
// -- IAM/MFA posture, CloudTrail/Config/GuardDuty/Security Hub being
// enabled, SCPs, VPC Flow Logs, KMS key rotation, incident-response
// runbooks -- has zero external signal at all: none of it is visible
// without AWS account/API credentials, which this tool never has and
// isn't designed to use. Building a fake "check" for those would mean
// either always reporting "unknown" (useless) or guessing (dishonest).
// Bucket exposure and key leakage are the genuine external-recon slice
// of that checklist, so that's what this package does.
package cloudstorage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"bbtool/internal/rawreq"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is one observation or confirmed result from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// BucketRef is one cloud storage bucket/container referenced
// somewhere in scanned content.
type BucketRef struct {
	Provider string // "AWS S3", "Google Cloud Storage", "Azure Blob Storage", "DigitalOcean Spaces"
	Name     string
	RootURL  string // normalized bucket/container-root URL to test
}

// Key returns a dedupe key for a BucketRef -- callers should only
// test each distinct bucket once per scan, no matter how many pages
// reference it.
func (b BucketRef) Key() string { return b.Provider + ":" + b.Name }

var (
	s3VirtualHostedRe = regexp.MustCompile(`(?i)https?://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:-website)?[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com`)
	s3PathStyleRe     = regexp.MustCompile(`(?i)https?://s3(?:-website)?[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])`)
	gcsVirtualHostRe  = regexp.MustCompile(`(?i)https?://([a-z0-9][a-z0-9.\-_]{1,61}[a-z0-9])\.storage\.googleapis\.com`)
	gcsPathStyleRe    = regexp.MustCompile(`(?i)https?://storage\.googleapis\.com/([a-z0-9][a-z0-9.\-_]{1,61}[a-z0-9])`)
	azureBlobRe       = regexp.MustCompile(`(?i)https?://([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])`)
	// DigitalOcean Spaces added 2026-10-23 (a project self-audit fork
	// review): Spaces is deliberately, fully S3-API-compatible (DO's
	// own documented design), so it speaks the exact same XML bucket-
	// listing API as AWS S3/GCS -- classifyS3StyleListing (CheckBucketExposure's
	// own default case) already handles it correctly with zero new
	// confirmation logic needed, the same low-risk reuse this project
	// already does for GCS.
	doSpacesVirtualHostedRe = regexp.MustCompile(`(?i)https?://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.([a-z0-9\-]+)\.digitaloceanspaces\.com`)
	doSpacesPathStyleRe     = regexp.MustCompile(`(?i)https?://([a-z0-9\-]+)\.digitaloceanspaces\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])`)
)

// DetectBucketRefs scans content (a page's HTML, or a script's body)
// for cloud storage URLs and returns one BucketRef per distinct
// bucket/container found, normalized to a canonical root URL worth
// testing directly.
func DetectBucketRefs(content string) []BucketRef {
	seen := map[string]bool{}
	var out []BucketRef
	add := func(b BucketRef) {
		k := b.Key()
		if !seen[k] {
			seen[k] = true
			out = append(out, b)
		}
	}

	for _, m := range s3VirtualHostedRe.FindAllStringSubmatch(content, -1) {
		name := strings.ToLower(m[1])
		add(BucketRef{Provider: "AWS S3", Name: name, RootURL: "https://" + name + ".s3.amazonaws.com/"})
	}
	for _, m := range s3PathStyleRe.FindAllStringSubmatch(content, -1) {
		name := strings.ToLower(m[1])
		add(BucketRef{Provider: "AWS S3", Name: name, RootURL: "https://s3.amazonaws.com/" + name + "/"})
	}
	for _, m := range gcsVirtualHostRe.FindAllStringSubmatch(content, -1) {
		name := strings.ToLower(m[1])
		add(BucketRef{Provider: "Google Cloud Storage", Name: name, RootURL: "https://" + name + ".storage.googleapis.com/"})
	}
	for _, m := range gcsPathStyleRe.FindAllStringSubmatch(content, -1) {
		name := strings.ToLower(m[1])
		add(BucketRef{Provider: "Google Cloud Storage", Name: name, RootURL: "https://storage.googleapis.com/" + name + "/"})
	}
	for _, m := range azureBlobRe.FindAllStringSubmatch(content, -1) {
		account, container := strings.ToLower(m[1]), strings.ToLower(m[2])
		add(BucketRef{Provider: "Azure Blob Storage", Name: account + "/" + container,
			RootURL: "https://" + account + ".blob.core.windows.net/" + container + "?restype=container&comp=list"})
	}
	for _, m := range doSpacesVirtualHostedRe.FindAllStringSubmatch(content, -1) {
		name, region := strings.ToLower(m[1]), strings.ToLower(m[2])
		add(BucketRef{Provider: "DigitalOcean Spaces", Name: name,
			RootURL: "https://" + name + "." + region + ".digitaloceanspaces.com/"})
	}
	for _, m := range doSpacesPathStyleRe.FindAllStringSubmatch(content, -1) {
		region, name := strings.ToLower(m[1]), strings.ToLower(m[2])
		add(BucketRef{Provider: "DigitalOcean Spaces", Name: name,
			RootURL: "https://" + region + ".digitaloceanspaces.com/" + name + "/"})
	}
	return out
}

// CheckBucketExposure GETs b's root and classifies the result. AWS S3,
// Google Cloud Storage, and DigitalOcean Spaces all speak the same
// S3-compatible XML listing API, so one code path covers all three;
// Azure's container-listing API has a different response shape and
// gets its own.
func CheckBucketExposure(ctx context.Context, client *http.Client, b BucketRef) []Finding {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.RootURL, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	bodyStr := string(body)
	rawReq := rawreq.Capture(req)

	switch b.Provider {
	case "Azure Blob Storage":
		return classifyAzureListing(b, resp.StatusCode, bodyStr, rawReq)
	default:
		return classifyS3StyleListing(b, resp.StatusCode, bodyStr, rawReq)
	}
}

func classifyS3StyleListing(b BucketRef, status int, body, rawReq string) []Finding {
	switch {
	case status == 200 && strings.Contains(body, "<ListBucketResult"):
		keys := extractXMLTagValues(body, "Key", 10)
		evidence := body
		if len(evidence) > 800 {
			evidence = evidence[:800]
		}
		return []Finding{{
			Title:    fmt.Sprintf("Publicly listable %s bucket: %s", b.Provider, b.Name),
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("The %s bucket %q allows anyone to list its contents with no authentication -- every object's name/path is exposed to anyone, and if the objects are also publicly readable, their contents too. Sample object key(s) found: %s.",
				b.Provider, b.Name, strings.Join(keys, ", ")),
			Evidence: evidence,
			URL:      b.RootURL, RawRequest: rawReq,
		}}
	case status == 404 && (strings.Contains(body, "NoSuchBucket") || strings.Contains(body, "NoSuchKey")):
		return []Finding{{
			Title: fmt.Sprintf("Referenced %s bucket does not exist: %s", b.Provider, b.Name),
			// Medium, not High (FP fix): a NoSuchBucket 404 proves only that
			// the name is referenced-but-absent -- NOT that it is actually
			// registerable by an attacker and still live-loaded by the target
			// in a way that would be hijacked. A High takeover claim needs
			// that registerability/live-load confirmation, which a name-only
			// 404 does not provide. Reported Medium as a takeover RISK to
			// verify, consistent with the Azure 404 case below.
			Severity: SeverityMedium,
			Description: fmt.Sprintf("Something on the target references the bucket %q, but it doesn't currently exist (the provider returned a NoSuchBucket/NoSuchKey 404). Bucket names are globally unique and first-come-first-served -- if this name is still registerable AND an attacker registers it, any traffic or asset load still pointed at it could be hijacked (a classic subdomain/asset takeover). This is a name-only observation, not a confirmed takeover: verify whether the reference is still live-loaded and whether the name can actually be claimed.",
				b.Name),
			URL: b.RootURL, RawRequest: rawReq,
		}}
	case status == 403:
		return []Finding{{
			Title:       fmt.Sprintf("%s bucket exists and is not publicly listable: %s", b.Provider, b.Name),
			Severity:    SeverityInfo,
			Description: "Bucket listing is correctly denied for anonymous access -- the expected, secure default. Individual object permissions weren't tested here.",
			URL:         b.RootURL, RawRequest: rawReq,
		}}
	}
	return nil
}

func classifyAzureListing(b BucketRef, status int, body, rawReq string) []Finding {
	switch {
	case status == 200 && strings.Contains(body, "<EnumerationResults"):
		names := extractXMLTagValues(body, "Name", 10)
		evidence := body
		if len(evidence) > 800 {
			evidence = evidence[:800]
		}
		return []Finding{{
			Title:    "Publicly listable Azure Blob container: " + b.Name,
			Severity: SeverityHigh, Exploited: true,
			Description: fmt.Sprintf("The Azure Blob container %q allows anonymous listing of its full contents. Sample blob name(s) found: %s.",
				b.Name, strings.Join(names, ", ")),
			Evidence: evidence,
			URL:      b.RootURL, RawRequest: rawReq,
		}}
	case status == 404 || status == 400:
		return []Finding{{
			Title:       "Referenced Azure Blob container/account not found: " + b.Name,
			Severity:    SeverityMedium,
			Description: fmt.Sprintf("Something on the target references the Azure storage account/container %q, but it didn't resolve as expected -- worth verifying manually whether this is a dangling reference (potential takeover) or just a naming mismatch this heuristic got wrong.", b.Name),
			URL:         b.RootURL, RawRequest: rawReq,
		}}
	case status == 403:
		return []Finding{{
			Title:       "Azure Blob container exists and is not publicly listable: " + b.Name,
			Severity:    SeverityInfo,
			Description: "Anonymous container listing is denied -- the expected, secure default.",
			URL:         b.RootURL, RawRequest: rawReq,
		}}
	}
	return nil
}

var xmlTagRe = func(tag string) *regexp.Regexp {
	return regexp.MustCompile(`(?is)<` + tag + `>(.*?)</` + tag + `>`)
}

func extractXMLTagValues(body, tag string, limit int) []string {
	matches := xmlTagRe(tag).FindAllStringSubmatch(body, -1)
	var out []string
	for _, m := range matches {
		out = append(out, strings.TrimSpace(m[1]))
		if len(out) >= limit {
			break
		}
	}
	return out
}

// CheckTLSEnforcement retries b's root over plain HTTP (b.RootURL is
// always constructed as https://) and flags a bucket policy that
// doesn't enforce encryption in transit (no Deny-on-
// aws:SecureTransport=false condition) if the plain-HTTP request
// still succeeds. Only meaningful for the S3-compatible providers --
// Azure's blob endpoints don't accept plain HTTP at the service level
// at all, so there's nothing to distinguish there.
func CheckTLSEnforcement(ctx context.Context, client *http.Client, b BucketRef) []Finding {
	if b.Provider == "Azure Blob Storage" || !strings.HasPrefix(b.RootURL, "https://") {
		return nil
	}
	httpURL := "http://" + strings.TrimPrefix(b.RootURL, "https://")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil // connection refused/reset -- TLS-only enforced at the network level, nothing to report
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	return []Finding{{
		Title:    fmt.Sprintf("%s bucket does not enforce HTTPS: %s", b.Provider, b.Name),
		Severity: SeverityMedium, Exploited: true,
		Description: "This bucket answered successfully (HTTP " + resp.Status + ") over plain HTTP (no TLS) -- confirmed by a real request, " +
			"not inferred -- so its policy doesn't enforce encryption in transit (a Deny condition on aws:SecureTransport=false, or the GCS " +
			"equivalent), and requests to it can be read or tampered with on an untrusted network.",
		URL: httpURL, RawRequest: rawreq.Capture(req),
	}}
}

// awsAccessKeyRe matches AWS access key IDs -- AKIA (long-term IAM
// user keys) and ASIA (temporary STS credentials) -- a highly
// distinctive 20-character pattern with essentially no false-positive
// rate, which is exactly why tools like truffleHog/gitleaks key on it.
var awsAccessKeyRe = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)

// awsExampleKeyPlaceholder is AWS's own canonical documentation
// placeholder access key ID, used across countless official SDK
// tutorials and sample code -- matches awsAccessKeyRe's shape exactly
// but grants access to nothing.
const awsExampleKeyPlaceholder = "AKIAIOSFODNN7EXAMPLE"

// presignedURLContextRe matches AWS SigV4 pre-signed-URL query-string
// markers ("X-Amz-Signature", the computed HMAC that actually grants
// access, or "X-Amz-Credential", which carries the access key ID as an
// EXPECTED, by-design part of the URL) -- a real, disclosed false-
// positive gap: a pre-signed URL is deliberately meant to be shared/
// embedded in public HTML (that's its entire purpose -- time-limited,
// scoped access to one object without exposing the actual secret key),
// so an access key ID appearing as part of one is normal and not a
// leaked credential, unlike the same key ID hardcoded directly into
// application source/config.
var presignedURLContextRe = regexp.MustCompile(`(?i)X-Amz-Signature|X-Amz-Credential`)

// presignedURLContextWindow bounds how far from a matched key ID to
// look for pre-signed-URL markers -- generous enough to cover the
// typical query-string length between X-Amz-Credential (which embeds
// the key ID itself, so the marker can appear on EITHER side of the
// match) and X-Amz-Signature, without scanning the entire page.
const presignedURLContextWindow = 400

// CheckAWSKeyLeakage scans content (a page or script body) for
// hardcoded AWS access key IDs. It intentionally does not also try to
// match a "secret access key" by shape (a 40-character base64-ish
// string) -- unlike the access-key-ID pattern, that shape alone is
// far too generic and would flag all sorts of unrelated tokens/hashes.
//
// Because this package therefore only ever sees the key ID and never a
// paired secret, it CANNOT authenticate (a 20-char key ID alone proves
// nothing) and so always reports Exploited:false here -- that is the
// honest limit. Live-validity verification of a leaked AWS credential
// only happens where a full PAIR (key ID + 40-char secret) is actually
// present in one response: dataexposure.VerifyLeakedAWSCredentials runs a
// single strictly read-only STS GetCallerIdentity call in that case. This
// module deliberately does not attempt it.
func CheckAWSKeyLeakage(content, sourceURL, rawReq string) []Finding {
	locs := awsAccessKeyRe.FindAllStringIndex(content, -1)
	if len(locs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []Finding
	for _, loc := range locs {
		key := content[loc[0]:loc[1]]
		if seen[key] {
			continue
		}
		seen[key] = true
		if key == awsExampleKeyPlaceholder {
			// AWS's own canonical documentation placeholder -- matches
			// the AKIA/ASIA shape exactly and appears verbatim in
			// countless SDK tutorials/sample code that legitimately
			// ends up bundled into real JS/docs, granting access to
			// nothing. Found live: this was misreported as a real
			// exposed key, Exploited:true, with no actual credential
			// behind it.
			continue
		}
		windowStart := loc[0] - presignedURLContextWindow
		if windowStart < 0 {
			windowStart = 0
		}
		windowEnd := loc[1] + presignedURLContextWindow
		if windowEnd > len(content) {
			windowEnd = len(content)
		}
		if presignedURLContextRe.MatchString(content[windowStart:windowEnd]) {
			// A real, live false positive: this key ID is part of a
			// standard AWS SigV4 pre-signed URL (an <img>/asset src
			// carrying X-Amz-Credential=<this key>/.../X-Amz-Signature=...),
			// deliberately meant to be embedded in public HTML -- not a
			// hardcoded credential. The actual sensitive material in a
			// pre-signed URL is the computed X-Amz-Signature, not the
			// key ID that merely identifies which key signed it.
			continue
		}
		kind := "long-term IAM user"
		if strings.HasPrefix(key, "ASIA") {
			kind = "temporary (STS)"
		}
		out = append(out, Finding{
			Title:    "Exposed AWS access key ID",
			Severity: SeverityHigh, Exploited: false,
			Description: fmt.Sprintf("A %s AWS access key ID was found in page/script content. If its matching secret key is also present or "+
				"discoverable, this grants direct AWS API access with whatever permissions that key/role has. Rotate/revoke it immediately "+
				"regardless of whether the secret was also found here.", kind),
			Evidence: key,
			URL:      sourceURL, RawRequest: rawReq,
		})
	}
	return out
}
