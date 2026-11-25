package webenum

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
)

// certificatePaths is a curated, conservative list of paths where TLS
// certificates, private keys, or keystores are sometimes accidentally
// left reachable over plain HTTP -- typically copied out of a
// certbot/Let's Encrypt directory, an old backup, or a keystore left in
// webroot during deployment. Like curatedPaths, this is intentionally
// small: a recon check, not a content-discovery fuzzer.
var certificatePaths = []string{
	"/server.crt", "/server.pem", "/server.key",
	"/ssl.crt", "/ssl.pem", "/ssl.key",
	"/cert.pem", "/certificate.pem", "/certificate.crt",
	"/fullchain.pem", "/privkey.pem", "/chain.pem",
	"/cacert.pem", "/cacert.crt", "/ca.crt", "/ca.pem",
	"/rootCA.pem", "/rootCA.key",
	"/wildcard.crt", "/wildcard.key", "/wildcard.pem",
	"/private.key", "/privatekey.key",
	"/id_rsa", "/id_rsa.pub", "/id_dsa", "/id_ecdsa", "/id_ed25519",
	"/keystore.jks", "/server.jks", "/truststore.jks",
	"/client.p12", "/client.pfx", "/certificate.p12", "/keystore.p12",
}

// CertificatePathCount returns how many curated certificate/key paths
// CheckCertificateFiles checks per host.
func CertificatePathCount() int { return len(certificatePaths) }

// certVerdict classifies what a fetched body's content actually looks
// like, since severity depends on more than "this path returned 200":
// a bare certificate is public by design (it's sent in every TLS
// handshake), while a private key or keystore is a genuine secret.
type certVerdict int

const (
	notCert certVerdict = iota
	isPublicCert
	isPrivateKey
)

// privateKeyMarkers are PEM block headers that always denote secret
// material -- paired index-for-index with privateKeyFooters below;
// classifyCertBody requires BOTH to be present (within
// pemFooterSearchWindow of each other), not just the header. Found live
// (2026-09-23 audit): a header-only match fires on any page that merely
// quotes a PEM header as example/documentation text, with zero real key
// material present.
var privateKeyMarkers = []string{
	"-----begin rsa private key-----",
	"-----begin dsa private key-----",
	"-----begin ec private key-----",
	"-----begin private key-----",
	"-----begin encrypted private key-----",
	"-----begin openssh private key-----",
	"-----begin pgp private key block-----",
}

// privateKeyFooters are the END markers that close each of
// privateKeyMarkers' BEGIN markers, same index order.
var privateKeyFooters = []string{
	"-----end rsa private key-----",
	"-----end dsa private key-----",
	"-----end ec private key-----",
	"-----end private key-----",
	"-----end encrypted private key-----",
	"-----end openssh private key-----",
	"-----end pgp private key block-----",
}

// pemFooterSearchWindow bounds how far past a PEM header
// classifyCertBody looks for the matching footer -- comfortably above a
// real RSA 4096 key's base64 body, so an unrelated later BEGIN/END pair
// elsewhere on a long page can't be stitched into a false match either.
const pemFooterSearchWindow = 10000

// certificateMarkers are PEM block headers that are public-by-design.
var certificateMarkers = []string{
	"-----begin certificate-----",
	"-----begin x509 certificate-----",
	"-----begin trusted certificate-----",
	"-----begin certificate request-----",
	"-----begin new certificate request-----",
	"-----begin public key-----",
	"-----begin ssh2 public key-----",
}

// classifyCertBody inspects a fetched body and reports whether it
// genuinely looks like a certificate/key/keystore, and if so which kind.
// PEM-format files are matched by their text header; binary formats
// (Java KeyStore, DER-encoded PKCS#12/PFX bundles, which routinely embed
// a private key alongside the certificate) are matched by magic bytes.
func classifyCertBody(body string) certVerdict {
	lower := strings.ToLower(body)
	for i, m := range privateKeyMarkers {
		idx := strings.Index(lower, m)
		if idx == -1 {
			continue
		}
		tail := lower[idx+len(m):]
		if len(tail) > pemFooterSearchWindow {
			tail = tail[:pemFooterSearchWindow]
		}
		if strings.Contains(tail, privateKeyFooters[i]) {
			return isPrivateKey
		}
	}
	for _, m := range certificateMarkers {
		if strings.Contains(lower, m) {
			return isPublicCert
		}
	}

	b := []byte(body)
	if len(b) >= 4 && b[0] == 0xFE && b[1] == 0xED && b[2] == 0xFE && b[3] == 0xED {
		return isPrivateKey // Java KeyStore magic bytes
	}
	if len(b) >= 4 && b[0] == 0x30 && b[1] == 0x82 {
		// ASN.1 SEQUENCE with a long-form length -- both a DER-encoded
		// X.509 certificate and a DER-encoded private key start this way,
		// and a real public cert served standalone in this exact binary
		// form isn't actually rare (routine on Windows/IIS deployments
		// that keep .crt/.cer as DER, not PEM) -- found live: this used to
		// misclassify a bare public cert as an "exposed private key,
		// Critical" claim. Actually parse it instead of guessing from the
		// header alone.
		if _, err := x509.ParseCertificate(b); err == nil {
			return isPublicCert
		}
		if _, err := x509.ParsePKCS1PrivateKey(b); err == nil {
			return isPrivateKey
		}
		if _, err := x509.ParsePKCS8PrivateKey(b); err == nil {
			return isPrivateKey
		}
		if _, err := x509.ParseECPrivateKey(b); err == nil {
			return isPrivateKey
		}
		// Parses as none of the above -- most likely a PKCS#12/PFX bundle
		// (its outer ASN.1 shape doesn't match a bare cert or a bare key,
		// but it routinely contains a private key), so keep the
		// conservative default rather than assume the less sensitive case.
		return isPrivateKey
	}
	return notCert
}

// CheckCertificateFiles probes curated certificate/private-key/keystore
// paths under baseURL and returns a finding for each one that's actually
// present (via the same soft-404 baseline check as CheckSensitivePaths)
// and whose content genuinely looks like a certificate or key -- a
// dedicated content check on top of the status/length heuristic, since a
// path merely returning 200 with unrelated HTML shouldn't be reported as
// an exposed key. Severity depends on what was found: a private
// key/keystore is high severity; a bare public certificate is low, since
// certificates are public by design.
func CheckCertificateFiles(ctx context.Context, client *http.Client, baseURL string, onCheck func(path string)) []Finding {
	baseline := httpcheck.FetchBaseline(ctx, client, baseURL)
	// extBaselines caches one extra, extension-matched baseline per
	// distinct extension among certificatePaths -- same fix as
	// CheckSensitivePaths' identical one, see its doc comment: some
	// targets serve a completely different generic "not found" page
	// for an extension-shaped path than for baseline's own
	// extensionless one.
	extBaselines := map[string]httpcheck.Baseline{}

	var hits []certHit
	for _, p := range certificatePaths {
		select {
		case <-ctx.Done():
			return certFindings(hits, baseURL)
		default:
		}
		if onCheck != nil {
			onCheck(p)
		}

		requestedURL := baseURL + p
		res := httpcheck.FetchPathDetailed(ctx, client, requestedURL)
		status, length, body, rawReq := res.Status, res.Length, res.Body, res.RawReq
		time.Sleep(150 * time.Millisecond) // stay a polite scanner, same stagger as CheckSensitivePaths

		if status != 0 && httpcheck.RedirectedAway(requestedURL, res.FinalURL) && !httpcheck.PathIsLoginShaped(requestedURL) {
			// Bounced to a different host/path entirely -- the certificate/
			// key file is not served at this path. See httpcheck.Redirected-
			// Away (subsumes the older login-wall-only check; live amazon.fr
			// catch-all-redirect case).
			continue
		}

		baselines := []httpcheck.Baseline{baseline}
		if ext := path.Ext(p); ext != "" {
			extBaseline, cached := extBaselines[ext]
			if !cached {
				if fetched, ok := httpcheck.FetchExtensionBaseline(ctx, client, baseURL, p); ok {
					extBaseline = fetched
					extBaselines[ext] = fetched
					cached = true
				}
			}
			if cached {
				baselines = append(baselines, extBaseline)
			}
		}

		if status == 0 || !httpcheck.LooksPresentAgainstBaselines(status, length, body, baselines...) {
			continue
		}
		verdict := classifyCertBody(body)
		if verdict == notCert {
			continue
		}
		hits = append(hits, certHit{path: p, status: status, length: length, verdict: verdict, rawReq: rawReq})
	}
	return certFindings(hits, baseURL)
}

// certHit is one certificate/key path that passed both the soft-404
// baseline check and the content classification.
type certHit struct {
	path    string
	status  int
	length  int
	verdict certVerdict
	rawReq  string
}

func certFindings(hits []certHit, baseURL string) []Finding {
	var out []Finding
	for _, h := range hits {
		var title, severity, desc string
		exploited := false
		switch h.verdict {
		case isPrivateKey:
			title = "Exposed private key or keystore"
			severity = SeverityHigh
			exploited = true // the private key material itself was read back, not guessed at
			desc = "A file at this path is reachable over plain HTTP and its content matches a private key or keystore " +
				"format (PEM private key block, Java KeyStore, or a PKCS#12/PFX bundle). This can allow full " +
				"impersonation of the domain's TLS identity, and, without forward secrecy, decryption of previously " +
				"captured traffic."
		case isPublicCert:
			title = "Exposed certificate file"
			severity = SeverityLow
			desc = "A file at this path is reachable over plain HTTP and its content matches a PEM " +
				"certificate/certificate-request/public-key block. Certificates are public by design (sent in every " +
				"TLS handshake), so this alone isn't a secret leak -- but it confirms deployment/infrastructure files " +
				"are served directly from webroot, and is a strong signal to check neighboring paths for an exposed " +
				"private key."
		}
		out = append(out, Finding{
			Title:       title + ": " + h.path,
			Severity:    severity,
			Description: desc,
			Evidence:    fmt.Sprintf("HTTP %d, %d bytes", h.status, h.length),
			URL:         baseURL + h.path, RawRequest: h.rawReq, Exploited: exploited,
		})
	}
	return out
}
