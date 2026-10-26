package webenum

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestCheckCertificateFiles_PrivateKeyIsHighSeverity locks in that an
// exposed private key is reported as high severity.
func TestCheckCertificateFiles_PrivateKeyIsHighSeverity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/privkey.pem":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJ...\n-----END RSA PRIVATE KEY-----\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(genericNotFoundBody))
		}
	}))
	defer srv.Close()

	findings := CheckCertificateFiles(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q for an exposed private key", findings[0].Severity, SeverityHigh)
	}
	if findings[0].URL != srv.URL+"/privkey.pem" {
		t.Errorf("finding URL = %q, want %s/privkey.pem", findings[0].URL, srv.URL)
	}
}

// TestCheckCertificateFiles_BareCertIsLowSeverity ensures a bare
// certificate (public by design) is reported at low, not high, severity.
func TestCheckCertificateFiles_BareCertIsLowSeverity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fullchain.pem":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("-----BEGIN CERTIFICATE-----\nMIIBogIBAAJ...\n-----END CERTIFICATE-----\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(genericNotFoundBody))
		}
	}))
	defer srv.Close()

	findings := CheckCertificateFiles(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Severity != SeverityLow {
		t.Errorf("severity = %q, want %q for a bare certificate", findings[0].Severity, SeverityLow)
	}
}

// TestCheckCertificateFiles_IgnoresUnrelatedContent ensures a curated
// path returning a normal 200 that isn't actually a certificate/key
// (e.g. a soft-200 SPA fallback) is not reported -- the content check
// must do real work, not just trust the status code.
func TestCheckCertificateFiles_IgnoresUnrelatedContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>Not found, but soft-200</body></html>"))
	}))
	defer srv.Close()

	findings := CheckCertificateFiles(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for unrelated HTML content, got %d: %+v", len(findings), findings)
	}
}

// TestClassifyCertBody_KeystoreMagicBytes ensures binary Java KeyStore
// files are classified as a private key by their magic bytes, since JKS
// files routinely embed private keys and have no useful text signature.
func TestClassifyCertBody_KeystoreMagicBytes(t *testing.T) {
	jksMagic := string([]byte{0xFE, 0xED, 0xFE, 0xED, 0x00, 0x00, 0x00, 0x02})
	if got := classifyCertBody(jksMagic); got != isPrivateKey {
		t.Errorf("classifyCertBody(JKS magic) = %v, want isPrivateKey", got)
	}
}

// TestClassifyCertBody_DERPublicCertIsNotPrivateKey ensures a bare
// DER-encoded (binary, not PEM) X.509 certificate -- routine on Windows/
// IIS deployments that keep .crt/.cer in binary form -- is classified as
// a public cert, not a private key. Both start with the same ASN.1
// SEQUENCE + long-form-length header (0x30 0x82), which used to make
// this a guaranteed "exposed private key, Critical" false positive for
// any binary DER cert served at a curated path.
func TestClassifyCertBody_DERPublicCertIsNotPrivateKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating test key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating test certificate: %v", err)
	}
	if got := classifyCertBody(string(der)); got != isPublicCert {
		t.Errorf("classifyCertBody(DER public cert) = %v, want isPublicCert", got)
	}
}

// TestClassifyCertBody_DERPrivateKeyIsStillPrivateKey ensures the new
// x509.Parse* disambiguation in classifyCertBody (see
// TestClassifyCertBody_DERPublicCertIsNotPrivateKey) didn't accidentally
// stop recognizing a genuine DER-encoded private key. Uses RSA (long
// enough to need the ASN.1 long-form length byte this package's magic-
// byte check requires) rather than a small EC key.
func TestClassifyCertBody_DERPrivateKeyIsStillPrivateKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating test key: %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	if got := classifyCertBody(string(der)); got != isPrivateKey {
		t.Errorf("classifyCertBody(DER private key) = %v, want isPrivateKey", got)
	}
}

// TestCheckCertificateFiles_FindsRealKeyAmongExtensionSoftPages locks in
// the same extension-baseline fix as
// TestCheckSensitivePaths_FiltersExtensionSpecificSoftPage (see its doc
// comment) applied to CheckCertificateFiles: the target serves a large,
// per-path-varying generic "not found" page for every .pem-suffixed
// candidate EXCEPT the one that's genuinely present. The extensionless
// baseline alone can't catch that noise (it never shares the .pem
// candidates' shape), and classifyCertBody's content check is a second,
// independent gate -- this test exercises the presence-filtering layer
// itself, not just the content check, by making every noisy .pem path
// return content that would (if misread as present) still look inert.
func TestCheckCertificateFiles_FindsRealKeyAmongExtensionSoftPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/privkey.pem" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJ...\n-----END RSA PRIVATE KEY-----\n"))
			return
		}
		if strings.HasSuffix(r.URL.Path, ".pem") || strings.HasSuffix(r.URL.Path, ".crt") || strings.HasSuffix(r.URL.Path, ".key") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("static-asset-not-found-filler ", 800) + "requested: " + r.URL.Path))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>spa shell app content here</body></html>"))
	}))
	defer srv.Close()

	findings := CheckCertificateFiles(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding for the genuinely exposed privkey.pem, got %d: %+v", len(findings), findings)
	}
	if findings[0].URL != srv.URL+"/privkey.pem" {
		t.Errorf("finding URL = %q, want %s/privkey.pem", findings[0].URL, srv.URL)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want %q", findings[0].Severity, SeverityHigh)
	}
}
