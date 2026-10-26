package tlscheck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// buildCert generates a real, self-consistent self-signed certificate
// with the given validity window and subject/issuer names -- so tests
// exercise Analyze's actual x509 field reads (NotAfter, RawIssuer/
// RawSubject) against genuine DER-encoded certs, not hand-built fakes
// that could pass for reasons unrelated to the real parsing logic.
func buildCert(t *testing.T, notBefore, notAfter time.Time, subjectCN, issuerCN string, selfSigned bool) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: subjectCN},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	issuerTmpl := tmpl
	issuerKey := priv
	if !selfSigned {
		issuerTmpl = &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: issuerCN}}
		issuerKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey (issuer): %v", err)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerTmpl, &priv.PublicKey, issuerKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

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

func TestAnalyze_FlagsExpiredCertificate(t *testing.T) {
	cert := buildCert(t, time.Now().Add(-400*24*time.Hour), time.Now().Add(-60*24*time.Hour), "expired.example.com", "", true)
	findings := Analyze([]*x509.Certificate{cert}, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "https://expired.example.com", "")
	got := titles(findings)
	if !containsSubstr(got, "TLS certificate has expired") {
		t.Errorf("expected an expired-certificate finding, got %v", got)
	}
}

func TestAnalyze_FlagsExpiringSoonCertificate(t *testing.T) {
	cert := buildCert(t, time.Now().Add(-300*24*time.Hour), time.Now().Add(5*24*time.Hour), "soon.example.com", "", true)
	findings := Analyze([]*x509.Certificate{cert}, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "https://soon.example.com", "")
	got := titles(findings)
	if !containsSubstr(got, "expires within 14 days") {
		t.Errorf("expected an expiring-soon finding, got %v", got)
	}
}

func TestAnalyze_NoFindingForHealthyCertificate(t *testing.T) {
	cert := buildCert(t, time.Now().Add(-30*24*time.Hour), time.Now().Add(300*24*time.Hour), "healthy.example.com", "Real CA", false)
	findings := Analyze([]*x509.Certificate{cert}, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "https://healthy.example.com", "")
	if len(findings) != 0 {
		t.Errorf("expected no findings for a healthy, CA-issued, forward-secret cert, got %v", titles(findings))
	}
}

func TestAnalyze_FlagsSelfSignedCertificate(t *testing.T) {
	cert := buildCert(t, time.Now().Add(-30*24*time.Hour), time.Now().Add(300*24*time.Hour), "selfsigned.example.com", "", true)
	findings := Analyze([]*x509.Certificate{cert}, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "https://selfsigned.example.com", "")
	got := titles(findings)
	if !containsSubstr(got, "Self-signed TLS certificate") {
		t.Errorf("expected a self-signed finding, got %v", got)
	}
}

func TestAnalyze_DoesNotFlagCAIssuedCertAsSelfSigned(t *testing.T) {
	cert := buildCert(t, time.Now().Add(-30*24*time.Hour), time.Now().Add(300*24*time.Hour), "real.example.com", "Some Real CA", false)
	findings := Analyze([]*x509.Certificate{cert}, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "https://real.example.com", "")
	got := titles(findings)
	if containsSubstr(got, "Self-signed") {
		t.Errorf("a CA-issued cert must never be flagged as self-signed, got %v", got)
	}
}

func TestAnalyze_FlagsNonForwardSecretCipherSuite(t *testing.T) {
	cert := buildCert(t, time.Now().Add(-30*24*time.Hour), time.Now().Add(300*24*time.Hour), "example.com", "Real CA", false)
	findings := Analyze([]*x509.Certificate{cert}, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, "https://example.com", "")
	got := titles(findings)
	if !containsSubstr(got, "lacks forward secrecy") {
		t.Errorf("expected a forward-secrecy finding for a static-RSA cipher suite, got %v", got)
	}
}

func TestAnalyze_DoesNotFlagECDHECipherSuite(t *testing.T) {
	cert := buildCert(t, time.Now().Add(-30*24*time.Hour), time.Now().Add(300*24*time.Hour), "example.com", "Real CA", false)
	findings := Analyze([]*x509.Certificate{cert}, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "https://example.com", "")
	got := titles(findings)
	if containsSubstr(got, "forward secrecy") {
		t.Errorf("an ECDHE suite must never be flagged, got %v", got)
	}
}

func TestAnalyze_DoesNotFlagTLS13CipherSuiteAsMissingForwardSecrecy(t *testing.T) {
	// TLS 1.3 removed static RSA key exchange entirely -- every TLS 1.3
	// suite is forward-secret by protocol design, even though its name
	// (e.g. "TLS_AES_128_GCM_SHA256") contains neither "ECDHE" nor "DHE".
	cert := buildCert(t, time.Now().Add(-30*24*time.Hour), time.Now().Add(300*24*time.Hour), "example.com", "Real CA", false)
	findings := Analyze([]*x509.Certificate{cert}, tls.TLS_AES_128_GCM_SHA256, "https://example.com", "")
	got := titles(findings)
	if containsSubstr(got, "forward secrecy") {
		t.Errorf("a TLS 1.3 cipher suite must never be flagged as lacking forward secrecy, got %v", got)
	}
}

func TestAnalyze_NoCertsReturnsNoFindings(t *testing.T) {
	findings := Analyze(nil, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "https://example.com", "")
	if len(findings) != 0 {
		t.Errorf("expected no findings when no certificates were provided, got %v", titles(findings))
	}
}
