// Package tlscheck flags certificate-chain and cipher-suite problems
// from a TLS handshake bbtool's probe phase already completed -- never
// a separate connection of its own. Deliberately narrow: protocol-
// downgrade enumeration (does the server ALSO accept TLS1.0/1.1) and
// classic crafted-packet vulnerabilities (Heartbleed/POODLE/ROBOT) are
// left to nuclei, which already runs its full default template corpus
// (deprecated-tls, weak-cipher-suites, self-signed-ssl, and a standing
// Heartbleed template) against every live host for free. POODLE can't
// be tested at all without shelling out to a real SSLv3-capable tool --
// Go's crypto/tls refuses to negotiate SSLv3 by design -- and ROBOT's
// real-world hit rate on 2026-era servers (ECDHE is now near-universal)
// doesn't justify the engineering cost of hand-rolling one. This
// package covers exactly the slice of "TLS/SSL testing" that's both
// genuinely missing AND free: certificate chain facts and forward-
// secrecy classification, read off data the handshake already produced.
package tlscheck

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Finding is a single certificate/cipher observation. Exploited is
// always false: these are configuration facts read from a real
// handshake, not something bbtool actively exploited.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

// tls13CipherSuites are always forward-secret by protocol design --
// TLS 1.3 removed static RSA key exchange entirely, so these suite IDs
// never appear in tls.CipherSuiteName's ECDHE/DHE-prefixed naming
// convention the way TLS 1.2-and-below forward-secret suites do, but
// still need to be recognized as forward-secret rather than flagged.
var tls13CipherSuites = map[uint16]bool{
	tls.TLS_AES_128_GCM_SHA256:       true,
	tls.TLS_AES_256_GCM_SHA384:       true,
	tls.TLS_CHACHA20_POLY1305_SHA256: true,
}

func isForwardSecret(cipherSuite uint16) bool {
	if tls13CipherSuites[cipherSuite] {
		return true
	}
	name := tls.CipherSuiteName(cipherSuite)
	return strings.Contains(name, "ECDHE") || strings.Contains(name, "DHE")
}

// Analyze turns an already-completed handshake's peer certificate
// chain and negotiated cipher suite into findings. Pure and network-
// free (no dependency on *how* certs/cipherSuite were obtained), so
// it's directly unit-testable with hand-built certificates -- the same
// pattern emailsec.classify uses to separate decision logic from the
// real network call. url/rawRequest are the ALREADY-MADE probe
// request/response this data came from, threaded through purely for
// the finding's own URL/RawRequest fields -- no new request is ever
// made here.
func Analyze(certs []*x509.Certificate, cipherSuite uint16, url, rawRequest string) []Finding {
	if len(certs) == 0 {
		return nil
	}
	var out []Finding
	leaf := certs[0]
	now := time.Now()

	if now.After(leaf.NotAfter) {
		daysExpired := int(now.Sub(leaf.NotAfter).Hours() / 24)
		severity := SeverityMedium
		if daysExpired > 30 {
			severity = SeverityHigh
		}
		out = append(out, Finding{
			Title:    "TLS certificate has expired",
			Severity: severity,
			Description: fmt.Sprintf("This host's TLS certificate (subject: %s) expired %d day(s) ago (on %s). "+
				"An expired certificate can't be validated by a standards-compliant client -- browsers show a hard "+
				"interstitial warning, and any automated client/API integration doing real certificate validation "+
				"will refuse the connection entirely.", leaf.Subject.CommonName, daysExpired, leaf.NotAfter.Format("2006-01-02")),
			Evidence: fmt.Sprintf("NotAfter: %s (subject: %s, issuer: %s)", leaf.NotAfter.Format(time.RFC3339), leaf.Subject.CommonName, leaf.Issuer.CommonName),
			URL:      url, RawRequest: rawRequest,
		})
	} else if until := leaf.NotAfter.Sub(now); until < 14*24*time.Hour {
		out = append(out, Finding{
			Title:    "TLS certificate expires within 14 days",
			Severity: SeverityLow,
			Description: fmt.Sprintf("This host's TLS certificate (subject: %s) expires on %s -- worth flagging as an "+
				"operational risk even though it's not a vulnerability yet: an expired cert breaks HTTPS entirely "+
				"until renewed.", leaf.Subject.CommonName, leaf.NotAfter.Format("2006-01-02")),
			Evidence: fmt.Sprintf("NotAfter: %s (subject: %s)", leaf.NotAfter.Format(time.RFC3339), leaf.Subject.CommonName),
			URL:      url, RawRequest: rawRequest,
		})
	}

	// A self-signed leaf cert has itself as its own issuer -- checked
	// via the raw DER-encoded issuer/subject fields (not the parsed
	// pkix.Name string form, which can spuriously match on a real CA
	// whose issuer and subject happen to render identically as text but
	// differ in encoded structure) so this can't false-positive.
	selfSigned := len(leaf.RawIssuer) == len(leaf.RawSubject)
	if selfSigned {
		for i := range leaf.RawIssuer {
			if leaf.RawIssuer[i] != leaf.RawSubject[i] {
				selfSigned = false
				break
			}
		}
	}
	if selfSigned {
		out = append(out, Finding{
			Title:    "Self-signed TLS certificate",
			Severity: SeverityLow,
			Description: fmt.Sprintf("This host serves a self-signed certificate (subject: %s) rather than one issued "+
				"by a trusted CA. Every standard browser/client will show a certificate-trust warning or refuse the "+
				"connection outright, and it offers none of a real CA's identity verification.", leaf.Subject.CommonName),
			Evidence: fmt.Sprintf("Issuer == Subject: %s", leaf.Subject.CommonName),
			URL:      url, RawRequest: rawRequest,
		})
	}

	if cipherSuite != 0 && !isForwardSecret(cipherSuite) {
		out = append(out, Finding{
			Title:    "TLS cipher suite lacks forward secrecy",
			Severity: SeverityLow,
			Description: fmt.Sprintf("The negotiated cipher suite (%s) uses static RSA key exchange rather than an "+
				"ephemeral (ECDHE/DHE) one. Without forward secrecy, a single future compromise of this server's "+
				"private key would let an attacker who recorded past encrypted traffic decrypt all of it retroactively "+
				"-- not just traffic going forward.", tls.CipherSuiteName(cipherSuite)),
			Evidence: "Negotiated cipher suite: " + tls.CipherSuiteName(cipherSuite),
			URL:      url, RawRequest: rawRequest,
		})
	}

	return out
}
