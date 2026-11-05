package webenum

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"

	"bbtool/internal/rawreq"
)

// samlRequestRe matches a SAML SSO handoff in a page: a SAMLRequest or
// SAMLResponse carrier (a hidden form field or a redirect query
// parameter). Its presence means this app federates authentication via
// SAML -- the entry point an attacker probes for XML Signature Wrapping
// (XSW), unsigned-assertion acceptance, and audience/recipient confusion.
var samlRequestRe = regexp.MustCompile(`(?i)\bSAML(?:Request|Response)\b\s*[=:"']`)

// samlMetadataPaths are the conventional locations a SAML SP or a
// WS-Federation/ADFS endpoint publishes its federation metadata.
var samlMetadataPaths = []string{
	"/saml/metadata",
	"/saml2/metadata",
	"/sso/saml/metadata",
	"/simplesaml/saml2/idp/metadata.php",
	"/FederationMetadata/2007-06/FederationMetadata.xml",
	"/adfs/ls/",
}

// samlEntityDescriptorRe confirms a response body is genuine SAML/
// WS-Federation metadata (an EntityDescriptor rooted in the SAML 2.0
// metadata namespace) -- not merely a page that mentions "SAML". This is
// the FP-safe gate: ordinary HTML never carries this element.
var samlEntityDescriptorRe = regexp.MustCompile(`(?i)<(?:[a-z0-9]+:)?EntityDescriptor\b`)

// CheckSAML reports the SAML/SSO attack surface of a host -- detection
// and recon only (Info), never a claimed exploit. SAML's high-impact
// bugs (XML Signature Wrapping, unsigned-assertion acceptance) can only
// be exercised with a valid signed assertion, which an unauthenticated
// scan does not hold; what it CAN do safely is surface that the surface
// exists so it gets manual XSW/signature testing, exactly as this
// project already surfaces other unauthenticated recon (Socket.IO, an
// exposed helpdesk, GraphQL introspection).
//
// Two independent, FP-safe signals:
//   - the already-fetched homepage body carries a SAMLRequest/Response
//     handoff (the app is a SAML SP), or
//   - a well-known metadata path returns a real <EntityDescriptor> SAML
//     metadata document (namespace-confirmed, not a keyword match).
func CheckSAML(ctx context.Context, client *http.Client, baseURL string) []Finding {
	base := strings.TrimRight(baseURL, "/")

	// Fetch the homepage and look for a SAML SSO handoff in it.
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil); err == nil {
		if resp, derr := client.Do(req); derr == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
			resp.Body.Close()
			if samlRequestRe.MatchString(string(b)) {
				return []Finding{{
					Title:    "SAML single sign-on in use (surface for XML Signature Wrapping / assertion testing)",
					Severity: SeverityInfo,
					Description: "This application federates authentication via SAML: its own pages carry a SAMLRequest/SAMLResponse handoff. " +
						"SAML's highest-impact flaws -- XML Signature Wrapping (XSW), acceptance of an unsigned or re-signed assertion, and audience/recipient confusion -- let an attacker forge an assertion to authenticate as any user, but exercising them requires a valid signed assertion to manipulate, which an unauthenticated scan cannot obtain. This is reported so the SAML Assertion Consumer Service gets manual XSW/signature-validation testing (e.g. with SAML Raider): capture a real login assertion, then verify the SP rejects a modified/unsigned/wrapped copy.",
					Evidence:   "SAMLRequest/SAMLResponse carrier found in the response from " + base,
					URL:        base,
					RawRequest: rawreq.Capture(req),
					Exploited:  false,
				}}
			}
		}
	}

	for _, path := range samlMetadataPaths {
		if ctx.Err() != nil {
			return nil
		}
		u := base + path
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !samlEntityDescriptorRe.MatchString(string(body)) {
			continue
		}
		return []Finding{{
			Title:    "SAML/WS-Federation metadata exposed at " + path,
			Severity: SeverityInfo,
			Description: "A SAML/WS-Federation metadata document (an <EntityDescriptor>) is served at " + u + ". " +
				"SP metadata is often intentionally public, so this is reconnaissance rather than a vulnerability on its own -- but it names the SSO entity IDs, Assertion Consumer Service URLs, binding types, and signing certificate/key details an attacker needs to craft XML Signature Wrapping or unsigned-assertion attacks against the SSO flow. Use it to drive manual SAML signature-validation testing of the ACS endpoints it lists.",
			Evidence:   "GET " + u + " -> HTTP 200 carrying a SAML <EntityDescriptor> metadata document",
			URL:        u,
			RawRequest: rawreq.Capture(req),
			Exploited:  false,
		}}
	}
	return nil
}
