// This file adds the one ACTIVE probe in this otherwise fully-passive
// package: JBoss's legacy JMXInvokerServlet/EJBInvokerServlet endpoints
// -- the exact vector behind HackerOne report #153026 (Starbucks), a
// real, disclosed Java-deserialization RCE reached via these two
// paths. Unlike DetectSignatures above, this sends a real request and
// inspects a real response -- but it deliberately goes no further than
// confirming the endpoint is LIVE and genuinely attempts to
// deserialize its request body: it never sends a ysoserial/gadget-
// chain payload or attempts actual code execution. A specific gadget
// chain needs knowing the target's exact classpath/library versions,
// which a black-box probe can't determine -- proving deserialization
// is genuinely occurring here, safely, is the honest limit of what
// this can responsibly do, the same bar DetectSignatures' own doc
// comment already holds this package to.
package deserialization

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

const SeverityCritical = "critical"

// SeverityHigh is for ProbeJBossInvoker's own finding: confirming this
// legacy endpoint is live and genuinely deserializes Java objects is
// serious (see that finding's own description for why), but it is NOT
// a confirmed gadget-chain/RCE -- SeverityCritical/Exploited:true must
// stay reserved for an actually-proven compromise, matching this
// project's own established "reachable, not exploited" grading (see
// wpplugincve's GiveWP/WPvivid entries for the identical distinction).
const SeverityHigh = "high"

// jbossInvokerPaths are the two legacy JBoss servlet endpoints this
// technique targets -- present only on JBoss/WildFly deployments that
// still expose the long-deprecated, unauthenticated-by-default remote-
// invocation interface.
var jbossInvokerPaths = []string{"/invoker/JMXInvokerServlet", "/invoker/EJBInvokerServlet"}

// javaDeserializationErrorRe matches error text that only appears when
// a server genuinely attempted to deserialize a Java object stream and
// failed on deliberately-truncated/garbage bytes -- proof this
// endpoint is live and processes Java serialized objects, not a guess
// from a generic error page. org\.jboss\.invocation is JBoss-internals-
// specific; the java.io exception class names are still narrow (real
// JDK deserialization-parse failures), not generic error wording.
var javaDeserializationErrorRe = regexp.MustCompile(`(?i)StreamCorruptedException|InvalidClassException|OptionalDataException|org\.jboss\.invocation|java\.io\.(?:Object|Invalid)`)

func newJBossProbeClient(ctx context.Context) *http.Client {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	return &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}
}

// ProbeJBossInvoker actively checks baseURL for a live JBoss
// JMXInvokerServlet/EJBInvokerServlet endpoint: sends a deliberately
// truncated Java-serialization stream (the real magic-byte header
// followed by a few garbage bytes -- enough for a real
// ObjectInputStream to start parsing and fail partway through, never a
// complete/valid object, so there is nothing here for the server to
// actually deserialize into a working gadget) and looks for a Java-
// deserialization-specific parse error in the response, ruling out
// this host's generic soft-404/catch-all page first via the same real,
// independently-fetched random-nonexistent-path baseline this
// project's forbiddenbypass check already uses.
func ProbeJBossInvoker(ctx context.Context, baseURL string) []Finding {
	client := newJBossProbeClient(ctx)
	root := strings.TrimRight(baseURL, "/")
	baseline := httpcheck.FetchBaseline(ctx, client, root)

	// A real Java serialization stream header (0xAC 0xED 0x00 0x05)
	// followed by garbage -- never a complete/valid object.
	probeBody := []byte{0xAC, 0xED, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00}

	var out []Finding
	for _, path := range jbossInvokerPaths {
		if ctx.Err() != nil {
			return out
		}
		targetURL := root + path
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(probeBody))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-java-serialized-object; class=org.jboss.invocation.MarshalledValue")
		rawReq := rawreq.Capture(req)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		// Must match httpcheck.CompareCap exactly -- this is compared
		// against baseline (fetched via httpcheck.FetchBaseline, which
		// uses that same cap) right below. See CompareCap's own doc
		// comment: this exact mismatch (this read was 8KB while the
		// baseline was 16KB) was one of the two sibling bugs found
		// alongside forbiddenbypass's own, live, 2026-10-05.
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, httpcheck.CompareCap))
		resp.Body.Close()
		if err != nil {
			continue
		}

		if httpcheck.ResemblesBaseline(len(respBody), string(respBody), baseline) {
			continue // looks like this host's generic soft-404/catch-all page -- nothing really here
		}
		if !javaDeserializationErrorRe.Match(respBody) {
			continue
		}
		out = append(out, Finding{
			Title:    "Legacy JBoss invoker servlet reachable and processes Java serialized objects: " + path,
			Severity: SeverityHigh, Exploited: false,
			Description: "Sending a deliberately truncated Java serialization stream (the real 0xAC 0xED 0x00 0x05 magic-byte " +
				"header, no valid/complete object) to this endpoint produced a genuine Java-deserialization-specific parse " +
				"error, not this host's generic not-found page -- confirmed against a real, independently-fetched random-path " +
				"baseline. This proves the endpoint is live and genuinely deserializes its request body; it does NOT mean a " +
				"gadget chain/RCE was attempted here (that needs a payload built for this exact target's classpath, e.g. via " +
				"ysoserial, which this tool won't run automatically). Every real, disclosed instance of this exact endpoint " +
				"being reachable has been fully exploitable via a public gadget chain -- there's no legitimate reason for " +
				"this legacy management interface to be internet-reachable at all.",
			Evidence: truncate(string(respBody), 300),
			URL:      targetURL, RawRequest: rawReq,
		})
	}
	return out
}
