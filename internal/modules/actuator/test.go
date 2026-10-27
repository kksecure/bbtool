package actuator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"bbtool/internal/rawreq"
)

// check is one read-only endpoint assessment: where it lives, what it
// is called in a report, how severe its mere exposure is, the
// structural signature that CONFIRMS the body really is that endpoint
// (never a status code alone), and -- for the endpoints that carry real
// secrets -- the extractor that pulls them out.
type check struct {
	paths     []string
	title     string
	severity  string
	desc      string
	signature func([]byte) bool
	extract   func([]byte) []secretHit
	// textScan, when set, runs the heap-dump credential patterns over a
	// plain-text body (a log file, a thread dump) -- the same
	// self-contained patterns, applied to a different carrier.
	textScan bool
}

var checks = []check{
	{
		paths:     []string{"/env"},
		title:     "Spring Boot Actuator /env exposed",
		severity:  SeverityHigh,
		desc:      "The Actuator /env endpoint is reachable without authentication. It renders every resolved configuration property the application is running with -- environment variables, system properties and config-file values -- which is the application's full configuration surface, including the names of every credential it holds.",
		signature: isEnvBody,
		extract:   extractEnvSecrets,
	},
	{
		paths:     []string{"/configprops"},
		title:     "Spring Boot Actuator /configprops exposed",
		severity:  SeverityHigh,
		desc:      "The Actuator /configprops endpoint is reachable without authentication. It renders every bound @ConfigurationProperties bean -- the same credential-bearing configuration /env exposes, reached through a second endpoint that is commonly left open when /env is locked down.",
		signature: isConfigPropsBody,
		extract:   extractConfigPropSecrets,
	},
	{
		paths:     []string{"/httptrace", "/trace"},
		title:     "Spring Boot Actuator HTTP trace exposed",
		severity:  SeverityHigh,
		desc:      "The Actuator HTTP-trace endpoint is reachable without authentication. It replays the most recent HTTP exchanges the application served -- including the request and response HEADERS of other, real users, which is where their session cookies and Authorization tokens live.",
		signature: isHTTPTraceBody,
		extract:   extractTraceSecrets,
	},
	{
		paths:     []string{"/httpexchanges"},
		title:     "Spring Boot Actuator /httpexchanges exposed",
		severity:  SeverityHigh,
		desc:      "The Actuator /httpexchanges endpoint (the Spring Boot 3.x successor to /httptrace) is reachable without authentication, replaying recent HTTP exchanges including other users' request and response headers.",
		signature: isHTTPExchangesBody,
		extract:   extractTraceSecrets,
	},
	{
		paths:     []string{"/sessions"},
		title:     "Spring Boot Actuator /sessions exposed",
		severity:  SeverityHigh,
		desc:      "The Actuator /sessions endpoint is reachable without authentication. It lists the application's live Spring Session records, whose identifiers are the literal values used as session cookies.",
		signature: isSessionsBody,
		extract:   extractSessionIDs,
	},
	{
		paths:     []string{"/logfile"},
		title:     "Spring Boot Actuator /logfile exposed",
		severity:  SeverityHigh,
		desc:      "The Actuator /logfile endpoint is reachable without authentication, serving the application's raw log file. Logs routinely contain request parameters, stack traces with internal paths, and -- whenever a component logs at debug level -- credentials and tokens in clear text.",
		signature: isLogFileBody,
		textScan:  true,
	},
	{
		paths:     []string{"/threaddump", "/dump"},
		title:     "Spring Boot Actuator thread dump exposed",
		severity:  SeverityMedium,
		desc:      "The Actuator thread-dump endpoint is reachable without authentication, exposing every live thread's stack frames and lock state -- internal class/package layout, in-flight work, and occasionally credential strings held in frame-local variables.",
		signature: isThreadDumpBody,
		textScan:  true,
	},
	{
		paths:     []string{"/beans"},
		title:     "Spring Boot Actuator /beans exposed",
		severity:  SeverityLow,
		desc:      "The Actuator /beans endpoint is reachable without authentication, listing every Spring bean with its type and dependencies -- a complete map of the application's internal structure and the libraries it is built on.",
		signature: isBeansBody,
	},
	{
		paths:     []string{"/mappings"},
		title:     "Spring Boot Actuator /mappings exposed",
		severity:  SeverityLow,
		desc:      "The Actuator /mappings endpoint is reachable without authentication, listing every request mapping the application serves -- including internal and administrative routes that are not linked anywhere and would otherwise not be discoverable.",
		signature: isMappingsBody,
	},
	{
		paths:     []string{"/loggers"},
		title:     "Spring Boot Actuator /loggers exposed",
		severity:  SeverityMedium,
		desc:      "The Actuator /loggers endpoint is reachable without authentication. Read access lists every logger and its level; this endpoint also accepts writes in its default configuration, which would let log verbosity be changed on a running application.",
		signature: isLoggersBody,
	},
	{
		paths:     []string{"/sbom"},
		title:     "Spring Boot Actuator /sbom exposed",
		severity:  SeverityInfo,
		desc:      "The Actuator /sbom endpoint is reachable without authentication, publishing the application's software bill of materials -- an exact inventory of every dependency and version, which makes finding a known-vulnerable component trivial.",
		signature: isSBOMBody,
	},
	{
		paths:     []string{"/gateway/routes"},
		title:     "Spring Cloud Gateway actuator routes exposed",
		severity:  SeverityMedium,
		desc:      "The Spring Cloud Gateway actuator route listing is reachable without authentication. It discloses every configured route together with its backend `uri` -- the internal hostnames and ports behind the gateway, which are normally not reachable or even nameable from outside.",
		signature: isGatewayRoutesBody,
	},
}

// Test assesses baseURL's Spring Boot Actuator surface end to end --
// read-only throughout (see the package doc comment). Returns nothing
// at all unless an actuator surface is first CONFIRMED by signature.
func Test(ctx context.Context, client *http.Client, baseURL string, onAttempt func(string)) []Finding {
	if client == nil || strings.TrimSpace(baseURL) == "" {
		return nil
	}
	d := discover(ctx, client, baseURL, onAttempt)
	if d == nil {
		return nil
	}
	if onAttempt != nil {
		onAttempt("confirmed a Spring Boot Actuator surface at " + d.base + " -- assessing every read-only endpoint")
	}

	var out []Finding
	out = append(out, surfaceFinding(d))

	for _, c := range checks {
		if ctx.Err() != nil {
			return out
		}
		for _, p := range c.paths {
			url := d.base + p
			status, body, _, rawReq, err := get(ctx, client, url)
			if err != nil || status != http.StatusOK || !c.signature(body) {
				continue
			}
			if onAttempt != nil {
				onAttempt("confirmed " + url + " is genuinely exposed -- checking what can be read out of it")
			}

			var hits []secretHit
			if c.extract != nil {
				hits = c.extract(body)
			}
			if c.textScan {
				seen := map[string]bool{}
				scanHeapChunk(string(body), seen, &hits)
			}

			if len(hits) == 0 {
				out = append(out, Finding{
					Title:       c.title,
					Severity:    c.severity,
					Description: c.desc + " Confirmed by this endpoint's own documented response structure, not by a status code alone. No directly-usable secret was readable from it in this scan -- the exposure itself is the finding here.",
					Evidence:    fmt.Sprintf("GET %s -> %d, response matched the documented %s structure", url, status, strings.TrimPrefix(p, "/")),
					URL:         url,
					Exploited:   false,
					RawRequest:  rawReq,
				})
				break
			}
			out = append(out, secretFinding(c, url, rawReq, hits))
			break // first confirmed path alias is enough; don't double-report /httptrace and /trace
		}
	}

	if f := checkHeapdump(ctx, client, d, onAttempt); f != nil {
		out = append(out, *f)
	}
	if f := checkJolokia(ctx, client, d, onAttempt); f != nil {
		out = append(out, *f)
	}
	if f := checkShutdown(ctx, client, d, onAttempt); f != nil {
		out = append(out, *f)
	}
	return out
}

func surfaceFinding(d *discovered) Finding {
	desc := "A Spring Boot Actuator management surface is reachable without authentication at " + d.base +
		". Actuator exposes the application's own management endpoints; left unauthenticated, these hand out the running configuration, internal structure, recent traffic and -- where /heapdump is enabled -- the live contents of the application's memory."
	evidence := "confirmed actuator surface at " + d.base
	if len(d.linkPaths) > 0 {
		names := append([]string(nil), d.linkPaths...)
		sort.Strings(names)
		if len(names) > 25 {
			names = names[:25]
		}
		desc += " Its own discovery index advertises the exposed endpoints directly."
		evidence += "; discovery index advertises: " + strings.Join(names, ", ")
	}
	return Finding{
		Title:       "Unauthenticated Spring Boot Actuator surface exposed",
		Severity:    SeverityHigh,
		Description: desc,
		Evidence:    evidence,
		URL:         d.base,
		Exploited:   false,
		RawRequest:  d.rawReq,
	}
}

func secretFinding(c check, url, rawReq string, hits []secretHit) Finding {
	var lines []string
	for i, h := range hits {
		if i >= 15 {
			lines = append(lines, fmt.Sprintf("... and %d more", len(hits)-15))
			break
		}
		lines = append(lines, fmt.Sprintf("%s -- %s = %s", h.kind, h.name, redact(h.value)))
	}
	return Finding{
		Title:       c.title + " -- " + fmt.Sprintf("%d secret(s) extracted", len(hits)),
		Severity:    SeverityCritical,
		Description: c.desc + fmt.Sprintf(" %d directly-usable secret value(s) were actually read out of it in this scan, not merely inferred: each one passed a value check that rejects Spring's own masked rendering, empty values, unresolved ${...} placeholders and common dummy defaults, so these are real. Values are shown partially redacted in the evidence below; re-request %s to see them in full.", len(hits), url),
		Evidence:    strings.Join(lines, "\n"),
		URL:         url,
		Exploited:   true,
		RawRequest:  rawReq,
	}
}

// checkHeapdump downloads and scans the heap dump. Confirmation is the
// HPROF format magic at the head of the stream -- the dump is never
// "assumed" from a content-type or a status code, and scanning is
// streamed so a multi-hundred-megabyte dump is never buffered.
func checkHeapdump(ctx context.Context, client *http.Client, d *discovered, onAttempt func(string)) *Finding {
	url := d.base + "/heapdump"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	rawReq := rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}

	head := make([]byte, 32)
	n, _ := io.ReadFull(resp.Body, head)
	head = head[:n]
	if !isHeapdumpPrefix(head) {
		return nil // not a real heap dump -- never reported on status alone
	}
	if onAttempt != nil {
		onAttempt("confirmed a real JVM heap dump at " + url + " (HPROF magic) -- streaming it to extract credentials")
	}

	hits, read, truncated := scanHeapdumpStream(io.MultiReader(strings.NewReader(string(head)), resp.Body))

	sizeNote := fmt.Sprintf("%.1f MB scanned", float64(read)/(1024*1024))
	if truncated {
		sizeNote += fmt.Sprintf(" (capped at %d MB; the dump is larger)", maxHeapdumpBytes/(1024*1024))
	}

	if len(hits) == 0 {
		return &Finding{
			Title:       "Spring Boot Actuator /heapdump exposed",
			Severity:    SeverityHigh,
			Description: "The Actuator /heapdump endpoint is reachable without authentication and returns a real JVM heap dump (confirmed by the HPROF format header, not by status code or content type). A heap dump is a snapshot of everything the application had in memory at that moment -- configuration objects, database connection details, and whatever request data was in flight. No credential matched this scan's self-contained extraction patterns within " + sizeNote + ", but the dump should be treated as fully sensitive regardless: a full offline analysis (for example with Eclipse MAT) routinely recovers values that a streaming pattern scan does not.",
			Evidence:    fmt.Sprintf("GET %s -> 200, HPROF heap dump confirmed (%s), no pattern-matched credential in the scanned window", url, sizeNote),
			URL:         url,
			Exploited:   false,
			RawRequest:  rawReq,
		}
	}

	var lines []string
	for i, h := range hits {
		if i >= 15 {
			lines = append(lines, fmt.Sprintf("... and %d more", len(hits)-15))
			break
		}
		lines = append(lines, fmt.Sprintf("%s -- %s = %s", h.kind, h.name, redact(h.value)))
	}
	return &Finding{
		Title:       fmt.Sprintf("Spring Boot Actuator /heapdump exposed -- %d live credential(s) extracted", len(hits)),
		Severity:    SeverityCritical,
		Description: fmt.Sprintf("The Actuator /heapdump endpoint is reachable without authentication and returns a real JVM heap dump (confirmed by the HPROF format header). Streaming the dump recovered %d directly-usable credential value(s) out of the application's live memory -- %s. Each one was matched as a single self-contained string (a full JDBC connection string, a complete Authorization header line, a config line), and structural matches were verified before being accepted: a Basic credential had to base64-decode to printable \"user:password\", a bearer token had to decode to a real JWT header. Nothing here is inferred from a nearby key name. Values are partially redacted below; re-download %s to recover them in full.", len(hits), sizeNote, url),
		Evidence:    strings.Join(lines, "\n"),
		URL:         url,
		Exploited:   true,
		RawRequest:  rawReq,
	}
}

// checkJolokia confirms an exposed Jolokia agent and reports it. The
// probe is the standard read-only version request; this package
// deliberately goes no further (see the package doc comment).
func checkJolokia(ctx context.Context, client *http.Client, d *discovered, onAttempt func(string)) *Finding {
	for _, p := range []string{"/jolokia/version", "/jolokia"} {
		url := d.base + p
		status, body, _, rawReq, err := get(ctx, client, url)
		if err != nil || status != http.StatusOK || !isJolokiaBody(body) {
			continue
		}
		if onAttempt != nil {
			onAttempt("confirmed an exposed Jolokia agent at " + url)
		}
		return &Finding{
			Title:       "Jolokia JMX agent exposed through Spring Boot Actuator",
			Severity:    SeverityHigh,
			Description: "A Jolokia agent is reachable without authentication at " + url + ", confirmed by its own version-response structure. Jolokia bridges HTTP to the JVM's JMX layer, which means the application's registered MBeans -- its live management interface, including operations that change runtime behaviour -- are addressable over HTTP by anyone who can reach this URL. bbtool reports the exposure and deliberately does not interact with any MBean: those operations act on the running application's shared state. Treat this as a management interface published to the internet and close it; verification beyond this point should be done manually, under the engagement's own authorisation.",
			Evidence:    fmt.Sprintf("GET %s -> %d, Jolokia agent version response confirmed", url, status),
			URL:         url,
			Exploited:   false,
			RawRequest:  rawReq,
		}
	}
	return nil
}

// checkShutdown confirms /shutdown is MAPPED without ever invoking it:
// the endpoint only accepts POST, so a GET returns 405 Method Not
// Allowed, which distinguishes "exposed" from "not exposed" (404)
// without stopping the application.
func checkShutdown(ctx context.Context, client *http.Client, d *discovered, onAttempt func(string)) *Finding {
	url := d.base + "/shutdown"
	status, _, resp, rawReq, err := get(ctx, client, url)
	if err != nil || status != http.StatusMethodNotAllowed || resp == nil {
		return nil
	}
	allow := resp.Header.Get("Allow")
	if !strings.Contains(strings.ToUpper(allow), "POST") {
		return nil
	}
	if onAttempt != nil {
		onAttempt("confirmed " + url + " is exposed (405 + Allow: POST) -- never invoked")
	}
	return &Finding{
		Title:       "Spring Boot Actuator /shutdown exposed",
		Severity:    SeverityHigh,
		Description: "The Actuator /shutdown endpoint is mapped and reachable without authentication at " + url + ". This endpoint stops the application when it is POSTed to, so anyone who can reach this URL can take the service down at will. bbtool confirmed it exists WITHOUT invoking it: a GET returns 405 Method Not Allowed with `Allow: POST`, which proves the mapping is live while leaving the application running. Do not POST to this endpoint to verify it.",
		Evidence:    fmt.Sprintf("GET %s -> 405 Method Not Allowed, Allow: %s (endpoint mapped; never invoked)", url, allow),
		URL:         url,
		Exploited:   false,
		RawRequest:  rawReq,
	}
}
