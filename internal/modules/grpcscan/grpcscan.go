// Package grpcscan detects a gRPC service and, where enabled, gRPC
// Server Reflection -- an endpoint that lets any unauthenticated client
// enumerate every service, method, and message type the server exposes
// (the gRPC equivalent of GraphQL introspection or a Swagger dump left
// on). It speaks raw HTTP/2 (via internal/h2raw) because gRPC runs only
// over HTTP/2 with trailers, which the standard net/http client does not
// surface.
//
// FP-safety: a finding requires the server's OWN gRPC signalling, never a
// guess -- the response must carry content-type: application/grpc AND a
// grpc-status trailer. An ordinary HTTP server (HTML/JSON) produces
// neither. grpc-status 0 (OK) with a non-empty reflection body means
// reflection is ENABLED (the service list was actually returned);
// grpc-status 12 (UNIMPLEMENTED) on a confirmed application/grpc response
// means gRPC is present but reflection is correctly disabled (reported at
// a lower, informational confidence).
package grpcscan

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/h2raw"
	"golang.org/x/net/http2/hpack"
)

const (
	SeverityInfo = "info"
	SeverityLow  = "low"
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
}

// reflectionPaths are the two standard gRPC Server Reflection service
// method paths (the stable v1 and the still-widely-deployed v1alpha).
var reflectionPaths = []string{
	"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
	"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
}

// listServicesRequest is a gRPC-framed ServerReflectionRequest whose
// list_services field (field 7, string) is set to "*": the canonical
// "enumerate every registered service" reflection call. gRPC message
// framing is a 1-byte compression flag (0) + a 4-byte big-endian length
// + the protobuf message. The protobuf is tag 0x3A (field 7, wire type 2)
// + length 1 + the byte '*' (0x2A).
var listServicesRequest = []byte{
	0x00,                   // uncompressed
	0x00, 0x00, 0x00, 0x03, // message length = 3
	0x3A, 0x01, 0x2A, // list_services = "*"
}

// serviceNameRe pulls dotted service names (e.g. "grpc.reflection.v1.
// ServerReflection", "myapp.v1.Users") out of the binary reflection
// response, for human-readable evidence -- purely cosmetic, never part of
// the detection decision.
var serviceNameRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){2,}`)

func hostPortFor(u *url.URL, cleartext bool) string {
	host := u.Hostname()
	if cleartext {
		port := "80"
		if u.Scheme == "http" && u.Port() != "" {
			port = u.Port()
		}
		return net.JoinHostPort(host, port)
	}
	port := "443"
	if u.Port() != "" {
		port = u.Port()
	}
	return net.JoinHostPort(host, port)
}

// Test probes baseURL's host for gRPC + reflection over HTTP/2 (TLS ALPN
// h2 for an https target, then h2c cleartext as a fallback) and returns
// at most one finding.
func Test(ctx context.Context, baseURL string, onAttempt func(string)) []Finding {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return nil
	}

	type dialPlan struct {
		cleartext bool
		scheme    string
	}
	plans := []dialPlan{{false, "https"}}
	if u.Scheme == "http" {
		plans = []dialPlan{{true, "http"}}
	} else {
		plans = append(plans, dialPlan{true, "http"}) // also try h2c on :80
	}

	for _, plan := range plans {
		if ctx.Err() != nil {
			return nil
		}
		if f := probe(ctx, u, plan.cleartext, plan.scheme, onAttempt); f != nil {
			return []Finding{*f}
		}
	}
	return nil
}

func probe(ctx context.Context, u *url.URL, cleartext bool, scheme string, onAttempt func(string)) *Finding {
	target := hostPortFor(u, cleartext)
	for _, path := range reflectionPaths {
		if ctx.Err() != nil {
			return nil
		}
		if onAttempt != nil {
			onAttempt("probing gRPC Server Reflection at " + scheme + "://" + target + path)
		}
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		var conn net.Conn
		var err error
		if cleartext {
			conn, err = (&net.Dialer{}).DialContext(dctx, "tcp", target)
		} else {
			var alpn string
			conn, alpn, err = h2raw.DialTLSH2(dctx, target, true)
			if err == nil && alpn != "h2" {
				conn.Close()
				cancel()
				return nil // no HTTP/2 over TLS at all -- stop, don't try the other path
			}
		}
		if err != nil {
			cancel()
			continue
		}
		resp, rtErr := h2raw.RoundTrip(dctx, conn, h2raw.Request{
			Method: "POST", Scheme: scheme, Authority: u.Host, Path: path,
			Headers: []hpack.HeaderField{
				{Name: "content-type", Value: "application/grpc"},
				{Name: "te", Value: "trailers"},
				{Name: "user-agent", Value: "bbtool-grpc"},
			},
			Body: listServicesRequest,
		})
		conn.Close()
		cancel()
		if rtErr != nil || resp == nil {
			continue
		}
		ct := resp.MergedHeader("content-type")
		if !strings.HasPrefix(ct, "application/grpc") {
			continue // not a gRPC endpoint at this path
		}
		grpcStatus := resp.MergedHeader("grpc-status")

		if grpcStatus == "0" && len(resp.Body) > 0 {
			services := extractServices(resp.Body)
			ev := "POST " + path + " -> HTTP/2 content-type " + ct + ", grpc-status 0 (OK); ServerReflection returned the service list"
			if len(services) > 0 {
				ev += ": " + strings.Join(services, ", ")
			}
			return &Finding{
				Title:    "gRPC Server Reflection enabled (full API surface enumerable)",
				Severity: SeverityLow,
				Description: "The gRPC server at " + scheme + "://" + target + " has Server Reflection enabled: an unauthenticated ServerReflectionInfo call returned its registered service list. " +
					"Reflection lets any client enumerate every service, method, request/response message type, and field the server exposes -- the gRPC equivalent of leaving GraphQL introspection or a full API schema dump publicly readable. That is not itself a breach, but it hands an attacker the complete map needed to find and reach unauthenticated or authorization-flawed methods (grpcurl -plaintext <host> list / describe). Disable reflection in production builds (register it only behind authentication or not at all).",
				Evidence:  ev,
				URL:       scheme + "://" + u.Host + path,
				Exploited: false,
			}
		}

		// A confirmed application/grpc response that is NOT OK (commonly
		// grpc-status 12 UNIMPLEMENTED) means gRPC is present but reflection
		// is off -- still worth surfacing, at informational confidence.
		return &Finding{
			Title:    "gRPC service detected (HTTP/2)",
			Severity: SeverityInfo,
			Description: "An HTTP/2 endpoint at " + scheme + "://" + target + " responded to a gRPC call with content-type application/grpc (grpc-status " + orDash(grpcStatus) + "). " +
				"This confirms a gRPC service surface. Server Reflection appears disabled here (good), so the method/message catalogue was not returned, but the service is reachable: test its individual methods for missing authentication/authorization (gRPC methods frequently skip the auth checks their REST counterparts enforce), and review whether this endpoint should be exposed to this network at all.",
			Evidence:  "POST " + path + " -> HTTP/2 content-type " + ct + ", grpc-status " + orDash(grpcStatus),
			URL:       scheme + "://" + u.Host + path,
			Exploited: false,
		}
	}
	return nil
}

func extractServices(body []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range serviceNameRe.FindAll(body, -1) {
		s := string(m)
		if seen[s] || len(s) > 120 {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= 25 {
			break
		}
	}
	return out
}

func orDash(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
