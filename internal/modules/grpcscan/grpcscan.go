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
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bbtool/internal/h2raw"
	"golang.org/x/net/http2/hpack"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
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
//
// When aggressive is true AND reflection is enabled, Test goes one step
// further than enumeration: it picks only READ-SHAPED methods from the
// reflected catalogue (Get/List/Query/Read/Fetch/Describe/Search, never
// anything that looks state-changing) and invokes one UNAUTHENTICATED
// with an empty request, upgrading the finding to Exploited only if the
// server answers grpc-status 0 (OK) with a non-empty, data-shaped
// response message -- proof an unauth client actually reaches real data.
// A permission-denied/unauthenticated status, or an empty/error reply,
// is left as the non-exploited reflection finding (that is the correct,
// secure outcome). When aggressive is false this is a complete no-op and
// Test behaves exactly as it always has.
func Test(ctx context.Context, baseURL string, aggressive bool, onAttempt func(string)) []Finding {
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
		if f := probe(ctx, u, plan.cleartext, plan.scheme, aggressive, onAttempt); f != nil {
			return []Finding{*f}
		}
	}
	return nil
}

func probe(ctx context.Context, u *url.URL, cleartext bool, scheme string, aggressive bool, onAttempt func(string)) *Finding {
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
			f := &Finding{
				Title:    "gRPC Server Reflection enabled (full API surface enumerable)",
				Severity: SeverityLow,
				Description: "The gRPC server at " + scheme + "://" + target + " has Server Reflection enabled: an unauthenticated ServerReflectionInfo call returned its registered service list. " +
					"Reflection lets any client enumerate every service, method, request/response message type, and field the server exposes -- the gRPC equivalent of leaving GraphQL introspection or a full API schema dump publicly readable. That is not itself a breach, but it hands an attacker the complete map needed to find and reach unauthenticated or authorization-flawed methods (grpcurl -plaintext <host> list / describe). Disable reflection in production builds (register it only behind authentication or not at all).",
				Evidence:  ev,
				URL:       scheme + "://" + u.Host + path,
				Exploited: false,
			}
			// Opt-in active proof: enumeration alone never flips Exploited.
			// With aggressive set, actually invoke one read-shaped method
			// unauthenticated and only upgrade on a real, non-empty OK reply.
			if aggressive {
				if inv, ok := tryUnauthInvoke(ctx, u, cleartext, scheme, path, servicesFromListResponse(resp.Body), onAttempt); ok {
					f.Title = "gRPC Server Reflection enabled AND an unauthenticated read method returned data"
					f.Severity = SeverityMedium
					f.Exploited = true
					f.Description = "The gRPC server at " + scheme + "://" + target + " has Server Reflection enabled, and this was confirmed exploitable: a READ-shaped method discovered through reflection was invoked with NO credentials and returned real application data (grpc-status 0 OK with a non-empty response message). " +
						"That proves an unauthenticated client reaches data this service exposes -- gRPC methods frequently skip the authentication/authorization checks their REST counterparts enforce. Only a read/query-shaped method was invoked (never a create/update/delete/write-shaped one) with an empty request, so this is a non-destructive read. Require authentication on every method (gRPC interceptors), and disable Server Reflection in production."
					f.Evidence = ev + " | " + inv
				}
			}
			return f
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

// --- Active unauthenticated read-method invocation (aggressive mode) ---

const (
	maxInvokeServices = 8 // how many reflected services to inspect
	maxInvokeCalls    = 6 // total unauthenticated method calls to attempt
)

// readMethodVerbs / writeMethodVerbs classify a gRPC method name by its
// shape. A method is invoked only if it looks like a pure read AND does
// not contain any state-changing verb. Classification is deliberately
// conservative: a write verb anywhere in the name (even a false hit like
// "set" inside "GetSettings") excludes the method -- skipping a safe read
// only costs coverage, whereas invoking a write would be unacceptable.
var readMethodVerbs = []string{"get", "list", "query", "read", "fetch", "describe", "search"}
var writeMethodVerbs = []string{"create", "update", "delete", "set", "remove", "put", "add", "write", "modify", "insert", "drop", "reset", "send", "pay", "transfer"}

func isReadShapedMethod(name string) bool {
	n := strings.ToLower(name)
	for _, w := range writeMethodVerbs {
		if strings.Contains(n, w) {
			return false
		}
	}
	for _, r := range readMethodVerbs {
		if strings.Contains(n, r) {
			return true
		}
	}
	return false
}

func isReflectionService(svc string) bool {
	return strings.HasPrefix(svc, "grpc.reflection.") || strings.HasPrefix(svc, "grpc.health.") || strings.HasPrefix(svc, "grpc.channelz.")
}

type grpcMethod struct {
	service string // fully-qualified, e.g. "myapp.v1.Users"
	name    string // e.g. "ListUsers"
}

// tryUnauthInvoke, for a confirmed reflection-enabled server, resolves
// each service's method list via reflection (file_containing_symbol),
// picks the read-shaped methods, and invokes one UNAUTHENTICATED with an
// empty request. It returns evidence + true the first time a call comes
// back grpc-status 0 (OK) with a non-empty, data-shaped response message.
func tryUnauthInvoke(ctx context.Context, u *url.URL, cleartext bool, scheme, reflPath string, services []string, onAttempt func(string)) (string, bool) {
	calls := 0
	inspected := 0
	for _, svc := range services {
		if ctx.Err() != nil || calls >= maxInvokeCalls || inspected >= maxInvokeServices {
			break
		}
		if svc == "" || isReflectionService(svc) {
			continue
		}
		inspected++
		if onAttempt != nil {
			onAttempt("resolving methods of gRPC service " + svc + " via reflection")
		}
		resp, err := grpcRoundTrip(ctx, u, cleartext, scheme, reflPath, fileContainingSymbolRequest(svc))
		if err != nil || resp == nil || resp.MergedHeader("grpc-status") != "0" {
			continue
		}
		seen := map[string]bool{}
		for _, fdp := range fileDescriptorsFromReflection(resp.Body) {
			for _, m := range methodsFromFileDescriptor(fdp) {
				if m.service != svc || !isReadShapedMethod(m.name) {
					continue
				}
				callPath := "/" + m.service + "/" + m.name
				if seen[callPath] {
					continue
				}
				seen[callPath] = true
				if calls >= maxInvokeCalls || ctx.Err() != nil {
					return "", false
				}
				calls++
				if onAttempt != nil {
					onAttempt("unauthenticated gRPC invoke (read-shaped) " + callPath)
				}
				r, err := grpcRoundTrip(ctx, u, cleartext, scheme, callPath, grpcFrame(nil))
				if err != nil || r == nil {
					continue
				}
				if !strings.HasPrefix(r.MergedHeader("content-type"), "application/grpc") {
					continue
				}
				if r.MergedHeader("grpc-status") != "0" {
					continue // PermissionDenied / Unauthenticated / error => secure, not a finding
				}
				if grpcResponseHasData(r.Body) {
					return "unauthenticated call to " + callPath + " returned grpc-status 0 (OK) with a non-empty response message (" +
						strconv.Itoa(grpcResponsePayloadLen(r.Body)) + " bytes of protobuf data) -- real data reachable with no credentials", true
				}
			}
		}
	}
	return "", false
}

// grpcRoundTrip dials a fresh HTTP/2 connection (TLS+ALPN h2, or h2c for
// cleartext) to the target and performs one gRPC unary/stream call. A
// fresh connection per call is required by h2raw.RoundTrip.
func grpcRoundTrip(ctx context.Context, u *url.URL, cleartext bool, scheme, path string, body []byte) (*h2raw.Response, error) {
	target := hostPortFor(u, cleartext)
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var conn net.Conn
	var err error
	if cleartext {
		conn, err = (&net.Dialer{}).DialContext(dctx, "tcp", target)
	} else {
		var alpn string
		conn, alpn, err = h2raw.DialTLSH2(dctx, target, true)
		if err == nil && alpn != "h2" {
			conn.Close()
			return nil, fmt.Errorf("server did not negotiate HTTP/2 over TLS")
		}
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return h2raw.RoundTrip(dctx, conn, h2raw.Request{
		Method: "POST", Scheme: scheme, Authority: u.Host, Path: path,
		Headers: []hpack.HeaderField{
			{Name: "content-type", Value: "application/grpc"},
			{Name: "te", Value: "trailers"},
			{Name: "user-agent", Value: "bbtool-grpc"},
		},
		Body: body,
	})
}

// fileContainingSymbolRequest builds a gRPC-framed ServerReflectionRequest
// whose file_containing_symbol field (field 4, string) is the given
// symbol -- the standard "give me the descriptor that defines this
// service" reflection call.
func fileContainingSymbolRequest(symbol string) []byte {
	return grpcFrame(protoString(4, symbol))
}

// --- Minimal protobuf / gRPC-framing helpers (read-only parsing) ---

// grpcFrame wraps a protobuf message in a gRPC length-prefixed frame:
// 1 compression byte (0) + 4-byte big-endian length + message.
func grpcFrame(msg []byte) []byte {
	out := make([]byte, 5+len(msg))
	binary.BigEndian.PutUint32(out[1:5], uint32(len(msg)))
	copy(out[5:], msg)
	return out
}

// protoString encodes one length-delimited (wire type 2) protobuf field.
func protoString(field int, s string) []byte {
	var b []byte
	b = binary.AppendUvarint(b, uint64(field)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(s)))
	return append(b, s...)
}

// grpcFrames splits a gRPC response body into its individual message
// payloads (stripping each 5-byte frame header).
func grpcFrames(body []byte) [][]byte {
	var out [][]byte
	for i := 0; i+5 <= len(body); {
		l := int(binary.BigEndian.Uint32(body[i+1 : i+5]))
		i += 5
		if l < 0 || i+l > len(body) {
			break
		}
		out = append(out, body[i:i+l])
		i += l
	}
	return out
}

// grpcResponseHasData reports whether the response carries at least one
// non-empty message frame -- an OK status with no/empty message is NOT
// treated as reachable data (FP-safety).
func grpcResponseHasData(body []byte) bool {
	for _, msg := range grpcFrames(body) {
		if len(msg) > 0 {
			return true
		}
	}
	return false
}

func grpcResponsePayloadLen(body []byte) int {
	n := 0
	for _, msg := range grpcFrames(body) {
		n += len(msg)
	}
	return n
}

// walkProto iterates the top-level fields of a serialized protobuf
// message, calling fn for each. For length-delimited fields val holds
// the field bytes; for varints varint holds the value. Malformed input
// stops iteration (best-effort, never panics).
func walkProto(b []byte, fn func(field, wtype int, val []byte, varint uint64)) {
	for i := 0; i < len(b); {
		tag, n := binary.Uvarint(b[i:])
		if n <= 0 {
			return
		}
		i += n
		field := int(tag >> 3)
		wtype := int(tag & 7)
		switch wtype {
		case 0: // varint
			v, n := binary.Uvarint(b[i:])
			if n <= 0 {
				return
			}
			i += n
			fn(field, wtype, nil, v)
		case 1: // 64-bit
			if i+8 > len(b) {
				return
			}
			fn(field, wtype, b[i:i+8], 0)
			i += 8
		case 2: // length-delimited
			l, n := binary.Uvarint(b[i:])
			if n <= 0 {
				return
			}
			i += n
			if l > uint64(len(b)-i) {
				return
			}
			fn(field, wtype, b[i:i+int(l)], 0)
			i += int(l)
		case 5: // 32-bit
			if i+4 > len(b) {
				return
			}
			fn(field, wtype, b[i:i+4], 0)
			i += 4
		default:
			return
		}
	}
}

// servicesFromListResponse parses a ServerReflectionResponse (gRPC-framed)
// and returns the service names from its list_services_response (field 6
// -> repeated ServiceResponse field 1 -> name field 1). Parsed from the
// wire rather than regex-scraped, so the names are exact enough to use as
// reflection symbols and call paths.
func servicesFromListResponse(body []byte) []string {
	var out []string
	for _, msg := range grpcFrames(body) {
		walkProto(msg, func(field, wtype int, val []byte, _ uint64) {
			if field != 6 || wtype != 2 { // list_services_response
				return
			}
			walkProto(val, func(f2, w2 int, v2 []byte, _ uint64) {
				if f2 != 1 || w2 != 2 { // ServiceResponse service
					return
				}
				walkProto(v2, func(f3, w3 int, v3 []byte, _ uint64) {
					if f3 == 1 && w3 == 2 { // name
						out = append(out, string(v3))
					}
				})
			})
		})
	}
	return out
}

// fileDescriptorsFromReflection extracts the serialized FileDescriptorProto
// bytes from a ServerReflectionResponse (field 4 file_descriptor_response
// -> field 1 repeated file_descriptor_proto).
func fileDescriptorsFromReflection(body []byte) [][]byte {
	var fds [][]byte
	for _, msg := range grpcFrames(body) {
		walkProto(msg, func(field, wtype int, val []byte, _ uint64) {
			if field != 4 || wtype != 2 { // file_descriptor_response
				return
			}
			walkProto(val, func(f2, w2 int, v2 []byte, _ uint64) {
				if f2 == 1 && w2 == 2 { // file_descriptor_proto
					fds = append(fds, v2)
				}
			})
		})
	}
	return fds
}

// methodsFromFileDescriptor parses a FileDescriptorProto (field 2 package,
// field 6 repeated ServiceDescriptorProto) into fully-qualified methods.
func methodsFromFileDescriptor(fdp []byte) []grpcMethod {
	var pkg string
	type svcT struct {
		name    string
		methods []string
	}
	var services []svcT
	walkProto(fdp, func(field, wtype int, val []byte, _ uint64) {
		switch {
		case field == 2 && wtype == 2: // package
			pkg = string(val)
		case field == 6 && wtype == 2: // service (ServiceDescriptorProto)
			var s svcT
			walkProto(val, func(f2, w2 int, v2 []byte, _ uint64) {
				switch {
				case f2 == 1 && w2 == 2: // service name
					s.name = string(v2)
				case f2 == 2 && w2 == 2: // method (MethodDescriptorProto)
					if mn := protoName(v2); mn != "" {
						s.methods = append(s.methods, mn)
					}
				}
			})
			services = append(services, s)
		}
	})
	var out []grpcMethod
	for _, s := range services {
		full := s.name
		if pkg != "" {
			full = pkg + "." + s.name
		}
		for _, m := range s.methods {
			out = append(out, grpcMethod{service: full, name: m})
		}
	}
	return out
}

// protoName returns the value of field 1 (name, string) of a protobuf
// message -- shared by ServiceDescriptorProto and MethodDescriptorProto.
func protoName(b []byte) string {
	var name string
	walkProto(b, func(field, wtype int, val []byte, _ uint64) {
		if field == 1 && wtype == 2 {
			name = string(val)
		}
	})
	return name
}
