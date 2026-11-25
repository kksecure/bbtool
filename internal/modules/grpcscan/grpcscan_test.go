package grpcscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// TestListServicesRequestFraming locks in the gRPC wire framing of the
// reflection ListServices("*") request: a 5-byte gRPC frame prefix
// (uncompressed, length 3) + the protobuf for field 7 (list_services,
// wire type 2) carrying "*".
func TestListServicesRequestFraming(t *testing.T) {
	want := []byte{0x00, 0x00, 0x00, 0x00, 0x03, 0x3A, 0x01, 0x2A}
	if !bytes.Equal(listServicesRequest, want) {
		t.Errorf("listServicesRequest = % x, want % x", listServicesRequest, want)
	}
	// The declared length prefix must match the protobuf payload length.
	declared := int(listServicesRequest[4])
	if declared != len(listServicesRequest)-5 {
		t.Errorf("length prefix %d != payload length %d", declared, len(listServicesRequest)-5)
	}
}

func TestExtractServices(t *testing.T) {
	// A reflection response body carries dotted service names as protobuf
	// strings surrounded by framing bytes.
	body := []byte("\x00\x1f\n\x1dgrpc.reflection.v1.ServerReflection\x12\nmyapp.v1.Users")
	got := extractServices(body)
	found := map[string]bool{}
	for _, s := range got {
		found[s] = true
	}
	if !found["grpc.reflection.v1.ServerReflection"] {
		t.Errorf("expected the reflection service name in %v", got)
	}
	if !found["myapp.v1.Users"] {
		t.Errorf("expected myapp.v1.Users in %v", got)
	}
}

func TestHostPortFor(t *testing.T) {
	u, _ := url.Parse("https://api.example.com/v1")
	if got := hostPortFor(u, false); got != "api.example.com:443" {
		t.Errorf("tls host:port = %q", got)
	}
	if got := hostPortFor(u, true); got != "api.example.com:80" {
		t.Errorf("cleartext host:port = %q", got)
	}
	u2, _ := url.Parse("http://svc.internal:50051/")
	if got := hostPortFor(u2, true); got != "svc.internal:50051" {
		t.Errorf("explicit cleartext port = %q", got)
	}
}

func TestIsReadShapedMethod(t *testing.T) {
	read := []string{"ListUsers", "GetAccount", "QueryOrders", "ReadFile", "FetchConfig", "DescribeCluster", "SearchItems"}
	for _, m := range read {
		if !isReadShapedMethod(m) {
			t.Errorf("%q should be read-shaped", m)
		}
	}
	write := []string{"CreateUser", "UpdateAccount", "DeleteOrder", "SetConfig", "RemoveItem", "PutObject", "AddMember",
		"WriteFile", "ModifyRule", "InsertRow", "DropTable", "ResetPassword", "SendPayment", "PayInvoice", "TransferFunds",
		"GetOrCreateSession", "GetSettings"} // the last two contain write verbs -> conservatively skipped
	for _, m := range write {
		if isReadShapedMethod(m) {
			t.Errorf("%q must NOT be treated as read-shaped (state-changing / contains a write verb)", m)
		}
	}
}

// pbField encodes one length-delimited (wire type 2) protobuf field.
func pbField(field int, val []byte) []byte {
	var b []byte
	b = binary.AppendUvarint(b, uint64(field)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(val)))
	return append(b, val...)
}

// fakeGRPCHandler serves just enough gRPC + Server Reflection to drive the
// active-invoke path: ListServices and FileContainingSymbol over
// ServerReflectionInfo, plus one read method (ListWidgets) and one write
// method (CreateWidget). When exploitable, ListWidgets returns real data
// with grpc-status 0; otherwise it returns PermissionDenied (7). The write
// method must never be invoked -- doing so fails the test.
func fakeGRPCHandler(t *testing.T, exploitable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		write := func(msg []byte, status int) {
			w.WriteHeader(http.StatusOK)
			if msg != nil {
				w.Write(grpcFrame(msg))
			}
			w.Header().Set("Grpc-Status", strconv.Itoa(status))
		}
		path := r.URL.Path
		switch {
		case strings.HasSuffix(path, "/ServerReflectionInfo"):
			frames := grpcFrames(body)
			if len(frames) == 0 {
				write(nil, 3)
				return
			}
			isList := false
			walkProto(frames[0], func(field, wtype int, val []byte, _ uint64) {
				if field == 7 && wtype == 2 { // list_services
					isList = true
				}
			})
			if isList {
				write(listServicesResp(), 0)
			} else {
				write(fileDescriptorResp(), 0)
			}
		case strings.HasSuffix(path, "/ListWidgets"):
			if exploitable {
				write([]byte{0x0a, 0x03, 'a', 'b', 'c'}, 0) // non-empty protobuf message + OK
			} else {
				write(nil, 7) // PermissionDenied, no data
			}
		case strings.HasSuffix(path, "/CreateWidget"):
			t.Errorf("scanner invoked a WRITE-shaped method: %s", path)
			write(nil, 7)
		default:
			write(nil, 12) // UNIMPLEMENTED
		}
	}
}

// listServicesResp: ServerReflectionResponse{ list_services_response(6) {
// service(1) { name(1) } ... } }.
func listServicesResp() []byte {
	svc := func(name string) []byte { return pbField(1, pbField(1, []byte(name))) }
	var list []byte
	list = append(list, svc("testpkg.v1.Widgets")...)
	list = append(list, svc("grpc.reflection.v1.ServerReflection")...)
	return pbField(6, list)
}

// fileDescriptorResp: ServerReflectionResponse{ file_descriptor_response(4)
// { file_descriptor_proto(1) = FileDescriptorProto } } describing service
// testpkg.v1.Widgets with a read (ListWidgets) and a write (CreateWidget).
func fileDescriptorResp() []byte {
	svc := pbField(1, []byte("Widgets")) // ServiceDescriptorProto.name
	svc = append(svc, pbField(2, pbField(1, []byte("ListWidgets")))...)
	svc = append(svc, pbField(2, pbField(1, []byte("CreateWidget")))...)
	fdp := pbField(1, []byte("widgets.proto"))             // FileDescriptorProto.name
	fdp = append(fdp, pbField(2, []byte("testpkg.v1"))...) // .package
	fdp = append(fdp, pbField(6, svc)...)                  // .service
	return pbField(4, pbField(1, fdp))
}

func TestAggressiveUnauthInvoke_ExploitedOnDataReturn(t *testing.T) {
	srv := httptest.NewUnstartedServer(fakeGRPCHandler(t, true))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	findings := Test(context.Background(), srv.URL, true, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited true when an unauth read method returns data, got %+v", findings[0])
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("expected medium severity on confirmed unauth data access, got %q", findings[0].Severity)
	}
	if !strings.Contains(findings[0].Evidence, "/testpkg.v1.Widgets/ListWidgets") {
		t.Errorf("expected evidence to name the invoked read method, got %q", findings[0].Evidence)
	}
}

func TestAggressiveUnauthInvoke_PermissionDeniedNotExploited(t *testing.T) {
	srv := httptest.NewUnstartedServer(fakeGRPCHandler(t, false))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	findings := Test(context.Background(), srv.URL, true, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Errorf("a PermissionDenied unauth call must NOT be marked Exploited, got %+v", findings[0])
	}
	if findings[0].Severity != SeverityLow {
		t.Errorf("expected the plain reflection finding (low), got %q", findings[0].Severity)
	}
}

// TestAggressiveOff_NoInvocation: aggressive=false must behave exactly as
// before -- reflection reported, nothing invoked, nothing Exploited (even
// though the server would return data for an unauth read).
func TestAggressiveOff_NoInvocation(t *testing.T) {
	srv := httptest.NewUnstartedServer(fakeGRPCHandler(t, true))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	findings := Test(context.Background(), srv.URL, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Exploited {
		t.Errorf("aggressive=false must never invoke/exploit, got %+v", findings[0])
	}
}
