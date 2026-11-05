package grpcscan

import (
	"bytes"
	"net/url"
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
