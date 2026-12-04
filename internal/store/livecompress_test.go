package store

import (
	"bytes"
	"strings"
	"testing"
)

func TestPackBodyRoundTrip(t *testing.T) {
	html := []byte("<html>" + strings.Repeat("<div class=row>same markup again</div>", 2000) + "</html>")
	cases := map[string][]byte{
		"empty":        {},
		"small":        []byte("ok"),
		"html":         html,
		"looks-packed": append(append([]byte{}, bodyMagic...), []byte("raw bytes that only look packed")...),
		"incompressible": func() []byte {
			b := make([]byte, 4096)
			for i := range b {
				b[i] = byte(i*7919 ^ i>>3)
			}
			return b
		}(),
	}
	for name, in := range cases {
		packed := packBody(in)
		if got := unpackBody(packed); !bytes.Equal(got, in) {
			t.Errorf("%s: round trip changed the body (len %d -> %d)", name, len(in), len(got))
		}
	}
	if p := packBody(html); len(p)*5 > len(html) {
		t.Errorf("html compressed only to %d of %d bytes", len(p), len(html))
	}
	// Rows written before compression existed are returned unchanged.
	if got := unpackBody(html); !bytes.Equal(got, html) {
		t.Error("an old uncompressed row was altered on read")
	}
}
