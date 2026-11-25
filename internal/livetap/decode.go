package livetap

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
)

// maxDecoded bounds how much a captured (possibly truncated) compressed
// body may expand to for display.
const maxDecoded = 512 << 10

// DecodedRespBody returns the captured response body with its
// Content-Encoding undone for display. The tap forwards bodies
// untouched (still compressed); only this display copy is decoded. A
// truncated capture decodes as far as its bytes go.
func (e *Entry) DecodedRespBody() []byte {
	enc := strings.ToLower(headerValue(e.RespHeaders, "Content-Encoding"))
	var r io.Reader
	switch strings.TrimSpace(enc) {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(e.RespBody))
		if err != nil {
			return e.RespBody
		}
		r = zr
	case "deflate":
		r = flate.NewReader(bytes.NewReader(e.RespBody))
	case "br":
		r = brotli.NewReader(bytes.NewReader(e.RespBody))
	default:
		return e.RespBody
	}
	out, _ := io.ReadAll(io.LimitReader(r, maxDecoded))
	if len(out) == 0 {
		return e.RespBody
	}
	return out
}

// headerValue finds a header in the rendered header text (first line is
// the status/request line).
func headerValue(text, name string) string {
	for _, line := range strings.Split(text, "\r\n")[1:] {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
