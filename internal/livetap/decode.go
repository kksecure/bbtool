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

// ReqHeader returns one header from the captured request ("" if absent).
func (e *Entry) ReqHeader(name string) string { return headerValue(e.ReqHeaders, name) }

// RespHeaderPairs returns the captured response headers in order, one
// pair per header line (repeated headers such as Set-Cookie stay
// separate), plus the status code from the status line (0 if unparsable).
func (e *Entry) RespHeaderPairs() (status int, pairs [][2]string) {
	lines := strings.Split(e.RespHeaders, "\r\n")
	if len(lines) > 0 {
		// "HTTP/1.1 200 OK"
		if f := strings.Fields(lines[0]); len(f) >= 2 {
			n := 0
			for _, c := range f[1] {
				if c < '0' || c > '9' {
					n = 0
					break
				}
				n = n*10 + int(c-'0')
			}
			status = n
		}
		lines = lines[1:]
	}
	for _, line := range lines {
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(k) == "" {
			continue
		}
		pairs = append(pairs, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
	}
	return status, pairs
}
