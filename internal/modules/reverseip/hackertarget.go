package reverseip

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
)

// queryHackerTarget calls hackertarget.com's free, keyless reverse-IP
// API and returns every hostname it lists for ip -- plain text, one
// hostname per line. Free usage is rate-limited (20 queries/day per
// source IP as of this package's own research); a rate-limit response
// comes back as HTTP 200 with a human-readable error STRING in the
// body rather than a non-200 status or structured error, so that shape
// is detected explicitly below rather than only checking status code.
func queryHackerTarget(ctx context.Context, ip string) ([]string, error) {
	qCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	reqURL := "https://api.hackertarget.com/reverseiplookup/?q=" + url.QueryEscape(ip)
	req, err := http.NewRequestWithContext(qCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	transport := &http.Transport{ResponseHeaderTimeout: 15 * time.Second}
	httpproxy.Apply(qCtx, transport)
	client := &http.Client{Timeout: 20 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	text := strings.TrimSpace(string(body))

	// HackerTarget's own documented error shapes: "error check your api
	// quota" (daily limit hit), "API count exceeded", or a plain "No
	// records found" for an IP with nothing to report -- none of these
	// are real hostnames, and misreading one as a found domain would be
	// exactly the false-positive class this whole package exists to
	// avoid.
	lower := strings.ToLower(text)
	if strings.Contains(lower, "error") || strings.Contains(lower, "api count exceeded") {
		return nil, fmt.Errorf("%s", text)
	}
	if text == "" || strings.Contains(lower, "no records") || strings.Contains(lower, "no dns") {
		return nil, nil
	}

	var hosts []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			hosts = append(hosts, line)
		}
	}
	return hosts, nil
}
