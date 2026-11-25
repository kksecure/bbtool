package reverseip

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
)

type shodanInternetDBResponse struct {
	Hostnames []string `json:"hostnames"`
	Domains   []string `json:"domains"`
}

// queryShodanInternetDB calls Shodan's free, keyless InternetDB API
// (https://internetdb.shodan.io/<ip>), which returns a short summary of
// Shodan's own passive-scan data for ip including every hostname and
// registrable domain it has observed -- a genuinely free, no-signup
// service (unlike Shodan's main search API, which needs a paid key),
// used here purely as a SECOND, independent source alongside
// hackertarget.com so one source being unavailable, rate-limited, or
// simply not having indexed a given IP never means Discover finds
// nothing at all.
func queryShodanInternetDB(ctx context.Context, ip string) ([]string, error) {
	qCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(qCtx, http.MethodGet, "https://internetdb.shodan.io/"+ip, nil)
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

	// A 404 from this specific API means "Shodan has no data for this
	// IP at all" -- a normal, expected outcome (most IPs have never
	// been scanned), not a real error worth surfacing as one.
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	var data shodanInternetDBResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}

	hosts := make([]string, 0, len(data.Hostnames)+len(data.Domains))
	hosts = append(hosts, data.Hostnames...)
	hosts = append(hosts, data.Domains...)
	return hosts, nil
}
