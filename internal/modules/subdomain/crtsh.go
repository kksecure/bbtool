package subdomain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
)

type crtshEntry struct {
	NameValue string `json:"name_value"`
}

// queryCrtSh looks up domain in crt.sh's certificate-transparency log (a
// plain HTTPS GET, no install or API key needed) and calls add for every
// hostname found in matching certificates' subject/SAN fields. A single
// crt.sh row's name_value often contains several newline-separated SANs
// (sometimes including hosts belonging to OTHER domains that share the
// same certificate) -- each line is split out and normalizeHost (called
// from add) drops anything that isn't domain itself or a genuine
// subdomain of it.
//
// Routed through the same proxy-aware transport as every other HTTP call
// in bbtool (httpproxy.Apply) so this respects a configured upstream/
// Burp proxy exactly like probe/nuclei do.
func queryCrtSh(ctx context.Context, domain string, add func(host string)) error {
	// crt.sh can be slow (or, for very busy domains, return a
	// multi-megabyte response) -- bounded independently of subfinder's
	// own budget so a slow crt.sh response can never stretch recon
	// beyond subfinder's ~4-minute cap.
	qCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	reqURL := "https://crt.sh/?q=" + url.QueryEscape("%."+domain) + "&output=json"
	req, err := http.NewRequestWithContext(qCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return fmt.Errorf("crt.sh: build request: %w", err)
	}

	transport := &http.Transport{ResponseHeaderTimeout: 20 * time.Second}
	httpproxy.Apply(qCtx, transport)
	client := &http.Client{Timeout: 30 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("crt.sh: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("crt.sh: unexpected status %d", resp.StatusCode)
	}

	// crt.sh's JSON output for a busy domain can run several MB; capped
	// well above any real response so a malformed/huge reply can't
	// balloon memory.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("crt.sh: reading response: %w", err)
	}

	var entries []crtshEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return fmt.Errorf("crt.sh: decoding response: %w", err)
	}

	for _, e := range entries {
		for _, line := range strings.Split(e.NameValue, "\n") {
			add(line)
		}
	}
	return nil
}
