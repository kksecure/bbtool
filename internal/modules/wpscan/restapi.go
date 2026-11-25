// This file adds an active check for the WordPress REST API's own
// unauthenticated user-listing endpoint (/wp-json/wp/v2/users) --
// distinct from wpscan's own username enumeration above (the classic
// ?author=1 redirect trick): a hardening plugin/rule that blocks the
// ?author= redirect commonly forgets this separate REST endpoint
// entirely, so it silently survives on an otherwise-"fixed" site. Real,
// disclosed HackerOne reports on this exact endpoint informed this
// check.
package wpscan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"bbtool/internal/httpproxy"
	"bbtool/internal/ratelimit"
	"bbtool/internal/rawreq"
)

type wpRESTUser struct {
	ID   int    `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// CheckRESTUserEnumeration GETs {baseURL}/wp-json/wp/v2/users
// (unauthenticated) and reports a Finding only when the response is a
// real, well-formed JSON array of user objects each carrying a
// non-empty slug (WordPress's own username field in this endpoint's
// output) -- never inferred from a 200 status alone, since a soft-404/
// catch-all app could return one for any path.
func CheckRESTUserEnumeration(ctx context.Context, baseURL string) (Finding, bool) {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	httpproxy.Apply(ctx, transport)
	client := &http.Client{Timeout: 15 * time.Second, Transport: ratelimit.WrapTransport(ctx, transport)}

	targetURL := strings.TrimRight(baseURL, "/") + "/wp-json/wp/v2/users"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return Finding{}, false
	}
	rawReq := rawreq.Capture(req)
	resp, err := client.Do(req)
	if err != nil {
		return Finding{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Finding{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return Finding{}, false
	}

	var users []wpRESTUser
	if json.Unmarshal(body, &users) != nil || len(users) == 0 {
		return Finding{}, false
	}
	slugs := make([]string, 0, len(users))
	for _, u := range users {
		if u.Slug == "" {
			continue
		}
		slugs = append(slugs, u.Slug)
	}
	if len(slugs) == 0 {
		return Finding{}, false
	}

	return Finding{
		Title:    "WordPress REST API leaks usernames unauthenticated (/wp-json/wp/v2/users)",
		Severity: SeverityInfo, Exploited: true,
		Description: fmt.Sprintf("An unauthenticated GET to %s returned %d real WordPress user account(s) -- confirmed by "+
			"parsing a well-formed JSON array of user objects, each carrying a real username (\"slug\"), not inferred from "+
			"a 200 status alone. This is a SEPARATE endpoint from the classic ?author=1 redirect trick -- a hardening "+
			"plugin/rule that blocks that redirect commonly forgets to also disable this REST endpoint, so it silently "+
			"survives on an otherwise-hardened site. These usernames narrow credential-stuffing/brute-force targets, "+
			"especially combined with any missing login rate-limiting or XML-RPC system.multicall amplification (see this "+
			"scan's own findings for those).", targetURL, len(slugs)),
		Evidence: "usernames: " + strings.Join(slugs, ", "),
		URL:      targetURL, RawRequest: rawReq,
	}, true
}
