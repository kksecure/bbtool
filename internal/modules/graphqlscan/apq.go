// This file covers Automatic Persisted Queries (APQ): a common
// misconception treats APQ as a safelist (only pre-approved query
// hashes ever execute), but in most Apollo-style deployments it's
// purely a bandwidth optimization -- sending the full query string
// right after a "PersistedQueryNotFound" response makes the server
// execute (and cache) it anyway, arbitrary operation included.
package graphqlscan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"bbtool/internal/rawreq"
)

func randomHash64() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000000000000000000000000000000000000000000000000000"
	}
	return hex.EncodeToString(b)
}

// TestPersistedQueryBypass sends an APQ request carrying only a
// (deliberately unknown, random) sha256Hash and no query string -- the
// correct, safe behavior is to reject it. If the server instead reports
// "PersistedQueryNotFound", this retries the SAME request with a real
// `query` field attached alongside the hash; a server that executes it
// then and there confirms APQ here is not acting as a safelist at all
// -- arbitrary operations, not just pre-registered ones, still reach
// the resolver. Only ever sends the harmless `{__typename}` query.
func TestPersistedQueryBypass(ctx context.Context, endpointURL string) Finding {
	hash := randomHash64()
	probeBody := fmt.Sprintf(`{"operationName":"bbtoolAPQProbe","variables":null,"extensions":{"persistedQuery":{"version":1,"sha256Hash":"%s"}}}`, hash)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewBufferString(probeBody))
	if err != nil {
		return Finding{}
	}
	req.Header.Set("Content-Type", "application/json")
	rawReq1 := rawreq.Capture(req)
	resp, err := newClient(ctx).Do(req)
	if err != nil {
		return Finding{}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	resp.Body.Close()
	if !containsPersistedQueryNotFound(body) {
		return Finding{} // doesn't speak APQ at all, or handles the unknown hash some other way
	}

	fullBody := fmt.Sprintf(`{"operationName":"bbtoolAPQProbe","variables":null,"query":"query bbtoolAPQProbe{__typename}","extensions":{"persistedQuery":{"version":1,"sha256Hash":"%s"}}}`, hash)
	req2, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewBufferString(fullBody))
	if err != nil {
		return Finding{}
	}
	req2.Header.Set("Content-Type", "application/json")
	rawReq2 := rawreq.Capture(req2)
	resp2, err := newClient(ctx).Do(req2)
	if err != nil {
		return Finding{}
	}
	defer resp2.Body.Close()
	body2, err := io.ReadAll(io.LimitReader(resp2.Body, 8*1024))
	if err != nil {
		return Finding{}
	}
	if !isSuccessfulGraphQLResponse(body2) {
		return Finding{}
	}

	return Finding{
		Title:    "Automatic Persisted Queries is not a safelist here",
		Severity: SeverityLow, Exploited: true,
		Description: "Sending an unknown persisted-query hash correctly got \"PersistedQueryNotFound\" back -- but resending " +
			"the same request with a full `query` string attached alongside that hash executed it immediately and " +
			"successfully. This confirms APQ here is a bandwidth/latency optimization only, not an access-control " +
			"boundary: any arbitrary query/mutation the schema allows is still reachable on the FIRST request as long as " +
			"the full query text is included, regardless of the hash. If this endpoint is meant to only ever run a " +
			"pre-approved set of operations, that needs a real persisted-query allowlist that rejects any request " +
			"carrying a raw `query` field, not just APQ's own caching behavior.",
		Evidence: "probe: " + string(body) + " | full-query retry: " + string(body2),
		URL:      endpointURL, RawRequest: rawReq1 + "\n---\n" + rawReq2,
	}
}

func containsPersistedQueryNotFound(body []byte) bool {
	var parsed struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	for _, e := range parsed.Errors {
		if e.Message == "PersistedQueryNotFound" {
			return true
		}
	}
	return false
}
