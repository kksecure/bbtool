// Package autoregister actively detects registration/signup forms and
// completes them with a real, freshly generated disposable email
// address and a freshly generated password -- so an app that's only
// reachable behind a login can actually be reached at all during a
// scan, and so the operator gets a real, working set of credentials
// back in the findings to keep testing with by hand.
//
// The disposable email provider is Mailinator's own public inbox
// system (mailinator.com), per explicit user request: ANY
// "<anything>@mailinator.com" address is a real, live mailbox with no
// signup/API key required -- that's the whole point of the service,
// every public inbox is readable by anyone who knows its exact local
// part, which is why the local part is a long random token (see
// NewDisposableEmail) rather than something guessable. Verified live
// against Mailinator's own public v2 API (no undocumented/guessed
// shape): GET .../domains/public/inboxes/{name} lists messages,
// GET .../domains/public/messages/{id} returns the full parsed
// MIME parts (see mailinatorMessageDetail).
package autoregister

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// mailinatorDomain is the public, no-signup-needed disposable-mail
// domain this package uses -- explicitly requested by the user
// (alongside yopmail.com/temp-mail.org as alternatives); Mailinator was
// chosen because its API was verified live to actually work with zero
// authentication (see the package doc comment), unlike some other free
// providers whose public endpoints have gone dark or now require a key.
const mailinatorDomain = "mailinator.com"

// mailinatorAPIBase is Mailinator's real, documented v2 REST API base
// for its PUBLIC (no-auth) domain -- confirmed live via a real request
// during development, not guessed: GET {base}/inboxes/{name} returns
// {"msgs":[{"id":...,"subject":...,"from":...,"time":...}, ...]}, and
// GET {base}/messages/{id} returns the full message including its
// "parts" (each with its own "headers" and raw "body").
const mailinatorAPIBase = "https://api.mailinator.com/api/v2/domains/public"

// NewDisposableEmail returns a fresh, random @mailinator.com local part
// and the full address built from it. The local part must be
// unguessable (12 hex chars from crypto/rand, same entropy this
// project's other per-scan markers already use -- see uploadtest's own
// randomMarker) because a Mailinator public inbox has no access control
// of its own beyond obscurity: anyone who learns the exact local part
// can read this inbox too.
func NewDisposableEmail() (localPart, email string) {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	localPart = "bbtool" + hex.EncodeToString(b)
	return localPart, localPart + "@" + mailinatorDomain
}

type mailinatorMsgSummary struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	From    string `json:"from"`
	Time    int64  `json:"time"`
}

type mailinatorInboxResponse struct {
	Msgs []mailinatorMsgSummary `json:"msgs"`
}

type mailinatorPart struct {
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type mailinatorMessageDetail struct {
	Parts []mailinatorPart `json:"parts"`
}

func fetchInbox(ctx context.Context, client *http.Client, localPart string) (mailinatorInboxResponse, error) {
	var out mailinatorInboxResponse
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mailinatorAPIBase+"/inboxes/"+url.PathEscape(localPart), nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = json.Unmarshal(body, &out) // a malformed/unexpected response just yields an empty inbox, not an error -- polling simply retries
	return out, nil
}

func fetchMessageBody(ctx context.Context, client *http.Client, msgID string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mailinatorAPIBase+"/messages/"+url.PathEscape(msgID), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	var detail mailinatorMessageDetail
	if err := json.Unmarshal(raw, &detail); err != nil {
		return "", err
	}
	var combined strings.Builder
	for _, p := range detail.Parts {
		combined.WriteString(p.Body)
		combined.WriteString("\n")
	}
	return combined.String(), nil
}

// linkRe matches any http(s) URL appearing in an email body (HTML or
// plain text alike -- Mailinator's own parts already give us the raw
// MIME part bodies, no separate HTML-vs-text handling needed since a
// link looks the same either way).
var linkRe = regexp.MustCompile(`https?://[^\s"'<>\\]+`)

// verificationKeywordRe matches a candidate link that plausibly IS the
// account-verification/confirmation link itself, rather than some other
// unrelated link the same email happens to contain (a logo image, a
// "visit our site" footer link, a social-media icon).
var verificationKeywordRe = regexp.MustCompile(`(?i)verify|confirm|activate|validation|token=|code=|welcome|onboard`)

// nonVerificationKeywordRe rules a candidate OUT even when it also
// matches verificationKeywordRe -- a real unsubscribe link routinely
// contains wording like "confirm you want to unsubscribe", and a
// tracking-pixel/open-beacon URL (mailinatorPart bodies include these
// raw, same as any other real HTML email) is never something worth
// following.
var nonVerificationKeywordRe = regexp.MustCompile(`(?i)unsubscribe|/open\?|/track|beacon|opt-?out|list-manage`)

// extractVerificationLink returns the best-guess verification/
// confirmation link in body: the first link matching
// verificationKeywordRe (and not nonVerificationKeywordRe), or --
// failing that -- the first plain http(s) link at all that isn't itself
// an unsubscribe/tracking link, since plenty of real confirmation emails
// use plain "Click here" wording with no keyword in the URL itself.
// Returns "" when body contains no usable link.
func extractVerificationLink(body string) string {
	links := linkRe.FindAllString(body, -1)
	var fallback string
	for _, l := range links {
		l = strings.TrimRight(l, `.,)"'`)
		if nonVerificationKeywordRe.MatchString(l) {
			continue
		}
		if verificationKeywordRe.MatchString(l) {
			return l
		}
		if fallback == "" {
			fallback = l
		}
	}
	return fallback
}

// pollInterval/pollTimeout bound PollForVerificationLink -- a real
// verification email typically arrives within seconds; 45s total gives
// real margin for a slower mail queue without stalling a whole scan
// phase waiting on an email that may never come (many registration
// flows don't require email verification to activate the account at
// all, in which case the generated credentials are still immediately
// usable -- see register.go's Attempt, which always reports them either
// way).
const (
	pollInterval = 5 * time.Second
	pollTimeout  = 45 * time.Second
)

// PollForVerificationLink polls localPart's Mailinator inbox for a new
// message and extracts a best-guess verification link from it, bounded
// by pollTimeout. Best-effort: a timeout with nothing found is a normal,
// expected outcome (see pollTimeout's own doc comment), not an error.
func PollForVerificationLink(ctx context.Context, client *http.Client, localPart string, onEvent func(string)) (link string, rawEmailBody string, found bool) {
	deadline := time.Now().Add(pollTimeout)
	for {
		if ctx.Err() != nil {
			return "", "", false
		}
		inbox, err := fetchInbox(ctx, client, localPart)
		if err == nil {
			for _, m := range inbox.Msgs {
				body, ferr := fetchMessageBody(ctx, client, m.ID)
				if ferr != nil {
					continue
				}
				if l := extractVerificationLink(body); l != "" {
					return l, body, true
				}
			}
		}
		if time.Now().After(deadline) {
			return "", "", false
		}
		if onEvent != nil {
			onEvent("waiting for a verification email at " + localPart + "@" + mailinatorDomain + "...")
		}
		select {
		case <-ctx.Done():
			return "", "", false
		case <-time.After(pollInterval):
		}
	}
}
