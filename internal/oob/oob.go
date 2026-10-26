// Package oob defines the shared interface bbtool's blind/timing-based
// detection checks (log4shell's JNDI timing, wpxmlrpc's pingback
// timing, and any future one) use to get a REAL, definitive
// confirmation instead of an ambiguous timing guess -- the same
// upgrade a human tester gets by manually checking a real Burp
// Collaborator or interactsh instance.
//
// This project's own timing-only checks are honest about their limit
// (see log4shell.go and wpxmlrpc.go's own doc comments): a reproduced
// delay only proves *something* attempted an outbound connection,
// never that it was specifically the technique being tested for -- a
// WAF/security-scanner egress check reproduces the identical signal.
// Confirmed live (2026-09-08, staging.expertwitnessgateway.co.uk): a
// real Collaborator check on a timing-flagged log4shell finding showed
// zero interactions of any kind, proving that specific finding was a
// false positive the timing signal alone couldn't rule out.
//
// Kept as a small, provider-agnostic interface rather than a concrete
// Burp/interactsh type so a detection module never depends on which
// OOB provider is actually wired in (internal/mcpclient's Burp
// Collaborator client today; nothing stops a future interactsh-backed
// implementation from satisfying the same interface unchanged).
package oob

import "context"

// Confirmer generates a real, externally-observable callback host,
// gives a caller a chance to trigger a genuine interaction with it via
// send, then reports whether one actually arrived.
type Confirmer interface {
	// Confirm generates a fresh callback host/domain, calls send with
	// it (send should embed the host in a real payload of the
	// caller's own technique shape and issue the request), waits a
	// reasonable interval for an asynchronous callback to arrive, then
	// reports whether a real interaction was observed. detail
	// describes the real interaction (its type/source/timestamp) when
	// confirmed is true, suitable as evidence -- never fabricated when
	// confirmed is false. err is only for a real failure to use the
	// OOB provider itself (e.g. lost connection), distinct from a
	// legitimate "no interaction arrived" result.
	Confirm(ctx context.Context, send func(host string) error) (confirmed bool, detail string, err error)
}
