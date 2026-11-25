package ssrf

import (
	"context"
	"fmt"

	"bbtool/internal/oob"
)

// testBlindOOB attempts the one SSRF technique that needs no visible
// response at all: point the parameter at a real, externally-observable
// OOB callback host and ask a real OOB provider (Burp Collaborator
// today -- see internal/oob's own doc comment for why detection code
// here never depends on which provider is actually wired in) whether
// the target server actually made an outbound request to it. This is
// the only way this package can ever catch a genuinely BLIND SSRF: one
// where the target fetches attacker-controlled content but reflects no
// part of the response or error back to the client, so none of this
// package's other techniques (metadata/file-read/blacklist-bypass
// content matching, all of which need something to read back) can see
// it at all.
//
// Only ever attempted when confirmer is non-nil -- no OOB provider
// configured (the common case when Burp isn't running) means zero
// behavior change, exactly like log4shell/wpxmlrpc's identical
// confirmer==nil short-circuit. Callers only reach this after every
// content-based technique for the same parameter has already failed to
// confirm anything -- a parameter already proven vulnerable via real
// content needs no further proof.
//
// A negative OOB result (no interaction observed) is not reported at
// all -- there is no honest weaker finding to fall back to here the way
// log4shell has a timing-only hedge; a parameter that produces no
// visible content difference AND no real outbound callback has produced
// no evidence of anything. This mirrors log4shell's own resolveTimingHit
// SUPPRESS behavior and this project's standing no-false-positives-by-
// design rule: a real negative OOB check is stronger evidence of "not
// vulnerable" than silence would be, never just a weaker positive.

// oobConfirmOrDrop turns a precondition-only signal into a strict
// pass/fail: the caller reached here because a weak precondition matched
// (e.g. a non-HTTP scheme wasn't rejected the way an obviously-invalid
// one is), but that precondition PROVES NOTHING on its own -- it fires
// just as readily on an ordinary parameter the app merely reflects
// (tracking/marketing params like at_campaign/trk/utm_* are the live FP
// class this was added for: boursobank, 2026-11-18, ~34 "may accept
// gopher://" findings on pure tracking params). So instead of emitting
// an unproven "verify manually" finding, this attempts a real OOB
// callback on the same parameter: a received callback is a genuine blind
// SSRF (reported Critical/Exploited:true), and ANYTHING else -- no
// callback, or no OOB provider configured -- reports NOTHING. No
// unproven precondition is ever surfaced as a finding, matching this
// project's standing "don't report a precondition you can't confirm"
// rule (see rscdos's fingerprint-only correction and h2smuggling's
// redirect-only suppression).
func oobConfirmOrDrop(ctx context.Context, confirmer oob.Confirmer, paramName string, get func(string) (fetchResult, string, error), onAttempt func(string)) []Finding {
	if oobF := testBlindOOB(ctx, confirmer, paramName, get, onAttempt); oobF != nil {
		return []Finding{*oobF}
	}
	return nil
}

func testBlindOOB(ctx context.Context, confirmer oob.Confirmer, paramName string, get func(string) (fetchResult, string, error), onAttempt func(string)) *Finding {
	if confirmer == nil {
		return nil
	}
	var testURL string
	confirmed, detail, err := confirmer.Confirm(ctx, func(host string) error {
		if onAttempt != nil {
			onAttempt("trying blind SSRF OOB callback in parameter " + paramName)
		}
		_, u, sendErr := get("http://" + host + "/")
		testURL = u
		return sendErr
	})
	if err != nil || !confirmed {
		return nil
	}
	return &Finding{
		Title:       "Blind SSRF confirmed via real OOB callback",
		Severity:    SeverityCritical,
		Description: fmt.Sprintf("Setting the %q parameter to a URL pointing at an external, attacker-controlled host caused the server to make a real outbound request to it -- confirmed via an actual observed interaction, not a timing guess or reflected content. This proves the server performs a genuine server-side fetch of attacker-supplied URLs, even though no part of the response was ever reflected back to the client (a genuinely blind SSRF).\n\nReal OOB interaction: %s", paramName, detail),
		Evidence:    detail,
		URL:         testURL,
		Exploited:   true,
	}
}
