package oob

import "context"

// Composite combines several OOB providers into one Confirmer that tries
// them in order and uses the first one that actually WORKS. It exists so
// a scan can prefer Burp Collaborator when the operator has Burp running
// AND transparently fall back to bbtool's own native DNS/HTTP canary
// listener (internal/oob/native) when Burp isn't -- without any detection
// module knowing which provider answered.
//
// Ordering semantics: for each provider, Confirm calls its Confirm once.
// A provider that returns an error (it could not be used at all -- e.g.
// Burp's MCP endpoint isn't reachable) is skipped and the NEXT provider
// is tried. The first provider that runs WITHOUT a usage error -- whether
// it observed a real callback (confirmed=true) or legitimately observed
// none (confirmed=false) -- is authoritative, and its result is returned
// as-is. Only when every provider errored does Composite return that last
// error. This deliberately does NOT re-issue the payload against a second
// provider after a clean negative: a provider that successfully listened
// and saw nothing is a real "no interaction" result, and a typical deploy
// has exactly one usable provider anyway, so re-firing would only double
// the target traffic for no added proof.
//
// Composite never weakens FP-safety: it only ever relays a provider's own
// confirmed/detail, which each provider sets to true only on a real,
// token-matched interaction.
func Composite(providers ...Confirmer) Confirmer {
	nonNil := make([]Confirmer, 0, len(providers))
	for _, p := range providers {
		if p != nil {
			nonNil = append(nonNil, p)
		}
	}
	switch len(nonNil) {
	case 0:
		// Return an untyped nil interface so callers' `confirmer == nil`
		// short-circuits (every blind/OOB check skips cleanly) behave
		// exactly as when no provider is configured.
		return nil
	case 1:
		return nonNil[0]
	default:
		return &composite{providers: nonNil}
	}
}

type composite struct{ providers []Confirmer }

func (c *composite) Confirm(ctx context.Context, send func(host string) error) (bool, string, error) {
	var lastErr error
	for _, p := range c.providers {
		confirmed, detail, err := p.Confirm(ctx, send)
		if err != nil {
			lastErr = err
			continue
		}
		return confirmed, detail, nil
	}
	return false, "", lastErr
}
