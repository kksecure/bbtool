// Package correlate is bbtool's cross-finding correlation engine: it
// takes a secret/credential this scan itself already found (a leaked
// AWS/Stripe/GitHub/Slack/SendGrid key from secretscan or gitsecrets, a
// cracked JWT HMAC secret from jwtscan) and actively tries reusing it
// against every OTHER asset (login form, API endpoint, page) discovered
// anywhere in the same scan -- turning a passive "secret found" (Low:
// information disclosure) into a confirmed "secret grants real access"
// (Critical, Exploited=true) wherever that's genuinely reproducible.
//
// Every hardcoded chain bbtool had before this package (blindsqli's
// sqlmap auto-fire, an exposed .git triggering gitsecrets, a GraphQL
// match triggering its own fingerprint battery -- see scan.go) fires
// exactly once, at the single point in one scan phase where the
// triggering finding happened to be produced. That's fine when the
// trigger and its target are discovered in the same place at the same
// time, but a secret and the asset it could unlock are routinely found
// in completely different phases, hosts, or minutes apart (a JS-mined
// endpoint discovered after PhaseVuln has already moved on, a login
// form crawled on a different host than the one the secret leaked
// from). This package's Bus instead ACCUMULATES every secret/JWT-
// secret/asset signal for the life of the scan and reacts in both
// directions on every new arrival -- a newly found secret is tried
// against every asset already known, and a newly found asset is tried
// against every secret already known -- so ordering and phase timing
// never matter.
//
// False-positive discipline is the same standard the rest of bbtool
// holds itself to (see the project's own "no false positives by
// design" rule): a cloud-provider credential check is confirmed only
// by that provider's own unambiguous identity-endpoint response (never
// a guess), and a login-form/API-key/JWT reuse attempt is confirmed
// only against a genuine, reproduced-twice authenticated-vs-not
// difference -- see reactions.go's doc comments for exactly how each
// one avoids trusting a single ambiguous signal.
package correlate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"sync"

	"bbtool/internal/htmlform"
)

// AssetKind classifies what an AssetSignal actually is, so a reaction
// knows which reuse technique even applies -- trying a leaked password
// against a static image is meaningless, but a login form or API
// endpoint is exactly what a leaked credential is for.
type AssetKind string

const (
	KindLoginForm       AssetKind = "login_form"
	KindAPIEndpoint     AssetKind = "api_endpoint"
	KindPage            AssetKind = "page"
	KindGraphQLEndpoint AssetKind = "graphql_endpoint"
)

// AssetSignal is one discovered target the correlation engine can try
// a secret/credential against. Form is set only when Kind is
// KindLoginForm.
type AssetSignal struct {
	Host string
	URL  string
	Kind AssetKind
	Form *htmlform.Form
}

// SecretSignal is one credential this scan itself recovered from a
// response body -- secretscan/gitsecrets' own passive finding, plus the
// structured, provider-typed material (see httpcheck.ReusableCredential)
// needed to actually try reusing it. FindingID is the originating
// passive finding's row id, so a confirmed reuse can enrich that SAME
// row via UpdateFunc rather than always creating a new one.
type SecretSignal struct {
	Host      string
	SourceURL string
	Provider  string
	Value     string
	Username  string // set for Provider == "generic_login" (username) and "azure_client_credentials" (client ID)
	TenantID  string // set only for Provider == "azure_client_credentials"
	Snippet   string
	FindingID int64
}

// JWTSecretSignal is a JWT HMAC signing secret this scan's jwtscan
// module cracked -- reusable far beyond the one endpoint jwtscan itself
// replayed it against, since a shared secret across microservices is a
// common, high-impact real-world case jwtscan's own single-host scope
// can never reach on its own.
type JWTSecretSignal struct {
	OriginHost string
	Secret     string
	Header     map[string]any // the original token's decoded header (alg, ...)
	Payload    map[string]any // the original token's decoded claims, re-signed as-is against each new asset
	FindingID  int64
}

// PersistFunc creates a new finding row and returns its id (0 on
// failure) -- a thin wrapper the caller (internal/scan) provides around
// Orchestrator.persistFindingWithRequest, so this package never needs
// to import internal/scan (which imports this package) or internal/store
// directly.
type PersistFunc func(source, title, severity, description, evidence, url string, exploited bool, rawRequest string) int64

// UpdateFunc enriches an existing finding row in place -- a wrapper
// around Orchestrator.updateFindingResult, used when a confirmed reuse
// should upgrade the ORIGINAL passive secret finding rather than create
// a separate row (see reactions.go for which case uses which).
type UpdateFunc func(id int64, severity, description, evidence string, exploited bool)

// LogFunc narrates a correlation attempt to the scan's own Live
// Activity log, the same "trying X..." convention every other module
// in this project already follows.
type LogFunc func(msg string)

// maxCorrelationAttempts is a pure safety valve (the same philosophy as
// scan.go's maxDiscoveredDirectories/queueGrowthCap): a scan with, say,
// 5 leaked secrets and 3,000 discovered pages could in principle try
// 15,000 combinations. Cloud-identity checks are deduped to ONE attempt
// per unique credential regardless of asset count (they don't depend on
// the asset at all -- see reactSecretGlobal), and host-scoped reuse
// (login-form/API-key) is naturally bounded by "how many login
// forms/API endpoints does one host actually have" (small in practice),
// but JWT replay is explicitly asked to run scan-wide, so it's the one
// path that can realistically grow with total page count. This cap
// exists purely to bound worst-case cost on a very large scan; hitting
// it is logged once, not silently.
const maxCorrelationAttempts = 500

// correlationConcurrency bounds how many reaction HTTP flows run at
// once -- the same reasoning as scan.go's autoSqlmapSem (2): a
// correlation reaction is a background, best-effort escalation of a
// finding the scan already has, not on the scan's own critical path, so
// it must never compete meaningfully with the phase currently running
// for the target's (or bbtool's own) request budget.
const correlationConcurrency = 3

// Bus accumulates every secret/JWT-secret/asset signal for one scan and
// reacts in both directions on every new arrival. One Bus per scan,
// created in Orchestrator.run and discarded when the scan ends.
type Bus struct {
	persist PersistFunc
	update  UpdateFunc
	logf    LogFunc

	mu         sync.Mutex
	secrets    []SecretSignal
	jwtSecrets []JWTSecretSignal
	assets     []AssetSignal
	tried      map[string]bool // dedup key -> attempted (see triedKey)
	attempts   int             // toward maxCorrelationAttempts
	capLogged  bool

	sem chan struct{}
	wg  sync.WaitGroup
}

// NewBus creates a Bus wired to persist/update/log through the given
// callbacks. persist, update, and logf must all be non-nil.
func NewBus(persist PersistFunc, update UpdateFunc, logf LogFunc) *Bus {
	return &Bus{
		persist: persist,
		update:  update,
		logf:    logf,
		tried:   make(map[string]bool),
		sem:     make(chan struct{}, correlationConcurrency),
	}
}

// triedKey builds a dedup key for one (technique, credential, asset)
// combination -- cheap insurance against redundant work if the same
// secret or asset is ever emitted more than once (e.g. the same
// leaked .env fetched via two different discovered URLs).
func triedKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// claim reserves one attempt slot for key, respecting both the dedup
// map and the global safety-valve cap. Returns false if this exact
// combination was already tried, or if the cap has been reached.
func (b *Bus) claim(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tried[key] {
		return false
	}
	if b.attempts >= maxCorrelationAttempts {
		if !b.capLogged {
			b.capLogged = true
			b.logf("correlate: reached the cap of " + strconv.Itoa(maxCorrelationAttempts) + " credential-reuse attempts for this scan -- remaining combinations are skipped")
		}
		return false
	}
	b.tried[key] = true
	b.attempts++
	return true
}

// run bounds fn's concurrency via Bus.sem and tracks it in Bus.wg so
// Wait can drain pending reactions before the scan reports done.
func (b *Bus) run(fn func()) {
	b.wg.Add(1)
	b.sem <- struct{}{}
	go func() {
		defer b.wg.Done()
		defer func() { <-b.sem }()
		fn()
	}()
}

// Wait blocks until every in-flight reaction this Bus has started has
// finished -- called once near the end of a scan so a secret found
// late in PhaseVuln still gets its correlation results attached to
// THIS scan's report, rather than trickling in as orphaned finding-
// update events after the scan already shows "done".
func (b *Bus) Wait() {
	b.wg.Wait()
}

// EmitSecret records a newly found reusable credential and immediately
// reacts to it: a cloud-provider credential is validated directly
// (reactSecretGlobal, no asset needed), and it's also tried against
// every host-scoped asset (login form / API endpoint) already known on
// the SAME host -- a secret found after those assets doesn't miss them.
func (b *Bus) EmitSecret(ctx context.Context, sig SecretSignal) {
	b.mu.Lock()
	b.secrets = append(b.secrets, sig)
	assets := append([]AssetSignal(nil), b.assets...)
	b.mu.Unlock()

	b.reactSecretGlobal(ctx, sig)
	for _, a := range assets {
		if a.Host != sig.Host {
			continue // credential/API-key reuse is host-scoped -- see reactSecretOnAsset's own doc comment for why
		}
		b.reactSecretOnAsset(ctx, sig, a)
	}
}

// EmitJWTSecret records a newly cracked JWT signing secret and
// immediately tries a forged replay against every asset already known
// scan-wide (not host-scoped: a shared JWT secret across microservices
// is exactly the high-impact case this exists to catch).
func (b *Bus) EmitJWTSecret(ctx context.Context, sig JWTSecretSignal) {
	b.mu.Lock()
	b.jwtSecrets = append(b.jwtSecrets, sig)
	assets := append([]AssetSignal(nil), b.assets...)
	b.mu.Unlock()

	for _, a := range assets {
		b.reactJWTOnAsset(ctx, sig, a)
	}
}

// EmitAsset records a newly discovered asset and immediately tries
// every secret/JWT-secret already known against it -- the direction
// that makes late discovery (a JS-mined endpoint found after PhaseVuln
// has moved on, a login form crawled on a different host than the one
// a secret leaked from) work exactly the same as early discovery.
func (b *Bus) EmitAsset(ctx context.Context, sig AssetSignal) {
	b.mu.Lock()
	b.assets = append(b.assets, sig)
	secrets := append([]SecretSignal(nil), b.secrets...)
	jwtSecrets := append([]JWTSecretSignal(nil), b.jwtSecrets...)
	b.mu.Unlock()

	for _, s := range secrets {
		if s.Host != sig.Host {
			continue
		}
		b.reactSecretOnAsset(ctx, s, sig)
	}
	for _, j := range jwtSecrets {
		b.reactJWTOnAsset(ctx, j, sig)
	}
}
