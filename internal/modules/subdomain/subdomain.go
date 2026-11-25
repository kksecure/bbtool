// Package subdomain discovers candidate subdomains for a target,
// combining up to five sources, run in a fixed order: three PASSIVE
// sources first -- subfinder, then crt.sh's certificate-transparency
// log, then amass (each only if its binary is installed, for
// subfinder/amass) -- followed, only when the caller opts in, by two
// ACTIVE sources: a DNS brute force against a large generic wordlist,
// then permutation scanning derived from whatever every passive source
// (plus brute force itself) already found (see dnsbrute.go/permute.go's
// own doc comments for why passive-only discovery has a real,
// confirmed blind spot the active sources exist specifically to
// close). Every result, from every source, merges into one
// deduplicated list -- any single source failing or being unavailable
// never blocks the others.
package subdomain

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"
)

// ErrNotInstalled is returned when the subfinder binary isn't on PATH.
var ErrNotInstalled = fmt.Errorf("subfinder: binary not found on PATH")

// Available reports whether the subfinder binary is installed.
func Available() bool {
	_, err := exec.LookPath("subfinder")
	return err == nil
}

// subfinderSource and crtshSource are package-level indirections over
// runSubfinder/queryCrtSh -- Discover calls through these instead of
// the functions directly, purely so a test can substitute a fake source
// (no real subfinder binary or network call to crt.sh needed) to
// exercise Discover's own concurrency/context-cancellation handling in
// isolation. Production code never reassigns these.
var (
	subfinderSource = runSubfinder
	crtshSource     = queryCrtSh
)

// Discover runs subfinder and crt.sh concurrently (as goroutines --
// their outputs are entirely independent of each other, and add/onHost
// are already safe for concurrent callers, so there's no reason to make
// crt.sh wait for subfinder's own multi-minute budget to finish first),
// then amass, then -- only when enableBruteforce is true -- runs the
// active DNS brute force followed by permutation scanning off the
// combined results so far (permutation necessarily last, since it
// needs every earlier source's output as its own input). Every hit
// from every source merges into a single deduplicated, sorted list of
// hostnames (including domain itself). onHost, if non-nil, is called
// synchronously with each newly discovered hostname the first time any
// source reports it, so callers can surface live progress instead of
// waiting for the whole run to finish. onLog, if non-nil, narrates
// active-source progress/skip decisions (e.g. wildcard DNS detected)
// the same way every other active-testing phase in this project does.
//
// Every source is independent: one failing or being unavailable never
// blocks the others. Discover only returns an error when EVERY passive
// source failed to add anything beyond domain itself.
//
// If ctx is cancelled or expires partway through, Discover returns
// every host already reported by a completed source (best-effort)
// alongside the context error, rather than discarding them -- every one
// of those hosts was already handed to onHost/add, so a caller whose
// scan gets cancelled mid-discovery still gets to use them instead of
// falling back to just domain itself.
func Discover(ctx context.Context, domain string, enableBruteforce bool, onHost func(host string), onLog func(msg string)) ([]string, error) {
	root := strings.ToLower(strings.TrimSpace(domain))

	var (
		mu   sync.Mutex
		seen = map[string]struct{}{root: {}}
		out  = []string{root}
	)
	add := func(host string) {
		host = normalizeHost(host, root)
		if host == "" {
			return
		}
		mu.Lock()
		_, dup := seen[host]
		if !dup {
			seen[host] = struct{}{}
			out = append(out, host)
		}
		mu.Unlock()
		if !dup && onHost != nil {
			onHost(host)
		}
	}

	// snapshot returns every host discovered so far (best-effort), sorted
	// -- used on every ctx-cancellation early return below so a caller
	// whose context gets cancelled mid-discovery still gets to use
	// whatever earlier/already-completed sources already found, instead
	// of losing all of it just because a later source never got to run.
	snapshot := func() []string {
		mu.Lock()
		defer mu.Unlock()
		result := append([]string(nil), out...)
		sort.Strings(result)
		return result
	}

	var subfinderErr, crtshErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if Available() {
			subfinderErr = subfinderSource(ctx, root, add)
		} else {
			subfinderErr = ErrNotInstalled
		}
	}()
	go func() {
		defer wg.Done()
		crtshErr = crtshSource(ctx, root, add)
	}()
	wg.Wait()
	if ctx.Err() != nil {
		return snapshot(), ctx.Err()
	}

	if AmassAvailable() {
		if err := runAmass(ctx, root, add, onLog); err != nil && onLog != nil {
			onLog("amass: " + err.Error())
		}
	} else if onLog != nil {
		onLog("amass: binary not found on PATH -- skipping this source")
	}
	if ctx.Err() != nil {
		return snapshot(), ctx.Err()
	}

	if enableBruteforce {
		runDNSBruteforce(ctx, root, add, onLog)
		if ctx.Err() != nil {
			return snapshot(), ctx.Err()
		}

		// Permutation needs the combined output of every other source
		// as its own input (see the package doc comment), so it
		// necessarily runs last, after brute force.
		mu.Lock()
		discoveredSoFar := append([]string(nil), out...)
		mu.Unlock()
		runPermutation(ctx, root, discoveredSoFar, add, onLog)
		if ctx.Err() != nil {
			return snapshot(), ctx.Err()
		}
	}

	mu.Lock()
	found := len(out) > 1
	sort.Strings(out)
	result := append([]string(nil), out...)
	mu.Unlock()

	if !found && subfinderErr != nil && crtshErr != nil {
		return nil, fmt.Errorf("subfinder: %v; crt.sh: %v", subfinderErr, crtshErr)
	}
	return result, nil
}

// runSubfinder runs the subfinder binary against domain and calls add
// for each hostname it prints, as it prints it.
func runSubfinder(ctx context.Context, domain string, add func(host string)) error {
	// Bound subfinder's own runtime (it defaults to a 10-minute max-time,
	// which is too long for an interactive scan) -- the outer ctx still
	// governs cancellation. Bumped from 2->4 minutes: with no passive-
	// source API keys configured, subfinder's free/keyless sources alone
	// need a bit more room to turn up results; still bounded well short
	// of its own 10-minute default, and runs concurrently with crt.sh
	// (queryCrtSh) rather than after it, so this doesn't add to overall
	// scan wall-clock beyond subfinder's own budget.
	cmd := exec.CommandContext(ctx, "subfinder", "-d", domain, "-silent", "-timeout", "10", "-max-time", "4")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("subfinder: stdout pipe: %w", err)
	}
	cmd.Stderr = nil // subfinder writes its own banner/progress noise to stderr; ignore it

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("subfinder: start: %w", err)
	}

	// Scanning runs on its own goroutine, raced against ctx via select
	// below, rather than this function blocking on scanner.Scan()
	// directly -- see runAmass's own doc comment (amass.go) for the live
	// incident this guards against: an external tool's client process
	// can leave behind a reparented child holding the stdout pipe's
	// write end open indefinitely even after exec.CommandContext kills
	// the direct child it tracks, which would otherwise hang this
	// function (and the whole recon phase) forever past ctx's own
	// deadline. The scanning goroutine itself may still leak/block
	// forever on a truly stuck pipe in that case -- an accepted, bounded
	// cost against hanging the whole scan.
	type scanResult struct{ err error }
	done := make(chan scanResult, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			host := strings.TrimSpace(scanner.Text())
			if host != "" {
				add(host)
			}
		}
		done <- scanResult{scanner.Err()}
	}()

	select {
	case res := <-done:
		waitErr := cmd.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if waitErr != nil {
			return fmt.Errorf("subfinder: %w", waitErr)
		}
		if res.err != nil {
			return fmt.Errorf("subfinder: reading output: %w", res.err)
		}
		return nil
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		go func() { _ = cmd.Wait() }()
		return ctx.Err()
	}
}

// normalizeHost lowercases host, strips a leading wildcard label and any
// trailing dot, and returns "" unless the result is domain itself or a
// genuine subdomain of it. crt.sh in particular can return other,
// unrelated hostnames listed as SANs on a shared multi-domain
// certificate -- without this check those would get reported as if they
// were subdomains of the scanned target, which they aren't.
func normalizeHost(host, domain string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "*.")
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return ""
	}
	if host != domain && !strings.HasSuffix(host, "."+domain) {
		return ""
	}
	return host
}
