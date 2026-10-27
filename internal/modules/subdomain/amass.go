// amass.go adds a third PASSIVE subdomain-discovery source alongside
// subfinder and crt.sh: the `amass` binary (OWASP Amass), run in
// passive-only mode (-passive) so it only queries third-party
// intelligence sources and never itself resolves/brute-forces/guesses
// anything -- that active work is dnsbrute.go/permute.go's job,
// gated behind its own explicit opt-in (see Discover's own doc
// comment for why).
package subdomain

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ErrAmassNotInstalled is returned when the amass binary isn't on PATH.
var ErrAmassNotInstalled = fmt.Errorf("amass: binary not found on PATH")

// AmassAvailable reports whether the amass binary is installed.
func AmassAvailable() bool {
	_, err := exec.LookPath("amass")
	return err == nil
}

// amassTimeBudget bounds amass's own runtime the same way runSubfinder
// bounds subfinder's (see its own doc comment) -- a slow or
// rate-limited passive source must never turn subdomain discovery,
// the very first phase of a scan, into an indefinite hang.
const amassTimeBudget = 4 * time.Minute

// runAmass runs `amass enum -passive` against domain and calls add for
// each hostname it prints, as it prints it.
func runAmass(ctx context.Context, domain string, add func(host string)) error {
	budgetCtx, cancel := context.WithTimeout(ctx, amassTimeBudget)
	defer cancel()

	// -noalts does NOT exist as an amass flag (confirmed live: amass
	// rejects it with "flag provided but not defined" and exits
	// immediately, producing zero output every single run) -- altered-
	// name generation is -alts, which is already off unless passed, so
	// there is nothing to explicitly disable here.
	cmd := exec.CommandContext(budgetCtx, "amass", "enum", "-passive", "-norecursive", "-d", domain, "-silent")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("amass: stdout pipe: %w", err)
	}
	cmd.Stderr = nil // amass writes its own banner/progress noise to stderr; ignore it

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("amass: start: %w", err)
	}

	// Scanning runs on its own goroutine, raced against budgetCtx via
	// select below, rather than this function blocking on scanner.Scan()
	// directly. Found live (2026-10-27, innogames.de): modern OWASP
	// Amass (v4+) runs `amass enum` as a thin client talking to a
	// separate, long-lived `amass engine` daemon process -- in at least
	// one observed case the enum client itself left behind a SECOND,
	// reparented process (PPID became 1, i.e. init, not this one) that
	// inherited the stdout pipe's write end and kept it open
	// indefinitely. exec.CommandContext only kills the ONE direct child
	// process Go tracks; it was correctly killed at the 4-minute budget
	// (confirmed via a live goroutine/process-tree dump), but the pipe
	// never reached EOF because that second process was still alive and
	// holding it open, so scanner.Scan() blocked forever past the
	// deadline -- hanging the entire recon phase permanently, with no
	// way to ever recover on its own. Racing against budgetCtx.Done()
	// here means this function returns on schedule regardless of what
	// the underlying OS pipe does; the scanning goroutine itself may
	// still leak/block forever on a truly stuck pipe in that case, which
	// is an accepted, bounded cost (one idle goroutine) against the
	// alternative of hanging the whole scan.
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
			return fmt.Errorf("amass: %w", waitErr)
		}
		if res.err != nil {
			return fmt.Errorf("amass: reading output: %w", res.err)
		}
		return nil
	case <-budgetCtx.Done():
		// Best-effort: the direct child is very likely already dead
		// (that's what fired budgetCtx in the first place), but killing
		// again is harmless if not. Waited for in the background, never
		// blocking the caller on a process that may itself be wedged.
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		go func() { _ = cmd.Wait() }()
		return budgetCtx.Err()
	}
}
