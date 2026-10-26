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

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		host := strings.TrimSpace(scanner.Text())
		if host != "" {
			add(host)
		}
	}
	scanErr := scanner.Err()

	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		return fmt.Errorf("amass: %w", waitErr)
	}
	if scanErr != nil {
		return fmt.Errorf("amass: reading output: %w", scanErr)
	}
	return nil
}
