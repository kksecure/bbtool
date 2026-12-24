// Package browserlaunch provides the one launcher.New() bbtool's
// go-rod-based modules (authcrawl, xssverify, demobrowser, and their
// tests) should call instead of the bare go-rod function directly.
package browserlaunch

import (
	"context"
	"log"
	"os"
	"sync"

	"github.com/go-rod/rod/lib/launcher"

	"bbtool/internal/procutil"
)

// defaultMaxTabs bounds how many browser tabs (pages) bbtool's own
// go-rod modules may hold open AT ONCE across the WHOLE process, no
// matter how many separate browsers (xssverify's shared one, authcrawl's
// per-login one, demobrowser's) are alive. A new tab blocks until an
// earlier one is released, so memory from open pages stays flat instead
// of growing with the number of modules/hosts running concurrently. This
// is deliberately modest: each Chrome tab is a real renderer process
// (plus GPU/utility helpers), so a handful open at once is already
// several hundred MB.
const defaultMaxTabs = 8

var (
	tabGateMu sync.Mutex
	tabGate   chan struct{}
)

// ConfigureMaxTabs sets the process-wide open-tab ceiling enforced by
// AcquireTab. Call it once at startup (before any browser work) with a
// positive n; n <= 0 is ignored. Safe to call before or after the gate
// is first used -- a later call resizes it for tabs acquired from then
// on. Not calling it at all leaves the gate at defaultMaxTabs.
func ConfigureMaxTabs(n int) {
	if n <= 0 {
		return
	}
	tabGateMu.Lock()
	tabGate = make(chan struct{}, n)
	tabGateMu.Unlock()
}

func gate() chan struct{} {
	tabGateMu.Lock()
	defer tabGateMu.Unlock()
	if tabGate == nil {
		tabGate = make(chan struct{}, defaultMaxTabs)
	}
	return tabGate
}

// AcquireTab reserves one slot in the process-wide open-tab gate,
// blocking until a slot is free or ctx is cancelled. On success it
// returns a release function that MUST be called (via defer) once the
// tab is closed, so the slot is handed to the next waiter. On ctx
// cancellation it returns a non-nil error and a no-op release that is
// still safe to call. Every bbtool-owned go-rod page creation should sit
// behind this so the total number of live tabs is bounded regardless of
// how many browsers or callers exist -- "a fixed number open, the next
// one only once an earlier one finishes."
func AcquireTab(ctx context.Context) (release func(), err error) {
	g := gate()
	select {
	case g <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-g }) }, nil
	case <-ctx.Done():
		return func() {}, ctx.Err()
	}
}

// TryAcquireTab is AcquireTab without waiting: ok=false when the gate is
// full right now. For optional extra tabs (domxss helper tabs) that must
// never queue behind -- or starve -- the tabs real crawl work needs.
func TryAcquireTab() (release func(), ok bool) {
	g := gate()
	select {
	case g <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-g }) }, true
	default:
		return func() {}, false
	}
}

// New returns launcher.New(), with --no-sandbox already set if the
// current process is running as root. Chromium refuses to start as
// root without that flag at all ("Running as root without --no-sandbox
// is not supported", https://crbug.com/638180) -- confirmed live on a
// Kali box where the whole bbtool install (and so bbtool-server itself)
// runs under sudo, breaking every headless-browser check (authenticated
// crawling, XSS execution verification, file-upload testing) outright.
// go-rod only auto-applies --no-sandbox when it detects it's inside a
// container, not for this bare-metal/VM "whole tool runs as root"
// case, which is the common one for a pentest tool launched via sudo.
func New() *launcher.Launcher {
	l := launcher.New()
	if os.Geteuid() == 0 {
		l = l.NoSandbox(true)
	}
	// Own the profile directory explicitly with a brand-new, never-
	// before-used temp dir on every single launch, rather than trusting
	// go-rod's own internal default (os.TempDir()/rod/user-data/<8
	// random chars> -- already unique per launch too, in principle).
	// Found live on a Kali install: a go-rod-launched Chromium failed
	// with "Failed to create /home/kali/.config/chromium/SingletonLock:
	// File exists" -- the REAL system default Chromium profile, which
	// go-rod's own default never points at on its own. A directory this
	// package creates itself, right here, can never have a pre-existing
	// SingletonLock in it (MkdirTemp guarantees a fresh, unused path),
	// so this makes that exact failure mode structurally impossible
	// regardless of how it happened. It does NOT help if the installed
	// `chromium` binary is itself snap-packaged: snap's AppArmor
	// confinement can silently reject writes to a path like this one
	// (anywhere outside the snap's own data directory) and fall back to
	// Chromium's real default profile no matter what --user-data-dir
	// was requested -- if this error still recurs after this fix, check
	// for that specific case with `snap list | grep -i chrom`; the real
	// fix there is installing a non-snap Chromium/Chrome instead.
	if dir, err := os.MkdirTemp("", "bbtool-chromium-profile-*"); err == nil {
		l = l.UserDataDir(dir)
	}
	// Name the binary up front. With no Bin, go-rod "validates" its
	// browser before every launch by running it with --dump-dom and NO
	// --user-data-dir (launcher.Browser.Validate), so each launch wrote a
	// 4 MB BrowserMetrics-*.pma into Chromium's real default profile --
	// 4000 of them (15.6 GB) filled C: and broke nuclei mid-scan with
	// "There is not enough space on the disk". Callers may still override.
	if bin, ok := launcher.LookPath(); ok {
		l = l.Bin(bin)
	}
	return l
}

// Launch starts l's browser and ties it to this process's lifetime
// (procutil.TieToProcessLifetime): if bbtool dies in any way -- crash,
// forced kill, a test binary exiting -- Windows kills the browser too,
// so its temp profile is no longer locked and the periodic SweepStale
// removes it. Every bbtool browser launch goes through here.
func Launch(l *launcher.Launcher) (string, error) {
	u, err := l.Launch()
	if err != nil {
		return "", err
	}
	if pid := l.PID(); pid > 0 {
		if err := procutil.TieToProcessLifetime(pid); err != nil {
			log.Printf("browserlaunch: could not tie browser (pid %d) to bbtool's lifetime: %v -- it may outlive a crash", pid, err)
		}
	}
	return u, nil
}
