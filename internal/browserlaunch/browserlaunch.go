// Package browserlaunch provides the one launcher.New() bbtool's
// go-rod-based modules (authcrawl, xssverify, demobrowser, and their
// tests) should call instead of the bare go-rod function directly.
package browserlaunch

import (
	"os"

	"github.com/go-rod/rod/lib/launcher"
)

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
	return l
}
