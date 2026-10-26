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
	return l
}
