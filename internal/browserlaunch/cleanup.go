package browserlaunch

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"
)

// Every Chromium profile bbtool creates lives in the OS temp dir under
// one of these prefixes. They used to be left behind after every single
// browser launch (New() created one per launch and nothing removed it),
// growing /tmp without bound on a long-running server.
const (
	profilePrefix   = "bbtool-chromium-profile-"
	toolTempPrefix  = "bbtool-nuclei-run-"
	exitWait        = 15 * time.Second
	removeRetries   = 10
	removeRetryWait = 300 * time.Millisecond
)

// staleMinAge: SweepStale leaves anything modified more recently alone
// (a variable only so tests can shorten it).
var staleMinAge = 10 * time.Minute

// Release removes l's profile directory once its browser process has
// actually exited (call it after closing the browser). It waits for the
// process -- never deleting a profile a still-running Chrome is using --
// and only kills the process if it hasn't exited on its own within
// exitWait (a browser.Close() that didn't take). Safe on a nil launcher
// or one that never launched.
func Release(l *launcher.Launcher) {
	if l == nil {
		return
	}
	dir := l.Get(flags.UserDataDir)
	if l.PID() == 0 { // never launched (Launch failed): just drop the dir
		removeDir(dir)
		return
	}
	done := make(chan struct{})
	go func() { l.Cleanup(); close(done) }() // Cleanup waits for exit, then RemoveAll
	select {
	case <-done:
	case <-time.After(exitWait):
		l.Kill()
		select {
		case <-done:
		case <-time.After(exitWait):
		}
	}
	removeDir(dir)
}

// NewToolTempDir gives an external tool run (nuclei) its own private
// temp directory via TMP/TEMP/TMPDIR, so everything it creates there --
// notably the Chromium profiles of its own headless browser, which it
// leaves behind whenever it is killed or cancelled -- can be removed as
// one unit. Call the returned func after the process (and its process
// tree) has exited. If the dir can't be created the command runs
// unchanged and the returned func is a no-op.
func NewToolTempDir(cmd *exec.Cmd) func() {
	dir, err := os.MkdirTemp("", toolTempPrefix+"*")
	if err != nil {
		return func() {}
	}
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	env = append(env, "TMP="+dir, "TEMP="+dir, "TMPDIR="+dir)
	if runtime.GOOS == "windows" {
		// nuclei's go-rod validates its Chromium with --dump-dom and no
		// --user-data-dir, so Chromium uses its DEFAULT profile
		// (%LOCALAPPDATA%\Chromium\User Data) and leaves a 4 MB
		// BrowserMetrics-*.pma there per headless run -- enough of them
		// filled C: and broke nuclei itself ("not enough space on the
		// disk"). Pointing LOCALAPPDATA here puts that profile in this
		// dir, removed with it. (go-rod's downloaded browser and nuclei's
		// config/templates live under APPDATA/home, so they are unaffected.)
		env = append(env, "LOCALAPPDATA="+dir)
	}
	cmd.Env = env
	return func() { removeDir(dir) }
}

// removeDir deletes dir, retrying briefly: on Windows a just-exited
// Chrome's child processes can hold files open for a moment.
func removeDir(dir string) {
	if dir == "" || !isOurs(filepath.Base(dir)) {
		return
	}
	for i := 0; i < removeRetries; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(removeRetryWait)
	}
}

func isOurs(name string) bool {
	return strings.HasPrefix(name, profilePrefix) || strings.HasPrefix(name, toolTempPrefix)
}

// SweepStale removes leftover bbtool browser-profile and nuclei-run temp
// directories from earlier runs (a crash or kill skips Release). It
// never touches one a browser is still using: a directory holding a live
// Chromium lock (see profileInUse) is skipped, as is anything modified
// in the last staleMinAge (it may belong to a browser that is starting
// right now, e.g. another bbtool instance). Returns how many it removed.
func SweepStale() int {
	tmp := os.TempDir()
	entries, err := os.ReadDir(tmp)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(tmp, e.Name())
		if !isOurs(e.Name()) && !isOrphanNucleiProfile(e.Name(), dir) && !isLeftoverNucleiTemp(e.Name(), dir) {
			continue
		}
		info, err := e.Info()
		if err != nil || time.Since(info.ModTime()) < staleMinAge {
			continue
		}
		if treeInUse(dir) {
			continue
		}
		if os.RemoveAll(dir) == nil {
			removed++
		}
	}
	return removed + sweepBrowserMetrics(defaultChromiumMetricsDir())
}

// defaultChromiumMetricsDir is the BrowserMetrics dir of Chromium's own
// default profile -- where any Chromium started without --user-data-dir
// (go-rod's binary validation, nuclei's headless engine) drops a 4 MB
// BrowserMetrics-*.pma per run and never removes it. Branded Chrome/Edge
// profiles live elsewhere and are not touched.
func defaultChromiumMetricsDir() string {
	if runtime.GOOS == "windows" {
		if la := os.Getenv("LOCALAPPDATA"); la != "" {
			return filepath.Join(la, "Chromium", "User Data", "BrowserMetrics")
		}
		return ""
	}
	if cfg, err := os.UserConfigDir(); err == nil {
		return filepath.Join(cfg, "chromium", "BrowserMetrics")
	}
	return ""
}

// sweepBrowserMetrics deletes BrowserMetrics-*.pma files in dir older
// than staleMinAge. They are only Chromium usage-histogram spill files;
// a running browser's own file is recent (and locked on Windows), so it
// is never taken.
func sweepBrowserMetrics(dir string) int {
	if dir == "" {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "BrowserMetrics-") || !strings.HasSuffix(name, ".pma") {
			continue
		}
		info, err := e.Info()
		if err != nil || time.Since(info.ModTime()) < staleMinAge {
			continue
		}
		if os.Remove(filepath.Join(dir, name)) == nil {
			removed++
		}
	}
	return removed
}

// isOrphanNucleiProfile matches the Chromium profile dirs nuclei's own
// headless browser created directly in the system temp dir before
// nuclei runs got a private TMP ("nuclei-<digits>" holding a real
// Chromium profile) -- the name alone is not enough, so a "Local State"
// file (written by every Chromium profile) is required too.
func isOrphanNucleiProfile(name, dir string) bool {
	rest, ok := strings.CutPrefix(name, "nuclei-")
	if !ok || rest == "" || strings.Trim(rest, "0123456789") != "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "Local State"))
	return err == nil
}

// isLeftoverNucleiTemp matches the "nuclei<digits>" scratch dir nuclei
// creates in the temp dir it is given (the system one, for runs that
// predate the private TMP) and leaves behind. Only an EMPTY one is
// taken -- the name alone could be anything's.
func isLeftoverNucleiTemp(name, dir string) bool {
	rest, ok := strings.CutPrefix(name, "nuclei")
	if !ok || rest == "" || strings.Trim(rest, "0123456789") != "" {
		return false
	}
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) == 0
}

// SweepPeriodically runs SweepStale every interval until stop is
// closed, so a browser or tool run that was killed (and so never ran
// its own cleanup) doesn't leave its temp dir behind until the next
// server restart. Each sweep still skips anything in use or recent.
func SweepPeriodically(interval time.Duration, stop <-chan struct{}, onRemoved func(int)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if n := SweepStale(); n > 0 && onRemoved != nil {
				onRemoved(n)
			}
		}
	}
}

// treeInUse reports whether any Chromium profile inside dir (dir itself,
// or nested up to a few levels for a nuclei run dir) is held by a live
// browser.
func treeInUse(dir string) bool {
	inUse := false
	base := strings.Count(dir, string(os.PathSeparator))
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || inUse {
			return filepath.SkipDir
		}
		if d.IsDir() && strings.Count(p, string(os.PathSeparator))-base > 3 {
			return filepath.SkipDir
		}
		if d.IsDir() && profileInUse(p) {
			inUse = true
			return filepath.SkipAll
		}
		return nil
	})
	return inUse
}
