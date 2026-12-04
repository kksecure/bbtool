package browserlaunch

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"
)

func launchReal(t *testing.T) (*launcher.Launcher, *rod.Browser) {
	t.Helper()
	bin, ok := launcher.LookPath()
	if !ok {
		t.Skip("no Chrome/Chromium installed")
	}
	l := New().Bin(bin).Headless(true).Leakless(false)
	u, err := Launch(l)
	if err != nil {
		t.Skipf("cannot launch browser: %v", err)
	}
	b := rod.New().ControlURL(u)
	if err := b.Connect(); err != nil {
		t.Fatal(err)
	}
	b.MustPage("about:blank")
	return l, b
}

// Closing a browser must delete its temp profile dir.
func TestRelease_DeletesProfileAfterClose(t *testing.T) {
	l, b := launchReal(t)
	dir := l.Get(flags.UserDataDir)
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("profile dir should exist while running: %v", err)
	}
	_ = b.Close()
	Release(l)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("profile dir %s still exists after Close+Release (err=%v)", dir, err)
	}
}

// The startup sweep must never delete a profile a live browser holds,
// and must delete it once that browser is gone.
func TestSweepStale_SkipsLiveBrowserRemovesDead(t *testing.T) {
	old := staleMinAge
	staleMinAge = 0
	defer func() { staleMinAge = old }()

	l, b := launchReal(t)
	dir := l.Get(flags.UserDataDir)
	SweepStale()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("sweep deleted the profile of a RUNNING browser: %v", err)
	}
	if _, err := b.Pages(); err != nil {
		t.Fatalf("browser broken after sweep: %v", err)
	}
	_ = b.Close()
	done := make(chan struct{})
	go func() { l.Cleanup(); close(done) }() // waits for exit (and removes); recreate to test sweep below
	<-done
	_ = os.MkdirAll(filepath.Join(dir, "Default"), 0o755) // a dead browser's leftover
	SweepStale()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("sweep left a dead browser's profile behind: %v", err)
	}
}

// Orphaned nuclei-<digits> Chromium profiles are swept; unrelated
// nuclei-* dirs are not.
func TestSweepStale_NucleiOrphansOnly(t *testing.T) {
	old := staleMinAge
	staleMinAge = 0
	defer func() { staleMinAge = old }()
	orphan := filepath.Join(os.TempDir(), "nuclei-424242")
	other := filepath.Join(os.TempDir(), "nuclei-templates-test-keep")
	_ = os.MkdirAll(orphan, 0o755)
	_ = os.WriteFile(filepath.Join(orphan, "Local State"), []byte("{}"), 0o644)
	_ = os.MkdirAll(other, 0o755)
	defer os.RemoveAll(other)
	SweepStale()
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Errorf("orphan nuclei profile not swept")
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("unrelated nuclei-* dir was deleted")
	}
}

// A tool run gets a private TMP that is removed afterwards.
func TestNewToolTempDir(t *testing.T) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "echo %LOCALAPPDATA%")
	} else {
		cmd = exec.Command("sh", "-c", "echo $TMPDIR")
	}
	cleanup := NewToolTempDir(cmd)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSpace(string(out))
	if !strings.Contains(filepath.Base(dir), toolTempPrefix) {
		t.Fatalf("child did not get the private temp dir, got %q", dir)
	}
	_ = os.WriteFile(filepath.Join(dir, "leftover"), []byte("x"), 0o644)
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("tool temp dir not removed")
	}
}

func TestIsLeftoverNucleiTemp(t *testing.T) {
	tmp := t.TempDir()
	mk := func(name string, withFile bool) string {
		d := filepath.Join(tmp, name)
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if withFile {
			if err := os.WriteFile(filepath.Join(d, "x"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	cases := []struct {
		name     string
		withFile bool
		want     bool
	}{
		{"nuclei4114890876", false, true},
		{"nuclei4114890877", true, false}, // not empty: not provably ours
		{"nuclei", false, false},
		{"nucleiabc", false, false},
		{"nuclei-123", false, false}, // handled by isOrphanNucleiProfile
	}
	for _, c := range cases {
		d := mk(c.name, c.withFile)
		if got := isLeftoverNucleiTemp(c.name, d); got != c.want {
			t.Errorf("isLeftoverNucleiTemp(%q, file=%v) = %v, want %v", c.name, c.withFile, got, c.want)
		}
	}
}

// Stale Chromium BrowserMetrics spill files are swept; a fresh one (a
// running browser's) and anything not named like one are left alone.
func TestSweepBrowserMetrics(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "BrowserMetrics-6B100BB0-9668.pma")
	fresh := filepath.Join(dir, "BrowserMetrics-6B100C84-9864.pma")
	other := filepath.Join(dir, "keep.pma")
	for _, p := range []string{old, fresh, other} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-2 * staleMinAge)
	_ = os.Chtimes(old, past, past)
	_ = os.Chtimes(other, past, past)

	if n := sweepBrowserMetrics(dir); n != 1 {
		t.Fatalf("removed %d, want 1", n)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("stale metrics file was kept")
	}
	for _, p := range []string{fresh, other} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s should be kept: %v", filepath.Base(p), err)
		}
	}
}

// A bbtool launch must never write into Chromium's default profile: go-rod
// validated an unnamed binary with --dump-dom and no --user-data-dir,
// leaving a 4 MB BrowserMetrics file there per launch (filled the disk).
func TestNew_NamesBinarySoNoDefaultProfileWrites(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("no Chrome/Chromium installed")
	}
	if New().Get(flags.Bin) == "" {
		t.Fatal("New() left the browser binary unset; go-rod would validate it against the default profile")
	}
}
