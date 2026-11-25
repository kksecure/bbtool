package browserlaunch

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
	u, err := l.Launch()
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
		cmd = exec.Command("cmd", "/c", "echo %TEMP%")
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
