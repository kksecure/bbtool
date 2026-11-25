//go:build !windows

package browserlaunch

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// profileInUse: a running Chromium on Linux/macOS keeps a
// "SingletonLock" symlink in its profile whose target is
// "<hostname>-<pid>". The profile is in use if that process is alive on
// this host (or the lock names another host, which we can't check).
func profileInUse(dir string) bool {
	target, err := os.Readlink(filepath.Join(dir, "SingletonLock"))
	if err != nil {
		return false
	}
	i := strings.LastIndex(target, "-")
	if i < 0 {
		return true
	}
	host, _ := os.Hostname()
	if target[:i] != host {
		return true
	}
	pid, err := strconv.Atoi(target[i+1:])
	if err != nil || pid <= 0 {
		return true
	}
	return syscall.Kill(pid, 0) == nil || syscall.Kill(pid, 0) == syscall.EPERM
}
