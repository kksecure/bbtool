//go:build windows

package browserlaunch

import (
	"os"
	"path/filepath"
)

// profileInUse: a running Chromium on Windows keeps "lockfile" in its
// profile directory open without delete sharing, so deleting it fails
// exactly while a browser owns the profile. Deleting it when nobody
// holds it is harmless (Chromium recreates it on launch).
func profileInUse(dir string) bool {
	lock := filepath.Join(dir, "lockfile")
	if _, err := os.Stat(lock); err != nil {
		return false
	}
	return os.Remove(lock) != nil
}
