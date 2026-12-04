//go:build !windows

package procutil

import (
	"io"
	"os/exec"
)

// SuperviseTree is a no-op on non-Windows platforms: there, Go's own
// process-group handling (and go-rod/leakless for in-process browsers)
// already reaps child trees, and the Windows-specific orphaning this
// guards against does not occur. See the Windows build's own doc comment
// (supervise_windows.go) for the behavior and the usage contract.
func SuperviseTree(cmd *exec.Cmd) (io.Closer, error) {
	return noopCloser{}, nil
}

// TieToProcessLifetime is a no-op off Windows (go-rod's own process
// handling applies there). See the Windows build.
func TieToProcessLifetime(pid int) error { return nil }
