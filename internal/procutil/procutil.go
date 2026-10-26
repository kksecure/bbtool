// Package procutil fixes a real Windows-only bug: some external tools
// this project shells out to (wpscan, sqlmap) are installed as
// .bat/.cmd wrapper scripts, not native .exe files. On Windows, Go's
// os/exec runs a .bat/.cmd by launching it through a cmd.exe host,
// which then spawns the tool's real interpreter (ruby.exe, python.exe)
// as its own child -- a grandchild of the process os/exec is actually
// tracking. cmd.Process.Kill() (what a bare exec.CommandContext falls
// back to when its context is cancelled) only terminates that cmd.exe
// host; the orphaned interpreter keeps running completely undisturbed,
// still holding the stdout pipe open, so the calling goroutine's
// scanner.Scan() loop never sees EOF and cmd.Wait() never returns.
//
// Found live: cancelling a scan sitting in the wpscan phase showed no
// effect for two and a half hours (11:44 -> cancelled only registered
// at 14:08) -- the real wpscan run (ruby.exe, orphaned the moment
// wpscan.bat's cmd.exe host was killed) just kept hammering the target
// until it finished on its own. On this machine wpscan resolves to
// C:\Ruby33-x64\bin\wpscan.bat and sqlmap to
// C:\Users\Admin\go\bin\sqlmap.cmd; nmap/nuclei/subfinder are native
// .exe and are not affected.
package procutil

import (
	"os/exec"
	"runtime"
	"strconv"
	"time"
)

// KillTree wires cmd.Cancel (and a WaitDelay fallback) so that
// cancelling the context behind cmd actually kills its whole process
// tree on Windows -- via "taskkill /T /F", which walks child processes
// the way a bare Kill() on the tracked process handle does not -- and
// falls back to the default os/exec Kill() elsewhere. Must be called
// before cmd.Start().
func KillTree(cmd *exec.Cmd) {
	if runtime.GOOS != "windows" {
		return
	}
	cmd.Cancel = func() error {
		return exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	}
	// If taskkill itself somehow fails to bring the tree down, don't
	// let Wait() hang forever -- give it a few seconds then let
	// os/exec's own hard-kill path take over.
	cmd.WaitDelay = 5 * time.Second
}
