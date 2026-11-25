//go:build windows

package procutil

import (
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// childPIDs returns the PIDs whose parent is ppid, via a toolhelp
// snapshot -- used to prove the job object reaps a GRANDCHILD, not just
// the process SuperviseTree was handed directly.
func childPIDs(ppid uint32) []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []uint32
	if err := windows.Process32First(snap, &e); err != nil {
		return nil
	}
	for {
		if e.ParentProcessID == ppid {
			out = append(out, e.ProcessID)
		}
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	return out
}

func alive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	const stillActive = 259
	return code == stillActive
}

// TestSuperviseTree_KillsWholeTreeOnClose proves the core guarantee: a
// grandchild process a supervised command spawns is terminated when (and
// only when) the job is closed -- never before. cmd.exe (the tracked
// process) runs `ping`, which becomes the grandchild doing a long wait; a
// bare Process.Kill() would leave that ping orphaned and running.
func TestSuperviseTree_KillsWholeTreeOnClose(t *testing.T) {
	// cmd.exe hosts a 60s ping; ping is the grandchild we track.
	cmd := exec.Command("cmd", "/c", "ping", "-n", "60", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	closer, err := SuperviseTree(cmd)
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("SuperviseTree: %v", err)
	}

	// Wait for the ping grandchild to appear.
	var ping uint32
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		kids := childPIDs(uint32(cmd.Process.Pid))
		if len(kids) > 0 {
			ping = kids[0]
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if ping == 0 {
		_ = closer.Close()
		t.Skip("ping grandchild never appeared (environment without ping) -- cannot prove tree kill")
	}
	if !alive(ping) {
		_ = closer.Close()
		t.Fatalf("grandchild ping not alive before close")
	}

	// Close the job: the whole tree, grandchild included, must die.
	if err := closer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	gone := false
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !alive(ping) {
			gone = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !gone {
		t.Fatalf("grandchild ping (pid %d) survived job close -- tree was NOT reaped", ping)
	}
	_ = cmd.Wait()
}
