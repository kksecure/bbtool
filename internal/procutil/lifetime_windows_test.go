//go:build windows

package procutil

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// helper mode: start a long-lived child, tie it, print its pid, then die
// abruptly (no cleanup at all) -- like a crashed or force-killed bbtool.
func TestMain(m *testing.M) {
	if os.Getenv("BBTOOL_LIFETIME_HELPER") == "1" {
		c := exec.Command("ping", "-n", "120", "127.0.0.1")
		if err := c.Start(); err != nil {
			os.Exit(3)
		}
		if err := TieToProcessLifetime(c.Process.Pid); err != nil {
			fmt.Println("ERR", err)
			os.Exit(4)
		}
		fmt.Println("PID", c.Process.Pid)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func ownedAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

func TestTieToProcessLifetime_ChildDiesWithOwner(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "BBTOOL_LIFETIME_HELPER=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper failed: %v (%s)", err, out)
	}
	s := strings.TrimSpace(string(out))
	if !strings.HasPrefix(s, "PID ") {
		t.Fatalf("helper output %q", s)
	}
	pid, _ := strconv.Atoi(strings.TrimPrefix(s, "PID "))
	deadline := time.Now().Add(5 * time.Second)
	for ownedAlive(pid) {
		if time.Now().After(deadline) {
			_ = exec.Command("taskkill", "/F", "/PID", strconv.Itoa(pid)).Run()
			t.Fatalf("child pid %d outlived the process that owned it", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
