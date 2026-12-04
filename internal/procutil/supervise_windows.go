//go:build windows

package procutil

import (
	"io"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// jobCloser owns the single handle to a kill-on-close job object. Closing
// it terminates every process still in the job.
type jobCloser struct{ job windows.Handle }

func (c *jobCloser) Close() error {
	if c == nil || c.job == 0 {
		return nil
	}
	h := c.job
	c.job = 0
	// With JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE set, closing the last open
	// handle to the job terminates every process still assigned to it --
	// which, by the time a caller invokes this (after cmd.Wait()), is only
	// whatever helper processes the command left running behind its own
	// exit (the Chrome instances nuclei spawns under -headless
	// -system-chrome).
	return windows.CloseHandle(h)
}

// SuperviseTree ties cmd's whole future process tree to a Windows job
// object set to kill every process still assigned to it the instant the
// returned closer is Closed.
//
// This fixes a real, severe leak: nuclei, run with `-headless
// -system-chrome`, launches the machine's installed Chrome to render
// JS/DOM templates, but on both normal completion AND context
// cancellation those Chrome processes are left orphaned -- Go's
// exec.CommandContext only kills the nuclei process it directly tracks,
// not the Chrome grandchildren, and -system-chrome means nuclei's own
// go-rod/leakless reaper never manages them either. Live, this
// accumulated hundreds of stray chrome.exe across a day of scans (one
// run left 300+), eventually starving the machine of memory.
//
// Usage contract (this is what keeps it safe):
//   - Call SuperviseTree IMMEDIATELY after cmd.Start().
//   - Close the returned closer ONLY after cmd.Wait() has returned.
//
// Because the job is closed strictly after the command has fully exited,
// a browser that is still mid-task during the run is NEVER touched --
// only helpers that outlived the finished command's own exit (i.e. whose
// work is, by definition, done) get reaped. On non-Windows builds this is
// a no-op (see supervise_other.go).
func SuperviseTree(cmd *exec.Cmd) (io.Closer, error) {
	if cmd == nil || cmd.Process == nil {
		return noopCloser{}, nil
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return noopCloser{}, err
	}

	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		windows.CloseHandle(job)
		return noopCloser{}, err
	}

	// OpenProcess by PID rather than reaching for os.Process's unexported
	// handle. Chrome does not request JOB_OBJECT_LIMIT_BREAKAWAY, so every
	// process the command spawns after this assignment is captured by the
	// job; nested jobs (Windows 8+) mean this works even if bbtool itself
	// is already running inside one.
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		windows.CloseHandle(job)
		return noopCloser{}, err
	}
	defer windows.CloseHandle(ph)

	if err := windows.AssignProcessToJobObject(job, ph); err != nil {
		windows.CloseHandle(job)
		return noopCloser{}, err
	}
	return &jobCloser{job: job}, nil
}

var (
	lifetimeJobOnce sync.Once
	lifetimeJob     windows.Handle
	lifetimeJobErr  error
)

// TieToProcessLifetime puts pid into a kill-on-close job whose only
// handle this process holds and never closes. Windows closes it when
// this process ends -- normally, by crash, or by a forced kill -- and
// then terminates every process still in the job. Used for the Chrome
// instances bbtool launches itself: go-rod's leakless reaper is off
// (antivirus flags it), so without this a dead bbtool left its browsers
// running, still locking their temp profile directories so nothing
// could delete them. Processes the browser spawns after this call join
// the job automatically.
func TieToProcessLifetime(pid int) error {
	lifetimeJobOnce.Do(func() {
		job, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			lifetimeJobErr = err
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
			BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
				LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
			},
		}
		if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
			windows.CloseHandle(job)
			lifetimeJobErr = err
			return
		}
		lifetimeJob = job
	})
	if lifetimeJobErr != nil {
		return lifetimeJobErr
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ph)
	return windows.AssignProcessToJobObject(lifetimeJob, ph)
}
