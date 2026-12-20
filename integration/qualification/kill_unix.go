//go:build unix

package qualification

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// hardCrashSelf terminates the current subprocess immediately via kernel SIGKILL
// without running Go defers, flushing buffers, or cleanly closing SQLite.
func hardCrashSelf() {
	_ = unix.Kill(os.Getpid(), unix.SIGKILL)
	os.Exit(137)
}

// isExpectedCrashExit reports whether err came from an abnormal SIGKILL exit.
func isExpectedCrashExit(err error) bool {
	if err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
		if ws.Signaled() && ws.Signal() == syscall.SIGKILL {
			return true
		}
	}
	return exitErr.ExitCode() == 137
}

// killProcessHard sends SIGKILL to a running child process.
func killProcessHard(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
