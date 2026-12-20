//go:build !unix

package qualification

import (
	"errors"
	"os"
	"os/exec"
)

func hardCrashSelf() {
	os.Exit(137)
}

func isExpectedCrashExit(err error) bool {
	if err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	return exitErr.ExitCode() == 137
}

func killProcessHard(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
