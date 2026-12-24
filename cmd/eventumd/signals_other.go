//go:build !(linux || darwin || freebsd)

package main

import (
	"context"
	"io"
	"os"
	"syscall"
)

func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

func startSIGHUPReloader(_ context.Context, _ func() error, _ io.Writer) func() {
	return func() {}
}
