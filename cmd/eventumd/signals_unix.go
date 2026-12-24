//go:build linux || darwin || freebsd

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

func shutdownSignals() []os.Signal {
	return []os.Signal{syscall.SIGINT, syscall.SIGTERM}
}

func startSIGHUPReloader(ctx context.Context, reloadFn func() error, stderr io.Writer) func() {
	if reloadFn == nil {
		return func() {}
	}
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, unix.SIGHUP)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				if err := reloadFn(); err != nil {
					_, _ = fmt.Fprintf(stderr, "eventumd: SIGHUP token reload failed closed (keeping prior valid token): %v\n", err)
				} else {
					_, _ = fmt.Fprintln(stderr, "eventumd: SIGHUP token reloaded")
				}
			}
		}
	}()
	return func() {
		<-done
	}
}
