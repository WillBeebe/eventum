//go:build linux || darwin || freebsd

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func sendSelfSIGHUP() error {
	return unix.Kill(os.Getpid(), unix.SIGHUP)
}
