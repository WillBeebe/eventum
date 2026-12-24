//go:build !(linux || darwin || freebsd)

package main

import "errors"

func sendSelfSIGHUP() error {
	return errors.New("SIGHUP unsupported on this OS")
}
