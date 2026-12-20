//go:build depcheck

package contract

// This build-tagged file pins Eventum's approved module dependencies in go.mod
// and go.sum so `go mod tidy` preserves their checksums while regular builds of
// package contract remain 100% pure Go standard library.
import (
	_ "github.com/WillBeebe/vestigium"
	_ "modernc.org/sqlite"
)
