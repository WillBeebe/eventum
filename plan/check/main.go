package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	var rootFlag string
	flag.StringVar(&rootFlag, "root", "", "repository root containing plan/tasks.json")
	flag.Parse()

	root, err := resolveRoot(rootFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check: %v\n", err)
		os.Exit(1)
	}
	if err := run(root, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "check: %v\n", err)
		os.Exit(1)
	}
}
