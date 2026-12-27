package main

import (
	"fmt"
	"os"

	"github.com/ashrexon/parakh/internal/worker"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--test-network-denial" {
		if err := worker.CheckNetworkIsolation(); err != nil {
			fmt.Fprintln(os.Stderr, "worker network isolation check failed:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stdout, "network denied; worker uid=%s\n", worker.SandboxIdentity())
		return
	}
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "worker accepts no user-supplied arguments")
		os.Exit(2)
	}
	if err := worker.Serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "worker could not complete the check")
		os.Exit(3)
	}
}
