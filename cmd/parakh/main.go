package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/ashrexon/parakh/internal/scan"
	"github.com/ashrexon/parakh/internal/worker"
)

var resolveWorkerPath = defaultWorkerPath

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("parakh", flag.ContinueOnError)
	flags.SetOutput(stderr)
	jsonOutput := flags.Bool("json", false, "print the result as JSON")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: parakh [--json] <file>")
		fmt.Fprintln(stderr, "Checks a file locally. It never opens the file in another application.")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return 2
	}

	result := worker.CheckPath(flags.Arg(0), resolveWorkerPath())
	if *jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(result); err != nil {
			fmt.Fprintln(stderr, "Could not write JSON result.")
			return 2
		}
	} else {
		printHuman(stdout, result)
	}
	return exitCode(result.Verdict)
}

func defaultWorkerPath() string {
	executable, err := os.Executable()
	if err != nil {
		return ""
	}
	name := "parakh-worker"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(filepath.Dir(executable), name)
}

func printHuman(w io.Writer, result scan.Result) {
	fmt.Fprintf(w, "%s\n", scan.HumanVerdict(result.Verdict))
	fmt.Fprintf(w, "File: %s\n", result.FileName)
	if result.Detected.Label != "" {
		fmt.Fprintf(w, "Detected type: %s (%s)\n", result.Detected.Label, result.Detected.Confidence)
	}
	if result.SHA256 != "" {
		fmt.Fprintf(w, "SHA-256: %s\n", result.SHA256)
	}
	fmt.Fprintf(w, "\n%s\n", result.Message)
	for _, reason := range result.Reasons {
		fmt.Fprintf(w, "- %s\n", reason.Message)
	}
}

func exitCode(verdict scan.Verdict) int {
	switch verdict {
	case scan.DontOpen:
		return 1
	case scan.BeCareful:
		return 2
	case scan.CouldNotCheck:
		return 3
	default:
		return 0
	}
}
