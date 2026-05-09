// clef-proxy is a forward HTTP/HTTPS proxy that intercepts TLS, matches
// outbound requests against service definitions served by the parent
// @clef-sh/agent process, and injects credentials per the configured auth
// scheme. Workloads point HTTPS_PROXY at it and make naive HTTPS calls;
// credentials never enter workload memory.
//
// The binary is spawned and supervised by @clef-sh/agent. Operators do not
// invoke it directly. See PROXY_PRD.md in the clef-sh/clef repo for the
// full architecture.
//
// Usage:
//
//	clef-proxy serve --config <path>
//	clef-proxy ca export [--format pem|der|der-base64] [--out <path>]
//	clef-proxy ca path
//	clef-proxy ca regenerate --confirm
//	clef-proxy --version
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/clef-sh/proxy/internal/ca"
	"github.com/clef-sh/proxy/internal/version"
)

// Exit codes — locked contract with the agent supervisor. Codes >=7 are
// reserved.
const (
	exitOK              = 0
	exitGeneric         = 1
	exitInvalidConfig   = 2
	exitAgentUnreach    = 3
	exitAuthMisconfig   = 4
	exitCAFailure       = 5
	exitListenerBindErr = 6
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitGeneric
	}

	switch args[0] {
	case "--version", "-version", "version":
		// Bare semver on stdout, single line. Locked wire format.
		fmt.Fprintln(stdout, version.Version)
		return exitOK

	case "--help", "-help", "-h", "help":
		printUsage(stdout)
		return exitOK

	case "serve":
		return runServe(args[1:], stderr)

	case "ca":
		return runCA(args[1:], stdout, stderr)

	default:
		fmt.Fprintf(stderr, "clef-proxy: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return exitGeneric
	}
}

func runServe(_ []string, stderr io.Writer) int {
	// Scaffold: serve mode is not yet implemented. The agent supervisor
	// will receive exit code 1 (generic) until Phase 1 features land.
	fmt.Fprintln(stderr, "clef-proxy serve: not yet implemented (scaffold)")
	return exitGeneric
}

func runCA(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "clef-proxy ca: missing subcommand (export|path|regenerate)")
		return exitGeneric
	}

	switch args[0] {
	case "path":
		return runCAPath(stdout, stderr)
	case "export":
		return runCAExport(args[1:], stdout, stderr)
	case "regenerate":
		return runCARegenerate(args[1:], stderr)
	default:
		fmt.Fprintf(stderr, "clef-proxy ca: unknown subcommand %q\n", args[0])
		return exitGeneric
	}
}

func runCAPath(stdout, stderr io.Writer) int {
	dir, err := ca.DefaultDir()
	if err != nil {
		fmt.Fprintf(stderr, "clef-proxy ca path: %v\n", err)
		return exitCAFailure
	}
	fmt.Fprintln(stdout, dir)
	return exitOK
}

func runCAExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ca export", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // suppress flag's auto-printed usage; we own error output
	format := fs.String("format", string(ca.FormatPEM), "Output format: pem | der | der-base64")
	out := fs.String("out", "", "Output path; empty means stdout")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "clef-proxy ca export: %v\n", err)
		return exitGeneric
	}

	fmtVal, err := ca.ParseFormat(*format)
	if err != nil {
		fmt.Fprintf(stderr, "clef-proxy ca export: %v\n", err)
		return exitGeneric
	}

	paths, code := defaultPaths(stderr)
	if code != exitOK {
		return code
	}

	// Generate-on-first-export so an operator can install trust before
	// the agent's first `serve`. Subsequent calls load the existing root.
	root, err := ca.LoadOrGenerate(paths)
	if err != nil {
		fmt.Fprintf(stderr, "clef-proxy ca export: %v\n", err)
		return exitCAFailure
	}

	data, err := ca.Export(root, fmtVal)
	if err != nil {
		fmt.Fprintf(stderr, "clef-proxy ca export: %v\n", err)
		return exitCAFailure
	}

	if *out == "" {
		if _, err := stdout.Write(data); err != nil {
			fmt.Fprintf(stderr, "clef-proxy ca export: write stdout: %v\n", err)
			return exitGeneric
		}
		return exitOK
	}

	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "clef-proxy ca export: write %s: %v\n", *out, err)
		return exitGeneric
	}
	return exitOK
}

func runCARegenerate(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("ca regenerate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	confirm := fs.Bool("confirm", false, "Confirm destructive regeneration")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "clef-proxy ca regenerate: %v\n", err)
		return exitGeneric
	}
	if !*confirm {
		fmt.Fprintln(stderr, "clef-proxy ca regenerate: refusing without --confirm")
		return exitGeneric
	}

	paths, code := defaultPaths(stderr)
	if code != exitOK {
		return code
	}

	if _, err := ca.Generate(paths); err != nil {
		fmt.Fprintf(stderr, "clef-proxy ca regenerate: %v\n", err)
		return exitCAFailure
	}
	return exitOK
}

func defaultPaths(stderr io.Writer) (ca.Paths, int) {
	dir, err := ca.DefaultDir()
	if err != nil {
		fmt.Fprintf(stderr, "clef-proxy: resolve CA dir: %v\n", err)
		return ca.Paths{}, exitCAFailure
	}
	return ca.DefaultPaths(dir), exitOK
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `clef-proxy — forward credential proxy for @clef-sh/agent

Usage:
  clef-proxy serve --config <path>
  clef-proxy ca export [--format pem|der|der-base64] [--out <path>]
  clef-proxy ca path
  clef-proxy ca regenerate --confirm
  clef-proxy --version

The proxy is spawned and supervised by @clef-sh/agent. See PROXY_PRD.md.`)
}
