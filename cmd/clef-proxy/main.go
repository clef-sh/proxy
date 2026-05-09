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
	"fmt"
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
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return exitGeneric
	}

	switch args[0] {
	case "--version", "-version", "version":
		// Bare semver on stdout, single line. Locked wire format.
		fmt.Println(version.Version)
		return exitOK

	case "--help", "-help", "-h", "help":
		printUsage(os.Stdout)
		return exitOK

	case "serve":
		return runServe(args[1:])

	case "ca":
		return runCA(args[1:])

	default:
		fmt.Fprintf(os.Stderr, "clef-proxy: unknown subcommand %q\n", args[0])
		printUsage(os.Stderr)
		return exitGeneric
	}
}

func runServe(_ []string) int {
	// Scaffold: serve mode is not yet implemented. The agent supervisor
	// will receive exit code 1 (generic) until Phase 1 features land.
	fmt.Fprintln(os.Stderr, "clef-proxy serve: not yet implemented (scaffold)")
	return exitGeneric
}

func runCA(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "clef-proxy ca: missing subcommand (export|path|regenerate)")
		return exitGeneric
	}

	switch args[0] {
	case "path":
		// Implementable today: pure path computation, no daemon state.
		path, err := ca.DefaultDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "clef-proxy ca path: %v\n", err)
			return exitCAFailure
		}
		fmt.Println(path)
		return exitOK

	case "export":
		fmt.Fprintln(os.Stderr, "clef-proxy ca export: not yet implemented (scaffold)")
		return exitGeneric

	case "regenerate":
		fmt.Fprintln(os.Stderr, "clef-proxy ca regenerate: not yet implemented (scaffold)")
		return exitGeneric

	default:
		fmt.Fprintf(os.Stderr, "clef-proxy ca: unknown subcommand %q\n", args[0])
		return exitGeneric
	}
}

func printUsage(w *os.File) {
	fmt.Fprintln(w, `clef-proxy — forward credential proxy for @clef-sh/agent

Usage:
  clef-proxy serve --config <path>
  clef-proxy ca export [--format pem|der|der-base64] [--out <path>]
  clef-proxy ca path
  clef-proxy ca regenerate --confirm
  clef-proxy --version

The proxy is spawned and supervised by @clef-sh/agent. See PROXY_PRD.md.`)
}
