// Package version exposes the build version, populated at link time via
// -ldflags "-X github.com/clef-sh/proxy/internal/version.Version=<semver>".
//
// The locked contract with @clef-sh/agent is: `clef-proxy --version` prints
// the bare semver on stdout, single line, exit 0.
package version

// Version is the build version. Defaults to "dev" for unstamped builds.
var Version = "dev"
