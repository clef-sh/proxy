// Package ca manages the proxy's root CA and on-demand leaf certificates
// for TLS interception.
//
// Phase 1 responsibilities (per PRD §5.1.2 and §5.1.3):
//   - Generate or load a self-signed root CA (P-256, 10-year validity) at
//     first run.
//   - Mint leaf certs on demand per upstream SNI; cache for the process
//     lifetime; ECDSA P-256, 24h validity.
//   - Honor BYO CA when files exist at startup.
//   - Export the public cert in PEM, DER, or DER-Base64.
//
// This file currently exposes only the platform-default directory resolver
// — the rest is stubbed.
package ca

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// DefaultDir returns the platform-default directory where the proxy stores
// its CA cert and key. Locked contract:
//
//   - Linux/macOS: $XDG_CONFIG_HOME/clef/proxy, defaulting to
//     ~/.config/clef/proxy.
//   - Windows: %APPDATA%\clef\proxy.
//
// The directory is not created here; callers create it on demand with 0700
// permissions when writing the root CA.
func DefaultDir() (string, error) {
	if runtime.GOOS == "windows" {
		appData := os.Getenv("APPDATA")
		if appData == "" {
			return "", fmt.Errorf("APPDATA is not set")
		}
		return filepath.Join(appData, "clef", "proxy"), nil
	}

	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "clef", "proxy"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "clef", "proxy"), nil
}

// CertFilename is the on-disk name of the public root certificate.
const CertFilename = "ca.crt"

// KeyFilename is the on-disk name of the root CA private key. Stored 0600.
const KeyFilename = "ca.key"
