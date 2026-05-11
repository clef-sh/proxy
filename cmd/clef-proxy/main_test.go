package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/clef-sh/proxy/internal/ca"
	"github.com/clef-sh/proxy/internal/version"
)

// withTempCA points the platform-default CA dir at a temp directory so the
// test never touches the user's real ~/.config/clef/proxy.
func withTempCA(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", dir)
		return filepath.Join(dir, "clef", "proxy")
	}
	t.Setenv("XDG_CONFIG_HOME", dir)
	return filepath.Join(dir, "clef", "proxy")
}

func runCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRunVersion(t *testing.T) {
	for _, arg := range []string{"--version", "-version", "version"} {
		t.Run(arg, func(t *testing.T) {
			code, out, errOut := runCmd(t, arg)
			if code != exitOK {
				t.Errorf("exit = %d, want 0", code)
			}
			if got := strings.TrimRight(out, "\n"); got != version.Version {
				t.Errorf("stdout = %q, want %q", got, version.Version)
			}
			if errOut != "" {
				t.Errorf("stderr = %q, want empty", errOut)
			}
		})
	}
}

func TestRunNoArgs(t *testing.T) {
	code, _, errOut := runCmd(t)
	if code != exitGeneric {
		t.Errorf("exit = %d, want %d", code, exitGeneric)
	}
	if !strings.Contains(errOut, "Usage:") {
		t.Errorf("stderr should contain usage; got %q", errOut)
	}
}

func TestRunUnknownSubcommand(t *testing.T) {
	code, _, errOut := runCmd(t, "nonsense")
	if code != exitGeneric {
		t.Errorf("exit = %d, want %d", code, exitGeneric)
	}
	if !strings.Contains(errOut, "unknown subcommand") {
		t.Errorf("stderr = %q, want unknown-subcommand message", errOut)
	}
}

func TestRunServeMissingConfig(t *testing.T) {
	code, _, errOut := runCmd(t, "serve")
	if code != exitInvalidConfig {
		t.Errorf("exit = %d, want %d", code, exitInvalidConfig)
	}
	if !strings.Contains(errOut, "--config") {
		t.Errorf("stderr = %q, want --config required message", errOut)
	}
}

func TestRunCAPath(t *testing.T) {
	want := withTempCA(t)
	code, out, errOut := runCmd(t, "ca", "path")
	if code != exitOK {
		t.Errorf("exit = %d, want 0; stderr=%q", code, errOut)
	}
	if got := strings.TrimSpace(out); got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
}

func TestRunCAExportPEMToStdout(t *testing.T) {
	withTempCA(t)
	code, out, errOut := runCmd(t, "ca", "export")
	if code != exitOK {
		t.Fatalf("exit = %d, stderr=%q", code, errOut)
	}
	block, _ := pem.Decode([]byte(out))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("stdout is not a CERTIFICATE PEM block")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Errorf("PEM not parseable as cert: %v", err)
	}
}

func TestRunCAExportDER(t *testing.T) {
	withTempCA(t)
	code, out, errOut := runCmd(t, "ca", "export", "--format", "der")
	if code != exitOK {
		t.Fatalf("exit = %d, stderr=%q", code, errOut)
	}
	if _, err := x509.ParseCertificate([]byte(out)); err != nil {
		t.Errorf("DER export not parseable: %v", err)
	}
}

func TestRunCAExportDERBase64(t *testing.T) {
	withTempCA(t)
	code, out, errOut := runCmd(t, "ca", "export", "--format", "der-base64")
	if code != exitOK {
		t.Fatalf("exit = %d, stderr=%q", code, errOut)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	if _, err := x509.ParseCertificate(decoded); err != nil {
		t.Errorf("decoded DER not parseable: %v", err)
	}
}

func TestRunCAExportToFile(t *testing.T) {
	withTempCA(t)
	outPath := filepath.Join(t.TempDir(), "ca.crt")
	code, out, errOut := runCmd(t, "ca", "export", "--out", outPath)
	if code != exitOK {
		t.Fatalf("exit = %d, stderr=%q", code, errOut)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty when --out set", out)
	}
	body, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if block, _ := pem.Decode(body); block == nil || block.Type != "CERTIFICATE" {
		t.Errorf("file does not contain a CERTIFICATE PEM block")
	}
}

func TestRunCAExportInvalidFormat(t *testing.T) {
	withTempCA(t)
	code, _, errOut := runCmd(t, "ca", "export", "--format", "rot13")
	if code != exitGeneric {
		t.Errorf("exit = %d, want %d", code, exitGeneric)
	}
	if !strings.Contains(errOut, "unknown format") {
		t.Errorf("stderr = %q, want unknown-format message", errOut)
	}
}

func TestRunCARegenerateRequiresConfirm(t *testing.T) {
	dir := withTempCA(t)
	code, _, errOut := runCmd(t, "ca", "regenerate")
	if code != exitGeneric {
		t.Errorf("exit = %d, want %d", code, exitGeneric)
	}
	if !strings.Contains(errOut, "--confirm") {
		t.Errorf("stderr = %q, want --confirm message", errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, ca.CertFilename)); !os.IsNotExist(err) {
		t.Errorf("regenerate without --confirm should not write files; stat err=%v", err)
	}
}

func TestRunCARegenerateRotatesSerial(t *testing.T) {
	dir := withTempCA(t)
	paths := ca.DefaultPaths(dir)

	// Seed an initial CA.
	first, err := ca.Generate(paths)
	if err != nil {
		t.Fatal(err)
	}

	code, _, errOut := runCmd(t, "ca", "regenerate", "--confirm")
	if code != exitOK {
		t.Fatalf("exit = %d, stderr=%q", code, errOut)
	}

	second, err := ca.Load(paths)
	if err != nil {
		t.Fatal(err)
	}
	if first.Cert.SerialNumber.Cmp(second.Cert.SerialNumber) == 0 {
		t.Error("regenerate should produce a fresh serial")
	}
}

func TestRunCANoSubcommand(t *testing.T) {
	code, _, errOut := runCmd(t, "ca")
	if code != exitGeneric {
		t.Errorf("exit = %d, want %d", code, exitGeneric)
	}
	if !strings.Contains(errOut, "missing subcommand") {
		t.Errorf("stderr = %q, want missing-subcommand message", errOut)
	}
}

func TestRunCAUnknownSubcommand(t *testing.T) {
	code, _, errOut := runCmd(t, "ca", "frobnicate")
	if code != exitGeneric {
		t.Errorf("exit = %d, want %d", code, exitGeneric)
	}
	if !strings.Contains(errOut, "unknown subcommand") {
		t.Errorf("stderr = %q, want unknown-subcommand message", errOut)
	}
}

func TestRunHelp(t *testing.T) {
	for _, arg := range []string{"--help", "-help", "-h", "help"} {
		t.Run(arg, func(t *testing.T) {
			code, out, _ := runCmd(t, arg)
			if code != exitOK {
				t.Errorf("exit = %d, want 0", code)
			}
			if !strings.Contains(out, "Usage:") {
				t.Errorf("stdout = %q, want usage", out)
			}
		})
	}
}
