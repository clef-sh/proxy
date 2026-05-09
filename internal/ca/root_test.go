package ca

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func newPaths(t *testing.T) Paths {
	t.Helper()
	return DefaultPaths(t.TempDir())
}

func TestGenerate(t *testing.T) {
	p := newPaths(t)
	root, err := Generate(p)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if !root.Cert.IsCA {
		t.Error("root cert is not marked CA")
	}
	if root.Cert.MaxPathLen != 0 || !root.Cert.MaxPathLenZero {
		t.Errorf("MaxPathLen = %d zero=%v, want 0/true", root.Cert.MaxPathLen, root.Cert.MaxPathLenZero)
	}
	if got := root.Cert.NotAfter.Sub(root.Cert.NotBefore); got < 9*365*24*time.Hour {
		t.Errorf("validity = %v, want >=9 years", got)
	}
	if root.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("missing KeyUsageCertSign")
	}

	// File perms.
	if runtime.GOOS != "windows" {
		certInfo, err := os.Stat(p.CertPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := certInfo.Mode().Perm(); got != 0o644 {
			t.Errorf("cert perms = %o, want 0644", got)
		}
		keyInfo, err := os.Stat(p.KeyPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := keyInfo.Mode().Perm(); got != 0o600 {
			t.Errorf("key perms = %o, want 0600", got)
		}
	}
}

func TestLoadRoundtrip(t *testing.T) {
	p := newPaths(t)
	want, err := Generate(p)
	if err != nil {
		t.Fatal(err)
	}

	got, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Cert.SerialNumber.Cmp(want.Cert.SerialNumber) != 0 {
		t.Error("serial mismatch after roundtrip")
	}
	if string(got.CertDER) != string(want.CertDER) {
		t.Error("DER bytes mismatch after roundtrip")
	}
}

func TestLoadMissing(t *testing.T) {
	p := DefaultPaths(t.TempDir())
	_, err := Load(p)
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load missing files: err = %v, want os.ErrNotExist", err)
	}
}

func TestLoadCorruptCert(t *testing.T) {
	p := newPaths(t)
	if _, err := Generate(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.CertPath, []byte("not a pem block"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(p)
	if err == nil {
		t.Fatal("Load corrupt cert: want error, got nil")
	}
}

func TestLoadMismatchedKey(t *testing.T) {
	p := newPaths(t)
	if _, err := Generate(p); err != nil {
		t.Fatal(err)
	}
	// Generate a second root and swap in its key — cert/key now mismatch.
	other := DefaultPaths(t.TempDir())
	if _, err := Generate(other); err != nil {
		t.Fatal(err)
	}
	keyData, err := os.ReadFile(other.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.KeyPath, keyData, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = Load(p)
	if err == nil {
		t.Fatal("Load mismatched key: want error, got nil")
	}
}

func TestLoadOrGenerateBYO(t *testing.T) {
	p := newPaths(t)
	first, err := LoadOrGenerate(p)
	if err != nil {
		t.Fatalf("first LoadOrGenerate: %v", err)
	}
	second, err := LoadOrGenerate(p)
	if err != nil {
		t.Fatalf("second LoadOrGenerate: %v", err)
	}

	// Same serial → loaded existing instead of regenerating.
	if first.Cert.SerialNumber.Cmp(second.Cert.SerialNumber) != 0 {
		t.Error("LoadOrGenerate regenerated despite valid existing files")
	}
}

func TestLoadOrGenerateRefusesCorrupt(t *testing.T) {
	p := newPaths(t)
	if _, err := Generate(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.CertPath, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrGenerate(p); err == nil {
		t.Fatal("LoadOrGenerate corrupt: want error, got nil")
	}
}

func TestGenerateCreatesParentDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing", "nested", "dir")
	p := DefaultPaths(dir)
	if _, err := Generate(p); err != nil {
		t.Fatalf("Generate creating parent: %v", err)
	}
	if _, err := os.Stat(p.CertPath); err != nil {
		t.Errorf("cert not at expected path: %v", err)
	}
}
