package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// rootValidity is the lifetime of the proxy's self-signed root CA. Locked
// at 10 years per PRD §5.1.2.
const rootValidity = 10 * 365 * 24 * time.Hour

// pemTypeCertificate is the PEM block type for X.509 certificates.
const pemTypeCertificate = "CERTIFICATE"

// pemTypeECPrivateKey is the PEM block type for SEC 1 ECDSA private keys.
const pemTypeECPrivateKey = "EC PRIVATE KEY"

// Root is the proxy's signing root: parsed cert plus the ECDSA private key.
// CertDER is retained for export and signing operations.
type Root struct {
	Cert    *x509.Certificate
	CertDER []byte
	Key     *ecdsa.PrivateKey
}

// Paths is the on-disk locations of the root cert and key.
type Paths struct {
	CertPath string
	KeyPath  string
}

// DefaultPaths derives Paths from a directory using the canonical filenames.
func DefaultPaths(dir string) Paths {
	return Paths{
		CertPath: filepath.Join(dir, CertFilename),
		KeyPath:  filepath.Join(dir, KeyFilename),
	}
}

// Generate creates a new self-signed P-256 root CA and writes it to disk.
// It overwrites any existing files at these paths — callers gate this.
//
// The parent directory is created with 0700 if missing. The cert is
// written 0644, the key 0600.
func Generate(p Paths) (*Root, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate root key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, fmt.Errorf("generate root serial: %w", err)
	}

	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "clef-proxy",
			Organization: []string{"clef-sh"},
		},
		NotBefore:             now.Add(-time.Minute), // small backdating tolerates clock skew
		NotAfter:              now.Add(rootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0, // signs leaves only, no intermediates
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("self-sign root: %w", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("re-parse root: %w", err)
	}

	if err := writeRoot(p, der, key); err != nil {
		return nil, err
	}

	return &Root{Cert: cert, CertDER: der, Key: key}, nil
}

// Load reads an existing root CA from disk. Returns os.ErrNotExist if
// either file is missing. Validates that the loaded cert is a CA and that
// the public key matches the private key.
func Load(p Paths) (*Root, error) {
	certPEM, err := os.ReadFile(p.CertPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(p.KeyPath)
	if err != nil {
		return nil, err
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != pemTypeCertificate {
		return nil, fmt.Errorf("ca: %s: not a CERTIFICATE PEM block", p.CertPath)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: parse %s: %w", p.CertPath, err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("ca: %s: not marked as CA", p.CertPath)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != pemTypeECPrivateKey {
		return nil, fmt.Errorf("ca: %s: not an EC PRIVATE KEY PEM block", p.KeyPath)
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: parse %s: %w", p.KeyPath, err)
	}

	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("ca: %s: not an ECDSA public key", p.CertPath)
	}
	if pub.X.Cmp(key.PublicKey.X) != 0 || pub.Y.Cmp(key.PublicKey.Y) != 0 {
		return nil, fmt.Errorf("ca: cert and key do not match")
	}

	return &Root{Cert: cert, CertDER: certBlock.Bytes, Key: key}, nil
}

// LoadOrGenerate loads an existing root CA if both files are present and
// valid; otherwise generates a fresh one. If files exist but fail
// validation, returns the underlying error rather than silently
// overwriting — callers must run `ca regenerate` to opt into destruction.
//
// This is the BYO-CA support path per PRD §5.1.2.
func LoadOrGenerate(p Paths) (*Root, error) {
	root, err := Load(p)
	if err == nil {
		return root, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return Generate(p)
}

func writeRoot(p Paths, certDER []byte, key *ecdsa.PrivateKey) error {
	if err := os.MkdirAll(filepath.Dir(p.CertPath), 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(p.CertPath), err)
	}
	if dir := filepath.Dir(p.KeyPath); dir != filepath.Dir(p.CertPath) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: certDER})
	if err := os.WriteFile(p.CertPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", p.CertPath, err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal root key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeECPrivateKey, Bytes: keyDER})
	if err := os.WriteFile(p.KeyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", p.KeyPath, err)
	}

	return nil
}

// 128-bit random serial — RFC 5280 §4.1.2.2 recommends >=20 bytes for
// uniqueness, but 128 bits is the de-facto industry minimum and matches
// what major CAs use.
func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
