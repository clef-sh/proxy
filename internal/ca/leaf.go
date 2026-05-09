package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// leafValidity is the lifetime of a minted leaf cert. PRD §5.1.2 locks
// this at 24 hours.
const leafValidity = 24 * time.Hour

// leafRenewalMargin is the buffer before NotAfter at which Mint refuses
// to return a cached entry and re-mints. Leaves a comfortable window for
// long-running connections that began before re-mint.
const leafRenewalMargin = 1 * time.Hour

type cacheEntry struct {
	cert     *tls.Certificate
	notAfter time.Time
}

// Minter mints (and caches) leaf TLS certificates for upstream SNI hosts,
// signed by the proxy's root CA.
//
// Thread-safe. Cache lifetime is the process lifetime; entries within
// leafRenewalMargin of expiry are re-minted on access.
type Minter struct {
	root  *Root
	mu    sync.Mutex
	cache map[string]cacheEntry
}

// NewMinter returns a Minter that signs with the given root.
func NewMinter(root *Root) *Minter {
	return &Minter{
		root:  root,
		cache: make(map[string]cacheEntry),
	}
}

// Mint returns a TLS certificate for the given SNI host, signed by the
// minter's root. Cached for the leaf's validity minus leafRenewalMargin.
//
// host may include a port (stripped) and any case (lowercased). Empty or
// otherwise unusable hosts return an error.
func (m *Minter) Mint(host string) (*tls.Certificate, error) {
	host = canonicalizeHost(host)
	if host == "" {
		return nil, fmt.Errorf("ca: empty SNI host")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if entry, ok := m.cache[host]; ok && time.Now().Before(entry.notAfter.Add(-leafRenewalMargin)) {
		return entry.cert, nil
	}

	cert, err := m.signLeafLocked(host)
	if err != nil {
		return nil, err
	}
	m.cache[host] = cacheEntry{cert: cert, notAfter: cert.Leaf.NotAfter}
	return cert, nil
}

// ClearCache empties the leaf cache. Called after the root has been
// replaced (e.g. by `ca regenerate`).
func (m *Minter) ClearCache() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache = make(map[string]cacheEntry)
}

func (m *Minter) signLeafLocked(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ca: generate leaf key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, fmt.Errorf("ca: leaf serial: %w", err)
	}

	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(leafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, template, m.root.Cert, &key.PublicKey, m.root.Key)
	if err != nil {
		return nil, fmt.Errorf("ca: sign leaf for %s: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ca: re-parse leaf: %w", err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

// canonicalizeHost strips any port, lowercases, and trims trailing dot.
// Returns "" for unusable input. SNI servernames are typically already
// in canonical form, but defense in depth costs nothing.
func canonicalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}
