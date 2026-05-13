package ca

import (
	"container/list"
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

// DefaultMinterCacheSize bounds the leaf cert cache. A long-running
// proxy on a workload with high upstream cardinality would otherwise
// grow without bound. 1024 is what agent-vault uses and matches
// typical per-process upstream counts for AI agents.
const DefaultMinterCacheSize = 1024

type cacheEntry struct {
	key      string
	cert     *tls.Certificate
	notAfter time.Time
}

// Minter mints (and caches) leaf TLS certificates for upstream SNI hosts,
// signed by the proxy's root CA.
//
// Thread-safe. LRU-bounded; entries within leafRenewalMargin of expiry
// are re-minted on access. Eviction order is least-recently-used.
type Minter struct {
	root *Root
	cap  int

	mu    sync.Mutex
	ll    *list.List               // front = most recent, back = oldest
	items map[string]*list.Element // host → list element holding *cacheEntry
}

// NewMinter returns a Minter that signs with the given root. Cache size
// defaults to DefaultMinterCacheSize.
func NewMinter(root *Root) *Minter {
	return NewMinterWithCap(root, DefaultMinterCacheSize)
}

// NewMinterWithCap is NewMinter with an explicit cache capacity.
// capacity < 1 is coerced to 1 — a Minter without a cache would
// re-mint per request.
func NewMinterWithCap(root *Root, capacity int) *Minter {
	if capacity < 1 {
		capacity = 1
	}
	return &Minter{
		root:  root,
		cap:   capacity,
		ll:    list.New(),
		items: make(map[string]*list.Element, capacity),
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

	if el, ok := m.items[host]; ok {
		entry := el.Value.(*cacheEntry)
		if time.Now().Before(entry.notAfter.Add(-leafRenewalMargin)) {
			m.ll.MoveToFront(el)
			return entry.cert, nil
		}
		// Expired (or near-expiry) — drop the entry and fall through to
		// a fresh mint. The slot will be re-added below.
		m.ll.Remove(el)
		delete(m.items, host)
	}

	cert, err := m.signLeafLocked(host)
	if err != nil {
		return nil, err
	}
	m.addLocked(host, cert)
	return cert, nil
}

// ClearCache empties the leaf cache. Called after the root has been
// replaced (e.g. by `ca regenerate`).
func (m *Minter) ClearCache() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ll = list.New()
	m.items = make(map[string]*list.Element, m.cap)
}

// Len returns the current cache size. Useful for tests and metrics.
func (m *Minter) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ll.Len()
}

// addLocked inserts a fresh entry at the front of the LRU, evicting the
// least-recently-used entry if the cache is full.
func (m *Minter) addLocked(host string, cert *tls.Certificate) {
	entry := &cacheEntry{key: host, cert: cert, notAfter: cert.Leaf.NotAfter}
	el := m.ll.PushFront(entry)
	m.items[host] = el
	if m.ll.Len() > m.cap {
		oldest := m.ll.Back()
		if oldest != nil {
			m.ll.Remove(oldest)
			delete(m.items, oldest.Value.(*cacheEntry).key)
		}
	}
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
