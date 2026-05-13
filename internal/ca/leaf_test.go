package ca

import (
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func mustRoot(t *testing.T) *Root {
	t.Helper()
	root, err := Generate(newPaths(t))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestMintLeafSignedByRoot(t *testing.T) {
	root := mustRoot(t)
	m := NewMinter(root)

	cert, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	leaf := cert.Leaf
	if leaf == nil {
		t.Fatal("Leaf not set on minted cert")
	}

	pool := x509.NewCertPool()
	pool.AddCert(root.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSName:     "api.stripe.com",
		CurrentTime: time.Now(),
	}); err != nil {
		t.Errorf("leaf verify against root: %v", err)
	}
}

func TestMintLeafValidity(t *testing.T) {
	m := NewMinter(mustRoot(t))
	cert, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatal(err)
	}
	got := cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore)
	want := leafValidity + time.Minute // backdating margin
	if got < leafValidity || got > want+time.Second {
		t.Errorf("leaf validity = %v, want ~%v", got, leafValidity)
	}
}

func TestMintIPAddressSAN(t *testing.T) {
	m := NewMinter(mustRoot(t))
	cert, err := m.Mint("203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Leaf.IPAddresses) != 1 || !cert.Leaf.IPAddresses[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Errorf("IPAddresses = %v, want [203.0.113.7]", cert.Leaf.IPAddresses)
	}
	if len(cert.Leaf.DNSNames) != 0 {
		t.Errorf("DNSNames = %v, want empty for IP host", cert.Leaf.DNSNames)
	}
}

func TestMintCacheHit(t *testing.T) {
	m := NewMinter(mustRoot(t))
	first, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Error("expected cached cert pointer reuse")
	}
}

func TestMintCanonicalizesHost(t *testing.T) {
	m := NewMinter(mustRoot(t))
	first, err := m.Mint("API.Stripe.com:443")
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Mint("api.stripe.com.")
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Error("canonical host variants should hit the same cache entry")
	}
	if first.Leaf.DNSNames[0] != "api.stripe.com" {
		t.Errorf("DNSName = %q, want canonical lower-case form", first.Leaf.DNSNames[0])
	}
}

func TestMintEmptyHost(t *testing.T) {
	m := NewMinter(mustRoot(t))
	if _, err := m.Mint(""); err == nil {
		t.Error("Mint(\"\"): want error, got nil")
	}
}

func TestClearCache(t *testing.T) {
	m := NewMinter(mustRoot(t))
	first, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatal(err)
	}
	m.ClearCache()
	second, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Error("ClearCache should force a fresh mint")
	}
}

func TestMintReusesUntilExpiryMargin(t *testing.T) {
	m := NewMinter(mustRoot(t))
	cert, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatal(err)
	}

	// Force the cache entry to look like it's about to expire by
	// rewriting it via the LRU.
	m.mu.Lock()
	if el, ok := m.items["api.stripe.com"]; ok {
		el.Value.(*cacheEntry).notAfter = time.Now().Add(leafRenewalMargin / 2)
	}
	m.mu.Unlock()

	refreshed, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatal(err)
	}
	if cert == refreshed {
		t.Error("expected re-mint when cache entry within renewal margin")
	}
}

func TestMintLRUEviction(t *testing.T) {
	const cap = 4
	m := NewMinterWithCap(mustRoot(t), cap)
	// Fill the cache.
	hosts := []string{"a.test", "b.test", "c.test", "d.test"}
	for _, h := range hosts {
		if _, err := m.Mint(h); err != nil {
			t.Fatal(err)
		}
	}
	if m.Len() != cap {
		t.Errorf("Len = %d, want %d", m.Len(), cap)
	}

	// Touch "a.test" so it becomes MRU. "b.test" is now the LRU.
	if _, err := m.Mint("a.test"); err != nil {
		t.Fatal(err)
	}

	// Insert one over capacity → "b.test" evicted.
	if _, err := m.Mint("e.test"); err != nil {
		t.Fatal(err)
	}
	if m.Len() != cap {
		t.Errorf("Len = %d after over-cap insert, want %d", m.Len(), cap)
	}

	m.mu.Lock()
	_, hasA := m.items["a.test"]
	_, hasB := m.items["b.test"]
	_, hasE := m.items["e.test"]
	m.mu.Unlock()

	if !hasA {
		t.Error("a.test should be retained (touched after fill)")
	}
	if hasB {
		t.Error("b.test should be evicted as LRU")
	}
	if !hasE {
		t.Error("e.test should be present after insert")
	}
}

func TestNewMinterDefaultsToCapOf1024(t *testing.T) {
	m := NewMinter(mustRoot(t))
	if m.cap != DefaultMinterCacheSize {
		t.Errorf("default cap = %d, want %d", m.cap, DefaultMinterCacheSize)
	}
}

func TestNewMinterWithCapCoercesBelowOne(t *testing.T) {
	m := NewMinterWithCap(mustRoot(t), 0)
	if m.cap != 1 {
		t.Errorf("cap = %d, want 1 (coerced from 0)", m.cap)
	}
	// Verify functional behavior with cap=1: each new host evicts.
	if _, err := m.Mint("a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Mint("b.test"); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_, hasA := m.items["a.test"]
	m.mu.Unlock()
	if hasA {
		t.Error("a.test should be evicted when cap=1 and b.test inserted")
	}
}

func TestMintLRUMoveToFrontOnHit(t *testing.T) {
	const cap = 3
	m := NewMinterWithCap(mustRoot(t), cap)
	for _, h := range []string{"a.test", "b.test", "c.test"} {
		if _, err := m.Mint(h); err != nil {
			t.Fatal(err)
		}
	}
	// At this point: front=c, b, back=a (LRU).
	// Touch a.test — it should jump to the front.
	if _, err := m.Mint("a.test"); err != nil {
		t.Fatal(err)
	}
	// Inserting d.test should now evict b.test, not a.test.
	if _, err := m.Mint("d.test"); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_, hasA := m.items["a.test"]
	_, hasB := m.items["b.test"]
	m.mu.Unlock()
	if !hasA {
		t.Error("a.test should be retained (touched → moved to front)")
	}
	if hasB {
		t.Error("b.test should be evicted")
	}
}
