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

	// Force the cache entry to look like it's about to expire.
	m.mu.Lock()
	entry := m.cache["api.stripe.com"]
	entry.notAfter = time.Now().Add(leafRenewalMargin / 2)
	m.cache["api.stripe.com"] = entry
	m.mu.Unlock()

	refreshed, err := m.Mint("api.stripe.com")
	if err != nil {
		t.Fatal(err)
	}
	if cert == refreshed {
		t.Error("expected re-mint when cache entry within renewal margin")
	}
}
