package netguard

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// stubResolver maps hostnames to predetermined IPs.
type stubResolver map[string][]net.IP

func (s stubResolver) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	if ips, ok := s[host]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host}
}

func TestSafeDialContextBlocksLiteralIMDSv4(t *testing.T) {
	dial := SafeDialContext(nil)
	_, err := dial(context.Background(), "tcp", "169.254.169.254:80")
	if err == nil {
		t.Fatal("dial succeeded, want ErrBlockedAddress")
	}
	if !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("err = %v, want wraps ErrBlockedAddress", err)
	}
	if !strings.Contains(err.Error(), "169.254.169.254") {
		t.Errorf("err should name the blocked IP: %v", err)
	}
}

func TestSafeDialContextBlocksLiteralIMDSv6(t *testing.T) {
	dial := SafeDialContext(nil)
	_, err := dial(context.Background(), "tcp", "[fd00:ec2::254]:80")
	if !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("err = %v, want wraps ErrBlockedAddress", err)
	}
}

func TestSafeDialContextBlocksHostnameToIMDS(t *testing.T) {
	prev := defaultResolver
	defaultResolver = stubResolver{
		"metadata.attacker.test": {net.ParseIP("169.254.169.254")},
	}
	defer func() { defaultResolver = prev }()

	dial := SafeDialContext(nil)
	_, err := dial(context.Background(), "tcp", "metadata.attacker.test:80")
	if !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("err = %v, want wraps ErrBlockedAddress", err)
	}
	if !strings.Contains(err.Error(), "metadata.attacker.test") || !strings.Contains(err.Error(), "169.254.169.254") {
		t.Errorf("err should name both host and resolved IP: %v", err)
	}
}

func TestSafeDialContextBlocksHostnameWithMixedResolution(t *testing.T) {
	// One resolved IP is clean, one is blocked. Must still refuse —
	// otherwise net.Dial's "happy eyeballs" could fall through to the
	// blocked address.
	prev := defaultResolver
	defaultResolver = stubResolver{
		"dual-homed.test": {
			net.ParseIP("8.8.8.8"),
			net.ParseIP("169.254.169.254"),
		},
	}
	defer func() { defaultResolver = prev }()

	dial := SafeDialContext(nil)
	_, err := dial(context.Background(), "tcp", "dual-homed.test:443")
	if !errors.Is(err, ErrBlockedAddress) {
		t.Errorf("err = %v, want refuse on any blocked answer", err)
	}
}

func TestSafeDialContextAllowsPublicLiteral(t *testing.T) {
	// We don't actually want to dial 8.8.8.8 from the test, so stub the
	// resolver path and use a literal IP. With a literal IP we skip
	// resolution entirely, and the dial attempt to 8.8.8.8:1 will fail
	// at the TCP layer — but the policy check passed, which is what we
	// care about.
	dial := SafeDialContext(&net.Dialer{Timeout: 50 * 1e6}) // 50ms
	_, err := dial(context.Background(), "tcp", "8.8.8.8:1")
	if errors.Is(err, ErrBlockedAddress) {
		t.Errorf("8.8.8.8 incorrectly blocked: %v", err)
	}
	// The connection itself failing is expected (port 1 isn't open).
	// We only assert the policy check passed.
}

func TestSafeDialContextInvalidAddress(t *testing.T) {
	dial := SafeDialContext(nil)
	_, err := dial(context.Background(), "tcp", "no-port-here")
	if err == nil {
		t.Fatal("want error for invalid address")
	}
	if errors.Is(err, ErrBlockedAddress) {
		t.Errorf("invalid-address error should not wrap ErrBlockedAddress: %v", err)
	}
}

func TestSafeDialContextResolutionFailure(t *testing.T) {
	prev := defaultResolver
	defaultResolver = stubResolver{} // empty — no lookups succeed
	defer func() { defaultResolver = prev }()

	dial := SafeDialContext(nil)
	_, err := dial(context.Background(), "tcp", "nonexistent.test:80")
	if err == nil {
		t.Fatal("want error for unresolvable host")
	}
	if errors.Is(err, ErrBlockedAddress) {
		t.Errorf("resolution failure should not wrap ErrBlockedAddress: %v", err)
	}
}

func TestIsBlocked(t *testing.T) {
	cases := map[string]bool{
		"169.254.169.254": true,
		"169.254.169.253": false, // adjacent IP not blocked
		"fd00:ec2::254":   true,
		"fd00:ec2::255":   false,
		"8.8.8.8":         false,
		"127.0.0.1":       false, // loopback not in always-blocked
		"10.0.0.1":        false, // RFC1918 not in always-blocked
	}
	for s, want := range cases {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test input: %q", s)
		}
		if got := isBlocked(ip); got != want {
			t.Errorf("isBlocked(%s) = %v, want %v", s, got, want)
		}
	}
}
