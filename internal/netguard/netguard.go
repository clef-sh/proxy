// Package netguard wraps the outbound transport's DialContext with an
// unconditional blocklist for cloud-metadata endpoints.
//
// The threat model: a prompt-injected workload — or a manifest entry
// added by an attacker who already has write access to the agent's
// envelope — could ask the proxy to forward requests to cloud-instance
// metadata services (IMDS), exfiltrating cloud-role credentials.
//
// We are loopback-only by design (PRD §5.1.1), but loopback alone does
// not stop an in-process workload from chaining through us to reach
// metadata at link-local addresses. This guard runs at the outbound
// dial step, after upstream-proxy routing has been resolved, so the
// block fires whether the workload's target is a literal IMDS IP or a
// hostname that resolves to one.
//
// Phase 3 (centralized deployment) will likely extend this with
// configurable RFC-1918 / link-local / ULA blocks behind an env knob;
// the current implementation keeps the always-blocked set tight.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// ErrBlockedAddress is returned when SafeDialContext refuses to dial an
// address because it resolves to a blocked range. The error message
// includes the blocked IP so operators can debug without exposing the
// upstream's hostname in plain text in log indexes.
var ErrBlockedAddress = errors.New("netguard: address blocked by policy")

// alwaysBlocked is the unconditional blocklist. These ranges cover
// every well-known cloud-metadata endpoint at the time of writing:
//
//   - 169.254.169.254 — AWS / GCP / Azure / DigitalOcean / OCI IMDS
//   - fd00:ec2::254  — AWS IMDSv2 over IPv6
//
// Adding new entries here is a security decision: pick ranges where
// any plausible legitimate use case would surprise an operator.
var alwaysBlocked = mustParseCIDRs(
	"169.254.169.254/32",
	"fd00:ec2::254/128",
)

// SafeDialContext returns an http.Transport.DialContext that refuses to
// dial addresses in the always-blocked list. Resolution happens here so
// a hostname that resolves to a blocked IP is also refused.
//
// dialer is the net.Dialer used for the actual connection (timeouts,
// keepalive, etc.). Pass nil for sensible defaults.
func SafeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("netguard: invalid address %q: %w", addr, err)
		}

		// Literal IP fast path: no DNS needed.
		if ip := net.ParseIP(host); ip != nil {
			if isBlocked(ip) {
				return nil, blockedErr(host, ip)
			}
			return dialer.DialContext(ctx, network, addr)
		}

		// Hostname: resolve, check every returned IP, dial the first that
		// passes. A hostname that resolves to any blocked IP refuses —
		// even if other addresses are clean — because TCP fallback could
		// otherwise route the connection to the blocked IP and leak.
		ips, err := defaultResolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("netguard: resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("netguard: %q resolved to no addresses", host)
		}
		for _, ip := range ips {
			if isBlocked(ip) {
				return nil, blockedErr(host, ip)
			}
		}
		// Re-dial with the resolved address to avoid net.Dial's own
		// resolution racing with ours.
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
	}
}

// defaultResolver is the resolver used for hostname checks. Exported as
// a var so tests can override.
var defaultResolver Resolver = net.DefaultResolver

// Resolver is the narrow interface SafeDialContext uses to look up
// hostnames. net.Resolver satisfies it; tests substitute fakes.
type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// isBlocked reports whether ip falls into the always-blocked set.
func isBlocked(ip net.IP) bool {
	for _, n := range alwaysBlocked {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// blockedErr wraps ErrBlockedAddress with the host + IP context.
func blockedErr(host string, ip net.IP) error {
	if host == ip.String() {
		return fmt.Errorf("%w: %s (cloud metadata)", ErrBlockedAddress, ip)
	}
	return fmt.Errorf("%w: %s resolves to %s (cloud metadata)", ErrBlockedAddress, host, ip)
}

func mustParseCIDRs(cidrs ...string) []net.IPNet {
	out := make([]net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			// Programmer error — these are hardcoded constants.
			panic(fmt.Sprintf("netguard: parse %q: %v", c, err))
		}
		out = append(out, *n)
	}
	return out
}
