// Package match implements the service-selection algorithm defined in
// PRD §5.1.4.
//
// A Table is built once at startup from the agent's /v1/services response
// and queried per request. The algorithm:
//
//  1. Filter services whose host matches the request's target host
//     (exact match in v1; wildcards are Phase 2).
//  2. 0 matches → check passthrough_hosts; if listed, forward without
//     injection; else deny.
//  3. 1 match → auto-select.
//  4. N matches → require X-Clef-Service header naming one of them;
//     invalid or missing → return Ambiguous with the candidate list so
//     the caller can emit a useful 400.
//
// The X-Clef-Service header name is reserved; callers strip it before
// forwarding upstream regardless of the decision.
package match

import (
	"net"
	"sort"
	"strings"

	"github.com/clef-sh/proxy/internal/agent"
)

// HeaderName is the disambiguation header reserved by the proxy. Stripped
// before forwarding upstream.
const HeaderName = "X-Clef-Service"

// Decision is the outcome of Match.
type Decision int

const (
	// DecisionInject — a service was selected. Result.Service is set.
	DecisionInject Decision = iota
	// DecisionPassthrough — host is in passthrough_hosts; forward without
	// injection.
	DecisionPassthrough
	// DecisionDeny — host matches nothing; return 403.
	DecisionDeny
	// DecisionAmbiguous — multiple services match but no valid header
	// disambiguation was provided. Result.Candidates lists valid names so
	// callers can emit a 400 with the menu.
	DecisionAmbiguous
)

// Result is the structured outcome of a Match query.
type Result struct {
	Decision   Decision
	Service    *agent.Service
	Candidates []string // populated only for DecisionAmbiguous
}

// Table is the matching structure. Built once; queried concurrently.
type Table struct {
	byHost      map[string][]agent.Service
	passthrough map[string]struct{}
}

// NewTable indexes the services and passthrough hosts from resp.
// Host comparisons are case-insensitive (DNS is); the index lower-cases.
func NewTable(resp *agent.ServicesResponse) *Table {
	t := &Table{
		byHost:      make(map[string][]agent.Service),
		passthrough: make(map[string]struct{}),
	}
	if resp == nil {
		return t
	}
	for _, s := range resp.Services {
		host := canonicalizeHost(s.Host)
		t.byHost[host] = append(t.byHost[host], s)
	}
	for _, h := range resp.PassthroughHosts {
		t.passthrough[canonicalizeHost(h)] = struct{}{}
	}
	return t
}

// Match resolves a request's target host plus optional X-Clef-Service
// header value into a Decision.
//
// host may include a port (stripped) and any case (lowercased). An empty
// host is denied — should never happen for valid HTTP/1.1.
func (t *Table) Match(host, serviceHeader string) Result {
	host = canonicalizeHost(host)
	if host == "" {
		return Result{Decision: DecisionDeny}
	}

	matches := t.byHost[host]

	switch len(matches) {
	case 0:
		if _, ok := t.passthrough[host]; ok {
			return Result{Decision: DecisionPassthrough}
		}
		return Result{Decision: DecisionDeny}

	case 1:
		// PRD §5.1.4: workloads don't need a header in the single-match
		// case. If they sent one anyway and it doesn't name this service,
		// that's the workload's bug — but for compatibility we still
		// auto-select. Ambiguity is reserved for N>1.
		s := matches[0]
		return Result{Decision: DecisionInject, Service: &s}

	default:
		serviceHeader = strings.TrimSpace(serviceHeader)
		if serviceHeader != "" {
			for i := range matches {
				if matches[i].Name == serviceHeader {
					return Result{Decision: DecisionInject, Service: &matches[i]}
				}
			}
		}
		return Result{Decision: DecisionAmbiguous, Candidates: candidateNames(matches)}
	}
}

// canonicalizeHost strips any port, lowercases, and trims trailing dot.
// Mirrors internal/ca.canonicalizeHost — kept duplicated since the two
// packages have no other reason to depend on each other.
func canonicalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

func candidateNames(matches []agent.Service) []string {
	names := make([]string, len(matches))
	for i := range matches {
		names[i] = matches[i].Name
	}
	sort.Strings(names) // deterministic for stable error messages
	return names
}
