// Package inject performs single-substitution credential injection per the
// matched service's auth scheme.
//
// v1 schemes (PRD §5.1.5): bearer, api_key_header, api_key_query.
// "basic" requires multi-primitive composition (Phase 2).
//
// If the workload already set the configured header / query param, the
// proxy overwrites it. Logged at info level.
package inject

// Scheme is the auth-scheme enum.
type Scheme string

const (
	SchemeBearer       Scheme = "bearer"
	SchemeAPIKeyHeader Scheme = "api_key_header"
	SchemeAPIKeyQuery  Scheme = "api_key_query"
)
