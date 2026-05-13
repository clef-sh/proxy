// Package inject performs single-substitution credential injection per
// the matched service's auth scheme.
//
// v1 schemes (PRD §5.1.5): bearer, api_key_header, api_key_query.
// "basic" requires multi-primitive composition and is Phase 2.
//
// If the workload already set the configured header or query param, the
// proxy overwrites it. Callers log at info level when Apply reports
// overrode=true.
package inject

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/clef-sh/proxy/internal/agent"
)

// ErrUnsafeValue is returned by Apply when the credential value contains
// CR or LF, which could smuggle additional headers into the upstream
// request. Operators see a generic agent_error in the audit so the
// credential value isn't leaked in error text.
var ErrUnsafeValue = errors.New("inject: credential value contains CR or LF (header injection guard)")

// Auth scheme wire values, matching the strings the agent emits over
// /v1/services. Kept here (not in package agent) because injection is
// the only code path that branches on scheme.
const (
	SchemeBearer       = "bearer"
	SchemeAPIKeyHeader = "api_key_header"
	SchemeAPIKeyQuery  = "api_key_query"
)

// Apply injects value into req per auth.Scheme. It returns:
//
//   - point: an audit-log-friendly identifier of where injection occurred,
//     e.g. "header:Authorization" or "query:api_key". The agent's audit
//     log emits this verbatim under injection_point.
//   - overrode: true when the request already had a value at the
//     injection point. Per PRD §5.1.5 the proxy overwrites unconditionally
//     and the caller logs the override at info level.
//   - err: non-nil only for malformed auth descriptors (e.g.
//     api_key_header without auth.Header) or an unknown scheme. Both
//     indicate a programming error or out-of-date config — the agent's
//     manifest lint should have caught them at pack time.
func Apply(req *http.Request, auth agent.Auth, value string) (point string, overrode bool, err error) {
	// CRLF guard applies to every scheme: header smuggling on the two
	// header schemes, and symmetric fail-closed on query (where
	// url.QueryEscape would render the bytes safe anyway but relying
	// on downstream encoding for a security property is fragile).
	if strings.ContainsAny(value, "\r\n") {
		return "", false, ErrUnsafeValue
	}

	switch auth.Scheme {
	case SchemeBearer:
		overrode = req.Header.Get("Authorization") != ""
		req.Header.Set("Authorization", "Bearer "+value)
		return "header:Authorization", overrode, nil

	case SchemeAPIKeyHeader:
		if auth.Header == "" {
			return "", false, fmt.Errorf("inject: scheme %q requires auth.header", auth.Scheme)
		}
		overrode = req.Header.Get(auth.Header) != ""
		req.Header.Set(auth.Header, value)
		return "header:" + auth.Header, overrode, nil

	case SchemeAPIKeyQuery:
		if auth.Query == "" {
			return "", false, fmt.Errorf("inject: scheme %q requires auth.query", auth.Scheme)
		}
		if req.URL == nil {
			return "", false, fmt.Errorf("inject: request has nil URL")
		}
		q := req.URL.Query()
		overrode = q.Get(auth.Query) != ""
		q.Set(auth.Query, value)
		req.URL.RawQuery = q.Encode()
		return "query:" + auth.Query, overrode, nil

	default:
		return "", false, fmt.Errorf("inject: unsupported scheme %q", auth.Scheme)
	}
}
