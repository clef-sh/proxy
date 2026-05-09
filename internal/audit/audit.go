// Package audit emits one JSON-line entry per proxied request.
//
// Locked schema (PRD §5.1.9, sign-off 2026-05-08): every entry carries
// schema_version=1 so consumers can branch on this for forward-compat.
// Never log credential values, request bodies, response bodies, or
// upstream auth headers.
package audit

// SchemaVersion is the audit log schema version emitted in every entry.
const SchemaVersion = 1

// Entry is the JSON-line shape emitted per request.
type Entry struct {
	SchemaVersion int    `json:"schema_version"`
	Timestamp     string `json:"ts"`
	ProxyID       string `json:"proxy_id"`
	RequestID     string `json:"request_id"`
	ClientIP      string `json:"client_ip"`
	Method        string `json:"method"`
	Host          string `json:"host"`
	Path          string `json:"path"`

	// Service is the matched service name, or empty/null when denied or
	// passthrough. Encoded as JSON null when zero.
	Service string `json:"service,omitempty"`

	// CredentialHandle is the namespace/key handle (never the value).
	CredentialHandle string `json:"credential_handle,omitempty"`

	// InjectionPoint is "header:Authorization", "query:api_key", etc.
	InjectionPoint string `json:"injection_point,omitempty"`

	// Status is one of "injected", "passthrough", "denied",
	// "agent_error", "tls_error".
	Status string `json:"status"`

	// UpstreamStatus is the HTTP status code from upstream when applicable.
	UpstreamStatus int `json:"upstream_status,omitempty"`

	LatencyMS int64 `json:"latency_ms"`

	// AuthMode is "lambda-loopback" when the Lambda exception is active,
	// otherwise omitted (token-mode is implicit).
	AuthMode string `json:"auth_mode,omitempty"`
}

// Status constants.
const (
	StatusInjected    = "injected"
	StatusPassthrough = "passthrough"
	StatusDenied      = "denied"
	StatusAgentError  = "agent_error"
	StatusTLSError    = "tls_error"
)

// Writer emits one Entry per call. Phase 1 implementations: stdout (default)
// and file with size-based rotation. Webhook is Phase 2.
type Writer interface {
	Write(Entry) error
	Close() error
}
