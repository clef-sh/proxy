// Package agent is the loopback HTTP client the proxy uses to talk to the
// parent @clef-sh/agent process.
//
// Locked contract:
//   - Auth: bearer token via env var CLEF_PROXY_AGENT_TOKEN.
//   - URL:  agent base URL via env var CLEF_PROXY_AGENT_URL.
//   - Readiness: poll GET /v1/ready (NOT /v1/health — the latter returns
//     200 before the envelope is loaded; we need the envelope).
//   - Services: GET /v1/services returns the locked JSON shape with
//     schema_version=1; we fetch once at startup, no periodic refresh in
//     Phase 1.
//   - Secrets: GET /v1/secrets/:namespace/:key returns a bare JSON string
//     body on success; 404 for missing.
//
// Phase 1 implementation lands later; types are locked here so other
// packages can compile against them.
package agent

// EnvVarToken is the env var carrying the per-process internal bearer
// token the agent generates at startup.
const EnvVarToken = "CLEF_PROXY_AGENT_TOKEN"

// EnvVarURL is the env var carrying the agent's loopback HTTP base URL,
// e.g. http://127.0.0.1:7777.
const EnvVarURL = "CLEF_PROXY_AGENT_URL"

// ServicesResponse is the locked /v1/services wire shape.
//
// Confirmed with the agent team 2026-05-08:
//
//	{
//	  "schema_version": 1,
//	  "identity": "billing-worker",
//	  "environment": "prod",
//	  "services": [...],
//	  "passthrough_hosts": [...]
//	}
type ServicesResponse struct {
	SchemaVersion    int       `json:"schema_version"`
	Identity         string    `json:"identity"`
	Environment      string    `json:"environment"`
	Services         []Service `json:"services"`
	PassthroughHosts []string  `json:"passthrough_hosts"`
}

// Service is a single (name, host, auth) tuple from the manifest.
type Service struct {
	Name string `json:"name"`
	Host string `json:"host"`
	Auth Auth   `json:"auth"`
}

// Auth describes how to inject credentials for a service.
//
// Per the locked manifest lint (Q8): exactly one of Header / Query is set
// for api_key_header / api_key_query; bearer rejects both.
type Auth struct {
	// Scheme is one of "bearer", "api_key_header", "api_key_query".
	// "basic" is reserved for Phase 2.
	Scheme string `json:"scheme"`

	// Credential is a Clef handle in namespace/key form, e.g.
	// "stripe/SECRET_KEY".
	Credential string `json:"credential"`

	// Header is the target header name for api_key_header.
	Header string `json:"header,omitempty"`

	// Query is the target query parameter name for api_key_query.
	Query string `json:"query,omitempty"`
}

// ErrorResponse is the locked error shape for both /v1/services and
// /v1/secrets/:ns/:key.
type ErrorResponse struct {
	Error  string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

// Client is the loopback HTTP client. Phase 1 implementation lands later.
type Client struct {
	BaseURL string
	Token   string
}
