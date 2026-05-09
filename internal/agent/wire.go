package agent

// EnvVarToken is the env var carrying the per-process internal bearer
// token the agent generates at startup.
const EnvVarToken = "CLEF_PROXY_AGENT_TOKEN"

// EnvVarURL is the env var carrying the agent's loopback HTTP base URL,
// e.g. http://127.0.0.1:7777.
const EnvVarURL = "CLEF_PROXY_AGENT_URL"

// WireSchemaVersion is the JSON schema_version this client understands
// for /v1/services responses. Locked at 1 (Q9 sign-off, 2026-05-08).
const WireSchemaVersion = 1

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
// Per the locked manifest lint (Q8): the agent emits exactly the fields
// relevant to scheme — bearer omits both header and query;
// api_key_header sets header only; api_key_query sets query only.
type Auth struct {
	// Scheme is one of "bearer", "api_key_header", "api_key_query".
	Scheme string `json:"scheme"`

	// Credential is a Clef handle in namespace/key form, e.g.
	// "stripe/SECRET_KEY".
	Credential string `json:"credential"`

	// Header is the target header name for api_key_header.
	Header string `json:"header,omitempty"`

	// Query is the target query parameter name for api_key_query.
	Query string `json:"query,omitempty"`
}

// ErrorResponse is the locked error shape for /v1/services and
// /v1/secrets/:ns/:key.
type ErrorResponse struct {
	Error  string `json:"error"`
	Detail string `json:"detail,omitempty"`
}
