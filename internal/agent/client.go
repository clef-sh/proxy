// Package agent is the loopback HTTP client the proxy uses to talk to the
// parent @clef-sh/agent process.
//
// Locked contract:
//   - Auth: bearer token via env var CLEF_PROXY_AGENT_TOKEN.
//   - URL:  agent base URL via env var CLEF_PROXY_AGENT_URL.
//   - Readiness: poll GET /v1/ready (NOT /v1/health — the latter returns
//     200 before the envelope is loaded; we need the envelope).
//   - Services: GET /v1/services returns the locked JSON shape with
//     schema_version=1; fetched once at startup, no periodic refresh.
//   - Secrets: GET /v1/secrets/:namespace/:key returns a bare JSON string
//     body on success; 404 for missing.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ErrSecretNotFound is returned by Secret when the agent answers 404.
var ErrSecretNotFound = errors.New("agent: secret not found")

// ErrUnauthorized is returned when the agent answers 401 — the proxy's
// internal token is stale or wrong, which under the locked dual-acceptor
// model (Q7) shouldn't happen unless the agent restarted and we missed it.
// The supervisor restarts both processes when this surfaces.
var ErrUnauthorized = errors.New("agent: unauthorized")

// readyBackoffStart and readyBackoffMax bound the exponential backoff for
// /v1/ready polling. Bounds are deliberately tight: the agent and proxy
// start in the same process tree, so loopback latency is microseconds.
const (
	readyBackoffStart = 100 * time.Millisecond
	readyBackoffMax   = 1 * time.Second
)

// Client is the loopback HTTP client.
type Client struct {
	BaseURL string
	Token   string

	// HTTP is the underlying client. nil uses a default with a 10s
	// per-request timeout. Tests inject their own.
	HTTP *http.Client
}

// New constructs a Client from CLEF_PROXY_AGENT_URL and
// CLEF_PROXY_AGENT_TOKEN. Returns an error if either is unset/empty.
func New() (*Client, error) {
	return NewFromEnv(os.Getenv)
}

// NewFromEnv allows tests to inject a custom env getter.
func NewFromEnv(getenv func(string) string) (*Client, error) {
	base := strings.TrimSpace(getenv(EnvVarURL))
	if base == "" {
		return nil, fmt.Errorf("agent: %s is not set", EnvVarURL)
	}
	parsed, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("agent: invalid %s %q: %w", EnvVarURL, base, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("agent: %s scheme must be http or https, got %q", EnvVarURL, parsed.Scheme)
	}

	token := getenv(EnvVarToken)
	if token == "" {
		return nil, fmt.Errorf("agent: %s is not set", EnvVarToken)
	}

	return &Client{
		BaseURL: strings.TrimRight(base, "/"),
		Token:   token,
		HTTP:    &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// Ready polls /v1/ready with exponential backoff (100ms → 1s) until it
// returns 200 or ctx is done. The locked contract (Q3) is that /v1/ready
// is the envelope-loaded probe, not /v1/health.
func (c *Client) Ready(ctx context.Context) error {
	backoff := readyBackoffStart
	for {
		err := c.tryReady(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("agent: /v1/ready not reachable: %w (last error: %v)", ctx.Err(), err)
		case <-time.After(backoff):
		}
		if backoff < readyBackoffMax {
			backoff *= 2
			if backoff > readyBackoffMax {
				backoff = readyBackoffMax
			}
		}
	}
}

func (c *Client) tryReady(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/ready", nil)
	if err != nil {
		return err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// Services fetches /v1/services. Validates schema_version matches what
// this client understands (locked Q9: envelope and wire versions move
// independently, but a hard mismatch is a programming error worth
// surfacing).
func (c *Client) Services(ctx context.Context) (*ServicesResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/v1/services", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, fmt.Errorf("agent: /v1/services: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, c.statusError(resp, "/v1/services")
	}

	var out ServicesResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("agent: decode /v1/services: %w", err)
	}
	if out.SchemaVersion != WireSchemaVersion {
		return nil, fmt.Errorf("agent: /v1/services schema_version=%d, expected %d", out.SchemaVersion, WireSchemaVersion)
	}
	return &out, nil
}

// Secret fetches GET /v1/secrets/:namespace/:key. Returns
// ErrSecretNotFound on 404; the success body is a bare JSON string per
// PRD §5.1.8.1.
func (c *Client) Secret(ctx context.Context, namespace, key string) (string, error) {
	if !validIdentifier(namespace) {
		return "", fmt.Errorf("agent: invalid namespace %q", namespace)
	}
	if !validIdentifier(key) {
		return "", fmt.Errorf("agent: invalid key %q", key)
	}

	path := "/v1/secrets/" + url.PathEscape(namespace) + "/" + url.PathEscape(key)
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return "", fmt.Errorf("agent: %s: %w", path, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		var s string
		if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
			return "", fmt.Errorf("agent: decode %s: %w", path, err)
		}
		return s, nil
	case http.StatusNotFound:
		return "", ErrSecretNotFound
	default:
		return "", c.statusError(resp, path)
	}
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("agent: build %s %s: %w", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	return req, nil
}

func (c *Client) http() *http.Client {
	if c.HTTP == nil {
		return &http.Client{Timeout: 10 * time.Second}
	}
	return c.HTTP
}

func (c *Client) statusError(resp *http.Response, path string) error {
	if resp.StatusCode == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	body, _ := io.ReadAll(resp.Body)
	var er ErrorResponse
	_ = json.Unmarshal(body, &er) // best-effort
	if er.Error != "" {
		if er.Detail != "" {
			return fmt.Errorf("agent: %s: %d %s: %s", path, resp.StatusCode, er.Error, er.Detail)
		}
		return fmt.Errorf("agent: %s: %d %s", path, resp.StatusCode, er.Error)
	}
	return fmt.Errorf("agent: %s: %d", path, resp.StatusCode)
}

// validIdentifier matches the agent's path-segment regex ^[A-Za-z0-9_-]+$
// per PRD §5.1.8.1. Validating client-side spares the agent a round-trip
// for bad input and produces clearer error messages.
func validIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}
