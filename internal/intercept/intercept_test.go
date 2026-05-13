package intercept

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/clef-sh/proxy/internal/agent"
	"github.com/clef-sh/proxy/internal/audit"
	"github.com/clef-sh/proxy/internal/ca"
	"github.com/clef-sh/proxy/internal/match"
)

func mustRoot(t *testing.T) *ca.Root {
	t.Helper()
	root, err := ca.Generate(ca.DefaultPaths(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// fakeAgentClient stubs *agent.Client.Secret by routing through a
// httptest.Server, so we test the real client wiring end-to-end.
func fakeAgentClient(t *testing.T, secrets map[string]string) *agent.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/secrets/"):
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/secrets/"), "/")
			if len(parts) != 2 {
				http.Error(w, "bad path", http.StatusBadRequest)
				return
			}
			key := parts[0] + "/" + parts[1]
			if val, ok := secrets[key]; ok {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(val)
				return
			}
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
		case r.URL.Path == "/v1/ready":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &agent.Client{BaseURL: srv.URL, Token: "tok", HTTP: srv.Client()}
}

// capturingAudit collects emitted entries for assertion. Thread-safe.
type capturingAudit struct {
	mu      sync.Mutex
	entries []audit.Entry
}

func (c *capturingAudit) Write(e audit.Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, e)
	return nil
}

func (c *capturingAudit) Close() error { return nil }

func (c *capturingAudit) snapshot() []audit.Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]audit.Entry, len(c.entries))
	copy(out, c.entries)
	return out
}

func buildHandler(t *testing.T, services []agent.Service, passthrough []string, secrets map[string]string) (*Handler, *capturingAudit) {
	t.Helper()
	tbl := match.NewTable(&agent.ServicesResponse{
		SchemaVersion:    1,
		Services:         services,
		PassthroughHosts: passthrough,
	})
	auditW := &capturingAudit{}
	h, err := New(Options{
		Minter:        ca.NewMinter(mustRoot(t)),
		Table:         tbl,
		Agent:         fakeAgentClient(t, secrets),
		Audit:         auditW,
		WorkloadToken: "workload-token",
		ProxyID:       "test-proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, auditW
}

// TestAuthenticateWorkload covers the Proxy-Authorization gate paths.
func TestAuthenticateWorkload(t *testing.T) {
	h, err := New(Options{
		Minter:        ca.NewMinter(mustRoot(t)),
		Table:         match.NewTable(nil),
		Agent:         &agent.Client{BaseURL: "http://x", Token: "x"},
		WorkloadToken: "secret-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	mkReq := func(authz string) *http.Request {
		r, _ := http.NewRequest("CONNECT", "https://api.stripe.com:443", nil)
		if authz != "" {
			r.Header.Set("Proxy-Authorization", authz)
		}
		return r
	}

	goodAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("_:secret-token"))
	badPass := "Basic " + base64.StdEncoding.EncodeToString([]byte("_:wrong"))
	noColon := "Basic " + base64.StdEncoding.EncodeToString([]byte("no-colon"))

	cases := []struct {
		name string
		req  *http.Request
		want bool
	}{
		{"missing", mkReq(""), false},
		{"non-basic", mkReq("Bearer abc"), false},
		{"bad-base64", mkReq("Basic !!!!"), false},
		{"no-colon", mkReq(noColon), false},
		{"bad-password", mkReq(badPass), false},
		{"good", mkReq(goodAuth), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := h.authenticateWorkload(tc.req); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAuthenticateWorkloadLambdaLoopbackAlwaysOK(t *testing.T) {
	h, err := New(Options{
		Minter:         ca.NewMinter(mustRoot(t)),
		Table:          match.NewTable(nil),
		Agent:          &agent.Client{BaseURL: "http://x", Token: "x"},
		LambdaLoopback: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest("CONNECT", "https://api.stripe.com:443", nil)
	if !h.authenticateWorkload(r) {
		t.Error("Lambda-loopback should bypass auth even with no header")
	}
}

func TestNewRejectsMissingDeps(t *testing.T) {
	root := mustRoot(t)
	tbl := match.NewTable(nil)
	client := &agent.Client{BaseURL: "http://x", Token: "x"}

	cases := []struct {
		name string
		opts Options
	}{
		{"no minter", Options{Table: tbl, Agent: client, WorkloadToken: "t"}},
		{"no table", Options{Minter: ca.NewMinter(root), Agent: client, WorkloadToken: "t"}},
		{"no agent", Options{Minter: ca.NewMinter(root), Table: tbl, WorkloadToken: "t"}},
		{"no token + no lambda", Options{Minter: ca.NewMinter(root), Table: tbl, Agent: client}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.opts); err == nil {
				t.Errorf("want error, got nil")
			}
		})
	}
}

func TestHandleRequestDeny(t *testing.T) {
	h, _ := buildHandler(t,
		[]agent.Service{{Name: "stripe", Host: "api.stripe.com", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET"}}},
		nil,
		map[string]string{"stripe/SECRET": "sk_live"},
	)
	req, _ := http.NewRequest("GET", "https://api.evil.com/data", nil)
	req.Host = "api.evil.com"

	_, resp := h.handleRequest(req, nil)
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %v, want 403", responseStatus(resp))
	}
	body := readBody(t, resp)
	if !strings.Contains(body, "api.evil.com") {
		t.Errorf("body = %q, want host name surfaced", body)
	}
}

func TestHandleRequestPassthrough(t *testing.T) {
	h, _ := buildHandler(t, nil, []string{"registry.npmjs.org"}, nil)
	req, _ := http.NewRequest("GET", "https://registry.npmjs.org/foo", nil)
	req.Host = "registry.npmjs.org"

	upstreamReq, resp := h.handleRequest(req, nil)
	if resp != nil {
		t.Errorf("passthrough should return nil response (forward upstream); got status %d", resp.StatusCode)
	}
	if upstreamReq.Header.Get("Authorization") != "" {
		t.Errorf("passthrough should not inject Authorization")
	}
}

func TestHandleRequestAmbiguous(t *testing.T) {
	h, _ := buildHandler(t, []agent.Service{
		{Name: "github-pat", Host: "api.github.com", Auth: agent.Auth{Scheme: "bearer", Credential: "gh/PAT"}},
		{Name: "github-app", Host: "api.github.com", Auth: agent.Auth{Scheme: "bearer", Credential: "gh/APP"}},
	}, nil, nil)

	req, _ := http.NewRequest("GET", "https://api.github.com/user", nil)
	req.Host = "api.github.com"

	_, resp := h.handleRequest(req, nil)
	if resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %v, want 400", responseStatus(resp))
	}
	body := readBody(t, resp)
	if !strings.Contains(body, "github-app") || !strings.Contains(body, "github-pat") {
		t.Errorf("body = %q, want candidate names", body)
	}
	if !strings.Contains(body, match.HeaderName) {
		t.Errorf("body = %q, want header name surfaced", body)
	}
}

func TestHandleRequestBearerInject(t *testing.T) {
	h, _ := buildHandler(t,
		[]agent.Service{{Name: "stripe", Host: "api.stripe.com", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET_KEY"}}},
		nil,
		map[string]string{"stripe/SECRET_KEY": "sk_live_xyz"},
	)
	req, _ := http.NewRequest("POST", "https://api.stripe.com/v1/charges", nil)
	req.Host = "api.stripe.com"

	upstreamReq, resp := h.handleRequest(req, nil)
	if resp != nil {
		t.Fatalf("inject should return nil response (forward); got status %d body=%s",
			resp.StatusCode, readBody(t, resp))
	}
	if got := upstreamReq.Header.Get("Authorization"); got != "Bearer sk_live_xyz" {
		t.Errorf("Authorization = %q, want bearer", got)
	}
}

func TestHandleRequestStripsClefHeader(t *testing.T) {
	h, _ := buildHandler(t,
		[]agent.Service{
			{Name: "a", Host: "h.test", Auth: agent.Auth{Scheme: "bearer", Credential: "ns/a"}},
			{Name: "b", Host: "h.test", Auth: agent.Auth{Scheme: "bearer", Credential: "ns/b"}},
		},
		nil,
		map[string]string{"ns/a": "tok-a", "ns/b": "tok-b"},
	)
	req, _ := http.NewRequest("GET", "https://h.test/", nil)
	req.Host = "h.test"
	req.Header.Set(match.HeaderName, "b")

	upstreamReq, resp := h.handleRequest(req, nil)
	if resp != nil {
		t.Fatalf("got status %d", resp.StatusCode)
	}
	if upstreamReq.Header.Get(match.HeaderName) != "" {
		t.Errorf("%s should be stripped before forwarding", match.HeaderName)
	}
	if got := upstreamReq.Header.Get("Authorization"); got != "Bearer tok-b" {
		t.Errorf("Authorization = %q, want tok-b (selected by X-Clef-Service)", got)
	}
}

func TestHandleRequestSecretNotFound(t *testing.T) {
	h, _ := buildHandler(t,
		[]agent.Service{{Name: "stripe", Host: "api.stripe.com", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/MISSING"}}},
		nil,
		nil, // no matching secret
	)
	req, _ := http.NewRequest("GET", "https://api.stripe.com/", nil)
	req.Host = "api.stripe.com"

	_, resp := h.handleRequest(req, nil)
	if resp == nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %v, want 502", responseStatus(resp))
	}
}

func TestHandleRequestMalformedCredentialHandle(t *testing.T) {
	h, _ := buildHandler(t,
		[]agent.Service{{Name: "broken", Host: "h.test", Auth: agent.Auth{Scheme: "bearer", Credential: "no-slash"}}},
		nil,
		nil,
	)
	req, _ := http.NewRequest("GET", "https://h.test/", nil)
	req.Host = "h.test"

	_, resp := h.handleRequest(req, nil)
	if resp == nil || resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %v, want 500", responseStatus(resp))
	}
}

func TestParseCredentialHandle(t *testing.T) {
	good := map[string][2]string{
		"stripe/SECRET_KEY":     {"stripe", "SECRET_KEY"},
		"github/APP/with/slash": {"github", "APP/with/slash"}, // only first slash split
	}
	for in, want := range good {
		ns, k, ok := parseCredentialHandle(in)
		if !ok || ns != want[0] || k != want[1] {
			t.Errorf("parseCredentialHandle(%q) = (%q, %q, %v), want (%q, %q, true)",
				in, ns, k, ok, want[0], want[1])
		}
	}
	bad := []string{"", "stripe", "/SECRET", "stripe/"}
	for _, in := range bad {
		if _, _, ok := parseCredentialHandle(in); ok {
			t.Errorf("parseCredentialHandle(%q) = ok, want false", in)
		}
	}
}

func responseStatus(r *http.Response) any {
	if r == nil {
		return "nil"
	}
	return r.StatusCode
}

func readBody(t *testing.T, r *http.Response) string {
	t.Helper()
	if r == nil || r.Body == nil {
		return ""
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	return string(body)
}

// Silence the unused-import warning from context in case we add ctx-based
// tests later.
var _ = context.Background

func TestAuditEmitsOnDeny(t *testing.T) {
	h, aw := buildHandler(t,
		[]agent.Service{{Name: "stripe", Host: "api.stripe.com", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET"}}},
		nil, nil,
	)
	req, _ := http.NewRequest("GET", "https://api.evil.com/data", nil)
	req.Host = "api.evil.com"
	req.RemoteAddr = "10.0.0.5:54321"

	_, _ = h.handleRequest(req, nil)

	entries := aw.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	got := entries[0]
	if got.SchemaVersion != 1 {
		t.Errorf("schema_version = %d, want 1", got.SchemaVersion)
	}
	if got.Status != audit.StatusDenied {
		t.Errorf("status = %q, want denied", got.Status)
	}
	if got.Host != "api.evil.com" {
		t.Errorf("host = %q", got.Host)
	}
	if got.ClientIP != "10.0.0.5" {
		t.Errorf("client_ip = %q, want 10.0.0.5", got.ClientIP)
	}
	if got.ProxyID != "test-proxy" {
		t.Errorf("proxy_id = %q", got.ProxyID)
	}
	if got.RequestID == "" {
		t.Error("request_id should be set")
	}
	// Credential handle / service / injection_point all empty on deny.
	if got.Service != "" || got.CredentialHandle != "" || got.InjectionPoint != "" {
		t.Errorf("deny should not surface service/credential/injection_point: %+v", got)
	}
}

func TestAuditEmitsOnAmbiguous(t *testing.T) {
	h, aw := buildHandler(t, []agent.Service{
		{Name: "a", Host: "h.test", Auth: agent.Auth{Scheme: "bearer", Credential: "ns/a"}},
		{Name: "b", Host: "h.test", Auth: agent.Auth{Scheme: "bearer", Credential: "ns/b"}},
	}, nil, nil)
	req, _ := http.NewRequest("GET", "https://h.test/", nil)
	req.Host = "h.test"

	_, _ = h.handleRequest(req, nil)

	entries := aw.snapshot()
	if len(entries) != 1 || entries[0].Status != audit.StatusDenied {
		t.Errorf("entries = %v, want one denied entry", entries)
	}
}

func TestAuditEmitsOnAgentError(t *testing.T) {
	h, aw := buildHandler(t,
		[]agent.Service{{Name: "stripe", Host: "api.stripe.com", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/MISSING"}}},
		nil, nil, // no matching secret in fake agent
	)
	req, _ := http.NewRequest("GET", "https://api.stripe.com/", nil)
	req.Host = "api.stripe.com"

	_, _ = h.handleRequest(req, nil)

	entries := aw.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	got := entries[0]
	if got.Status != audit.StatusAgentError {
		t.Errorf("status = %q, want agent_error", got.Status)
	}
	if got.Service != "stripe" {
		t.Errorf("service = %q, want stripe (recorded before agent failure)", got.Service)
	}
	if got.CredentialHandle != "stripe/MISSING" {
		t.Errorf("credential_handle = %q", got.CredentialHandle)
	}
}

func TestAuditDeferredOnInject(t *testing.T) {
	// Inject path returns nil response — entry is deferred to OnResponse.
	// Verify that handleRequest by itself does NOT emit yet.
	h, aw := buildHandler(t,
		[]agent.Service{{Name: "stripe", Host: "api.stripe.com", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET_KEY"}}},
		nil,
		map[string]string{"stripe/SECRET_KEY": "sk_live"},
	)
	req, _ := http.NewRequest("GET", "https://api.stripe.com/", nil)
	req.Host = "api.stripe.com"

	_, resp := h.handleRequest(req, nil)
	if resp != nil {
		t.Fatalf("inject path should defer to OnResponse; got status %d", resp.StatusCode)
	}
	if got := len(aw.snapshot()); got != 0 {
		t.Errorf("entries after handleRequest = %d, want 0 (deferred to OnResponse)", got)
	}
}

func TestAuditLambdaLoopbackMode(t *testing.T) {
	tbl := match.NewTable(nil)
	aw := &capturingAudit{}
	h, err := New(Options{
		Minter:         ca.NewMinter(mustRoot(t)),
		Table:          tbl,
		Agent:          &agent.Client{BaseURL: "http://x", Token: "x"},
		Audit:          aw,
		LambdaLoopback: true,
		ProxyID:        "lambda-host",
	})
	if err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest("GET", "https://nowhere.test/", nil)
	req.Host = "nowhere.test"
	_, _ = h.handleRequest(req, nil)

	entries := aw.snapshot()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if got := entries[0].AuthMode; got != audit.AuthModeLambdaLoopback {
		t.Errorf("auth_mode = %q, want %q", got, audit.AuthModeLambdaLoopback)
	}
}

func TestAuditRequestIDPropagatedToOutbound(t *testing.T) {
	h, _ := buildHandler(t,
		[]agent.Service{{Name: "stripe", Host: "api.stripe.com", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET_KEY"}}},
		nil,
		map[string]string{"stripe/SECRET_KEY": "sk_live"},
	)
	req, _ := http.NewRequest("GET", "https://api.stripe.com/", nil)
	req.Host = "api.stripe.com"

	upstreamReq, _ := h.handleRequest(req, nil)
	got := upstreamReq.Header.Get("X-Clef-Request-ID")
	if got == "" {
		t.Fatal("X-Clef-Request-ID should be set on outbound request")
	}
	// UUIDv4 format: 8-4-4-4-12 hex.
	parts := strings.Split(got, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 || len(parts[3]) != 4 || len(parts[4]) != 12 {
		t.Errorf("request_id %q is not a UUID", got)
	}
	if parts[2][0] != '4' {
		t.Errorf("version nibble = %c, want 4 (UUIDv4)", parts[2][0])
	}
}

func TestUUIDv4Format(t *testing.T) {
	id := newUUIDv4()
	parts := strings.Split(id, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 || len(parts[3]) != 4 || len(parts[4]) != 12 {
		t.Errorf("UUID format mismatch: %q", id)
	}
	if parts[2][0] != '4' {
		t.Errorf("version nibble = %c, want 4", parts[2][0])
	}
	// Variant bits: first nibble of parts[3] is 8, 9, a, or b.
	v := parts[3][0]
	if v != '8' && v != '9' && v != 'a' && v != 'b' {
		t.Errorf("variant nibble = %c, want one of 8/9/a/b", v)
	}
}

func TestClientIPFromRemote(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:54321": "127.0.0.1",
		"[::1]:54321":     "::1",
		"10.0.0.1":        "10.0.0.1", // no port, returned as-is
		"":                "",
	}
	for in, want := range cases {
		if got := clientIPFromRemote(in); got != want {
			t.Errorf("clientIPFromRemote(%q) = %q, want %q", in, got, want)
		}
	}
}
