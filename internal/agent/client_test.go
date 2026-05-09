package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func envFunc(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestNewFromEnv(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{
			name: "ok",
			env: map[string]string{
				EnvVarURL:   "http://127.0.0.1:7777",
				EnvVarToken: "tok",
			},
		},
		{
			name:    "missing URL",
			env:     map[string]string{EnvVarToken: "tok"},
			wantErr: "is not set",
		},
		{
			name:    "missing token",
			env:     map[string]string{EnvVarURL: "http://127.0.0.1:7777"},
			wantErr: "is not set",
		},
		{
			name: "bad scheme",
			env: map[string]string{
				EnvVarURL:   "ftp://127.0.0.1:7777",
				EnvVarToken: "tok",
			},
			wantErr: "scheme must be",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewFromEnv(envFunc(tt.env))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err=%v, want contains %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.Token != "tok" {
				t.Errorf("Token=%q", c.Token)
			}
		})
	}
}

func TestNewFromEnvTrimsTrailingSlash(t *testing.T) {
	c, err := NewFromEnv(envFunc(map[string]string{
		EnvVarURL:   "http://127.0.0.1:7777/",
		EnvVarToken: "tok",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "http://127.0.0.1:7777" {
		t.Errorf("BaseURL=%q, want trailing slash trimmed", c.BaseURL)
	}
}

// newTestClient wires a *Client at the given test server. Token is "tok".
func newTestClient(srv *httptest.Server) *Client {
	return &Client{
		BaseURL: srv.URL,
		Token:   "tok",
		HTTP:    srv.Client(),
	}
}

func TestReadyOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ready" {
			t.Errorf("path=%q", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := newTestClient(srv).Ready(ctx); err != nil {
		t.Fatalf("Ready: %v", err)
	}
}

func TestReadyRetriesUntilSuccess(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := newTestClient(srv).Ready(ctx); err != nil {
		t.Fatalf("Ready: %v", err)
	}
	if calls.Load() < 3 {
		t.Errorf("calls=%d, want >=3", calls.Load())
	}
}

func TestReadyContextCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	err := newTestClient(srv).Ready(ctx)
	if err == nil {
		t.Fatal("Ready: want error on ctx timeout")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err=%v, want wraps context.DeadlineExceeded", err)
	}
}

func TestServicesHappyPath(t *testing.T) {
	want := ServicesResponse{
		SchemaVersion: 1,
		Identity:      "billing-worker",
		Environment:   "prod",
		Services: []Service{
			{Name: "stripe-default", Host: "api.stripe.com", Auth: Auth{Scheme: "bearer", Credential: "stripe/SECRET_KEY"}},
			{Name: "github-pat", Host: "api.github.com", Auth: Auth{Scheme: "api_key_header", Credential: "github/PAT", Header: "X-API-Key"}},
		},
		PassthroughHosts: []string{"registry.npmjs.org"},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("Authorization=%q", r.Header.Get("Authorization"))
		}
		if r.URL.Path != "/v1/services" {
			t.Errorf("path=%q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(want)
	}))
	defer srv.Close()

	got, err := newTestClient(srv).Services(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Identity != "billing-worker" {
		t.Errorf("Identity=%q", got.Identity)
	}
	if len(got.Services) != 2 {
		t.Fatalf("Services len=%d", len(got.Services))
	}
	if got.Services[1].Auth.Header != "X-API-Key" {
		t.Errorf("Header=%q", got.Services[1].Auth.Header)
	}
	if len(got.PassthroughHosts) != 1 || got.PassthroughHosts[0] != "registry.npmjs.org" {
		t.Errorf("PassthroughHosts=%v", got.PassthroughHosts)
	}
}

func TestServicesSchemaMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"schema_version": 2, "services": []}`))
	}))
	defer srv.Close()

	_, err := newTestClient(srv).Services(context.Background())
	if err == nil || !strings.Contains(err.Error(), "schema_version=2") {
		t.Fatalf("err=%v, want schema_version mismatch", err)
	}
}

func TestServicesUnauthorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error": "Unauthorized"}`))
	}))
	defer srv.Close()

	_, err := newTestClient(srv).Services(context.Background())
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err=%v, want ErrUnauthorized", err)
	}
}

func TestServicesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error": "Refresh failed", "detail": "kms timeout"}`))
	}))
	defer srv.Close()

	_, err := newTestClient(srv).Services(context.Background())
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), "Refresh failed") || !strings.Contains(err.Error(), "kms timeout") {
		t.Errorf("err=%v, want body fields surfaced", err)
	}
}

func TestSecretHappyPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("Authorization=%q", r.Header.Get("Authorization"))
		}
		if r.URL.Path != "/v1/secrets/stripe/SECRET_KEY" {
			t.Errorf("path=%q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`"sk_live_abc"`))
	}))
	defer srv.Close()

	got, err := newTestClient(srv).Secret(context.Background(), "stripe", "SECRET_KEY")
	if err != nil {
		t.Fatal(err)
	}
	if got != "sk_live_abc" {
		t.Errorf("got=%q", got)
	}
}

func TestSecretNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error": "secret not found"}`))
	}))
	defer srv.Close()

	_, err := newTestClient(srv).Secret(context.Background(), "stripe", "MISSING")
	if !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("err=%v, want ErrSecretNotFound", err)
	}
}

func TestSecretUnauthorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	_, err := newTestClient(srv).Secret(context.Background(), "stripe", "KEY")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err=%v, want ErrUnauthorized", err)
	}
}

func TestSecretRejectsBadIdentifier(t *testing.T) {
	// The handler should never be called — validation happens client-side.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("handler called for bad identifier; path=%q", r.URL.Path)
	}))
	defer srv.Close()

	c := newTestClient(srv)
	cases := []struct{ ns, key string }{
		{"", "KEY"},
		{"stripe", ""},
		{"stripe/sub", "KEY"},
		{"stripe", "key with space"},
		{"stripe", "key/with/slash"},
		{"stripe", "../etc/passwd"},
	}
	for _, c2 := range cases {
		if _, err := c.Secret(context.Background(), c2.ns, c2.key); err == nil {
			t.Errorf("Secret(%q,%q): want error, got nil", c2.ns, c2.key)
		}
	}
}

func TestSecretMalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`not a json string`))
	}))
	defer srv.Close()

	_, err := newTestClient(srv).Secret(context.Background(), "stripe", "KEY")
	if err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("err=%v, want decode error", err)
	}
}

func TestValidIdentifier(t *testing.T) {
	good := []string{"stripe", "SECRET_KEY", "v1", "a-b-c", "_private", "0", "with-99-numbers"}
	bad := []string{"", "a/b", "a b", "a.b", "../parent", "a$b", "héllo"}
	for _, s := range good {
		if !validIdentifier(s) {
			t.Errorf("validIdentifier(%q) = false, want true", s)
		}
	}
	for _, s := range bad {
		if validIdentifier(s) {
			t.Errorf("validIdentifier(%q) = true, want false", s)
		}
	}
}
