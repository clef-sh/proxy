package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clef-sh/proxy/internal/agent"
	"github.com/clef-sh/proxy/internal/config"
)

// fakeAgent is an httptest.Server that answers /v1/ready, /v1/services,
// and /v1/secrets/:ns/:key the way the real agent will.
type fakeAgent struct {
	*httptest.Server
	token        string
	readyCount   int
	readyMu      sync.Mutex
	readyAfter   int // number of probes before returning 200
	servicesBody agent.ServicesResponse
}

func newFakeAgent(t *testing.T, services agent.ServicesResponse) *fakeAgent {
	t.Helper()
	fa := &fakeAgent{
		token:        "test-token",
		servicesBody: services,
	}
	fa.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/ready":
			fa.readyMu.Lock()
			fa.readyCount++
			ready := fa.readyCount > fa.readyAfter
			fa.readyMu.Unlock()
			if !ready {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/v1/services":
			if got := r.Header.Get("Authorization"); got != "Bearer "+fa.token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(fa.servicesBody)
		default:
			http.NotFound(w, r)
		}
	}))
	return fa
}

func writeServeConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// withTempCABase points the platform CA dir at a tempdir. Returns nothing
// — the directory is implicit from env.
func withTempCABase(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", dir)
	} else {
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
}

func TestServeMissingConfig(t *testing.T) {
	var stderr bytes.Buffer
	code := doServe(context.Background(), []string{}, &stderr)
	if code != exitInvalidConfig {
		t.Errorf("exit = %d, want %d; stderr=%q", code, exitInvalidConfig, stderr.String())
	}
}

func TestServeBadConfigPath(t *testing.T) {
	var stderr bytes.Buffer
	code := doServe(context.Background(), []string{"--config", "/nonexistent/path/" + t.Name()}, &stderr)
	if code != exitInvalidConfig {
		t.Errorf("exit = %d, want %d", code, exitInvalidConfig)
	}
}

func TestServeInvalidConfig(t *testing.T) {
	withTempCABase(t)
	path := writeServeConfig(t, `{"listen":{"port":99999},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`)
	var stderr bytes.Buffer
	code := doServe(context.Background(), []string{"--config", path}, &stderr)
	if code != exitInvalidConfig {
		t.Errorf("exit = %d, want %d; stderr=%q", code, exitInvalidConfig, stderr.String())
	}
	if !strings.Contains(stderr.String(), "listen.port") {
		t.Errorf("stderr should pinpoint listen.port; got %q", stderr.String())
	}
}

func TestServeAgentMisconfig(t *testing.T) {
	withTempCABase(t)
	t.Setenv(agent.EnvVarURL, "")
	t.Setenv(agent.EnvVarToken, "")
	path := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`)
	var stderr bytes.Buffer
	code := doServe(context.Background(), []string{"--config", path}, &stderr)
	if code != exitAuthMisconfig {
		t.Errorf("exit = %d, want %d (auth misconfig); stderr=%q", code, exitAuthMisconfig, stderr.String())
	}
}

func TestServeAgentUnreachable(t *testing.T) {
	withTempCABase(t)
	t.Setenv(agent.EnvVarURL, "http://127.0.0.1:1") // refused
	t.Setenv(agent.EnvVarToken, "tok")

	// Shrink the readiness budget for the test.
	prev := readyTimeout
	readyTimeout = 200 * time.Millisecond
	defer func() { readyTimeout = prev }()

	path := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`)
	var stderr bytes.Buffer
	code := doServe(context.Background(), []string{"--config", path}, &stderr)
	if code != exitAgentUnreach {
		t.Errorf("exit = %d, want %d (agent unreachable); stderr=%q", code, exitAgentUnreach, stderr.String())
	}
}

func TestServeLambdaLoopbackOutsideLambda(t *testing.T) {
	withTempCABase(t)
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "")
	path := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`)
	var stderr bytes.Buffer
	code := doServe(context.Background(), []string{"--config", path, "--lambda-loopback-only"}, &stderr)
	if code != exitInvalidConfig {
		t.Errorf("exit = %d, want %d", code, exitInvalidConfig)
	}
	if !strings.Contains(stderr.String(), "AWS_LAMBDA_FUNCTION_NAME") {
		t.Errorf("stderr = %q, want lambda-env message", stderr.String())
	}
}

func TestServeHappyPath(t *testing.T) {
	withTempCABase(t)

	fa := newFakeAgent(t, agent.ServicesResponse{
		SchemaVersion: 1,
		Identity:      "billing-worker",
		Environment:   "prod",
		Services: []agent.Service{
			{Name: "stripe", Host: "api.stripe.com", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET_KEY"}},
		},
		PassthroughHosts: []string{"registry.npmjs.org"},
	})
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)

	addrCh := make(chan string, 1)
	hookOnListening = func(addr string) { addrCh <- addr }
	defer func() { hookOnListening = nil }()

	path := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"test-host"},"serve":{"drain_timeout":"1s"}}`)

	ctx, cancel := context.WithCancel(context.Background())

	doneCh := make(chan int, 1)
	var stderr bytes.Buffer
	go func() {
		doneCh <- doServe(ctx, []string{"--config", path}, &stderr)
	}()

	var addr string
	select {
	case addr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatal("listener never started")
	}

	// Hit the placeholder handler. It should respond 501.
	resp, err := http.Get(fmt.Sprintf("http://%s/", addr))
	if err != nil {
		t.Fatalf("GET placeholder: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("status = %d, want 501", resp.StatusCode)
	}

	// Tell the daemon to shut down.
	cancel()

	select {
	case code := <-doneCh:
		if code != exitOK {
			t.Errorf("exit = %d, want %d; stderr=%q", code, exitOK, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("doServe never returned after cancel")
	}

	// Sanity: stderr should mention services fetched and the proxy_id.
	if !strings.Contains(stderr.String(), "services fetched") {
		t.Errorf("stderr should log services fetched; got %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "test-host") {
		t.Errorf("stderr should log proxy_id; got %q", stderr.String())
	}
}

func TestServeRetriesReadyThenSucceeds(t *testing.T) {
	withTempCABase(t)

	fa := newFakeAgent(t, agent.ServicesResponse{
		SchemaVersion:    1,
		Services:         []agent.Service{},
		PassthroughHosts: []string{},
	})
	fa.readyMu.Lock()
	fa.readyAfter = 2 // first two probes get 503, third succeeds
	fa.readyMu.Unlock()
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)

	addrCh := make(chan string, 1)
	hookOnListening = func(addr string) { addrCh <- addr }
	defer func() { hookOnListening = nil }()

	// Shorten the ready budget a touch — backoff is 100ms→1s so 3 probes
	// fit comfortably under 2s.
	prev := readyTimeout
	readyTimeout = 2 * time.Second
	defer func() { readyTimeout = prev }()

	path := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"500ms"}}`)
	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan int, 1)
	var stderr bytes.Buffer
	go func() {
		doneCh <- doServe(ctx, []string{"--config", path}, &stderr)
	}()

	select {
	case <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("listener never started; stderr=%q", stderr.String())
	}
	cancel()
	select {
	case code := <-doneCh:
		if code != exitOK {
			t.Errorf("exit = %d, want %d; stderr=%q", code, exitOK, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("doServe never returned")
	}

	fa.readyMu.Lock()
	gotProbes := fa.readyCount
	fa.readyMu.Unlock()
	if gotProbes < 3 {
		t.Errorf("ready probes = %d, want >=3 (proves backoff retried)", gotProbes)
	}
}

func TestResolveCAPathsDefault(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", dir)
	} else {
		t.Setenv("XDG_CONFIG_HOME", dir)
	}
	cfg := &config.Config{}
	paths, err := resolveCAPaths(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(paths.CertPath, "clef") || !strings.Contains(paths.KeyPath, "clef") {
		t.Errorf("paths = %+v, want clef-rooted defaults", paths)
	}
}

func TestResolveCAPathsBYO(t *testing.T) {
	cfg := &config.Config{}
	cfg.CA.CertPath = "/custom/ca.crt"
	cfg.CA.KeyPath = "/custom/ca.key"
	paths, err := resolveCAPaths(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if paths.CertPath != "/custom/ca.crt" || paths.KeyPath != "/custom/ca.key" {
		t.Errorf("paths = %+v, want BYO override", paths)
	}
}

// Ensure the placeholder handler emits a body so misconfigured callers
// don't get an empty response.
func TestPlaceholderHandlerBody(t *testing.T) {
	rec := httptest.NewRecorder()
	h := placeholderHandler(noopLogger(), "test-proxy")
	h.ServeHTTP(rec, httptest.NewRequest("GET", "http://api.stripe.com/v1/charges", nil))
	if rec.Code != http.StatusNotImplemented {
		t.Errorf("code = %d, want 501", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "not yet implemented") {
		t.Errorf("body = %q, want stub marker", rec.Body.String())
	}
}

// noopLogger returns a logger that discards its output. Used by handler
// tests that don't care about log assertions.
func noopLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
