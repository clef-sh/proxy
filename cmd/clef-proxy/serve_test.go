package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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

func TestServeLifecycle(t *testing.T) {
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
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")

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
		t.Fatal("doServe never returned after cancel")
	}

	if !strings.Contains(stderr.String(), "services fetched") {
		t.Errorf("stderr should log services fetched; got %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "test-host") {
		t.Errorf("stderr should log proxy_id; got %q", stderr.String())
	}
}

func TestServeMissingWorkloadToken(t *testing.T) {
	withTempCABase(t)

	fa := newFakeAgent(t, agent.ServicesResponse{SchemaVersion: 1})
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)
	t.Setenv("CLEF_PROXY_TOKEN", "") // workload token missing

	path := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`)
	var stderr bytes.Buffer
	code := doServe(context.Background(), []string{"--config", path}, &stderr)
	if code != exitAuthMisconfig {
		t.Errorf("exit = %d, want %d (auth misconfig); stderr=%q", code, exitAuthMisconfig, stderr.String())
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
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")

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

// TestServeIntegrationUpstreamProxy drives:
//
//	workload → clef-proxy → fake corporate proxy → real upstream
//
// We can't target a loopback URL directly — httpproxy.Config auto-bypasses
// loopback (production-correct behavior). Instead, the manifest names a
// non-loopback hostname ("forwarded.test"), the workload GETs that URL,
// and the fake corp proxy maps that hostname to the real httptest
// upstream via a custom DialContext. This forces gp.Tr to route through
// the corp proxy.
func TestServeIntegrationUpstreamProxy(t *testing.T) {
	withTempCABase(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("AUTH=" + r.Header.Get("Authorization")))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)

	// Custom dialer used by the corp proxy: rewrites "forwarded.test:80"
	// → real upstream's host:port.
	corpDialer := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "forwarded.test:") {
				addr = upstreamURL.Host
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	corpClient := &http.Client{Transport: corpDialer}

	var corpHits int32
	corp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "CONNECT" {
			http.Error(w, "CONNECT not handled in this test", http.StatusMethodNotAllowed)
			return
		}
		atomic.AddInt32(&corpHits, 1)
		out, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for k, v := range r.Header {
			if strings.HasPrefix(k, "Proxy-") {
				continue
			}
			out.Header[k] = v
		}
		resp, err := corpClient.Do(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer corp.Close()

	fa := newFakeAgentWithSecrets(t,
		agent.ServicesResponse{
			SchemaVersion: 1,
			Services: []agent.Service{
				{Name: "echo", Host: "forwarded.test", Auth: agent.Auth{Scheme: "bearer", Credential: "ns/SECRET"}},
			},
		},
		map[string]string{"ns/SECRET": "sk-upstream"},
	)
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("HTTP_PROXY", "")

	addrCh := make(chan string, 1)
	hookOnListening = func(addr string) { addrCh <- addr }
	defer func() { hookOnListening = nil }()

	cfgBody := `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"chain"},"serve":{"drain_timeout":"500ms"},"upstream":{"proxy_url":"` + corp.URL + `"}}`
	cfgPath := writeServeConfig(t, cfgBody)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- doServe(ctx, []string{"--config", cfgPath}, &stderr)
	}()

	var proxyAddr string
	select {
	case proxyAddr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("listener never started; stderr=%q", stderr.String())
	}

	proxyURL, _ := url.Parse("http://_:workload-token@" + proxyAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 3 * time.Second}
	resp, err := client.Get("http://forwarded.test/")
	if err != nil {
		t.Fatalf("workload GET: %v; stderr=%q", err, stderr.String())
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if string(body) != "AUTH=Bearer sk-upstream" {
		t.Errorf("upstream body = %q, want injected bearer", body)
	}
	if got := atomic.LoadInt32(&corpHits); got < 1 {
		t.Errorf("corp proxy hits = %d, want >=1 (proves outbound went through it)", got)
	}
}

// TestServeIntegrationUpstreamUnreachable: PRD §5.1.7 — if the upstream
// proxy is configured and unreachable, clef-proxy MUST return 502, never
// fall back to direct.
//
// Same loopback-bypass workaround: use a non-loopback target hostname so
// gp.Tr actually attempts the (broken) upstream proxy instead of going
// direct.
func TestServeIntegrationUpstreamUnreachable(t *testing.T) {
	withTempCABase(t)

	fa := newFakeAgentWithSecrets(t,
		agent.ServicesResponse{
			SchemaVersion: 1,
			Services: []agent.Service{
				{Name: "echo", Host: "forwarded.test", Auth: agent.Auth{Scheme: "bearer", Credential: "ns/SECRET"}},
			},
		},
		map[string]string{"ns/SECRET": "sk-unreach"},
	)
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")

	addrCh := make(chan string, 1)
	hookOnListening = func(addr string) { addrCh <- addr }
	defer func() { hookOnListening = nil }()

	// Port 1 is a privileged port nothing's listening on locally.
	cfgBody := `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"chain"},"serve":{"drain_timeout":"500ms"},"upstream":{"proxy_url":"http://127.0.0.1:1"}}`
	cfgPath := writeServeConfig(t, cfgBody)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- doServe(ctx, []string{"--config", cfgPath}, &stderr)
	}()

	var proxyAddr string
	select {
	case proxyAddr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("listener never started; stderr=%q", stderr.String())
	}

	proxyURL, _ := url.Parse("http://_:workload-token@" + proxyAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 3 * time.Second}
	resp, err := client.Get("http://forwarded.test/")
	if err != nil {
		t.Fatalf("workload GET: %v", err)
	}
	defer resp.Body.Close()
	// PRD §5.1.7: 502 Bad Gateway, never a fallback to direct.
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 (upstream proxy down, no fallback to direct)", resp.StatusCode)
	}
}

// TestServeIntegrationAuditFile drives a full bearer-injection through
// the proxy and verifies that the on-disk JSON audit line matches the
// locked schema with the right fields populated.
func TestServeIntegrationAuditFile(t *testing.T) {
	withTempCABase(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("AUTH=" + r.Header.Get("Authorization")))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	upstreamHost, _, _ := strings.Cut(upstreamURL.Host, ":")

	fa := newFakeAgentWithSecrets(t,
		agent.ServicesResponse{
			SchemaVersion: 1,
			Services: []agent.Service{
				{Name: "echo", Host: upstreamHost, Auth: agent.Auth{Scheme: "bearer", Credential: "ns/SECRET"}},
			},
		},
		map[string]string{"ns/SECRET": "sk-audit"},
	)
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")

	addrCh := make(chan string, 1)
	hookOnListening = func(addr string) { addrCh <- addr }
	defer func() { hookOnListening = nil }()

	auditPath := filepath.Join(t.TempDir(), "audit.log")
	cfgBody := `{"listen":{"port":0},"audit":{"destination":"file","file":"` + auditPath + `","max_size_mb":1,"max_files":1},"metadata":{"proxy_id":"auditor"},"serve":{"drain_timeout":"500ms"}}`
	cfgPath := writeServeConfig(t, cfgBody)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- doServe(ctx, []string{"--config", cfgPath}, &stderr)
	}()

	var proxyAddr string
	select {
	case proxyAddr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("listener never started; stderr=%q", stderr.String())
	}

	proxyURL, _ := url.Parse("http://_:workload-token@" + proxyAddr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 3 * time.Second}
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("workload GET: %v", err)
	}
	_ = resp.Body.Close()

	cancel()
	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("doServe never returned")
	}

	body, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	lines := bytes.Split(bytes.TrimSuffix(body, []byte("\n")), []byte("\n"))
	if len(lines) != 1 {
		t.Fatalf("audit lines = %d, want 1; body=%s", len(lines), body)
	}

	var got map[string]any
	if err := json.Unmarshal(lines[0], &got); err != nil {
		t.Fatalf("parse audit line: %v body=%s", err, lines[0])
	}

	checks := map[string]any{
		"schema_version":    float64(1),
		"status":            "injected",
		"service":           "echo",
		"credential_handle": "ns/SECRET",
		"injection_point":   "header:Authorization",
		"method":            "GET",
		"proxy_id":          "auditor",
		"upstream_status":   float64(200),
	}
	for k, want := range checks {
		if got[k] != want {
			t.Errorf("audit[%q] = %v, want %v", k, got[k], want)
		}
	}
	// host should include the upstream port — http.Client preserves it.
	if !strings.HasPrefix(got["host"].(string), upstreamHost) {
		t.Errorf("audit host = %v, want %s*", got["host"], upstreamHost)
	}
	// Verify the value itself never appears in the log.
	if bytes.Contains(body, []byte("sk-audit")) {
		t.Errorf("audit log leaked the credential value!\n%s", body)
	}
}

// TestServeIntegrationBearer drives the full request flow:
// workload (http.Client) ──HTTP_PROXY──▶ clef-proxy ──HTTP──▶ upstream.
// Asserts the upstream sees the injected Authorization header.
func TestServeIntegrationBearer(t *testing.T) {
	withTempCABase(t)

	// Plain-HTTP upstream — echoes the Authorization header it receives.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("AUTH=" + r.Header.Get("Authorization")))
	}))
	defer upstream.Close()
	upstreamURL, _ := url.Parse(upstream.URL)
	upstreamHost, _, _ := strings.Cut(upstreamURL.Host, ":")

	fa := newFakeAgentWithSecrets(t,
		agent.ServicesResponse{
			SchemaVersion: 1,
			Identity:      "test",
			Environment:   "test",
			Services: []agent.Service{
				{Name: "echo", Host: upstreamHost, Auth: agent.Auth{Scheme: "bearer", Credential: "ns/SECRET"}},
			},
		},
		map[string]string{"ns/SECRET": "sk-test-123"},
	)
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")

	addrCh := make(chan string, 1)
	hookOnListening = func(addr string) { addrCh <- addr }
	defer func() { hookOnListening = nil }()

	cfgPath := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"int"},"serve":{"drain_timeout":"500ms"}}`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stderr bytes.Buffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- doServe(ctx, []string{"--config", cfgPath}, &stderr)
	}()

	var proxyAddr string
	select {
	case proxyAddr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("listener never started; stderr=%q", stderr.String())
	}

	// Build a workload-style http.Client that routes through clef-proxy.
	proxyURL, _ := url.Parse("http://_:workload-token@" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("workload GET: %v; stderr=%q", err, stderr.String())
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	want := "AUTH=Bearer sk-test-123"
	if string(body) != want {
		t.Errorf("upstream saw body=%q, want %q (proxy_id log:\n%s)", body, want, stderr.String())
	}

	cancel()
	select {
	case code := <-doneCh:
		if code != exitOK {
			t.Errorf("exit = %d, stderr=%q", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("doServe never returned")
	}
}

// TestServeIntegrationDeny: workload tries to reach a host not in the
// manifest, gets 403 with the host surfaced.
func TestServeIntegrationDeny(t *testing.T) {
	withTempCABase(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("upstream should not be reached on denied host")
	}))
	defer upstream.Close()

	fa := newFakeAgentWithSecrets(t,
		agent.ServicesResponse{SchemaVersion: 1, Services: []agent.Service{}, PassthroughHosts: []string{}},
		nil,
	)
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")

	addrCh := make(chan string, 1)
	hookOnListening = func(addr string) { addrCh <- addr }
	defer func() { hookOnListening = nil }()

	cfgPath := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"int"},"serve":{"drain_timeout":"500ms"}}`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go doServe(ctx, []string{"--config", cfgPath}, io.Discard)

	var proxyAddr string
	select {
	case proxyAddr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatal("listener never started")
	}

	proxyURL, _ := url.Parse("http://_:workload-token@" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatalf("workload GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Errorf("status = %d body=%q, want 403", resp.StatusCode, body)
	}
}

// TestServeIntegrationMissingAuth: workload omits Proxy-Authorization,
// expects 407 with the Proxy-Authenticate header.
func TestServeIntegrationMissingAuth(t *testing.T) {
	withTempCABase(t)

	fa := newFakeAgentWithSecrets(t,
		agent.ServicesResponse{SchemaVersion: 1},
		nil,
	)
	defer fa.Close()
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")

	addrCh := make(chan string, 1)
	hookOnListening = func(addr string) { addrCh <- addr }
	defer func() { hookOnListening = nil }()

	cfgPath := writeServeConfig(t, `{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"int"},"serve":{"drain_timeout":"500ms"}}`)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go doServe(ctx, []string{"--config", cfgPath}, io.Discard)

	var proxyAddr string
	select {
	case proxyAddr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatal("listener never started")
	}

	// Use Proxy URL without userinfo so the client omits Proxy-Authorization.
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}

	resp, err := client.Get("http://example.test/")
	if err != nil {
		t.Fatalf("workload GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("status = %d, want 407", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Proxy-Authenticate"), "clef-proxy") {
		t.Errorf("Proxy-Authenticate = %q, want clef-proxy realm", resp.Header.Get("Proxy-Authenticate"))
	}
}

// newFakeAgentWithSecrets extends newFakeAgent to also serve
// /v1/secrets/:ns/:key for the integration tests.
func newFakeAgentWithSecrets(t *testing.T, services agent.ServicesResponse, secrets map[string]string) *fakeAgent {
	t.Helper()
	fa := &fakeAgent{
		token:        "test-token",
		servicesBody: services,
	}
	fa.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/ready":
			fa.readyMu.Lock()
			fa.readyCount++
			ready := fa.readyCount > fa.readyAfter
			fa.readyMu.Unlock()
			if !ready {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)

		case r.URL.Path == "/v1/services":
			if got := r.Header.Get("Authorization"); got != "Bearer "+fa.token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(fa.servicesBody)

		case strings.HasPrefix(r.URL.Path, "/v1/secrets/"):
			if got := r.Header.Get("Authorization"); got != "Bearer "+fa.token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/secrets/"), "/")
			if len(parts) != 2 {
				http.Error(w, `{"error":"bad path"}`, http.StatusBadRequest)
				return
			}
			key := parts[0] + "/" + parts[1]
			if val, ok := secrets[key]; ok {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(val)
				return
			}
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)

		default:
			http.NotFound(w, r)
		}
	}))
	return fa
}
