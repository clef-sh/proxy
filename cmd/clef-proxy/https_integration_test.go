package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clef-sh/proxy/internal/agent"
	"github.com/clef-sh/proxy/internal/ca"
	"github.com/clef-sh/proxy/internal/match"
)

// HTTPS end-to-end fixture.
//
// Wire:
//
//	workload (http.Client, trusts clef CA)
//	  └─CONNECT host:port──▶ clef-proxy (loopback, MITM via clef CA)
//	    └─HTTPS───▶ httptest.NewTLSServer (real TLS, self-signed)
//
// clef-proxy's outbound side is told to trust the httptest cert via
// hookUpstreamTLSConfig — the documented test escape hatch.
//
// The manifest's service host is 127.0.0.1 (the httptest server's
// actual address, also covered by its cert's SAN). No DNS / Dial
// trickery needed.

type httpsFixture struct {
	Workload     *http.Client
	Upstream     *httptest.Server
	UpstreamRec  *upstreamRecorder
	ProxyAddr    string
	Stderr       func() string
	UpstreamHost string

	cancel  context.CancelFunc
	doneCh  chan int
	cleanup []func()
}

func (f *httpsFixture) Close(t *testing.T) {
	t.Helper()
	for _, c := range f.cleanup {
		c()
	}
	f.cancel()
	select {
	case <-f.doneCh:
	case <-time.After(5 * time.Second):
		t.Error("doServe never returned after cancel")
	}
}

// upstreamRecorder captures what the TLS upstream received for assertion.
type upstreamRecorder struct {
	mu         sync.Mutex
	Method     string
	Path       string
	QueryRaw   string
	Authz      string
	APIKey     string
	ClefHeader string
	Hits       int
}

func (r *upstreamRecorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Hits++
	r.Method = req.Method
	r.Path = req.URL.Path
	r.QueryRaw = req.URL.RawQuery
	r.Authz = req.Header.Get("Authorization")
	r.APIKey = req.Header.Get("X-API-Key")
	r.ClefHeader = req.Header.Get(match.HeaderName)
}

func (r *upstreamRecorder) snapshot() upstreamRecorder {
	r.mu.Lock()
	defer r.mu.Unlock()
	return upstreamRecorder{
		Method:     r.Method,
		Path:       r.Path,
		QueryRaw:   r.QueryRaw,
		Authz:      r.Authz,
		APIKey:     r.APIKey,
		ClefHeader: r.ClefHeader,
		Hits:       r.Hits,
	}
}

type httpsSetup struct {
	// ServicesFor is called with the upstream's host (e.g. "127.0.0.1")
	// so each test names the right manifest host without hard-coding.
	ServicesFor      func(upstreamHost string) []agent.Service
	PassthroughHosts func(upstreamHost string) []string
	Secrets          map[string]string
	// NoTrustClefCA, when true, gives the workload an empty RootCAs
	// pool so the intercepted TLS handshake fails.
	NoTrustClefCA bool
}

// safeBuf is a tiny mutex-protected io.Writer so the doServe goroutine
// can flush concurrently with assertions reading stderr under -race.
type safeBuf struct {
	mu  sync.Mutex
	buf []byte
}

func (b *safeBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *safeBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func setupHTTPSIntegration(t *testing.T, setup httpsSetup) *httpsFixture {
	t.Helper()

	// 1. Pre-generate the clef CA so the workload can pin it.
	caDir := t.TempDir()
	root, err := ca.Generate(ca.DefaultPaths(caDir))
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.CertDER})
	clefRoots := x509.NewCertPool()
	if !clefRoots.AppendCertsFromPEM(caPEM) {
		t.Fatal("load clef CA into workload pool")
	}

	// 2. TLS upstream. httptest's cert covers 127.0.0.1, example.com,
	//    localhost — we use 127.0.0.1 in the manifest to match its bind
	//    address verbatim.
	rec := &upstreamRecorder{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		_, _ = io.WriteString(w, "ok")
	}))

	upstreamURL, _ := url.Parse(upstream.URL)
	upstreamHost, _, _ := strings.Cut(upstreamURL.Host, ":")

	// 3. Pin httptest's cert into the proxy's outbound TLS trust.
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstream.Certificate())
	prevUpstreamTLS := hookUpstreamTLSConfig
	hookUpstreamTLSConfig = &tls.Config{RootCAs: upstreamRoots, MinVersion: tls.VersionTLS12}

	// 4. Resolve services / passthrough using the upstream host.
	var services []agent.Service
	if setup.ServicesFor != nil {
		services = setup.ServicesFor(upstreamHost)
	}
	var passthrough []string
	if setup.PassthroughHosts != nil {
		passthrough = setup.PassthroughHosts(upstreamHost)
	}

	// 5. Fake agent.
	fa := newFakeAgentWithSecrets(t,
		agent.ServicesResponse{
			SchemaVersion:    1,
			Identity:         "https-test",
			Environment:      "test",
			Services:         services,
			PassthroughHosts: passthrough,
		},
		setup.Secrets,
	)
	t.Setenv(agent.EnvVarURL, fa.URL)
	t.Setenv(agent.EnvVarToken, fa.token)
	t.Setenv("CLEF_PROXY_TOKEN", "workload-token")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("HTTP_PROXY", "")

	// 6. Config — BYO CA path.
	cfgBody := fmt.Sprintf(
		`{"listen":{"port":0},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"https-int"},"serve":{"drain_timeout":"500ms"},"ca":{"cert_path":%q,"key_path":%q}}`,
		filepath.Join(caDir, ca.CertFilename),
		filepath.Join(caDir, ca.KeyFilename),
	)
	cfgPath := writeServeConfig(t, cfgBody)

	addrCh := make(chan string, 1)
	prevListening := hookOnListening
	hookOnListening = func(addr string) { addrCh <- addr }

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan int, 1)
	stderrBuf := &safeBuf{}
	go func() {
		doneCh <- doServe(ctx, []string{"--config", cfgPath}, stderrBuf)
	}()

	var proxyAddr string
	select {
	case proxyAddr = <-addrCh:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("listener never started; stderr=%q", stderrBuf.String())
	}

	// 7. Workload http.Client.
	workloadTLS := &tls.Config{RootCAs: clefRoots, MinVersion: tls.VersionTLS12}
	if setup.NoTrustClefCA {
		workloadTLS = &tls.Config{MinVersion: tls.VersionTLS12} // empty roots
	}
	proxyURL, _ := url.Parse("http://_:workload-token@" + proxyAddr)
	workload := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: workloadTLS,
		},
		Timeout: 5 * time.Second,
	}

	return &httpsFixture{
		Workload:     workload,
		Upstream:     upstream,
		UpstreamRec:  rec,
		ProxyAddr:    proxyAddr,
		UpstreamHost: upstreamHost,
		Stderr:       func() string { return stderrBuf.String() },
		cancel:       cancel,
		doneCh:       doneCh,
		cleanup: []func(){
			upstream.Close,
			func() { hookOnListening = prevListening },
			func() { hookUpstreamTLSConfig = prevUpstreamTLS },
			fa.Close,
		},
	}
}

// withPath returns the upstream URL + the given path.
func (f *httpsFixture) withPath(p string) string {
	return f.Upstream.URL + p
}

// readJSON parses a response body as JSON object. Caller closes resp.
func readJSON(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode body: %v body=%q", err, body)
	}
	return got
}

// ----- positive cases -----

func TestHTTPSBearerInjection(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "stripe", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET_KEY"}},
			}
		},
		Secrets: map[string]string{"stripe/SECRET_KEY": "sk_live_xyz"},
	})
	defer f.Close(t)

	resp, err := f.Workload.Get(f.withPath("/v1/charges"))
	if err != nil {
		t.Fatalf("workload GET: %v\nstderr=%s", err, f.Stderr())
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	got := f.UpstreamRec.snapshot()
	if got.Authz != "Bearer sk_live_xyz" {
		t.Errorf("upstream Authorization = %q, want Bearer sk_live_xyz", got.Authz)
	}
	if got.Path != "/v1/charges" {
		t.Errorf("upstream path = %q", got.Path)
	}
	if got.Hits != 1 {
		t.Errorf("upstream hits = %d, want 1", got.Hits)
	}
}

func TestHTTPSPassthrough(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		PassthroughHosts: func(host string) []string { return []string{host} },
	})
	defer f.Close(t)

	resp, err := f.Workload.Get(f.withPath("/foo"))
	if err != nil {
		t.Fatalf("workload GET: %v\nstderr=%s", err, f.Stderr())
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	got := f.UpstreamRec.snapshot()
	if got.Authz != "" {
		t.Errorf("Authorization = %q, want empty on passthrough", got.Authz)
	}
	if got.Hits != 1 {
		t.Errorf("upstream hits = %d, want 1", got.Hits)
	}
}

func TestHTTPSXClefServiceDisambiguation(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "github-pat", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "gh/PAT"}},
				{Name: "github-app", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "gh/APP_TOKEN"}},
			}
		},
		Secrets: map[string]string{"gh/PAT": "ghp_personal", "gh/APP_TOKEN": "ghs_app_install"},
	})
	defer f.Close(t)

	req, _ := http.NewRequest("GET", f.withPath("/user"), nil)
	req.Header.Set(match.HeaderName, "github-app")
	resp, err := f.Workload.Do(req)
	if err != nil {
		t.Fatalf("workload GET: %v\nstderr=%s", err, f.Stderr())
	}
	defer resp.Body.Close()

	got := f.UpstreamRec.snapshot()
	if got.Authz != "Bearer ghs_app_install" {
		t.Errorf("Authorization = %q, want app-install token (selected by %s)", got.Authz, match.HeaderName)
	}
	if got.ClefHeader != "" {
		t.Errorf("%s = %q, want stripped before forwarding", match.HeaderName, got.ClefHeader)
	}
}

func TestHTTPSAPIKeyHeaderInjection(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "vendor", Host: host, Auth: agent.Auth{
					Scheme: "api_key_header", Header: "X-API-Key", Credential: "vendor/KEY",
				}},
			}
		},
		Secrets: map[string]string{"vendor/KEY": "k-fictitious"},
	})
	defer f.Close(t)

	resp, err := f.Workload.Get(f.withPath("/things"))
	if err != nil {
		t.Fatalf("workload GET: %v\nstderr=%s", err, f.Stderr())
	}
	defer resp.Body.Close()

	got := f.UpstreamRec.snapshot()
	if got.APIKey != "k-fictitious" {
		t.Errorf("X-API-Key = %q, want k-fictitious", got.APIKey)
	}
	if got.Authz != "" {
		t.Errorf("Authorization = %q, want empty for api_key_header scheme", got.Authz)
	}
}

func TestHTTPSOverwritesPreSetAuth(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "stripe", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET"}},
			}
		},
		Secrets: map[string]string{"stripe/SECRET": "sk-real"},
	})
	defer f.Close(t)

	req, _ := http.NewRequest("GET", f.withPath("/"), nil)
	req.Header.Set("Authorization", "Bearer workload-leaked-key")
	resp, err := f.Workload.Do(req)
	if err != nil {
		t.Fatalf("workload GET: %v\nstderr=%s", err, f.Stderr())
	}
	defer resp.Body.Close()

	if got := f.UpstreamRec.snapshot().Authz; got != "Bearer sk-real" {
		t.Errorf("Authorization = %q, want injected value (overrode workload's)", got)
	}
	if !strings.Contains(f.Stderr(), "overwrote pre-set value") {
		t.Errorf("expected override-info log; stderr=%s", f.Stderr())
	}
}

// ----- negative cases -----

func TestHTTPSDeny(t *testing.T) {
	// Manifest has a service for a different host. Workload reaches
	// upstream (= 127.0.0.1:something) which is NOT in the manifest →
	// 403. PRD §5.1.6.
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "stripe", Host: "some-other.host.test", Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET"}},
			}
		},
	})
	defer f.Close(t)

	resp, err := f.Workload.Get(f.withPath("/exfil"))
	if err != nil {
		t.Fatalf("workload GET: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	got := readJSON(t, resp)
	if !strings.Contains(fmt.Sprint(got["error"]), f.UpstreamHost) {
		t.Errorf("body should surface host; got %v", got)
	}
	if f.UpstreamRec.snapshot().Hits != 0 {
		t.Errorf("upstream should not have been hit on deny")
	}
}

func TestHTTPSAmbiguousReturns400(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "github-pat", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "gh/PAT"}},
				{Name: "github-app", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "gh/APP"}},
			}
		},
		Secrets: map[string]string{"gh/PAT": "p", "gh/APP": "a"},
	})
	defer f.Close(t)

	resp, err := f.Workload.Get(f.withPath("/"))
	if err != nil {
		t.Fatalf("workload GET: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	got := readJSON(t, resp)
	cands, _ := got["candidates"].([]any)
	if len(cands) != 2 {
		t.Errorf("candidates = %v, want 2", cands)
	}
	if !strings.Contains(fmt.Sprint(got["error"]), match.HeaderName) {
		t.Errorf("body should name %s; got %v", match.HeaderName, got)
	}
	if f.UpstreamRec.snapshot().Hits != 0 {
		t.Errorf("upstream should not have been hit on ambiguous")
	}
}

func TestHTTPSSecretNotFoundReturns502(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "stripe", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/MISSING"}},
			}
		},
		Secrets: nil,
	})
	defer f.Close(t)

	resp, err := f.Workload.Get(f.withPath("/"))
	if err != nil {
		t.Fatalf("workload GET: %v\nstderr=%s", err, f.Stderr())
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	got := readJSON(t, resp)
	if !strings.Contains(fmt.Sprint(got["error"]), "stripe/MISSING") {
		t.Errorf("body should name the missing credential; got %v", got)
	}
}

func TestHTTPSWorkloadDoesNotTrustClefCA(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "stripe", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET"}},
			}
		},
		Secrets:       map[string]string{"stripe/SECRET": "sk"},
		NoTrustClefCA: true,
	})
	defer f.Close(t)

	resp, err := f.Workload.Get(f.withPath("/"))
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("workload GET succeeded but should have failed TLS verification against unknown clef CA")
	}
	// Predictable diagnostic: x509-trust failure surfaces as
	// UnknownAuthorityError. Operator who forgot to install the clef CA
	// sees this clearly in their workload logs.
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) && !strings.Contains(err.Error(), "x509") {
		t.Errorf("err = %v, want x509 trust failure (UnknownAuthorityError or x509-substring)", err)
	}
	if f.UpstreamRec.snapshot().Hits != 0 {
		t.Errorf("upstream should not have been hit when TLS handshake fails")
	}
}

func TestHTTPSMissingProxyAuth(t *testing.T) {
	f := setupHTTPSIntegration(t, httpsSetup{
		ServicesFor: func(host string) []agent.Service {
			return []agent.Service{
				{Name: "stripe", Host: host, Auth: agent.Auth{Scheme: "bearer", Credential: "stripe/SECRET"}},
			}
		},
		Secrets: map[string]string{"stripe/SECRET": "sk"},
	})
	defer f.Close(t)

	// Build a workload Transport with a proxy URL that omits userinfo
	// — so the client sends no Proxy-Authorization header.
	proxyURL, _ := url.Parse("http://" + f.ProxyAddr)
	workloadRoots := f.Workload.Transport.(*http.Transport).TLSClientConfig.RootCAs
	noAuth := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: workloadRoots, MinVersion: tls.VersionTLS12},
		},
		Timeout: 3 * time.Second,
	}

	_, err := noAuth.Get(f.withPath("/"))
	if err == nil {
		t.Fatal("workload GET succeeded but should have failed with 407 at CONNECT")
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "407") && !strings.Contains(msg, "proxy auth") {
		t.Errorf("err = %v, want 407 / proxy-auth signal", err)
	}
	if f.UpstreamRec.snapshot().Hits != 0 {
		t.Errorf("upstream should not have been hit without proxy auth")
	}
}
