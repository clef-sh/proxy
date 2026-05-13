// Package intercept is the TLS-interception layer that turns clef-proxy
// into a working HTTPS forward proxy. It composes:
//
//   - github.com/elazarl/goproxy for the CONNECT lifecycle and inner-
//     HTTP processing (PRD §3.5 — don't re-implement TLS MITM).
//   - internal/ca for the leaf certs presented to the workload's TLS
//     client during the intercepted handshake.
//   - internal/match for service selection against the agent's
//     /v1/services table.
//   - internal/agent for credential resolution at request time.
//   - internal/inject for the per-scheme injection step.
//
// One *Handler instance is built at startup and passed to http.Server as
// the request handler. The handler runs workload authentication
// (Proxy-Authorization) up front, then delegates to goproxy.
package intercept

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/clef-sh/proxy/internal/agent"
	"github.com/clef-sh/proxy/internal/audit"
	"github.com/clef-sh/proxy/internal/ca"
	"github.com/clef-sh/proxy/internal/inject"
	"github.com/clef-sh/proxy/internal/match"
	"github.com/clef-sh/proxy/internal/netguard"
	"github.com/elazarl/goproxy"
)

// EnvVarWorkloadToken is the env var carrying the operator-set token
// workloads send via Proxy-Authorization on every CONNECT.
const EnvVarWorkloadToken = "CLEF_PROXY_TOKEN"

// EnvVarLambdaLoopback is the env-var alternative to
// --lambda-loopback-only. Active only when AWS_LAMBDA_FUNCTION_NAME is
// also set; the check is config-side, this constant is just for naming.
const EnvVarLambdaLoopback = "CLEF_PROXY_LAMBDA_LOOPBACK"

// realm is sent verbatim in Proxy-Authenticate per PRD §5.1.1a.
const realm = `Basic realm="clef-proxy"`

// Options bundles dependencies. Build a Handler with New.
type Options struct {
	Minter   *ca.Minter
	Table    *match.Table
	Agent    *agent.Client
	Audit    audit.Writer    // nil ⇒ defaults to a discard writer
	Upstream UpstreamOptions // zero ⇒ honor env (HTTPS_PROXY, NO_PROXY)

	// UpstreamTLSConfig overrides the outbound transport's TLS config.
	// PRD §5.1.2 locks system trust store for production; this is a test
	// escape hatch so httptest.NewTLSServer self-signed certs can be
	// trusted by clef-proxy's outbound side. Operators MUST leave this
	// nil — corporate CAs are installed via OS mechanisms, not here.
	UpstreamTLSConfig *tls.Config

	WorkloadToken  string // empty + LambdaLoopback=false ⇒ no requests will authenticate
	LambdaLoopback bool   // disables Proxy-Authorization checking
	ProxyID        string
	Logger         *slog.Logger
}

// auditCtxKey is the type used to store the in-flight audit entry on
// ctx.UserData. Using a typed key avoids collisions with any future
// per-request state goproxy or callers may want to attach.
type auditCtxKey struct {
	Entry *audit.Entry
	Start time.Time
}

// Handler is an http.Handler that performs workload auth, then dispatches
// to a configured goproxy instance for TLS interception and the inner
// request flow.
type Handler struct {
	opts  Options
	proxy *goproxy.ProxyHttpServer
}

// New builds a Handler. Returns an error if mandatory deps are missing.
func New(opts Options) (*Handler, error) {
	if opts.Minter == nil {
		return nil, errors.New("intercept: Minter is required")
	}
	if opts.Table == nil {
		return nil, errors.New("intercept: Table is required")
	}
	if opts.Agent == nil {
		return nil, errors.New("intercept: Agent client is required")
	}
	if !opts.LambdaLoopback && opts.WorkloadToken == "" {
		return nil, errors.New("intercept: WorkloadToken required outside Lambda-loopback mode")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.Audit == nil {
		opts.Audit = audit.NewIOWriter(io.Discard)
	}

	upstreamProxy, err := proxyFuncFromOptions(opts.Upstream)
	if err != nil {
		return nil, err
	}

	gp := goproxy.NewProxyHttpServer()
	gp.Verbose = false
	// PRD §5.1.7: route outbound through the configured upstream proxy,
	// honoring no_proxy bypass. Falls back to env when ProxyURL is unset.
	gp.Tr.Proxy = upstreamProxy
	// Unconditionally block dialing cloud-metadata endpoints to prevent
	// a prompt-injected workload from chaining through us to exfiltrate
	// IAM-role credentials. See internal/netguard for the rationale and
	// the always-blocked set.
	gp.Tr.DialContext = netguard.SafeDialContext(nil)
	if opts.UpstreamTLSConfig != nil {
		gp.Tr.TLSClientConfig = opts.UpstreamTLSConfig
	}

	h := &Handler{opts: opts, proxy: gp}

	gp.OnRequest().HandleConnectFunc(h.handleConnect)
	gp.OnRequest().DoFunc(h.handleRequest)
	gp.OnResponse().DoFunc(h.handleResponse)

	return h, nil
}

// ServeHTTP is the top-level entrypoint. We gate every request on
// workload auth (unless in Lambda-loopback mode) before delegating to
// goproxy. After CONNECT + MITM, inner HTTPS requests are handled by
// handleRequest via goproxy's DoFunc — they don't pass through here.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.authenticateWorkload(r) {
		w.Header().Set("Proxy-Authenticate", realm)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		h.opts.Logger.Info("workload auth failed",
			"remote", r.RemoteAddr,
			"host", r.Host,
			"method", r.Method)
		return
	}
	h.proxy.ServeHTTP(w, r)
}

// authenticateWorkload returns true when the workload is permitted to use
// the proxy. In Lambda-loopback mode (PRD §5.1.1a), the check is skipped
// — loopback is a real boundary there.
func (h *Handler) authenticateWorkload(r *http.Request) bool {
	if h.opts.LambdaLoopback {
		return true
	}
	authz := r.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if !strings.HasPrefix(authz, prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(authz[len(prefix):])
	if err != nil {
		return false
	}
	// PRD §5.1.1a: username is reserved ("_" placeholder in v1); only the
	// password is checked.
	colon := strings.IndexByte(string(decoded), ':')
	if colon < 0 {
		return false
	}
	password := string(decoded[colon+1:])
	return subtle.ConstantTimeCompare([]byte(password), []byte(h.opts.WorkloadToken)) == 1
}

// handleConnect is goproxy's HandleConnectFunc. We always MITM (PRD
// §5.1.2): present a leaf cert minted by our CA so the proxy can read
// the inner HTTPS request and inject credentials.
//
// The TLS config closure captures the CONNECT-target host so we can
// fall back to it when the workload's TLS client doesn't send SNI —
// RFC 6066 forbids SNI for IP-literal hosts, so the fallback is real
// production behavior, not just a test concession.
func (h *Handler) handleConnect(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
	connectHost := host
	if h2, _, err := net.SplitHostPort(connectHost); err == nil {
		connectHost = h2
	}

	action := &goproxy.ConnectAction{
		Action: goproxy.ConnectMitm,
		TLSConfig: func(_ string, _ *goproxy.ProxyCtx) (*tls.Config, error) {
			return &tls.Config{
				GetCertificate: h.makeGetLeafCert(connectHost),
				MinVersion:     tls.VersionTLS12,
				// Pin ALPN to HTTP/1.1. Phase 1 is HTTP/1.1-only (PRD
				// §5.1 + §5.1.16); without this, a workload's TLS
				// client could negotiate h2 and goproxy's
				// HTTP/1.1-only inner parser would explode. Phase 2
				// adds h2 alongside http/1.1.
				NextProtos: []string{"http/1.1"},
			}, nil
		},
	}
	return action, host
}

// makeGetLeafCert returns a per-connection GetCertificate callback. It
// uses the workload's SNI when present, falling back to the CONNECT host
// for IP-literal targets (which don't carry SNI).
func (h *Handler) makeGetLeafCert(connectHost string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := hello.ServerName
		if name == "" {
			name = connectHost
		}
		if name == "" {
			return nil, errors.New("intercept: TLS handshake without SNI or CONNECT host")
		}
		return h.opts.Minter.Mint(name)
	}
}

// handleRequest is goproxy's DoFunc. Called once per intercepted plaintext
// HTTP request. Returns (req, nil) to forward upstream with our
// modifications, or (req, response) to short-circuit with a synthetic
// response.
func (h *Handler) handleRequest(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
	// Per-request audit state. The entry is finalized either here
	// (synthetic responses) or in handleResponse (forwarded requests).
	state := &auditCtxKey{
		Entry: h.newEntry(req),
		Start: time.Now(),
	}
	if ctx != nil {
		ctx.UserData = state
	}

	// PRD §5.1.9: X-Clef-Request-ID rides on every outbound request for
	// upstream correlation. Even for synthetic responses we set it on the
	// returned request — callers downstream of us still see it.
	req.Header.Set("X-Clef-Request-ID", state.Entry.RequestID)

	logger := h.opts.Logger.With(
		"host", req.Host,
		"method", req.Method,
		"path", req.URL.Path,
		"proxy_id", h.opts.ProxyID,
		"request_id", state.Entry.RequestID,
	)

	// PRD §5.1.4: X-Clef-Service is reserved and MUST be stripped before
	// forwarding upstream regardless of decision.
	serviceHeader := req.Header.Get(match.HeaderName)
	req.Header.Del(match.HeaderName)

	result := h.opts.Table.Match(req.Host, serviceHeader)

	switch result.Decision {
	case match.DecisionDeny:
		logger.Info("denied: host not in manifest", "service_header", serviceHeader)
		state.Entry.Status = audit.StatusDenied
		h.emitAndDetach(ctx, state)
		return req, denyResponse(req)

	case match.DecisionAmbiguous:
		logger.Info("ambiguous: multiple services match",
			"service_header", serviceHeader,
			"candidates", result.Candidates)
		state.Entry.Status = audit.StatusDenied
		h.emitAndDetach(ctx, state)
		return req, ambiguousResponse(req, result.Candidates)

	case match.DecisionPassthrough:
		logger.Info("passthrough", "host", req.Host)
		state.Entry.Status = audit.StatusPassthrough
		// Don't emit yet — handleResponse will finalize with
		// upstream_status and latency_ms.
		return req, nil

	case match.DecisionInject:
		return h.injectAndForward(req, ctx, state, result.Service, logger)
	}

	// Unreachable: all Decision values handled above.
	state.Entry.Status = audit.StatusAgentError
	h.emitAndDetach(ctx, state)
	return req, internalErrResponse(req, fmt.Errorf("unknown decision: %v", result.Decision))
}

func (h *Handler) injectAndForward(req *http.Request, ctx *goproxy.ProxyCtx, state *auditCtxKey, svc *agent.Service, logger *slog.Logger) (*http.Request, *http.Response) {
	logger = logger.With("service", svc.Name, "credential", svc.Auth.Credential)
	state.Entry.Service = svc.Name
	state.Entry.CredentialHandle = svc.Auth.Credential

	ns, key, ok := parseCredentialHandle(svc.Auth.Credential)
	if !ok {
		err := fmt.Errorf("malformed credential handle %q", svc.Auth.Credential)
		logger.Error("invalid credential handle in manifest", "err", err)
		state.Entry.Status = audit.StatusAgentError
		h.emitAndDetach(ctx, state)
		return req, internalErrResponse(req, err)
	}

	reqCtx := req.Context()
	if reqCtx == nil || reqCtx == context.Background() {
		// goproxy doesn't always thread a useful ctx onto the rebuilt
		// request; fall back to the goproxy ctx's request context.
		if ctx != nil && ctx.Req != nil && ctx.Req.Context() != nil {
			reqCtx = ctx.Req.Context()
		} else {
			reqCtx = context.Background()
		}
	}

	value, err := h.opts.Agent.Secret(reqCtx, ns, key)
	if err != nil {
		state.Entry.Status = audit.StatusAgentError
		h.emitAndDetach(ctx, state)
		if errors.Is(err, agent.ErrSecretNotFound) {
			logger.Error("credential not found", "namespace", ns, "key", key)
			return req, agentErrorResponse(req, fmt.Sprintf("credential %s/%s not found", ns, key))
		}
		logger.Error("agent resolution failed", "err", err)
		return req, agentErrorResponse(req, "agent error")
	}

	point, overrode, err := inject.Apply(req, svc.Auth, value)
	if err != nil {
		logger.Error("injection failed", "err", err)
		state.Entry.Status = audit.StatusAgentError
		h.emitAndDetach(ctx, state)
		return req, internalErrResponse(req, err)
	}

	state.Entry.InjectionPoint = point
	state.Entry.Status = audit.StatusInjected

	if overrode {
		// PRD §5.1.5: workload's pre-set value is overwritten; log info.
		logger.Info("overwrote pre-set value at injection point", "injection_point", point)
	}
	logger.Info("injected", "injection_point", point)
	// Don't emit yet — handleResponse will finalize with upstream_status.
	return req, nil
}

// handleResponse is goproxy's OnResponse hook. Fires after the upstream
// roundtrip for forwarded requests (Inject + Passthrough). Synthetic
// responses (Deny/Ambiguous/AgentError) have already been emitted in
// handleRequest, so their entries aren't attached here.
func (h *Handler) handleResponse(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
	if ctx == nil {
		return resp
	}
	state, ok := ctx.UserData.(*auditCtxKey)
	if !ok || state == nil {
		return resp
	}
	// Upstream failures (network/TLS, including unreachable upstream
	// proxy per PRD §5.1.7) surface via ctx.Error. goproxy's default
	// is 500; PRD locks 502 for these cases. Reclassify the entry and
	// rewrite the status before the response goes back to the workload.
	if ctx.Error != nil {
		state.Entry.Status = audit.StatusTLSError
		// goproxy synthesizes a 5xx response for transport errors; some
		// paths leave resp non-nil and others nil. Either way we own the
		// outbound response per PRD §5.1.7.
		req := ctx.Req
		if req == nil && resp != nil {
			req = resp.Request
		}
		resp = upstreamErrorResponse(req, ctx.Error)
		state.Entry.UpstreamStatus = resp.StatusCode
	} else if resp != nil {
		state.Entry.UpstreamStatus = resp.StatusCode
	}
	h.emit(state)
	// Avoid double-emit if goproxy ever calls OnResponse twice.
	ctx.UserData = nil
	return resp
}

// upstreamErrorResponse builds the locked 502 we return when goproxy's
// outbound roundtrip failed. The body surfaces the error string so
// operators have something to work with — credential values cannot leak
// here because we hadn't reached the upstream to receive a response yet.
func upstreamErrorResponse(req *http.Request, err error) *http.Response {
	return jsonResponse(req, http.StatusBadGateway, map[string]any{
		"error":  "clef-proxy: upstream unreachable",
		"detail": err.Error(),
	})
}

func (h *Handler) emit(state *auditCtxKey) {
	state.Entry.LatencyMS = time.Since(state.Start).Milliseconds()
	if err := h.opts.Audit.Write(*state.Entry); err != nil {
		h.opts.Logger.Error("audit emit failed",
			"err", err,
			"request_id", state.Entry.RequestID,
			"status", state.Entry.Status)
	}
}

// emitAndDetach emits the entry AND clears ctx.UserData so handleResponse
// (which fires for every response including the synthetic ones we
// generate here) doesn't re-emit a second time for the same request.
func (h *Handler) emitAndDetach(ctx *goproxy.ProxyCtx, state *auditCtxKey) {
	h.emit(state)
	if ctx != nil {
		ctx.UserData = nil
	}
}

// newEntry builds the per-request audit entry with the fields that are
// known at request time. Status, service, credential_handle,
// injection_point, upstream_status, and latency_ms are filled in by the
// decision arms.
func (h *Handler) newEntry(req *http.Request) *audit.Entry {
	authMode := ""
	if h.opts.LambdaLoopback {
		authMode = audit.AuthModeLambdaLoopback
	}
	return &audit.Entry{
		SchemaVersion: audit.SchemaVersion,
		Timestamp:     time.Now().UTC().Format(time.RFC3339Nano),
		ProxyID:       h.opts.ProxyID,
		RequestID:     newUUIDv4(),
		ClientIP:      clientIPFromRemote(req.RemoteAddr),
		Method:        req.Method,
		Host:          req.Host,
		Path:          req.URL.Path,
		AuthMode:      authMode,
	}
}

// clientIPFromRemote extracts the IP from a "host:port" RemoteAddr, or
// returns the input unchanged if it doesn't parse (e.g. unix sockets).
func clientIPFromRemote(remote string) string {
	if remote == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(remote); err == nil {
		return host
	}
	return remote
}

// newUUIDv4 returns a random UUIDv4 in 8-4-4-4-12 lowercase hex format.
// Hand-rolled to avoid pulling in a UUID dependency — the only feature
// we need is random + the version/variant bit-stamp per RFC 4122 §4.4.
func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is fatal for everything else too; degrade
		// to a stable but non-conforming placeholder so audit doesn't
		// stall the request.
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// parseCredentialHandle splits a "namespace/key" string. Returns false
// for anything that isn't exactly two segments — the agent's manifest
// lint guarantees this format, so a wire-time violation is a sign of
// drift.
func parseCredentialHandle(handle string) (namespace, key string, ok bool) {
	parts := strings.SplitN(handle, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func denyResponse(req *http.Request) *http.Response {
	return jsonResponse(req, http.StatusForbidden, map[string]any{
		"error": fmt.Sprintf("host %q not in clef-proxy manifest", req.Host),
		"host":  req.Host,
	})
}

func ambiguousResponse(req *http.Request, candidates []string) *http.Response {
	return jsonResponse(req, http.StatusBadRequest, map[string]any{
		"error": fmt.Sprintf("multiple services match host %q; set %s header to one of these",
			req.Host, match.HeaderName),
		"candidates": candidates,
	})
}

func agentErrorResponse(req *http.Request, msg string) *http.Response {
	return jsonResponse(req, http.StatusBadGateway, map[string]any{
		"error": "clef-proxy: " + msg,
	})
}

func internalErrResponse(req *http.Request, err error) *http.Response {
	return jsonResponse(req, http.StatusInternalServerError, map[string]any{
		"error": "clef-proxy: " + err.Error(),
	})
}

// jsonResponse marshals body and wraps it in a goproxy synthetic
// response. Marshal is best-effort: if it ever fails (it shouldn't for
// our shapes) we emit a plain-text fallback so the workload still gets
// a structured status code.
func jsonResponse(req *http.Request, status int, body map[string]any) *http.Response {
	b, err := json.Marshal(body)
	if err != nil {
		return goproxy.NewResponse(req, "text/plain", status, "clef-proxy: response encoding failed\n")
	}
	return goproxy.NewResponse(req, "application/json", status, string(b)+"\n")
}
