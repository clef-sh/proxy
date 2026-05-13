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
	Minter         *ca.Minter
	Table          *match.Table
	Agent          *agent.Client
	Audit          audit.Writer    // nil ⇒ defaults to a discard writer
	Upstream       UpstreamOptions // zero ⇒ honor env (HTTPS_PROXY, NO_PROXY)
	WorkloadToken  string          // empty + LambdaLoopback=false ⇒ no requests will authenticate
	LambdaLoopback bool            // disables Proxy-Authorization checking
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
func (h *Handler) handleConnect(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
	action := &goproxy.ConnectAction{
		Action: goproxy.ConnectMitm,
		TLSConfig: func(_ string, _ *goproxy.ProxyCtx) (*tls.Config, error) {
			return &tls.Config{
				GetCertificate: h.getLeafCert,
				MinVersion:     tls.VersionTLS12,
			}, nil
		},
	}
	return action, host
}

// getLeafCert is the GetCertificate callback during the intercepted TLS
// handshake. Returns a cert signed by our root with a SAN for the SNI
// hostname the workload's client sent.
func (h *Handler) getLeafCert(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.ServerName == "" {
		// Old non-SNI clients aren't supported in v1 (PRD §5.1.2 implies
		// SNI-using clients). Returning an error here causes a TLS
		// handshake failure, surfaced to the workload as 502-equivalent.
		return nil, errors.New("intercept: missing SNI server_name")
	}
	return h.opts.Minter.Mint(hello.ServerName)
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
		h.emit(state)
		return req, denyResponse(req)

	case match.DecisionAmbiguous:
		logger.Info("ambiguous: multiple services match",
			"service_header", serviceHeader,
			"candidates", result.Candidates)
		state.Entry.Status = audit.StatusDenied
		h.emit(state)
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
	h.emit(state)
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
		h.emit(state)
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
		h.emit(state)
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
		h.emit(state)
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
	body := fmt.Sprintf(`{"error":"clef-proxy: upstream unreachable","detail":%q}`+"\n", err.Error())
	return textResponse(req, http.StatusBadGateway, "application/json", body)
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
	body := fmt.Sprintf(`{"error":"host %q not in clef-proxy manifest","host":%q}`+"\n", req.Host, req.Host)
	return textResponse(req, http.StatusForbidden, "application/json", body)
}

func ambiguousResponse(req *http.Request, candidates []string) *http.Response {
	body := fmt.Sprintf(`{"error":"multiple services match host %q; set %s header to one of these","candidates":%s}`+"\n",
		req.Host, match.HeaderName, jsonStrings(candidates))
	return textResponse(req, http.StatusBadRequest, "application/json", body)
}

func agentErrorResponse(req *http.Request, msg string) *http.Response {
	body := fmt.Sprintf(`{"error":"clef-proxy: %s"}`+"\n", msg)
	return textResponse(req, http.StatusBadGateway, "application/json", body)
}

func internalErrResponse(req *http.Request, err error) *http.Response {
	body := fmt.Sprintf(`{"error":"clef-proxy: %s"}`+"\n", err.Error())
	return textResponse(req, http.StatusInternalServerError, "application/json", body)
}

func textResponse(req *http.Request, status int, contentType, body string) *http.Response {
	resp := goproxy.NewResponse(req, contentType, status, body)
	return resp
}

// jsonStrings encodes a []string as a JSON array literal. Avoids pulling
// encoding/json for one tiny formatting need; the strings come from
// service.Name which is already validated against ^[A-Za-z0-9_-]+$
// indirectly (manifest lint).
func jsonStrings(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	var b strings.Builder
	b.WriteByte('[')
	for i, s := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('"')
		b.WriteString(s)
		b.WriteByte('"')
	}
	b.WriteByte(']')
	return b.String()
}
