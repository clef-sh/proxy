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
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/clef-sh/proxy/internal/agent"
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
	WorkloadToken  string // empty + LambdaLoopback=false ⇒ no requests will authenticate
	LambdaLoopback bool   // disables Proxy-Authorization checking
	ProxyID        string
	Logger         *slog.Logger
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

	gp := goproxy.NewProxyHttpServer()
	gp.Verbose = false

	h := &Handler{opts: opts, proxy: gp}

	gp.OnRequest().HandleConnectFunc(h.handleConnect)
	gp.OnRequest().DoFunc(h.handleRequest)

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
	logger := h.opts.Logger.With(
		"host", req.Host,
		"method", req.Method,
		"path", req.URL.Path,
		"proxy_id", h.opts.ProxyID,
	)

	// PRD §5.1.4: X-Clef-Service is reserved and MUST be stripped before
	// forwarding upstream regardless of decision.
	serviceHeader := req.Header.Get(match.HeaderName)
	req.Header.Del(match.HeaderName)

	result := h.opts.Table.Match(req.Host, serviceHeader)

	switch result.Decision {
	case match.DecisionDeny:
		logger.Info("denied: host not in manifest", "service_header", serviceHeader)
		return req, denyResponse(req)

	case match.DecisionAmbiguous:
		logger.Info("ambiguous: multiple services match",
			"service_header", serviceHeader,
			"candidates", result.Candidates)
		return req, ambiguousResponse(req, result.Candidates)

	case match.DecisionPassthrough:
		logger.Info("passthrough", "host", req.Host)
		return req, nil

	case match.DecisionInject:
		return h.injectAndForward(req, ctx, result.Service, logger)
	}

	// Unreachable: all Decision values handled above.
	return req, internalErrResponse(req, fmt.Errorf("unknown decision: %v", result.Decision))
}

func (h *Handler) injectAndForward(req *http.Request, ctx *goproxy.ProxyCtx, svc *agent.Service, logger *slog.Logger) (*http.Request, *http.Response) {
	logger = logger.With("service", svc.Name, "credential", svc.Auth.Credential)

	ns, key, ok := parseCredentialHandle(svc.Auth.Credential)
	if !ok {
		err := fmt.Errorf("malformed credential handle %q", svc.Auth.Credential)
		logger.Error("invalid credential handle in manifest", "err", err)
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
		return req, internalErrResponse(req, err)
	}

	if overrode {
		// PRD §5.1.5: workload's pre-set value is overwritten; log info.
		logger.Info("overwrote pre-set value at injection point", "injection_point", point)
	}
	logger.Info("injected", "injection_point", point)
	return req, nil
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
