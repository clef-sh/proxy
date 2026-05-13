package intercept

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/http/httpproxy"
)

// UpstreamOptions configures egress through a corporate forward proxy
// (PRD §5.1.7). The zero value means "egress direct, but honor
// HTTPS_PROXY / NO_PROXY env vars" — matching Go's default behavior.
//
// When ProxyURL is non-empty, config wins over env: env vars are ignored.
type UpstreamOptions struct {
	// ProxyURL is the upstream forward proxy (e.g. "http://corp-proxy:3128").
	// http:// and https:// schemes are accepted.
	ProxyURL string

	// NoProxy is the list of hostnames, IPs, CIDR ranges, or domain
	// suffixes (".example.com") that bypass the upstream proxy and go
	// direct. Standard NO_PROXY semantics.
	NoProxy []string

	// ProxyAuth is "user:pass" Basic-auth credentials for the upstream
	// proxy. Net/http sets Proxy-Authorization automatically from the
	// URL's userinfo when set.
	ProxyAuth string
}

// proxyFuncFromOptions returns a func suitable for http.Transport.Proxy
// based on the supplied UpstreamOptions and process env.
//
// Behavior:
//   - opts.ProxyURL empty → defer to env (HTTPS_PROXY / HTTP_PROXY / NO_PROXY)
//   - opts.ProxyURL set   → use it for all egress, ignoring env
//   - ProxyAuth, when set, is folded into the URL via url.UserPassword
//     so net/http injects Proxy-Authorization automatically.
//
// Returns an error for malformed inputs (bad URL, non-http scheme,
// malformed proxy_auth). PRD §5.1.7: upstream proxy unreachable → 502
// no fallback. We get that for free — http.Transport propagates the
// connect error, goproxy turns it into a synthetic 502.
func proxyFuncFromOptions(opts UpstreamOptions) (func(*http.Request) (*url.URL, error), error) {
	if opts.ProxyURL == "" {
		// Config explicitly empty → env wins. httpproxy.FromEnvironment
		// reads HTTPS_PROXY / HTTP_PROXY / NO_PROXY (plus lowercase variants)
		// using the same semantics as Go's default behavior.
		envCfg := httpproxy.FromEnvironment()
		return wrapHttpproxyConfig(envCfg), nil
	}

	parsed, err := url.Parse(opts.ProxyURL)
	if err != nil {
		return nil, fmt.Errorf("intercept: parse upstream.proxy_url: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("intercept: upstream.proxy_url scheme must be http or https, got %q", parsed.Scheme)
	}
	if opts.ProxyAuth != "" {
		idx := strings.Index(opts.ProxyAuth, ":")
		if idx < 0 {
			return nil, fmt.Errorf("intercept: upstream.proxy_auth must be in 'user:pass' form")
		}
		parsed.User = url.UserPassword(opts.ProxyAuth[:idx], opts.ProxyAuth[idx+1:])
	}

	cfg := &httpproxy.Config{
		HTTPProxy:  parsed.String(),
		HTTPSProxy: parsed.String(),
		NoProxy:    strings.Join(opts.NoProxy, ","),
	}
	return wrapHttpproxyConfig(cfg), nil
}

// wrapHttpproxyConfig adapts httpproxy.Config.ProxyFunc, which takes a
// *url.URL, into the http.Transport.Proxy signature, which takes a
// *http.Request.
func wrapHttpproxyConfig(cfg *httpproxy.Config) func(*http.Request) (*url.URL, error) {
	pf := cfg.ProxyFunc()
	return func(req *http.Request) (*url.URL, error) {
		return pf(req.URL)
	}
}
