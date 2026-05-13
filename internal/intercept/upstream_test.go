package intercept

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func mustReq(t *testing.T, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestUpstreamDefaultsToEnv(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://env-proxy.test:3128")
	t.Setenv("HTTP_PROXY", "http://env-proxy.test:3128")
	t.Setenv("NO_PROXY", "")

	pf, err := proxyFuncFromOptions(UpstreamOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := pf(mustReq(t, "https://api.stripe.com/"))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Host != "env-proxy.test:3128" {
		t.Errorf("env-proxy: got=%v, want env-proxy.test:3128", got)
	}
}

func TestUpstreamConfigBeatsEnv(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://env-proxy.test:3128")
	pf, err := proxyFuncFromOptions(UpstreamOptions{
		ProxyURL: "http://config-proxy.test:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := pf(mustReq(t, "https://api.stripe.com/"))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Host != "config-proxy.test:8080" {
		t.Errorf("config-proxy: got=%v, want config-proxy.test:8080", got)
	}
}

func TestUpstreamNoProxyBypass(t *testing.T) {
	pf, err := proxyFuncFromOptions(UpstreamOptions{
		ProxyURL: "http://corp.proxy:8080",
		NoProxy:  []string{"internal.svc", ".internal.corp", "127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Go's httpproxy semantics: ".foo.com" matches subdomains only, not
	// the apex. To match both, operators list both forms. We document
	// this in UpstreamOptions so operators don't get bitten.
	cases := []struct {
		url          string
		wantBypassed bool
	}{
		{"https://api.stripe.com/", false},
		{"https://internal.svc/health", true},
		{"https://svc.internal.corp/ping", true},
		{"https://internal.corp/ping", false}, // apex NOT matched by .internal.corp
		{"http://127.0.0.1:9000/metrics", true},
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			got, err := pf(mustReq(t, tc.url))
			if err != nil {
				t.Fatal(err)
			}
			bypassed := got == nil
			if bypassed != tc.wantBypassed {
				t.Errorf("bypass = %v, want %v (got=%v)", bypassed, tc.wantBypassed, got)
			}
		})
	}
}

func TestUpstreamProxyAuth(t *testing.T) {
	pf, err := proxyFuncFromOptions(UpstreamOptions{
		ProxyURL:  "http://corp.proxy:8080",
		ProxyAuth: "alice:s3cr3t",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := pf(mustReq(t, "https://api.stripe.com/"))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("got nil proxy URL")
	}
	if got.User == nil {
		t.Fatal("user info should be set on proxy URL")
	}
	if got.User.Username() != "alice" {
		t.Errorf("user = %q, want alice", got.User.Username())
	}
	if pw, _ := got.User.Password(); pw != "s3cr3t" {
		t.Errorf("password = %q, want s3cr3t", pw)
	}
}

func TestUpstreamRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		opts UpstreamOptions
		want string
	}{
		{"bad URL", UpstreamOptions{ProxyURL: "://broken"}, "parse upstream.proxy_url"},
		{"non-http scheme", UpstreamOptions{ProxyURL: "ftp://corp:21"}, "scheme must be"},
		{"bad proxy_auth", UpstreamOptions{ProxyURL: "http://corp:8080", ProxyAuth: "no-colon"}, "user:pass"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := proxyFuncFromOptions(tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want contains %q", err, tc.want)
			}
		})
	}
}

func TestUpstreamReturnsParsedURL(t *testing.T) {
	pf, err := proxyFuncFromOptions(UpstreamOptions{ProxyURL: "http://corp:8080"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := pf(mustReq(t, "https://api.example.com/"))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("nil proxy URL")
	}
	if got.Scheme != "http" || got.Host != "corp:8080" {
		t.Errorf("got = %+v, want http://corp:8080", got)
	}
	// The URL returned by proxyFunc must be reusable by http.Transport.
	if _, err := url.Parse(got.String()); err != nil {
		t.Errorf("returned URL not reusable: %v", err)
	}
}
