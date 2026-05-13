package inject

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/clef-sh/proxy/internal/agent"
)

func newReq(t *testing.T, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestApplyBearer(t *testing.T) {
	req := newReq(t, "https://api.stripe.com/v1/charges")
	point, overrode, err := Apply(req, agent.Auth{Scheme: SchemeBearer}, "sk_live_abc")
	if err != nil {
		t.Fatal(err)
	}
	if point != "header:Authorization" {
		t.Errorf("point = %q", point)
	}
	if overrode {
		t.Error("overrode = true on empty request")
	}
	if got := req.Header.Get("Authorization"); got != "Bearer sk_live_abc" {
		t.Errorf("Authorization = %q", got)
	}
}

func TestApplyBearerOverwrites(t *testing.T) {
	req := newReq(t, "https://api.stripe.com/")
	req.Header.Set("Authorization", "Bearer workload_set_this")
	_, overrode, err := Apply(req, agent.Auth{Scheme: SchemeBearer}, "sk_live_real")
	if err != nil {
		t.Fatal(err)
	}
	if !overrode {
		t.Error("overrode = false despite preset Authorization")
	}
	if got := req.Header.Get("Authorization"); got != "Bearer sk_live_real" {
		t.Errorf("Authorization = %q, want the injected value", got)
	}
}

func TestApplyAPIKeyHeader(t *testing.T) {
	req := newReq(t, "https://api.github.com/")
	point, overrode, err := Apply(req, agent.Auth{Scheme: SchemeAPIKeyHeader, Header: "X-API-Key"}, "ghp_abc")
	if err != nil {
		t.Fatal(err)
	}
	if point != "header:X-API-Key" {
		t.Errorf("point = %q", point)
	}
	if overrode {
		t.Error("overrode = true on empty request")
	}
	if got := req.Header.Get("X-API-Key"); got != "ghp_abc" {
		t.Errorf("X-API-Key = %q", got)
	}
}

func TestApplyAPIKeyHeaderOverwrites(t *testing.T) {
	req := newReq(t, "https://api.github.com/")
	req.Header.Set("X-API-Key", "workload-leaked-key")
	_, overrode, err := Apply(req, agent.Auth{Scheme: SchemeAPIKeyHeader, Header: "X-API-Key"}, "real-key")
	if err != nil {
		t.Fatal(err)
	}
	if !overrode {
		t.Error("overrode = false despite preset header")
	}
	if got := req.Header.Get("X-API-Key"); got != "real-key" {
		t.Errorf("X-API-Key = %q", got)
	}
}

func TestApplyAPIKeyHeaderMissingHeaderField(t *testing.T) {
	req := newReq(t, "https://example.com/")
	_, _, err := Apply(req, agent.Auth{Scheme: SchemeAPIKeyHeader}, "v")
	if err == nil || !strings.Contains(err.Error(), "auth.header") {
		t.Errorf("err = %v, want auth.header missing message", err)
	}
}

func TestApplyAPIKeyQuery(t *testing.T) {
	req := newReq(t, "https://api.example.com/v1/data?existing=keep")
	point, overrode, err := Apply(req, agent.Auth{Scheme: SchemeAPIKeyQuery, Query: "api_key"}, "secret-123")
	if err != nil {
		t.Fatal(err)
	}
	if point != "query:api_key" {
		t.Errorf("point = %q", point)
	}
	if overrode {
		t.Error("overrode = true when query absent")
	}

	q, _ := url.ParseQuery(req.URL.RawQuery)
	if q.Get("api_key") != "secret-123" {
		t.Errorf("api_key = %q", q.Get("api_key"))
	}
	if q.Get("existing") != "keep" {
		t.Errorf("existing query param dropped; raw=%q", req.URL.RawQuery)
	}
}

func TestApplyAPIKeyQueryOverwrites(t *testing.T) {
	req := newReq(t, "https://api.example.com/v1/data?api_key=workload-leaked")
	_, overrode, err := Apply(req, agent.Auth{Scheme: SchemeAPIKeyQuery, Query: "api_key"}, "real-key")
	if err != nil {
		t.Fatal(err)
	}
	if !overrode {
		t.Error("overrode = false despite preset query param")
	}
	q, _ := url.ParseQuery(req.URL.RawQuery)
	if q.Get("api_key") != "real-key" {
		t.Errorf("api_key = %q", q.Get("api_key"))
	}
}

func TestApplyAPIKeyQueryMissingQueryField(t *testing.T) {
	req := newReq(t, "https://api.example.com/")
	_, _, err := Apply(req, agent.Auth{Scheme: SchemeAPIKeyQuery}, "v")
	if err == nil || !strings.Contains(err.Error(), "auth.query") {
		t.Errorf("err = %v, want auth.query missing message", err)
	}
}

func TestApplyUnsupportedScheme(t *testing.T) {
	req := newReq(t, "https://example.com/")
	_, _, err := Apply(req, agent.Auth{Scheme: "basic"}, "v")
	if err == nil || !strings.Contains(err.Error(), "unsupported scheme") {
		t.Errorf("err = %v, want unsupported-scheme message", err)
	}
}

func TestApplyRejectsCRLFInValue(t *testing.T) {
	// Header smuggling guard. Any CR or LF in the credential value
	// refuses the injection across all schemes — fail closed.
	cases := map[string]struct {
		auth agent.Auth
	}{
		"bearer":         {agent.Auth{Scheme: SchemeBearer}},
		"api_key_header": {agent.Auth{Scheme: SchemeAPIKeyHeader, Header: "X-API-Key"}},
		"api_key_query":  {agent.Auth{Scheme: SchemeAPIKeyQuery, Query: "k"}},
	}
	values := []string{
		"safe\r\ninjected: header",
		"safe\rinjected: header",
		"safe\ninjected: header",
		"\nbleed",
	}
	for name, tc := range cases {
		for _, v := range values {
			t.Run(name+"/"+strings.ReplaceAll(strings.ReplaceAll(v, "\r", "\\r"), "\n", "\\n"), func(t *testing.T) {
				req := newReq(t, "https://example.com/")
				_, _, err := Apply(req, tc.auth, v)
				if !errors.Is(err, ErrUnsafeValue) {
					t.Errorf("err = %v, want ErrUnsafeValue", err)
				}
				// Ensure no partial mutation leaked through.
				if got := req.Header.Get("Authorization"); got != "" {
					t.Errorf("Authorization mutated despite rejection: %q", got)
				}
			})
		}
	}
}

func TestApplyValueWithSpecialCharsInQuery(t *testing.T) {
	req := newReq(t, "https://api.example.com/")
	_, _, err := Apply(req, agent.Auth{Scheme: SchemeAPIKeyQuery, Query: "k"}, "a b&c=d")
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.ParseQuery(req.URL.RawQuery)
	if q.Get("k") != "a b&c=d" {
		t.Errorf("k = %q, want value preserved through url-encode/decode", q.Get("k"))
	}
}
