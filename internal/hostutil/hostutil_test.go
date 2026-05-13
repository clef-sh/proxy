package hostutil

import "testing"

func TestCanonicalize(t *testing.T) {
	cases := map[string]string{
		"api.stripe.com":     "api.stripe.com",
		"API.Stripe.com":     "api.stripe.com",
		"api.stripe.com:443": "api.stripe.com",
		"API.STRIPE.COM:443": "api.stripe.com",
		"api.stripe.com.":    "api.stripe.com",
		"  api.stripe.com  ": "api.stripe.com",
		"127.0.0.1":          "127.0.0.1",
		"127.0.0.1:8888":     "127.0.0.1",
		"[::1]:443":          "::1",
		"":                   "",
	}
	for in, want := range cases {
		if got := Canonicalize(in); got != want {
			t.Errorf("Canonicalize(%q) = %q, want %q", in, got, want)
		}
	}
}
