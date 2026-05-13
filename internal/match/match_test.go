package match

import (
	"reflect"
	"testing"

	"github.com/clef-sh/proxy/internal/agent"
)

func svc(name, host, scheme string) agent.Service {
	return agent.Service{
		Name: name,
		Host: host,
		Auth: agent.Auth{Scheme: scheme, Credential: "ns/" + name},
	}
}

func mkTable(services []agent.Service, passthrough []string) *Table {
	return NewTable(&agent.ServicesResponse{
		SchemaVersion:    1,
		Services:         services,
		PassthroughHosts: passthrough,
	})
}

func TestMatchDenyEmptyHost(t *testing.T) {
	tbl := mkTable(nil, nil)
	got := tbl.Match("", "")
	if got.Decision != DecisionDeny {
		t.Errorf("decision = %v, want Deny", got.Decision)
	}
}

func TestMatchDenyNoMatch(t *testing.T) {
	tbl := mkTable([]agent.Service{svc("stripe", "api.stripe.com", "bearer")}, nil)
	got := tbl.Match("api.openai.com", "")
	if got.Decision != DecisionDeny {
		t.Errorf("decision = %v, want Deny", got.Decision)
	}
}

func TestMatchPassthrough(t *testing.T) {
	tbl := mkTable(nil, []string{"registry.npmjs.org"})
	got := tbl.Match("registry.npmjs.org", "")
	if got.Decision != DecisionPassthrough {
		t.Errorf("decision = %v, want Passthrough", got.Decision)
	}
}

func TestMatchSingleAutoSelect(t *testing.T) {
	tbl := mkTable([]agent.Service{svc("stripe", "api.stripe.com", "bearer")}, nil)
	got := tbl.Match("api.stripe.com", "")
	if got.Decision != DecisionInject {
		t.Fatalf("decision = %v, want Inject", got.Decision)
	}
	if got.Service.Name != "stripe" {
		t.Errorf("service = %q, want stripe", got.Service.Name)
	}
}

func TestMatchSingleIgnoresHeader(t *testing.T) {
	// PRD §5.1.4: single-match case auto-selects even if workload sends a
	// header. The header is documentation/cosmetic in that case.
	tbl := mkTable([]agent.Service{svc("stripe", "api.stripe.com", "bearer")}, nil)
	got := tbl.Match("api.stripe.com", "completely-wrong-name")
	if got.Decision != DecisionInject {
		t.Errorf("decision = %v, want Inject", got.Decision)
	}
}

func TestMatchMultiWithHeader(t *testing.T) {
	tbl := mkTable([]agent.Service{
		svc("github-pat", "api.github.com", "bearer"),
		svc("github-app", "api.github.com", "bearer"),
	}, nil)
	got := tbl.Match("api.github.com", "github-app")
	if got.Decision != DecisionInject {
		t.Fatalf("decision = %v, want Inject", got.Decision)
	}
	if got.Service.Name != "github-app" {
		t.Errorf("service = %q, want github-app", got.Service.Name)
	}
}

func TestMatchMultiMissingHeader(t *testing.T) {
	tbl := mkTable([]agent.Service{
		svc("github-pat", "api.github.com", "bearer"),
		svc("github-app", "api.github.com", "bearer"),
	}, nil)
	got := tbl.Match("api.github.com", "")
	if got.Decision != DecisionAmbiguous {
		t.Fatalf("decision = %v, want Ambiguous", got.Decision)
	}
	want := []string{"github-app", "github-pat"}
	if !reflect.DeepEqual(got.Candidates, want) {
		t.Errorf("candidates = %v, want %v (sorted)", got.Candidates, want)
	}
}

func TestMatchMultiInvalidHeader(t *testing.T) {
	tbl := mkTable([]agent.Service{
		svc("github-pat", "api.github.com", "bearer"),
		svc("github-app", "api.github.com", "bearer"),
	}, nil)
	got := tbl.Match("api.github.com", "github-bot")
	if got.Decision != DecisionAmbiguous {
		t.Errorf("decision = %v, want Ambiguous", got.Decision)
	}
}

func TestMatchHostCaseInsensitive(t *testing.T) {
	tbl := mkTable([]agent.Service{svc("stripe", "API.Stripe.com", "bearer")}, nil)
	if got := tbl.Match("api.stripe.com", ""); got.Decision != DecisionInject {
		t.Errorf("lower-case lookup: decision = %v, want Inject", got.Decision)
	}
	if got := tbl.Match("API.STRIPE.COM", ""); got.Decision != DecisionInject {
		t.Errorf("upper-case lookup: decision = %v, want Inject", got.Decision)
	}
}

func TestMatchHostStripsPort(t *testing.T) {
	tbl := mkTable([]agent.Service{svc("stripe", "api.stripe.com", "bearer")}, nil)
	got := tbl.Match("api.stripe.com:443", "")
	if got.Decision != DecisionInject {
		t.Errorf("decision = %v, want Inject", got.Decision)
	}
}

func TestMatchHostTrimsTrailingDot(t *testing.T) {
	tbl := mkTable([]agent.Service{svc("stripe", "api.stripe.com", "bearer")}, nil)
	got := tbl.Match("api.stripe.com.", "")
	if got.Decision != DecisionInject {
		t.Errorf("decision = %v, want Inject", got.Decision)
	}
}

func TestMatchHeaderTrimsWhitespace(t *testing.T) {
	tbl := mkTable([]agent.Service{
		svc("a", "h", "bearer"),
		svc("b", "h", "bearer"),
	}, nil)
	got := tbl.Match("h", "  a  ")
	if got.Decision != DecisionInject || got.Service.Name != "a" {
		t.Errorf("decision = %v, service = %v; want Inject/a", got.Decision, got.Service)
	}
}

func TestNewTableNil(t *testing.T) {
	tbl := NewTable(nil)
	if got := tbl.Match("anything", ""); got.Decision != DecisionDeny {
		t.Errorf("nil response: decision = %v, want Deny", got.Decision)
	}
}

func TestNewTableEmpty(t *testing.T) {
	// Old-envelope-on-new-agent scenario per Q9: empty services + empty
	// passthrough → default-deny everywhere.
	tbl := mkTable(nil, nil)
	for _, h := range []string{"api.stripe.com", "example.com", "127.0.0.1"} {
		if got := tbl.Match(h, ""); got.Decision != DecisionDeny {
			t.Errorf("empty config %q: decision = %v, want Deny", h, got.Decision)
		}
	}
}
