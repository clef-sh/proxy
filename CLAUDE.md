# CLAUDE.md

## Project Overview

`clef-proxy` is a standalone Go binary that ships as the forward
credential proxy for [`@clef-sh/agent`](https://github.com/clef-sh/clef).
End users do not install or invoke it directly: the agent process spawns
it as a subprocess and supervises its lifecycle.

The binary's job is to:

1. Bind a loopback TCP listener on `127.0.0.1:<port>`.
2. Accept HTTP CONNECT, authenticate the workload via
   `Proxy-Authorization`, and intercept TLS using a self-signed root CA.
3. Match the request's target host against service definitions fetched
   from the parent agent's `/v1/services` endpoint.
4. Resolve the matched credential via `/v1/secrets/:namespace/:key`.
5. Inject it into the outbound request per the auth scheme
   (`bearer`, `api_key_header`, `api_key_query`).
6. Re-establish TLS to the upstream and stream the response.
7. Emit one JSON-line audit entry per request.

## Architecture

```
workload ──HTTPS (clef CA)──▶ clef-proxy ──HTTPS (system CA)──▶ upstream
                                  │
                                  └──HTTP (loopback)──▶ @clef-sh/agent
                                              GET /v1/ready
                                              GET /v1/services
                                              GET /v1/secrets/:ns/:key
```

Built on [`github.com/elazarl/goproxy`](https://github.com/elazarl/goproxy)
(per PRD §3.5) — we do not re-implement TLS interception primitives.

## Locked contract with the agent team

These are signed off (2026-05-08) and shape every package:

- **Spawn-time transport (Q1):**
  - Tokens via env: `CLEF_PROXY_TOKEN` (workload→proxy),
    `CLEF_PROXY_AGENT_TOKEN` (internal), `CLEF_PROXY_AGENT_URL`.
  - Modes via argv subcommands: `serve`, `ca {export,path,regenerate}`,
    `--version`.
  - Runtime config via `--config <path>`: agent writes a JSON temp file
    via `os.CreateTemp`, the proxy reads it and **immediately unlinks**
    on its end. Format is JSON (stdlib `encoding/json`), not YAML.
- **Readiness probe (Q3):** poll `/v1/ready`, not `/v1/health`. The
  envelope must be loaded before we can serve.
- **Service-config refresh (Q4):** pull-only at startup for Phase 1; no
  periodic refresh, no etag. Restart required for service changes.
- **CA wire format (Q5):** `clef-proxy ca export [--format
  pem|der|der-base64] [--out <path>]`, `clef-proxy ca path`,
  `clef-proxy ca regenerate --confirm`. Stdout is the default destination
  for `export`; human messages go to stderr.
- **`--version` (Q6):** bare semver on stdout, single line, exit 0.
- **Lambda drain (Q11):** auto-detect via `AWS_LAMBDA_FUNCTION_NAME`,
  default 1s drain in Lambda, 5s elsewhere. Override via
  `serve.drain_timeout` in the temp config.
- **CA paths (Q12):** Linux/macOS use `$XDG_CONFIG_HOME/clef/proxy`
  (default `~/.config/clef/proxy`); Windows uses `%APPDATA%\clef\proxy`.
- **Exit codes (Q-extra):** see `cmd/clef-proxy/main.go` and the README.
  Codes ≥ 7 reserved.

## Repository layout

```
clef-sh/proxy/
├── cmd/clef-proxy/
│   ├── main.go                   # entrypoint, subcommand dispatch
│   ├── serve.go                  # serve lifecycle (config → CA → agent → listen → drain)
│   └── *_test.go                 # CLI + serve unit + integration tests (incl. HTTPS e2e)
├── internal/
│   ├── version/                  # build version (-ldflags injected)
│   ├── ca/                       # root CA gen/load, leaf minting, PEM/DER/DER-Base64 export
│   ├── config/                   # JSON temp-config: Load → applyDefaults → Validate
│   ├── agent/                    # HTTP client (Ready, Services, Secret) + wire types
│   ├── match/                    # service-selection algorithm (0/1/N + X-Clef-Service)
│   ├── inject/                   # per-scheme injection (bearer / api_key_header / api_key_query)
│   ├── audit/                    # JSON-line emitter: stdout + rotating file
│   └── intercept/                # goproxy wrapper, workload auth, upstream chaining
├── platforms/                    # 5x npm platform packages
├── .github/workflows/            # CI + release (OIDC npm publish)
├── Makefile                      # CGO_ENABLED=0 across the board
└── go.mod
```

## Commands

```bash
make build              # → bin/clef-proxy (current platform)
make build-all          # → bin/clef-proxy-{platform}[.exe] for all 5 targets
make test               # unit tests
make test-race          # unit tests with race detector (CGO_ENABLED=1 just for this)
make fmt                # gofmt -w .
make clean
```

## Code style

- Go 1.24+; standard library preferred over third-party deps.
- `CGO_ENABLED=0` for production builds. Race detector requires CGO and
  is gated behind `make test-race`.
- `log/slog` for structured logging.
- No panics in library code.
- Wire shapes (config, agent API, audit) are defined in their respective
  packages. Field tags are the source of truth — change them only when
  the locked contract changes.

## Test organization

Three layers, roughly bottom-up:

1. **Package unit tests** (`internal/*/`). Pure-logic packages
   (`match`, `inject`, `audit`, `config`, `ca`) have 80–100% coverage
   on synthetic inputs. The `agent` and `intercept` tests use
   `httptest.Server` to exercise wire shapes.
2. **CLI tests** (`cmd/clef-proxy/main_test.go`). Drive `run()` with
   `io.Writer` args; cover `--version`, `--help`, `ca *`, exit codes
   per subcommand. No subprocess execution — the binary's CLI surface
   is reachable directly from Go tests.
3. **Daemon integration** (`cmd/clef-proxy/serve_test.go` +
   `https_integration_test.go`). Spin a real `doServe()` on `:0`
   against a fake agent (`httptest`) and a real workload
   `http.Client`. Two flavors:
   - Plain-HTTP (`serve_test.go`) — easier wiring, covers config /
     lifecycle / upstream chaining / audit destinations.
   - **HTTPS end-to-end** (`https_integration_test.go`) — real TLS on
     both legs. Workload trusts the clef CA via pre-generated BYO
     paths; upstream is `httptest.NewTLSServer` whose self-signed
     cert is pinned via `hookUpstreamTLSConfig` (test escape hatch
     from `intercept.Options.UpstreamTLSConfig`). Covers the PRD's
     headline scenario plus the five predictable failure modes
     (deny / ambiguous / secret-missing / workload-doesn't-trust-CA /
     missing-proxy-auth).

Test hooks (`hookOnListening`, `hookUpstreamTLSConfig`, `readyTimeout`
as a var) are documented as test-only and live in `serve.go`. They
exist so production code stays clean — no `if testing { … }` branches
in the daemon path.

## Phase 2 hooks

The locked PRD reserves these for v0.2 / Phase 2; design hasn't been
written yet but the surfaces likely affected:

- HTTP/2 end-to-end. `goproxy` supports it but TLS handshake config
  needs `NextProtos: []string{"h2", "http/1.1"}` and the inner
  request/response loop changes.
- WebSocket / SSE passthrough. Injection only on the upgrade
  request; the body tunnel is unchanged.
- Wildcard host patterns (`*.example.com`). `internal/match` is the
  natural home — extend `Table` with a wildcard index and a separate
  fallthrough pass.
- Multi-primitive credential composition + `basic` auth scheme.
  `internal/inject` shape would change to accept multiple resolved
  secrets per service.
- Audit webhook destination. Add `audit.NewWebhookWriter(url, ...)`
  alongside the existing stdout / file writers; the `Writer`
  interface stays as-is.
- Per-agent identity via `Proxy-Authorization: Basic <agent_id>:<token>`.
  `authenticateWorkload` already does the split — surface the
  username in the audit entry under a new field.

Wire surfaces (config schema, `/v1/services` JSON shape, audit
schema) are versioned (`schema_version: 1`) so Phase 2 can bump
without breaking Phase 1 deployments.
