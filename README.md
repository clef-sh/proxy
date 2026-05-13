# clef-proxy

A standalone Go binary that implements the forward credential proxy
component of [`@clef-sh/agent`](https://github.com/clef-sh/clef). The
proxy intercepts outbound HTTPS, matches requests against service
definitions served by the agent over a loopback HTTP API, and injects
credentials per the configured auth scheme.

```
workload ──HTTPS──▶ clef-proxy ──HTTPS (with credential)──▶ upstream
                       │
                       └──loopback HTTP──▶ @clef-sh/agent
```

The proxy is **not** installed or configured directly. The agent process
spawns it as a subprocess at startup, supervises its lifecycle, and
exposes user-facing CLI commands (`clef agent serve`, `clef agent ca …`)
that delegate to it. End users install `@clef-sh/agent`; npm
`optionalDependencies` resolution pulls in the right
`@clef-sh/proxy-{platform}-{arch}` package automatically.

See [PROXY_PRD.md](https://github.com/clef-sh/clef/blob/main/PROXY_PRD.md)
in the `clef-sh/clef` repo for the full architecture.

## Status

**Phase 1 — research preview.** Implementation is in progress.

| Surface | Status |
| ---- | ---- |
| `--version`, `--help` | ✅ |
| `ca path` | ✅ |
| `ca export --format pem\|der\|der-base64 [--out <path>]` | ✅ |
| `ca regenerate --confirm` | ✅ |
| Internal agent client (Ready, Services, Secret) | ✅ |
| `serve` lifecycle (config, CA, agent, listener, signal, drain) | ✅ |
| TLS interception (goproxy + CA Minter via SNI) | ✅ |
| Workload auth (Proxy-Authorization Basic, Lambda-loopback bypass) | ✅ |
| Service matching (locked 0/1/N selection + X-Clef-Service) | ✅ |
| Credential injection (bearer, api_key_header, api_key_query) | ✅ |
| Host allowlist (default-deny with passthrough_hosts) | ✅ |
| Audit log emission (stdout or rotating file, JSON-line schema_version=1) | ✅ |
| Upstream proxy chaining (corporate forward proxy, NoProxy, Basic auth) | ✅ |

## Building

```bash
make build              # Build for current platform → bin/clef-proxy
make build-all          # Cross-compile all five published platforms
make test               # Unit tests
make test-race          # Unit tests with race detector
make fmt                # gofmt -w .
make clean              # Remove build artifacts
```

Pure Go, `CGO_ENABLED=0`. Cross-compilation needs no per-target C
toolchain.

### Cross-compilation targets

| Target                       | Output                               |
| ---------------------------- | ------------------------------------ |
| macOS ARM64 (Apple Silicon)  | `bin/clef-proxy-darwin-arm64`        |
| macOS x64 (Intel)            | `bin/clef-proxy-darwin-x64`          |
| Linux x64                    | `bin/clef-proxy-linux-x64`           |
| Linux ARM64                  | `bin/clef-proxy-linux-arm64`         |
| Windows x64                  | `bin/clef-proxy-win32-x64.exe`       |

## Binary CLI

The binary is invoked by the agent. The user-facing entry points all
live on the `clef agent` command tree; the binary itself only exposes
the underlying surface they delegate to:

```bash
clef-proxy serve --config <path>          # daemon mode
clef-proxy ca export [--format pem|der|der-base64] [--out <path>]
clef-proxy ca path                        # print platform-default CA dir
clef-proxy ca regenerate --confirm        # destructive
clef-proxy --version                      # bare semver on stdout, exit 0
```

### Environment variables

| Variable                       | Purpose                                                    |
| ------------------------------ | ---------------------------------------------------------- |
| `CLEF_PROXY_TOKEN`             | Workload→proxy bearer token (operator-set)                 |
| `CLEF_PROXY_AGENT_TOKEN`       | Internal proxy→agent token (agent-generated, per-process)  |
| `CLEF_PROXY_AGENT_URL`         | Agent loopback URL, e.g. `http://127.0.0.1:7777`            |
| `CLEF_PROXY_LAMBDA_LOOPBACK`   | Lambda exception (only honored under AWS Lambda)            |
| `AWS_LAMBDA_FUNCTION_NAME`     | Lambda env detection (set by the runtime)                   |

### Exit codes

Locked contract with the agent supervisor. Codes ≥ 7 are reserved.

| Code | Meaning                                                |
| ---- | ------------------------------------------------------ |
| 0    | Clean exit                                             |
| 1    | Generic / unhandled                                    |
| 2    | Invalid config                                         |
| 3    | Agent unreachable at startup (`/v1/ready` poll timeout) |
| 4    | Authentication misconfig (missing/empty internal token) |
| 5    | CA load/generate failure                               |
| 6    | Listener bind failure                                  |

## Distribution: per-platform npm packages

| Package                           | Platform        |
| --------------------------------- | --------------- |
| `@clef-sh/proxy-darwin-arm64`     | macOS ARM64     |
| `@clef-sh/proxy-darwin-x64`       | macOS x64       |
| `@clef-sh/proxy-linux-x64`        | Linux x64       |
| `@clef-sh/proxy-linux-arm64`      | Linux ARM64     |
| `@clef-sh/proxy-win32-x64`        | Windows x64     |

Each ships a single platform binary. npm resolves the right one via
`os` and `cpu` fields. The `@clef-sh/agent` package lists them all as
`optionalDependencies`; npm picks one at install time.

Publishing on tag is automated via `.github/workflows/release.yml`,
using OIDC trusted publishers (no npm tokens). Each scoped package
must have this repo+workflow configured as a trusted publisher on
npmjs.com — that's a one-time per-package setup outside CI.

## License

[MIT](LICENSE)
