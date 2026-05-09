// Package intercept is the TLS-interception and CONNECT-handling layer,
// built on github.com/elazarl/goproxy.
//
// Per PRD §3.5: don't re-implement TLS interception primitives. Layer
// auth, service-matching, credential injection, and audit on top of
// goproxy's existing transport.
package intercept

// EnvVarWorkloadToken is the env var carrying the operator-set token that
// workloads send via Proxy-Authorization on every CONNECT.
const EnvVarWorkloadToken = "CLEF_PROXY_TOKEN"

// EnvVarLambdaLoopback is the env-var alternative to --lambda-loopback-only.
// Active only when AWS_LAMBDA_FUNCTION_NAME is also set.
const EnvVarLambdaLoopback = "CLEF_PROXY_LAMBDA_LOOPBACK"
