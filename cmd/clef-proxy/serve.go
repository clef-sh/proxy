package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/clef-sh/proxy/internal/agent"
	"github.com/clef-sh/proxy/internal/ca"
	"github.com/clef-sh/proxy/internal/config"
	"github.com/clef-sh/proxy/internal/version"
)

// readyTimeout bounds the agent /v1/ready poll. PRD §5.1.8 locks 30s.
// Exposed as var so tests can shrink it.
var readyTimeout = 30 * time.Second

// hookOnListening, when non-nil, is invoked with the bound listener
// address once the proxy is accepting. Test-only.
var hookOnListening func(addr string)

func runServe(args []string, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return doServe(ctx, args, stderr)
}

func doServe(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", "", "Path to JSON config file (required)")
	lambdaLoopback := fs.Bool("lambda-loopback-only", false, "Disable Proxy-Authorization (only honored in Lambda)")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "clef-proxy serve: %v\n", err)
		return exitGeneric
	}

	if *cfgPath == "" {
		fmt.Fprintln(stderr, "clef-proxy serve: --config <path> is required")
		return exitInvalidConfig
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "clef-proxy serve: %v\n", err)
		return exitInvalidConfig
	}
	// The --lambda-loopback-only flag is OR'd with the config field; both
	// paths land at the same gate (PRD §5.1.1a).
	if *lambdaLoopback {
		cfg.LambdaLoopbackOnly = true
		if !config.IsLambda() {
			fmt.Fprintln(stderr, "clef-proxy serve: --lambda-loopback-only requires AWS_LAMBDA_FUNCTION_NAME")
			return exitInvalidConfig
		}
	}

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	logger.Info("clef-proxy starting",
		"version", version.Version,
		"proxy_id", cfg.Metadata.ProxyID,
		"port", cfg.Listen.Port,
		"lambda", config.IsLambda())

	// Resolve CA paths: config overrides win, else platform defaults.
	caPaths, err := resolveCAPaths(cfg)
	if err != nil {
		logger.Error("resolve CA paths", "err", err)
		return exitCAFailure
	}

	root, err := ca.LoadOrGenerate(caPaths)
	if err != nil {
		logger.Error("CA load/generate", "err", err, "cert_path", caPaths.CertPath)
		return exitCAFailure
	}
	logger.Info("CA loaded",
		"subject", root.Cert.Subject.String(),
		"not_after", root.Cert.NotAfter.Format(time.RFC3339))

	// Build the agent client. Env vars CLEF_PROXY_AGENT_URL and
	// CLEF_PROXY_AGENT_TOKEN are mandatory and operator-supplied via the
	// agent's spawn env.
	agentClient, err := agent.New()
	if err != nil {
		logger.Error("agent client init", "err", err)
		return exitAuthMisconfig
	}

	readyCtx, readyCancel := context.WithTimeout(ctx, readyTimeout)
	if err := agentClient.Ready(readyCtx); err != nil {
		readyCancel()
		if errors.Is(ctx.Err(), context.Canceled) {
			// Parent told us to stop before the agent came up.
			logger.Info("shutdown signal received during readiness probe")
			return exitOK
		}
		logger.Error("agent not ready within timeout", "err", err, "timeout", readyTimeout)
		return exitAgentUnreach
	}
	readyCancel()
	logger.Info("agent ready")

	services, err := agentClient.Services(ctx)
	if err != nil {
		logger.Error("fetch /v1/services", "err", err)
		return exitGeneric
	}
	logger.Info("services fetched",
		"identity", services.Identity,
		"environment", services.Environment,
		"service_count", len(services.Services),
		"passthrough_count", len(services.PassthroughHosts))

	// Bind on loopback. PRD §5.1.1 locks 127.0.0.1; the port is the only
	// configurable knob.
	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Listen.Port)
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		logger.Error("listener bind", "addr", addr, "err", err)
		return exitListenerBindErr
	}
	defer lis.Close()

	// Once we accept :0 in tests, log the actual bound address so the test
	// (or an operator) can discover it.
	actual := lis.Addr().String()
	logger.Info("listening", "addr", actual)
	if hookOnListening != nil {
		hookOnListening(actual)
	}

	// Placeholder handler — returns 501 to every request until goproxy +
	// service-matching + injection land. CONNECT, GET, POST all funnel
	// through the same handler for now.
	_ = root // root and services are loaded but not yet wired into a handler
	_ = services

	srv := &http.Server{
		Handler:           placeholderHandler(logger, cfg.Metadata.ProxyID),
		ReadHeaderTimeout: 10 * time.Second,
	}

	serverErr := make(chan error, 1)
	go func() {
		err := srv.Serve(lis)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
		close(serverErr)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining",
			"drain_timeout", time.Duration(cfg.Serve.DrainTimeout))
	case err := <-serverErr:
		if err != nil {
			logger.Error("server error", "err", err)
			return exitGeneric
		}
		// Server returned cleanly without a signal — unusual but OK.
		return exitOK
	}

	drainCtx, drainCancel := context.WithTimeout(context.Background(), time.Duration(cfg.Serve.DrainTimeout))
	defer drainCancel()
	if err := srv.Shutdown(drainCtx); err != nil {
		logger.Warn("drain deadline reached, forcing close", "err", err)
		_ = srv.Close()
	}
	logger.Info("clef-proxy stopped")
	return exitOK
}

func resolveCAPaths(cfg *config.Config) (ca.Paths, error) {
	if cfg.CA.CertPath != "" && cfg.CA.KeyPath != "" {
		return ca.Paths{CertPath: cfg.CA.CertPath, KeyPath: cfg.CA.KeyPath}, nil
	}
	dir, err := ca.DefaultDir()
	if err != nil {
		return ca.Paths{}, err
	}
	return ca.DefaultPaths(dir), nil
}

func placeholderHandler(logger *slog.Logger, proxyID string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Info("placeholder rejecting request",
			"proxy_id", proxyID,
			"method", r.Method,
			"host", r.Host,
			"url", r.URL.String(),
			"remote", r.RemoteAddr)
		http.Error(w, "clef-proxy: TLS interception not yet implemented\n", http.StatusNotImplemented)
	})
}
