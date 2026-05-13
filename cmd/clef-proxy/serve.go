package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/clef-sh/proxy/internal/agent"
	"github.com/clef-sh/proxy/internal/audit"
	"github.com/clef-sh/proxy/internal/ca"
	"github.com/clef-sh/proxy/internal/config"
	"github.com/clef-sh/proxy/internal/intercept"
	"github.com/clef-sh/proxy/internal/match"
	"github.com/clef-sh/proxy/internal/version"
)

// readyTimeout bounds the agent /v1/ready poll. PRD §5.1.8 locks 30s.
// Exposed as var so tests can shrink it.
var readyTimeout = 30 * time.Second

// hookOnListening, when non-nil, is invoked with the bound listener
// address once the proxy is accepting. Test-only.
var hookOnListening func(addr string)

// hookUpstreamTLSConfig overrides the outbound TLS config of the intercept
// Handler when non-nil. Test-only; production code leaves this nil so the
// system trust store applies per PRD §5.1.2.
var hookUpstreamTLSConfig *tls.Config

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

	// Workload token gates non-Lambda deployments. Per PRD §5.1.1a empty
	// is a misconfiguration outside Lambda-loopback mode.
	workloadToken := os.Getenv(intercept.EnvVarWorkloadToken)
	if !cfg.LambdaLoopbackOnly && workloadToken == "" {
		logger.Error("workload auth token missing", "env", intercept.EnvVarWorkloadToken)
		return exitAuthMisconfig
	}

	auditWriter, err := buildAuditWriter(cfg.Audit, logger)
	if err != nil {
		logger.Error("audit init", "err", err)
		return exitInvalidConfig
	}
	defer func() { _ = auditWriter.Close() }()

	handler, err := intercept.New(intercept.Options{
		Minter: ca.NewMinter(root),
		Table:  match.NewTable(services),
		Agent:  agentClient,
		Audit:  auditWriter,
		Upstream: intercept.UpstreamOptions{
			ProxyURL:  cfg.Upstream.ProxyURL,
			NoProxy:   cfg.Upstream.NoProxy,
			ProxyAuth: cfg.Upstream.ProxyAuth,
		},
		UpstreamTLSConfig: hookUpstreamTLSConfig,
		WorkloadToken:     workloadToken,
		LambdaLoopback:    cfg.LambdaLoopbackOnly,
		ProxyID:           cfg.Metadata.ProxyID,
		Logger:            logger,
	})
	if err != nil {
		logger.Error("intercept init", "err", err)
		return exitGeneric
	}

	srv := &http.Server{
		Handler:           handler,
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

// buildAuditWriter dispatches on cfg.Destination and constructs the
// matching audit.Writer, wrapped in an AsyncWriter so request-path
// emission never blocks on a slow underlying sink (disk full, journald
// backpressure). The wrapper drops on a full buffer rather than
// blocking the proxy hot path.
//
// Validation (file required when destination is "file", etc.) has
// already happened in config.Validate; this function trusts the config
// struct.
func buildAuditWriter(cfg config.AuditConfig, logger *slog.Logger) (audit.Writer, error) {
	var inner audit.Writer
	switch cfg.Destination {
	case config.AuditDestinationFile:
		// File destination requires non-zero size + file count. config
		// validation lets max_size_mb=0 through (it's optional in the
		// schema), so we apply a sensible default here rather than
		// reject — locked PRD §5.1.10 doesn't pin a number.
		maxSize := cfg.MaxSizeMB
		if maxSize == 0 {
			maxSize = 100
		}
		maxFiles := cfg.MaxFiles
		if maxFiles == 0 {
			maxFiles = 5
		}
		w, err := audit.NewFileWriter(cfg.File, maxSize, maxFiles)
		if err != nil {
			return nil, err
		}
		inner = w
	default:
		// Stdout is the locked default; config.applyDefaults guarantees
		// Destination is non-empty by the time we get here.
		inner = audit.NewStdoutWriter()
	}
	return audit.NewAsyncWriter(inner, audit.AsyncOptions{Logger: logger}), nil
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
