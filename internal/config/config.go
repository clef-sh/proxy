// Package config defines the runtime configuration the agent passes to the
// proxy at spawn time.
//
// Locked transport (Q1): the agent writes this struct as a JSON file via
// os.CreateTemp, passes the path on argv as `--config <path>`, and the
// proxy unlinks the file immediately after Load. Secrets (tokens, agent
// URL) travel via env vars, NOT this file.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"time"
)

// Locked defaults (PRD §5.1.10, Q11 sign-off 2026-05-08).
const (
	// DefaultPort is the locked default listen port.
	DefaultPort = 8888

	// DefaultDrainTimeout is the graceful-shutdown deadline outside Lambda.
	DefaultDrainTimeout = 5 * time.Second

	// LambdaDrainTimeout is the graceful-shutdown deadline in Lambda.
	// AWS gives shutdown extensions ~2s; 1s leaves margin.
	LambdaDrainTimeout = 1 * time.Second

	// MaxDrainTimeout is a sanity cap. A 60s drain is unreasonable for any
	// supervised process and almost always indicates a misconfiguration.
	MaxDrainTimeout = 60 * time.Second
)

// Audit destination labels (PRD §5.1.9).
const (
	AuditDestinationStdout = "stdout"
	AuditDestinationFile   = "file"
)

// IsLambda reports whether the proxy is running inside an AWS Lambda
// execution environment. Used both by config (to gate
// lambda_loopback_only and pick drain default) and by the daemon
// (to suppress the loopback-auth requirement).
func IsLambda() bool {
	return os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != ""
}

// Config is the runtime config block written by the agent on spawn.
//
// Field tags match the locked JSON wire shape. Field names use snake_case
// to mirror the rest of the Clef config surface.
type Config struct {
	Listen   ListenConfig   `json:"listen"`
	Upstream UpstreamConfig `json:"upstream,omitempty"`
	Audit    AuditConfig    `json:"audit"`
	CA       CAConfig       `json:"ca"`
	Metadata MetadataConfig `json:"metadata"`
	Serve    ServeConfig    `json:"serve"`

	// LambdaLoopbackOnly disables Proxy-Authorization checking. Only
	// honored when AWS_LAMBDA_FUNCTION_NAME is set; rejected at startup
	// outside Lambda. Per PRD §5.1.1a.
	LambdaLoopbackOnly bool `json:"lambda_loopback_only"`
}

// ListenConfig configures the loopback bind. Host is hardcoded 127.0.0.1
// in v1; only the port is configurable.
type ListenConfig struct {
	Port int `json:"port"`
}

// UpstreamConfig configures corporate forward proxy chaining (PRD §5.1.7).
type UpstreamConfig struct {
	ProxyURL  string   `json:"proxy_url,omitempty"`
	NoProxy   []string `json:"no_proxy,omitempty"`
	ProxyAuth string   `json:"proxy_auth,omitempty"`
}

// AuditConfig configures audit log emission (PRD §5.1.9).
type AuditConfig struct {
	// Destination is "stdout" (default) or "file".
	Destination string `json:"destination"`
	File        string `json:"file,omitempty"`
	MaxSizeMB   int    `json:"max_size_mb,omitempty"`
	MaxFiles    int    `json:"max_files,omitempty"`
}

// CAConfig allows BYO CA via path overrides. Empty fields mean "use
// platform default" (see internal/ca.DefaultDir).
type CAConfig struct {
	CertPath string `json:"cert_path,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
}

// MetadataConfig holds operator-visible metadata for audit logs.
type MetadataConfig struct {
	// ProxyID defaults to hostname when empty. Locked wire: agent writes
	// hostname here so the proxy doesn't need to compute it.
	ProxyID string `json:"proxy_id,omitempty"`
}

// ServeConfig contains daemon-mode tunables.
type ServeConfig struct {
	// DrainTimeout is the graceful shutdown deadline. Locked default:
	// 1s in Lambda (auto-detected via AWS_LAMBDA_FUNCTION_NAME), 5s
	// elsewhere. Empty string means "use auto-detect default".
	DrainTimeout Duration `json:"drain_timeout,omitempty"`
}

// Duration is a JSON-friendly wrapper around time.Duration that accepts
// strings like "5s", "1500ms".
type Duration time.Duration

// UnmarshalJSON parses a duration string. An empty string decodes to zero.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("config: drain_timeout must be a duration string: %w", err)
	}
	if s == "" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("config: invalid drain_timeout %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalJSON emits the duration as a Go duration string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// Load reads the JSON config from path, immediately unlinks the file,
// applies defaults, and validates. Returns a ready-to-use config or an
// error pinpointing the offending field.
//
// The agent writes the file via os.CreateTemp; we unlink on our end so
// secrets in any future expanded fields don't linger on disk.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	// Unlink before parsing so a parse failure still cleans up.
	_ = os.Remove(path)

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	if err := cfg.applyDefaults(); err != nil {
		return nil, fmt.Errorf("config %q: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config %q: %w", path, err)
	}

	return &cfg, nil
}

// Validate returns the first violation found in c, or nil. Run after
// applyDefaults so zero-values for defaulted fields don't generate
// spurious errors.
func (c *Config) Validate() error {
	if c.Listen.Port < 1 || c.Listen.Port > 65535 {
		return fmt.Errorf("listen.port: %d out of range (1-65535)", c.Listen.Port)
	}

	switch c.Audit.Destination {
	case AuditDestinationStdout:
		// OK.
	case AuditDestinationFile:
		if c.Audit.File == "" {
			return fmt.Errorf("audit.destination=%q requires audit.file", c.Audit.Destination)
		}
		if c.Audit.MaxSizeMB < 0 {
			return fmt.Errorf("audit.max_size_mb: cannot be negative")
		}
		if c.Audit.MaxFiles < 0 {
			return fmt.Errorf("audit.max_files: cannot be negative")
		}
	default:
		return fmt.Errorf("audit.destination: %q not one of %q|%q",
			c.Audit.Destination, AuditDestinationStdout, AuditDestinationFile)
	}

	if dt := time.Duration(c.Serve.DrainTimeout); dt <= 0 {
		return fmt.Errorf("serve.drain_timeout: %v must be positive", dt)
	} else if dt > MaxDrainTimeout {
		return fmt.Errorf("serve.drain_timeout: %v exceeds sanity cap of %v", dt, MaxDrainTimeout)
	}

	if c.Upstream.ProxyURL != "" {
		u, err := url.Parse(c.Upstream.ProxyURL)
		if err != nil {
			return fmt.Errorf("upstream.proxy_url: %w", err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("upstream.proxy_url: scheme must be http|https, got %q", u.Scheme)
		}
	}

	if (c.CA.CertPath == "") != (c.CA.KeyPath == "") {
		return fmt.Errorf("ca.cert_path and ca.key_path must both be set or both empty")
	}

	// PRD §5.1.1a: lambda_loopback_only is opt-in *inside* Lambda only.
	if c.LambdaLoopbackOnly && !IsLambda() {
		return fmt.Errorf("lambda_loopback_only=true but AWS_LAMBDA_FUNCTION_NAME is not set")
	}

	return nil
}

// applyDefaults fills zero-valued fields with their locked defaults.
// Mutates c. Idempotent.
func (c *Config) applyDefaults() error {
	if c.Listen.Port == 0 {
		c.Listen.Port = DefaultPort
	}
	if c.Audit.Destination == "" {
		c.Audit.Destination = AuditDestinationStdout
	}
	if c.Metadata.ProxyID == "" {
		host, err := os.Hostname()
		if err != nil {
			return fmt.Errorf("default proxy_id from hostname: %w", err)
		}
		c.Metadata.ProxyID = host
	}
	if time.Duration(c.Serve.DrainTimeout) == 0 {
		if IsLambda() {
			c.Serve.DrainTimeout = Duration(LambdaDrainTimeout)
		} else {
			c.Serve.DrainTimeout = Duration(DefaultDrainTimeout)
		}
	}
	return nil
}
