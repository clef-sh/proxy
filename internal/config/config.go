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
	"os"
	"time"
)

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

// Load reads the JSON config from path and immediately unlinks the file.
// The agent writes the file via os.CreateTemp and relies on us to remove
// it after read so secrets in any future expanded fields don't linger on
// disk.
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

	return &cfg, nil
}
