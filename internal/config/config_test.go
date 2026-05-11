package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadUnlinks(t *testing.T) {
	path := writeConfig(t, `{"listen":{"port":8888},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"host"},"serve":{"drain_timeout":"2s"}}`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen.Port != 8888 {
		t.Errorf("port = %d, want 8888", cfg.Listen.Port)
	}
	if cfg.Metadata.ProxyID != "host" {
		t.Errorf("proxy_id = %q, want %q", cfg.Metadata.ProxyID, "host")
	}
	if time.Duration(cfg.Serve.DrainTimeout) != 2*time.Second {
		t.Errorf("drain_timeout = %v, want 2s", time.Duration(cfg.Serve.DrainTimeout))
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("expected config file unlinked, got err=%v", err)
	}
}

func TestLoadAppliesPortDefault(t *testing.T) {
	path := writeConfig(t, `{"listen":{},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"host"},"serve":{"drain_timeout":"2s"}}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen.Port != DefaultPort {
		t.Errorf("port = %d, want %d", cfg.Listen.Port, DefaultPort)
	}
}

func TestLoadAppliesAuditDefault(t *testing.T) {
	path := writeConfig(t, `{"listen":{"port":8888},"metadata":{"proxy_id":"host"},"serve":{"drain_timeout":"2s"}}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audit.Destination != AuditDestinationStdout {
		t.Errorf("destination = %q, want stdout default", cfg.Audit.Destination)
	}
}

func TestLoadAppliesProxyIDFromHostname(t *testing.T) {
	path := writeConfig(t, `{"listen":{"port":8888},"audit":{"destination":"stdout"},"serve":{"drain_timeout":"2s"}}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Metadata.ProxyID == "" {
		t.Error("proxy_id should default to hostname")
	}
}

func TestLoadAppliesDrainDefaultNonLambda(t *testing.T) {
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "")
	path := writeConfig(t, `{"listen":{"port":8888},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"host"}}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(cfg.Serve.DrainTimeout) != DefaultDrainTimeout {
		t.Errorf("drain = %v, want %v", time.Duration(cfg.Serve.DrainTimeout), DefaultDrainTimeout)
	}
}

func TestLoadAppliesDrainDefaultInLambda(t *testing.T) {
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "my-function")
	path := writeConfig(t, `{"listen":{"port":8888},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"host"}}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(cfg.Serve.DrainTimeout) != LambdaDrainTimeout {
		t.Errorf("drain = %v, want %v", time.Duration(cfg.Serve.DrainTimeout), LambdaDrainTimeout)
	}
}

func TestValidateRejects(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{
			name:    "port out of range",
			body:    `{"listen":{"port":70000},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`,
			wantErr: "listen.port",
		},
		{
			name:    "audit destination unknown",
			body:    `{"listen":{"port":8888},"audit":{"destination":"webhook"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`,
			wantErr: "audit.destination",
		},
		{
			name:    "audit file destination missing file",
			body:    `{"listen":{"port":8888},"audit":{"destination":"file"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`,
			wantErr: "requires audit.file",
		},
		{
			name:    "drain exceeds cap",
			body:    `{"listen":{"port":8888},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"600s"}}`,
			wantErr: "sanity cap",
		},
		{
			name:    "upstream bad scheme",
			body:    `{"listen":{"port":8888},"audit":{"destination":"stdout"},"upstream":{"proxy_url":"ftp://corp/"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`,
			wantErr: "scheme must be",
		},
		{
			name:    "ca paths half-set",
			body:    `{"listen":{"port":8888},"audit":{"destination":"stdout"},"ca":{"cert_path":"/a"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"}}`,
			wantErr: "ca.cert_path and ca.key_path",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tt.body))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want contains %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateRejectsLambdaLoopbackOutsideLambda(t *testing.T) {
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "")
	path := writeConfig(t, `{"listen":{"port":8888},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"},"lambda_loopback_only":true}`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "AWS_LAMBDA_FUNCTION_NAME") {
		t.Errorf("err = %v, want Lambda-gate error", err)
	}
}

func TestValidateAllowsLambdaLoopbackInLambda(t *testing.T) {
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "my-function")
	path := writeConfig(t, `{"listen":{"port":8888},"audit":{"destination":"stdout"},"metadata":{"proxy_id":"h"},"serve":{"drain_timeout":"1s"},"lambda_loopback_only":true}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.LambdaLoopbackOnly {
		t.Error("LambdaLoopbackOnly should remain true")
	}
}

func TestDurationRoundtrip(t *testing.T) {
	in := Duration(1500 * time.Millisecond)
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Duration
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if time.Duration(out) != time.Duration(in) {
		t.Errorf("roundtrip mismatch: in=%v out=%v", time.Duration(in), time.Duration(out))
	}
}

func TestIsLambda(t *testing.T) {
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "")
	if IsLambda() {
		t.Error("IsLambda true with empty env")
	}
	t.Setenv("AWS_LAMBDA_FUNCTION_NAME", "f")
	if !IsLambda() {
		t.Error("IsLambda false with non-empty env")
	}
}
