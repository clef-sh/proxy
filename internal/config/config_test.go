package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadUnlinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	body := []byte(`{"listen":{"port":8888},"audit":{"destination":"stdout"},"ca":{},"metadata":{"proxy_id":"host"},"serve":{"drain_timeout":"2s"}}`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}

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
