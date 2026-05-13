package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func mkEntry(status string) Entry {
	return Entry{
		Timestamp: "2026-05-12T20:00:00Z",
		ProxyID:   "host-42",
		RequestID: "11111111-1111-4111-8111-111111111111",
		ClientIP:  "127.0.0.1",
		Method:    "GET",
		Host:      "api.stripe.com",
		Path:      "/v1/charges",
		Status:    status,
		LatencyMS: 12,
	}
}

func TestIOWriterDefaultsSchemaVersion(t *testing.T) {
	var buf bytes.Buffer
	w := NewIOWriter(&buf)
	if err := w.Write(mkEntry(StatusInjected)); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v body=%q", err, buf.String())
	}
	if got["schema_version"] != float64(1) {
		t.Errorf("schema_version = %v, want 1", got["schema_version"])
	}
	if got["status"] != "injected" {
		t.Errorf("status = %v, want injected", got["status"])
	}
}

func TestIOWriterEmitsOneLinePerCall(t *testing.T) {
	var buf bytes.Buffer
	w := NewIOWriter(&buf)
	for i := 0; i < 3; i++ {
		if err := w.Write(mkEntry(StatusInjected)); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Errorf("lines = %d, want 3; raw=%q", len(lines), buf.String())
	}
	for i, l := range lines {
		var got Entry
		if err := json.Unmarshal([]byte(l), &got); err != nil {
			t.Errorf("line %d: decode: %v", i, err)
		}
	}
}

func TestIOWriterConcurrent(t *testing.T) {
	var buf bytes.Buffer
	w := NewIOWriter(&buf)
	var wg sync.WaitGroup
	const n = 50
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = w.Write(mkEntry(StatusInjected))
		}()
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != n {
		t.Errorf("lines = %d, want %d (interleaved write)", len(lines), n)
	}
	for i, l := range lines {
		if l == "" {
			t.Errorf("line %d empty (partial write — concurrent corruption)", i)
		}
	}
}

func TestFileWriterAppendsLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	w, err := NewFileWriter(path, 1, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	for i := 0; i < 3; i++ {
		if err := w.Write(mkEntry(StatusInjected)); err != nil {
			t.Fatal(err)
		}
	}
	body, _ := os.ReadFile(path)
	if got := bytes.Count(body, []byte("\n")); got != 3 {
		t.Errorf("newlines = %d, want 3", got)
	}
}

func TestFileWriterRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	// maxSizeMB=1 is far too large to trigger rotation organically here,
	// so we construct an entry with a long path padding to exceed 1 MB.
	w, err := NewFileWriter(path, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	bigPath := "/" + strings.Repeat("x", 100*1024) // ~100 KB per entry
	for i := 0; i < 15; i++ {
		e := mkEntry(StatusInjected)
		e.Path = bigPath
		if err := w.Write(e); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := os.Stat(path + ".1"); err != nil {
		t.Errorf("rotation should have produced %s.1: %v", path, err)
	}
	// maxFiles=2 means we keep .1 and at most one rotation. .3 must NOT
	// exist; .2 may or may not depending on count.
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Errorf("rotation should not have produced %s.3", path)
	}
}

func TestFileWriterPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("perm bits don't apply on Windows")
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	w, err := NewFileWriter(path, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	_ = w.Write(mkEntry(StatusInjected))

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o640 {
		t.Errorf("perm = %o, want 0640", got)
	}
}

func TestNewFileWriterRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name     string
		path     string
		maxSize  int
		maxFiles int
		wantErr  string
	}{
		{"empty path", "", 1, 1, "file path is empty"},
		{"zero max_size", filepath.Join(dir, "a.log"), 0, 1, "max_size_mb"},
		{"zero max_files", filepath.Join(dir, "a.log"), 1, 0, "max_files"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewFileWriter(tt.path, tt.maxSize, tt.maxFiles)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want contains %q", err, tt.wantErr)
			}
		})
	}
}

func TestFileWriterCloseIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	w, err := NewFileWriter(path, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("first Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestStdoutWriterClose(t *testing.T) {
	// Just smoke-test that Close on stdout doesn't error and doesn't
	// close os.Stdout (which would break everything else in this test
	// process).
	w := NewStdoutWriter()
	if err := w.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	// Writing after Close must still work, since the underlying
	// os.Stdout was never owned by us.
	if err := w.Write(mkEntry(StatusInjected)); err != nil && !errors.Is(err, os.ErrClosed) {
		t.Errorf("Write after Close: %v", err)
	}
}
