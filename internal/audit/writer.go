package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// AuthModeLambdaLoopback is the value emitted in Entry.AuthMode when the
// proxy is running with --lambda-loopback-only (PRD §5.1.9 + §5.1.1a).
const AuthModeLambdaLoopback = "lambda-loopback"

// NewStdoutWriter returns a Writer that emits JSON lines to os.Stdout.
// Stdout is the locked default destination — Lambda extension callers
// rely on this since CloudWatch ingests stdio.
func NewStdoutWriter() Writer {
	return newIOWriter(os.Stdout, nopCloser{})
}

// NewIOWriter returns a Writer that emits to the supplied io.Writer.
// Mostly useful for tests that capture entries in a bytes.Buffer.
func NewIOWriter(w io.Writer) Writer {
	return newIOWriter(w, nopCloser{})
}

// NewFileWriter returns a Writer that appends to path with size-based
// rotation. maxSizeMB is the soft cap that triggers rotation after each
// write; maxFiles caps how many .N suffixes are retained.
//
// File mode is 0o640: owner read/write, group read. Operators commonly
// `sudo cat` these for incident response, so group-readable is the right
// default for the local-supervisor sidecar deployment.
func NewFileWriter(path string, maxSizeMB, maxFiles int) (Writer, error) {
	if path == "" {
		return nil, fmt.Errorf("audit: file path is empty")
	}
	if maxSizeMB <= 0 {
		// Locked: agent supplies the value. Refuse zero — a 0 MB cap
		// would rotate on every line.
		return nil, fmt.Errorf("audit: max_size_mb must be > 0")
	}
	if maxFiles < 1 {
		return nil, fmt.Errorf("audit: max_files must be >= 1")
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("audit: create %s parent dir: %w", path, err)
	}

	w := &fileWriter{
		path:     path,
		maxBytes: int64(maxSizeMB) * 1024 * 1024,
		maxFiles: maxFiles,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

// ioWriter wraps an io.Writer with a mutex and a JSON encoder.
type ioWriter struct {
	mu      sync.Mutex
	w       io.Writer
	closer  io.Closer
	encoder *json.Encoder
}

func newIOWriter(w io.Writer, c io.Closer) *ioWriter {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &ioWriter{w: w, closer: c, encoder: enc}
}

func (w *ioWriter) Write(e Entry) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e.SchemaVersion == 0 {
		e.SchemaVersion = SchemaVersion
	}
	return w.encoder.Encode(e)
}

func (w *ioWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closer != nil {
		return w.closer.Close()
	}
	return nil
}

// fileWriter is an audit.Writer backed by an on-disk file with size-based
// rotation. Rotation shifts <path>.N → <path>.(N+1), then <path> → <path>.1.
type fileWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	maxFiles int
	f        *os.File
	size     int64
}

func (w *fileWriter) Write(e Entry) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if e.SchemaVersion == 0 {
		e.SchemaVersion = SchemaVersion
	}

	if w.f == nil {
		if err := w.openLocked(); err != nil {
			return err
		}
	}

	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit: marshal entry: %w", err)
	}
	line = append(line, '\n')

	n, err := w.f.Write(line)
	w.size += int64(n)
	if err != nil {
		return fmt.Errorf("audit: write %s: %w", w.path, err)
	}

	if w.size >= w.maxBytes {
		return w.rotateLocked()
	}
	return nil
}

func (w *fileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

func (w *fileWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("audit: open %s: %w", w.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("audit: stat %s: %w", w.path, err)
	}
	w.f = f
	w.size = info.Size()
	return nil
}

func (w *fileWriter) rotateLocked() error {
	if err := w.f.Close(); err != nil {
		return fmt.Errorf("audit: close before rotate: %w", err)
	}
	w.f = nil
	w.size = 0

	// Drop the oldest if it exists, then shift the rest up by one.
	// Order matters: walk from highest index downward so we don't
	// clobber a name we haven't moved yet.
	for i := w.maxFiles - 1; i >= 1; i-- {
		from := fmt.Sprintf("%s.%d", w.path, i)
		to := fmt.Sprintf("%s.%d", w.path, i+1)
		if i == w.maxFiles-1 {
			// "to" is the slot beyond maxFiles — delete instead of move.
			_ = os.Remove(to)
		}
		_ = os.Rename(from, to)
	}
	if err := os.Rename(w.path, w.path+".1"); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("audit: rotate %s: %w", w.path, err)
	}

	return w.openLocked()
}

// nopCloser implements io.Closer with a no-op Close.
type nopCloser struct{}

func (nopCloser) Close() error { return nil }
