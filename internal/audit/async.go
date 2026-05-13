package audit

import (
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults tuned for general use. Operators can override via
// AsyncOptions. The agent-vault project uses 1024 / 100 / 250ms for the
// same shape of writer; we keep the numbers comparable so behavior is
// predictable to anyone moving between codebases.
const (
	defaultAsyncBufferSize   = 1024
	defaultAsyncBatchSize    = 100
	defaultAsyncFlushEvery   = 250 * time.Millisecond
	defaultAsyncShutdownWait = 3 * time.Second
)

// AsyncOptions configures NewAsyncWriter. Zero values pick the
// documented defaults.
type AsyncOptions struct {
	// BufferSize is the bounded channel depth. Beyond this, Write
	// returns immediately and increments the dropped counter — the hot
	// path never blocks on a slow underlying writer.
	BufferSize int

	// BatchSize and FlushEvery are coalescing knobs. The background
	// worker flushes whichever fires first.
	BatchSize  int
	FlushEvery time.Duration

	// ShutdownWait bounds the time Close spends draining buffered
	// entries before forcing the underlying writer closed.
	ShutdownWait time.Duration

	// Logger receives drop warnings. nil discards.
	Logger *slog.Logger
}

// AsyncWriter wraps an audit.Writer with a bounded channel and a
// background flusher. Write returns immediately; the underlying writer
// is called from the worker goroutine. Drops on a full buffer rather
// than blocking the request path — a slow disk must not stall the
// proxy.
type AsyncWriter struct {
	inner Writer
	cfg   AsyncOptions
	in    chan Entry
	done  chan struct{}
	wg    sync.WaitGroup

	dropped atomic.Uint64
	closed  atomic.Bool
}

// NewAsyncWriter wraps inner with non-blocking batched emission. Starts
// the background worker; the caller must Close to flush and stop.
func NewAsyncWriter(inner Writer, opts AsyncOptions) *AsyncWriter {
	if opts.BufferSize <= 0 {
		opts.BufferSize = defaultAsyncBufferSize
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultAsyncBatchSize
	}
	if opts.FlushEvery <= 0 {
		opts.FlushEvery = defaultAsyncFlushEvery
	}
	if opts.ShutdownWait <= 0 {
		opts.ShutdownWait = defaultAsyncShutdownWait
	}

	w := &AsyncWriter{
		inner: inner,
		cfg:   opts,
		in:    make(chan Entry, opts.BufferSize),
		done:  make(chan struct{}),
	}
	w.wg.Add(1)
	go w.run()
	return w
}

// Write enqueues e for batched emission. Never blocks: if the buffer is
// full, drops the entry and increments the dropped counter. Returns
// nil unconditionally (the hot path never sees errors from the
// underlying writer).
func (w *AsyncWriter) Write(e Entry) error {
	if w.closed.Load() {
		// After Close, fall through to a synchronous write so late
		// emissions during shutdown still land. This handles the
		// race between handleResponse firing and serve's defer-Close.
		return w.inner.Write(e)
	}
	select {
	case w.in <- e:
		return nil
	default:
		count := w.dropped.Add(1)
		if w.cfg.Logger != nil {
			w.cfg.Logger.Warn("audit: dropped entry, buffer full",
				"dropped_total", count,
				"buffer_size", w.cfg.BufferSize)
		}
		return nil
	}
}

// Close stops accepting new entries, drains buffered ones (bounded by
// ShutdownWait), then closes the underlying writer. Safe to call
// multiple times.
func (w *AsyncWriter) Close() error {
	if !w.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(w.in)

	doneCh := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(doneCh)
	}()

	select {
	case <-doneCh:
	case <-time.After(w.cfg.ShutdownWait):
		if w.cfg.Logger != nil {
			w.cfg.Logger.Warn("audit: ShutdownWait elapsed before drain completed",
				"shutdown_wait", w.cfg.ShutdownWait,
				"dropped_total", w.dropped.Load())
		}
	}

	return w.inner.Close()
}

// Dropped returns the total entries dropped due to a full buffer since
// construction. Useful for metrics and tests.
func (w *AsyncWriter) Dropped() uint64 {
	return w.dropped.Load()
}

func (w *AsyncWriter) run() {
	defer w.wg.Done()
	defer close(w.done)

	batch := make([]Entry, 0, w.cfg.BatchSize)
	ticker := time.NewTicker(w.cfg.FlushEvery)
	defer ticker.Stop()

	flush := func() {
		for _, e := range batch {
			// Best-effort emission. If the inner writer errors (e.g.
			// disk full) we surface a warning but keep draining so a
			// single bad entry doesn't stall the queue.
			if err := w.inner.Write(e); err != nil && w.cfg.Logger != nil {
				w.cfg.Logger.Warn("audit: inner writer failed",
					"err", err,
					"request_id", e.RequestID,
					"status", e.Status)
			}
		}
		batch = batch[:0]
	}

	for {
		select {
		case e, ok := <-w.in:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) >= w.cfg.BatchSize {
				flush()
			}
		case <-ticker.C:
			if len(batch) > 0 {
				flush()
			}
		}
	}
}
