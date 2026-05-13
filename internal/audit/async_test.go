package audit

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingWriter records every Write call. Thread-safe.
type countingWriter struct {
	mu      sync.Mutex
	entries []Entry
	closed  atomic.Bool
	// blockUntil, when non-nil, blocks each Write on this channel —
	// simulates a slow underlying writer for backpressure tests.
	blockUntil chan struct{}
	// writeErr, when non-nil, is returned from Write.
	writeErr error
}

func (c *countingWriter) Write(e Entry) error {
	if c.blockUntil != nil {
		<-c.blockUntil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, e)
	return c.writeErr
}

func (c *countingWriter) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *countingWriter) Snapshot() []Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Entry, len(c.entries))
	copy(out, c.entries)
	return out
}

func (c *countingWriter) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func mkEntryWithID(id string) Entry {
	return Entry{
		Timestamp: "2026-05-12T20:00:00Z",
		ProxyID:   "test",
		RequestID: id,
		Status:    StatusInjected,
	}
}

func TestAsyncDrainsAllOnClose(t *testing.T) {
	inner := &countingWriter{}
	w := NewAsyncWriter(inner, AsyncOptions{
		BufferSize:   100,
		BatchSize:    10,
		FlushEvery:   1 * time.Hour, // disable timer; only batch + close trigger
		ShutdownWait: 2 * time.Second,
	})

	const n = 50
	for i := 0; i < n; i++ {
		_ = w.Write(mkEntryWithID(string(rune('a' + i%26))))
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := inner.Len(); got != n {
		t.Errorf("inner.Len = %d, want %d", got, n)
	}
	if !inner.closed.Load() {
		t.Error("inner.Close should have been called")
	}
}

func TestAsyncBatchFlushesAtBatchSize(t *testing.T) {
	inner := &countingWriter{}
	w := NewAsyncWriter(inner, AsyncOptions{
		BufferSize: 100,
		BatchSize:  5,
		FlushEvery: 1 * time.Hour, // disable timer
	})
	defer w.Close()

	for i := 0; i < 5; i++ {
		_ = w.Write(mkEntryWithID("e"))
	}
	// Worker may not have flushed yet. Wait up to a second.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if inner.Len() == 5 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Errorf("batch never flushed: inner.Len = %d, want 5", inner.Len())
}

func TestAsyncPeriodicFlush(t *testing.T) {
	inner := &countingWriter{}
	w := NewAsyncWriter(inner, AsyncOptions{
		BufferSize: 100,
		BatchSize:  1000, // never reach
		FlushEvery: 20 * time.Millisecond,
	})
	defer w.Close()

	_ = w.Write(mkEntryWithID("one"))
	// Two ticker intervals should be enough.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if inner.Len() == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Errorf("periodic flush never fired: inner.Len = %d, want 1", inner.Len())
}

func TestAsyncDropsOnFullBuffer(t *testing.T) {
	// Block the inner writer indefinitely so nothing drains. With
	// BufferSize=2 and BatchSize=10, the worker pulls 1 entry off the
	// channel (which then blocks in inner.Write), leaving room for 2
	// more in the buffer. Anything after that must drop.
	block := make(chan struct{})
	defer close(block)
	inner := &countingWriter{blockUntil: block}

	w := NewAsyncWriter(inner, AsyncOptions{
		BufferSize:   2,
		BatchSize:    10,
		FlushEvery:   1 * time.Hour,
		ShutdownWait: 100 * time.Millisecond, // don't hang the test on Close
	})

	// First write may be claimed by the worker before blocking. Two
	// more fill the buffer. Subsequent writes drop.
	for i := 0; i < 20; i++ {
		_ = w.Write(mkEntryWithID("x"))
	}
	// Allow scheduler to move things around.
	time.Sleep(50 * time.Millisecond)

	dropped := w.Dropped()
	if dropped == 0 {
		t.Error("Dropped = 0, want at least one entry dropped under backpressure")
	}
}

func TestAsyncWriteAfterCloseFlushesSynchronously(t *testing.T) {
	inner := &countingWriter{}
	w := NewAsyncWriter(inner, AsyncOptions{FlushEvery: 1 * time.Hour})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Late emission during shutdown race: should still land on the
	// inner writer synchronously.
	if err := w.Write(mkEntryWithID("late")); err != nil {
		t.Errorf("post-close Write: %v", err)
	}
	if inner.Len() != 1 {
		t.Errorf("inner.Len = %d, want 1 (post-close synchronous write)", inner.Len())
	}
}

func TestAsyncCloseIdempotent(t *testing.T) {
	inner := &countingWriter{}
	w := NewAsyncWriter(inner, AsyncOptions{FlushEvery: 1 * time.Hour})
	if err := w.Close(); err != nil {
		t.Errorf("first Close: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestAsyncInnerWriteErrorIsSwallowed(t *testing.T) {
	// Inner writer always errors. AsyncWriter must not crash or stall
	// — best-effort emission is the documented contract.
	inner := &countingWriter{writeErr: errors.New("disk full")}
	w := NewAsyncWriter(inner, AsyncOptions{
		BufferSize: 10,
		BatchSize:  2,
		FlushEvery: 1 * time.Hour,
	})
	defer w.Close()

	for i := 0; i < 4; i++ {
		if err := w.Write(mkEntryWithID("x")); err != nil {
			t.Errorf("Write returned err despite inner failure: %v", err)
		}
	}
	// Wait for the batch flush. The worker invokes Write on the inner
	// writer, which errors, but the inner writer still records the
	// entry in our test stub before returning the error.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if inner.Len() >= 2 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Errorf("worker didn't keep draining despite inner errors: inner.Len = %d", inner.Len())
}

func TestAsyncDefaultsApplied(t *testing.T) {
	w := NewAsyncWriter(&countingWriter{}, AsyncOptions{})
	defer w.Close()
	if w.cfg.BufferSize != defaultAsyncBufferSize {
		t.Errorf("BufferSize default = %d, want %d", w.cfg.BufferSize, defaultAsyncBufferSize)
	}
	if w.cfg.BatchSize != defaultAsyncBatchSize {
		t.Errorf("BatchSize default = %d, want %d", w.cfg.BatchSize, defaultAsyncBatchSize)
	}
	if w.cfg.FlushEvery != defaultAsyncFlushEvery {
		t.Errorf("FlushEvery default = %v, want %v", w.cfg.FlushEvery, defaultAsyncFlushEvery)
	}
	if w.cfg.ShutdownWait != defaultAsyncShutdownWait {
		t.Errorf("ShutdownWait default = %v, want %v", w.cfg.ShutdownWait, defaultAsyncShutdownWait)
	}
}

func TestAsyncConcurrentWriters(t *testing.T) {
	inner := &countingWriter{}
	w := NewAsyncWriter(inner, AsyncOptions{
		BufferSize:   1024,
		BatchSize:    50,
		FlushEvery:   10 * time.Millisecond,
		ShutdownWait: 2 * time.Second,
	})

	const writers = 20
	const perWriter = 50
	var wg sync.WaitGroup
	wg.Add(writers)
	for g := 0; g < writers; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				_ = w.Write(mkEntryWithID("x"))
			}
		}()
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	want := writers * perWriter
	if got := inner.Len() + int(w.Dropped()); got != want {
		t.Errorf("inner.Len + dropped = %d, want %d (no entries should be lost)", got, want)
	}
}
