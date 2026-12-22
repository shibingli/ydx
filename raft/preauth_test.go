package raft

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// TestChargedReaderActualBytes verifies that budget follows bytes actually read,
// not a declared length, and that unused reservations are returned. |
// TestChargedReaderActualBytes 验证预算跟随实际读取的字节而非声明长度，并归还
// 未使用的预留。
func TestChargedReaderActualBytes(t *testing.T) {
	g := newPreAuthGate(8)
	reader := &chargedReader{r: bytes.NewReader([]byte("abc")), gate: g, ctx: context.Background()}
	buf := make([]byte, 8)
	n, err := reader.Read(buf)
	if n != 3 || err != nil {
		t.Fatalf("Read = %d, %v; want 3, nil", n, err)
	}
	if g.used != 3 || reader.charged != 3 {
		t.Fatalf("used=%d charged=%d, want 3/3", g.used, reader.charged)
	}
	if n, err := reader.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("EOF Read = %d, %v; want 0, io.EOF", n, err)
	}
	if g.used != 3 {
		t.Fatalf("EOF charged unused budget: used=%d", g.used)
	}
	g.release(reader.charged)
	if g.used != 0 {
		t.Fatalf("release left used=%d, want 0", g.used)
	}
}

// TestPreAuthGateBudget verifies byte accounting, cancellation and wakeups. |
// TestPreAuthGateBudget 验证字节记账、取消与唤醒。
func TestPreAuthGateBudget(t *testing.T) {
	g := newPreAuthGate(10)
	ctx := context.Background()
	if err := g.acquire(ctx, 6); err != nil {
		t.Fatal(err)
	}
	blocked, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := g.acquire(blocked, 6); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second acquire err = %v, want DeadlineExceeded", err)
	}
	g.release(6)
	if err := g.acquire(ctx, 6); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	g.release(6)

	// A frame larger than the whole budget is clamped so it can make progress. |
	// 大于整个预算的帧会被钳制，使其仍能推进。
	if err := g.acquire(ctx, 100); err != nil {
		t.Fatalf("oversized acquire: %v", err)
	}
	waiting, cancel2 := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel2()
	if err := g.acquire(waiting, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("acquire while oversized reservation held err = %v, want DeadlineExceeded", err)
	}
	g.release(100)

	// Close wakes a blocked waiter with ErrStopped. | Close 以 ErrStopped 唤醒阻塞者。
	if err := g.acquire(ctx, 10); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- g.acquire(ctx, 1) }()
	time.Sleep(10 * time.Millisecond)
	g.close()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStopped) {
			t.Fatalf("acquire after close err = %v, want ErrStopped", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked acquire did not wake on close")
	}
	if err := g.acquire(ctx, 1); !errors.Is(err, ErrStopped) {
		t.Fatalf("acquire on closed gate err = %v, want ErrStopped", err)
	}
}

// TestHTTPPreAuthBudgetDerived verifies the default pre-authentication budget
// scales with MaxBodyBytes and still admits one maximum frame. |
// TestHTTPPreAuthBudgetDerived 验证默认认证前预算随 MaxBodyBytes 缩放，且始终能容纳
// 一张最大帧。
func TestHTTPPreAuthBudgetDerived(t *testing.T) {
	small, err := NewHTTPTransport(HTTPTransportOptions{AllowInsecure: true, MaxBodyBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if got := small.preAuth.limit; got != 16<<20 {
		t.Fatalf("small budget = %d, want 16 MiB", got)
	}
	large, err := NewHTTPTransport(HTTPTransportOptions{AllowInsecure: true, MaxBodyBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if got := large.preAuth.limit; got != 128<<20 {
		t.Fatalf("large budget = %d, want 128 MiB", got)
	}
	custom, err := NewHTTPTransport(HTTPTransportOptions{
		AllowInsecure: true, MaxBodyBytes: 8 << 20, MaxPreAuthBytes: 2 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := custom.preAuth.limit; got != 8<<20 {
		t.Fatalf("clamped budget = %d, want MaxBodyBytes 8 MiB", got)
	}
}
