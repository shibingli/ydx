package wal

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// TestRollbackGuard verifies that an external witness sees the recovered
// identity and that its rejection fails both writable and read-only opens with
// ErrLSNRollback. | TestRollbackGuard 验证外部见证收到恢复出的标识，且其拒绝会让
// 可写与只读打开都以 ErrLSNRollback 失败。
func TestRollbackGuard(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := w.Append(context.Background(), Record{
			Key: []byte{'k', byte('0' + i)}, Data: bytes.Repeat([]byte{'v'}, 32),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	var seen RollbackWitness
	ok, err := Open(dir, WithDurableHighWater(true), WithRollbackGuard(func(w RollbackWitness) error {
		seen = w
		return nil
	}))
	if err != nil {
		t.Fatalf("Open with accepting guard: %v", err)
	}
	if seen.WALID == ([16]byte{}) || seen.NextLSN == 0 {
		_ = ok.Close()
		t.Fatalf("guard witness = %+v, want recovered identity and high water", seen)
	}
	if err := ok.Close(); err != nil {
		t.Fatal(err)
	}

	reject := func(RollbackWitness) error { return errors.New("external witness is ahead") }
	if _, err := Open(dir, WithDurableHighWater(true), WithRollbackGuard(reject)); !errors.Is(err, ErrLSNRollback) {
		t.Fatalf("writable Open err = %v, want ErrLSNRollback", err)
	}
	if _, err := Open(dir, WithDurableHighWater(true), WithReadOnly(true), WithRollbackGuard(reject)); !errors.Is(err, ErrLSNRollback) {
		t.Fatalf("read-only Open err = %v, want ErrLSNRollback", err)
	}
}
