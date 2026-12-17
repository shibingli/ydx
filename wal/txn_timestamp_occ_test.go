package wal

import (
	"context"
	"errors"
	"testing"
)

// TestTimestampRejectedTxnDoesNotReachOCC verifies that a serializable
// transaction rejected by timestamp monotonicity never stages write keys,
// consumes a commit sequence, or is applied to the conflict window. A
// pre-existing serializable transaction must therefore not see a conflict on
// the rejected transaction's key. | 验证被时间戳单调性拒绝的可串行化事务不会
// 登记写键、消耗提交序号或写入冲突窗口。因此先开启的可串行化事务不会因被拒事务
// 的键而误报冲突。
func TestTimestampRejectedTxnDoesNotReachOCC(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir,
		WithMonotonicTimestamps(true),
		WithSerializableDurability(true),
		WithDefaultIsolation(IsolationSerializable),
		WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Append(ctx, Record{Key: []byte("seq"), Data: []byte("x"), Timestamp: 2000}); err != nil {
		t.Fatal(err)
	}
	// A transaction whose snapshot predates the rejected commit. | 快照早于被拒
	// 事务的既有事务。
	pre, err := w.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pre.WriteKey([]byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := pre.Append(ctx, Record{Key: []byte("k"), Data: []byte("pre"), Timestamp: 3000}); err != nil {
		t.Fatal(err)
	}
	// The rejected transaction writes the same key with a backwards timestamp. |
	// 被拒事务以倒退的时间戳写同一个键。
	rejected, err := w.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rejected.WriteKey([]byte("k")); err != nil {
		t.Fatal(err)
	}
	if err := rejected.Append(ctx, Record{Key: []byte("k"), Data: []byte("bad"), Timestamp: 1000}); err != nil {
		t.Fatal(err)
	}
	if _, err := rejected.Commit(ctx); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("timestamp-rejected commit err = %v, want ErrInvalidRecord", err)
	}
	if _, err := pre.Commit(ctx); err != nil {
		t.Fatalf("pre-existing serializable txn falsely conflicted on a rejected txn's key: %v", err)
	}
	if got := w.Stats().TxnConflicts; got != 0 {
		t.Fatalf("TxnConflicts = %d, want 0", got)
	}
	if got := w.LastLSN(); got != 2 {
		t.Fatalf("LastLSN = %d, want 2 (rejected txn must not consume an LSN)", got)
	}
}
