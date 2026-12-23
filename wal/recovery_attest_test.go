package wal

import (
	"context"
	"os"
	"testing"
)

// TestRecoveredLastSegmentWritesAttestation reproduces the crash-recovery
// availability bug: a non-empty unsealed last segment is synchronized and
// sealed by recovery, but its .att was not written, so the sticky attested
// check rejected the next Open. |
// TestRecoveredLastSegmentWritesAttestation 复现崩溃恢复可用性缺陷：恢复会同步并
// 封存非空未封末段，但不写 `.att`，导致粘性认证检查拒绝下一次 Open。
func TestRecoveredLastSegmentWritesAttestation(t *testing.T) {
	key := metadataTestKey(0x7C)
	src := t.TempDir()
	w, err := Open(src, WithMetadataKey(key), WithSegmentMaxBytes(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 128)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	// Copy while the WAL is still open: the copy has the acknowledged records
	// and metadata but no sealed last segment. | 在 WAL 仍打开时复制：副本包含已确认
	// 记录与元数据，但末段尚未封存。
	dst := t.TempDir()
	copyTreeForTest(t, src, dst)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// First recovery seals the last segment and must publish its .att. |
	// 第一次恢复封存末段，必须同时发布 `.att`。
	w2, err := Open(dst, WithMetadataKey(key), WithSegmentMaxBytes(1<<20))
	if err != nil {
		t.Fatalf("recovery Open: %v", err)
	}
	entries, err := os.ReadDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	var last uint64
	for _, e := range entries {
		if seq, ok := parseSequence(e.Name(), segmentSuffix); ok && seq > last {
			last = seq
		}
	}
	if last == 0 {
		t.Fatal("no recovered segment")
	}
	if _, err := os.Stat(attestPath(dst, last)); err != nil {
		t.Fatalf("recovered segment %d has no .att: %v", last, err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	// The sticky attested flag must accept the directory on the next Open. |
	// 粘性认证标志必须允许下一次 Open。
	w3, err := Open(dst, WithMetadataKey(key), WithSegmentMaxBytes(1<<20))
	if err != nil {
		t.Fatalf("second Open after recovery: %v", err)
	}
	if err := w3.Close(); err != nil {
		t.Fatal(err)
	}
}
