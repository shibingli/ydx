package wal

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// TestCheckpointSnapshotIsTrimmedToWatermark verifies that the checkpoint
// goroutine's index copy covers only the synced watermark, independent of the
// writer's later appends. | 验证检查点协程的索引复制只覆盖已同步水位，不受写入方
// 后续追加影响。
func TestCheckpointSnapshotIsTrimmedToWatermark(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithKeyIndex(true), WithSyncPolicy(SyncNever()), WithCheckpointBytes(1<<30))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := 0; i < 10; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte{byte('a' + i)}, Data: bytes.Repeat([]byte("v"), 32)}); err != nil {
			t.Fatal(err)
		}
	}
	seg := w.active
	job := &checkpointJob{
		seg:          seg,
		segmentBytes: seg.size,
		lastLSN:      5,
		recordCount:  5,
		minTime:      seg.minTime,
		maxTime:      seg.maxTime,
		walID:        seg.walID,
	}
	sparse, keyIndex, offsets, hasKey := w.snapshotCheckpointIndex(seg, job)
	if !hasKey {
		t.Fatal("checkpoint snapshot dropped a complete key index")
	}
	if len(offsets) != 5 {
		t.Fatalf("dense offsets = %d, want 5", len(offsets))
	}
	for _, key := range []string{"f", "g", "h", "i", "j"} {
		if _, ok := keyIndex[key]; ok {
			t.Fatalf("checkpoint snapshot leaked post-watermark key %q", key)
		}
	}
	for _, key := range []string{"a", "b", "c", "d", "e"} {
		if _, ok := keyIndex[key]; !ok {
			t.Fatalf("checkpoint snapshot lost key %q", key)
		}
	}
	for _, sp := range sparse {
		if sp.offset >= job.segmentBytes {
			t.Fatalf("sparse point %+v exceeds the synced watermark", sp)
		}
	}
}

// TestCheckpointCopyRunsWithKeyIndex verifies the real checkpoint worker path
// with a key index and many checkpoints (run with -race). |
// 验证真实检查点 worker 在 Key 索引与多次检查点下的路径（-race 下运行）。
func TestCheckpointCopyRunsWithKeyIndex(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithKeyIndex(true), WithCheckpointBytes(256), WithSyncPolicy(SyncAlways()))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := 0; i < 200; i++ {
		key := []byte{byte('a' + i%26), byte('0' + (i/26)%10)}
		if _, err := w.Append(ctx, Record{Key: key, Data: bytes.Repeat([]byte("c"), 48)}); err != nil {
			t.Fatal(err)
		}
	}
	size := walFileSizeForTest(t, dir)
	deadline := time.Now().Add(5 * time.Second)
	for {
		sc, err := loadSidecar(sidecarPath(dir, 1))
		if err == nil && sc.checkpoint && sc.segmentBytes > 0 && sc.segmentBytes <= uint64(size) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("checkpoint with key index was not written")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := w.Stats().CheckpointErrors; got != 0 {
		t.Fatalf("checkpoint errors = %d", got)
	}
	if count, err := w.Query(ctx, Query{Key: []byte("a0")}, nil); err != nil || count == 0 {
		t.Fatalf("Query = %d/%v, want at least one match", count, err)
	}
}
