package wal

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// TestCheckpointSnapshotIsTrimmedToWatermark verifies that the checkpoint
// snapshot covers only the synced watermark, independent of the writer's later
// appends, and that it never copies the Key index. | 验证检查点快照只覆盖已同步
// 水位、不受写入方后续追加影响，并且绝不复制 Key 索引。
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
	sparse, offsets := w.snapshotCheckpointIndex(seg, job)
	if len(offsets) != 5 {
		t.Fatalf("dense offsets = %d, want 5", len(offsets))
	}
	for _, sp := range sparse {
		if sp.offset >= job.segmentBytes {
			t.Fatalf("sparse point %+v exceeds the synced watermark", sp)
		}
	}
	// The active segment keeps serving queries from its in-memory Key index; a
	// checkpoint must not require or produce a key-index copy. | 活动段继续用内存
	// Key 索引服务查询；检查点不得要求或产生 Key 索引副本。
	if count, err := w.Query(ctx, Query{Key: []byte("c")}, nil); err != nil || count != 1 {
		t.Fatalf("active Query = %d/%v, want 1", count, err)
	}
	if got := w.Stats().KeyIndexScans; got != 0 {
		t.Fatalf("active query scanned the segment %d times", got)
	}
}

// TestCheckpointCopyRunsWithKeyIndex verifies the real checkpoint worker path
// with a key index configured, many checkpoints, and sidecars that deliberately
// omit the Key index (run with -race). | 验证配置 Key 索引时真实检查点 worker 的
// 路径、多次检查点以及刻意省略 Key 索引的侧车（-race 下运行）。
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
			if sc.hasKeyIndex || sc.keyIndex != nil || sc.keyIndexComplete {
				t.Fatalf("checkpoint sidecar carries a Key index (has=%v complete=%v keys=%d)",
					sc.hasKeyIndex, sc.keyIndexComplete, len(sc.keyIndex))
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("checkpoint sidecar was not written")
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
