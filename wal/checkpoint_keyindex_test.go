package wal

import (
	"context"
	"fmt"
	"os"
	"testing"
)

// crashCopyCheckpointWAL writes records under SyncNever, synchronizes in
// checkpoints, waits for a checkpoint sidecar that covers the whole synced
// segment, and returns a crash image of the still-open directory. The source is
// closed before returning. | crashCopyCheckpointWAL 在 SyncNever 下写入记录、按
// 检查点同步、等待覆盖整个已同步分段的检查点侧车，并返回仍打开目录的崩溃镜像；
// 返回前关闭源 WAL。
func crashCopyCheckpointWAL(t *testing.T, records int, opts ...Option) (dir string, keys [][]byte) {
	t.Helper()
	ctx := context.Background()
	src := t.TempDir()
	base := []Option{
		WithKeyIndex(true),
		WithCheckpointBytes(4 << 10),
		WithSegmentMaxBytes(1 << 30),
		WithSyncPolicy(SyncNever()),
	}
	w, err := Open(src, append(base, opts...)...)
	if err != nil {
		t.Fatalf("open source: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = w.Close()
		}
	}()
	keys = make([][]byte, records)
	for i := 0; i < records; i++ {
		keys[i] = []byte(fmt.Sprintf("key-%05d", i))
		if _, err := w.Append(ctx, Record{Key: keys[i], Data: []byte("value")}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		if (i+1)%1000 == 0 {
			if err := w.Sync(); err != nil {
				t.Fatalf("sync at %d: %v", i+1, err)
			}
			waitCheckpointAtEnd(t, src, walFileSizeForTest(t, src))
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("final sync: %v", err)
	}
	waitCheckpointAtEnd(t, src, walFileSizeForTest(t, src))
	sc, err := loadSidecar(sidecarPath(src, 1))
	if err != nil {
		t.Fatalf("load source checkpoint: %v", err)
	}
	if !sc.checkpoint || sc.hasKeyIndex || sc.keyIndex != nil {
		t.Fatalf("source checkpoint has unexpected index: checkpoint=%v hasKeyIndex=%v keys=%d",
			sc.checkpoint, sc.hasKeyIndex, len(sc.keyIndex))
	}
	dir = t.TempDir()
	copyTreeForTest(t, src, dir)
	if err := w.Close(); err != nil {
		t.Fatalf("close source: %v", err)
	}
	closed = true
	return dir, keys
}

// TestCheckpointSidecarWithoutKeyIndexRebuildsQueries verifies that a sealed
// segment recovered from a checkpoint sidecar (which never carries a Key index)
// still returns every record and every exact-key hit, and that the first query
// rebuilds and upgrades the sidecar. Results must match a WAL opened with the
// Key index disabled. | 验证从检查点侧车（绝不携带 Key 索引）恢复的封段仍返回全部
// 记录与全部精确 Key 命中，且首次查询会重建并升级侧车；结果必须与关闭 Key 索引
// 打开的 WAL 一致。
func TestCheckpointSidecarWithoutKeyIndexRebuildsQueries(t *testing.T) {
	const records = 10000
	ctx := context.Background()
	dir, keys := crashCopyCheckpointWAL(t, records)
	scanDir := t.TempDir()
	copyTreeForTest(t, dir, scanDir)

	w, err := Open(dir, WithKeyIndex(true))
	if err != nil {
		t.Fatalf("open checkpoint image: %v", err)
	}
	defer w.Close()
	if err := w.Verify(ctx); err != nil {
		t.Fatalf("verify recovered WAL: %v", err)
	}
	sc, err := loadSidecar(sidecarPath(dir, 1))
	if err != nil {
		t.Fatalf("load recovered sidecar: %v", err)
	}
	if sc.hasKeyIndex || sc.keyIndex != nil || sc.keyIndexComplete {
		t.Fatalf("recovered sidecar claims a Key index (has=%v complete=%v keys=%d)",
			sc.hasKeyIndex, sc.keyIndexComplete, len(sc.keyIndex))
	}
	if got := len(readAllLSNs(t, w)); got != records {
		t.Fatalf("recovered records = %d, want %d", got, records)
	}
	for i := 0; i < records; i += 137 {
		want := uint64(i + 1)
		var got []uint64
		n, err := w.Query(ctx, Query{Key: keys[i]}, func(rec Record) error {
			got = append(got, rec.LSN)
			return nil
		})
		if err != nil || n != 1 || len(got) != 1 || got[0] != want {
			t.Fatalf("query %q = count %d lsn %v err %v, want count 1 lsn [%d]",
				keys[i], n, got, err, want)
		}
	}
	if got := w.Stats().KeyIndexRebuilds; got == 0 {
		t.Fatal("checkpoint sidecar without a Key index did not trigger a rebuild")
	}
	upgraded, err := loadSidecar(sidecarPath(dir, 1))
	if err != nil {
		t.Fatalf("load upgraded sidecar: %v", err)
	}
	if !upgraded.hasKeyIndex || !upgraded.keyIndexComplete {
		t.Fatalf("sidecar was not upgraded after rebuild: has=%v complete=%v",
			upgraded.hasKeyIndex, upgraded.keyIndexComplete)
	}

	wScan, err := Open(scanDir, WithKeyIndex(false))
	if err != nil {
		t.Fatalf("open scan-mode image: %v", err)
	}
	defer wScan.Close()
	if err := wScan.Verify(ctx); err != nil {
		t.Fatalf("verify scan-mode WAL: %v", err)
	}
	for i := 0; i < records; i += 137 {
		var idxLSNs, scanLSNs []uint64
		if _, err := w.Query(ctx, Query{Key: keys[i]}, func(rec Record) error {
			idxLSNs = append(idxLSNs, rec.LSN)
			return nil
		}); err != nil {
			t.Fatalf("indexed query %q: %v", keys[i], err)
		}
		if _, err := wScan.Query(ctx, Query{Key: keys[i]}, func(rec Record) error {
			scanLSNs = append(scanLSNs, rec.LSN)
			return nil
		}); err != nil {
			t.Fatalf("scan query %q: %v", keys[i], err)
		}
		if len(idxLSNs) != len(scanLSNs) || (len(idxLSNs) == 1 && idxLSNs[0] != scanLSNs[0]) {
			t.Fatalf("query %q differs: indexed %v scan %v", keys[i], idxLSNs, scanLSNs)
		}
	}
}

// TestCheckpointCrashBeforeAndAfterSidecar verifies recovery when the crash
// image has no checkpoint sidecar at all and when it has a checkpoint sidecar
// covering the synced prefix. Both must verify and return every record. |
// 验证崩溃镜像完全没有检查点侧车、以及带有覆盖已同步前缀的检查点侧车两种恢复；
// 两者都必须通过 Verify 并返回全部记录。
func TestCheckpointCrashBeforeAndAfterSidecar(t *testing.T) {
	const records = 400
	ctx := context.Background()
	src := t.TempDir()
	w, err := Open(src, WithKeyIndex(true), WithCheckpointBytes(2<<10),
		WithSegmentMaxBytes(1<<30), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	keys := make([][]byte, records)
	for i := 0; i < records; i++ {
		keys[i] = []byte(fmt.Sprintf("crash-key-%03d", i))
		if _, err := w.Append(ctx, Record{Key: keys[i], Data: []byte("v")}); err != nil {
			t.Fatal(err)
		}
		if (i+1)%100 == 0 {
			if err := w.Sync(); err != nil {
				t.Fatal(err)
			}
			waitCheckpointAtEnd(t, src, walFileSizeForTest(t, src))
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	waitCheckpointAtEnd(t, src, walFileSizeForTest(t, src))
	// Before the checkpoint write: the sidecar never reached the directory. |
	// 检查点写入前：侧车从未进入目录。
	before := t.TempDir()
	copyTreeForTest(t, src, before)
	if err := os.Remove(sidecarPath(before, 1)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	after := t.TempDir()
	copyTreeForTest(t, src, after)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"before-sidecar": before, "after-sidecar": after} {
		w2, err := Open(dir, WithKeyIndex(true))
		if err != nil {
			t.Fatalf("%s: open: %v", name, err)
		}
		if err := w2.Verify(ctx); err != nil {
			t.Fatalf("%s: verify: %v", name, err)
		}
		if got := len(readAllLSNs(t, w2)); got != records {
			t.Fatalf("%s: records = %d, want %d", name, got, records)
		}
		for i := 0; i < records; i += 37 {
			if n, err := w2.Query(ctx, Query{Key: keys[i]}, nil); err != nil || n != 1 {
				t.Fatalf("%s: query %q = %d/%v", name, keys[i], n, err)
			}
		}
		if err := w2.Close(); err != nil {
			t.Fatalf("%s: close: %v", name, err)
		}
	}
}

// TestCheckpointIndexEvictionRebuildsFromSegment forces the bounded index cache
// to evict a rebuilt index between queries and removes the upgraded sidecar, so
// the next query must scan and rebuild again instead of returning fewer rows. |
// 验证有界索引缓存在两次查询之间淘汰重建索引、且升级侧车被删除时，下一次查询必须
// 重新扫描重建，而不是少返回行。
func TestCheckpointIndexEvictionRebuildsFromSegment(t *testing.T) {
	dir, keys := crashCopyCheckpointWAL(t, 64)
	ctx := context.Background()
	w, err := Open(dir, WithKeyIndex(true), WithIndexCacheBytes(1))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if n, err := w.Query(ctx, Query{Key: keys[0]}, nil); err != nil || n != 1 {
		t.Fatalf("first query = %d/%v, want 1", n, err)
	}
	if got := w.Stats().KeyIndexRebuilds; got != 1 {
		t.Fatalf("rebuilds after first query = %d, want 1", got)
	}
	// The budget of one byte evicts the rebuilt index as soon as its lease ends. |
	// 一字节预算使重建索引在租约结束后立即被淘汰。
	if err := os.Remove(sidecarPath(dir, 1)); err != nil {
		t.Fatalf("remove upgraded sidecar: %v", err)
	}
	if n, err := w.Query(ctx, Query{Key: keys[0]}, nil); err != nil || n != 1 {
		t.Fatalf("query after eviction = %d/%v, want 1", n, err)
	}
	if got := w.Stats().KeyIndexRebuilds; got != 2 {
		t.Fatalf("rebuilds after eviction = %d, want 2", got)
	}
	if n, err := w.Query(ctx, Query{Key: keys[63]}, nil); err != nil || n != 1 {
		t.Fatalf("query unrelated key = %d/%v, want 1", n, err)
	}
}

// TestCheckpointKeyIndexOverflowStillQueries verifies that a checkpointed
// segment whose Key index overflows the entry budget keeps returning every match
// through the documented scan fallback, with no silent misses. | 验证 Key 索引
// 超出条目预算的检查点分段仍通过既有扫描回退返回全部命中，绝不静默漏行。
func TestCheckpointKeyIndexOverflowStillQueries(t *testing.T) {
	const records = 100
	dir, keys := crashCopyCheckpointWAL(t, records, WithKeyIndexMaxEntries(8))
	ctx := context.Background()
	w, err := Open(dir, WithKeyIndex(true), WithKeyIndexMaxEntries(8))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := w.Verify(ctx); err != nil {
		t.Fatalf("verify: %v", err)
	}
	total := 0
	for _, key := range keys {
		n, err := w.Query(ctx, Query{Key: key}, nil)
		if err != nil {
			t.Fatalf("query %q: %v", key, err)
		}
		total += n
	}
	if total != records {
		t.Fatalf("total matches = %d, want %d", total, records)
	}
	if got := w.Stats().KeyIndexScans; got == 0 {
		t.Fatal("overflowed segment was not scanned")
	}
}
