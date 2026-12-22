package wal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// openRotationFixture opens a WAL with records synced to stable storage and
// checkpoints disabled, so a stage function can construct an exact crash image.
// | openRotationFixture 打开一个记录均已同步且检查点关闭的 WAL，供阶段函数构造
// 精确的崩溃镜像。
func openRotationFixture(t *testing.T) (*WAL, string, [][]byte) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSegmentMaxBytes(1<<30), WithCheckpointBytes(1<<30),
		WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	keys := make([][]byte, 8)
	for i := range keys {
		keys[i] = []byte(fmt.Sprintf("rotation-key-%02d", i))
		if _, err := w.Append(ctx, Record{Key: keys[i], Data: []byte("payload")}); err != nil {
			_ = w.Close()
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		_ = w.Close()
		t.Fatal(err)
	}
	return w, dir, keys
}

// crashImage copies the live directory without Close and returns the copy. |
// 不 Close 直接复制活动目录并返回副本。
func crashImage(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	copyTreeForTest(t, src, dst)
	return dst
}

// verifyRotationImage opens a crash image, verifies every record, queries the
// Keys, and proves the WAL accepts new writes and rotates again. |
// verifyRotationImage 打开崩溃镜像，校验全部记录、按 Key 查询，并证明 WAL 仍可
// 继续写入与轮转。
func verifyRotationImage(t *testing.T, dir string, keys [][]byte) {
	t.Helper()
	ctx := context.Background()
	w, err := Open(dir)
	if err != nil {
		t.Fatalf("open crash image: %v", err)
	}
	defer w.Close()
	if err := w.Verify(ctx); err != nil {
		t.Fatalf("verify crash image: %v", err)
	}
	if got := len(readAllLSNs(t, w)); got != len(keys) {
		t.Fatalf("recovered records = %d, want %d", got, len(keys))
	}
	for i, key := range keys {
		rec, err := w.Read(uint64(i + 1))
		if err != nil || !bytes.Equal(rec.Key, key) {
			t.Fatalf("read %d = key %q err %v, want %q", i+1, rec.Key, err, key)
		}
		if n, err := w.Query(ctx, Query{Key: key}, nil); err != nil || n != 1 {
			t.Fatalf("query %q = %d/%v, want 1", key, n, err)
		}
	}
	lsn, err := w.Append(ctx, Record{Data: []byte("after-recovery")})
	if err != nil {
		t.Fatalf("append after recovery: %v", err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatalf("rotate after recovery: %v", err)
	}
	if _, err := w.Read(lsn); err != nil {
		t.Fatalf("read post-recovery record %d: %v", lsn, err)
	}
}

// TestRotationCrashRecoveryMatrix constructs the durable state after every
// rotation step, reopens it without the original Close, and requires Verify to
// pass with every synchronized record readable. The stages cover the new segment
// create, sidecar rename, the single META write, the sealed MANIFEST record, the
// created record, the anchor, and missing/torn metadata combinations. |
// TestRotationCrashRecoveryMatrix 构造轮转每一步之后的持久状态，不经原始 Close
// 直接重开，要求 Verify 通过且全部已同步记录可读。阶段覆盖新段创建、侧车 rename、
// 唯一 META 写、封段 MANIFEST、created 记录、锚点以及元数据缺失/撕裂组合。
func TestRotationCrashRecoveryMatrix(t *testing.T) {
	stages := []struct {
		name    string
		prepare func(t *testing.T, w *WAL, dir string)
	}{
		{name: "after-data-sync-before-new-segment", prepare: func(t *testing.T, w *WAL, dir string) {}},
		{name: "after-new-segment-created", prepare: func(t *testing.T, w *WAL, dir string) {
			seg, err := createSegmentFileWithoutDirSync(dir, w.nextSeq, w.nextLSN, w.walID, w.opts.fileMode, 0)
			if err != nil {
				t.Fatalf("create next segment: %v", err)
			}
			seg.closeWriter()
			if err := syncDir(dir); err != nil {
				t.Fatalf("sync directory: %v", err)
			}
		}},
		{name: "pre-seal-meta-before-new-segment", prepare: func(t *testing.T, w *WAL, dir string) {
			// The NoSync rotation persists high-water before sealing: META.nextSeq
			// names a segment that does not exist yet. | NoSync 轮转在封段前持久化
			// 高水位：META.nextSeq 指向尚不存在的分段。
			if err := w.persistAnchorIfChanged(); err != nil {
				t.Fatalf("persist anchor: %v", err)
			}
			if err := w.meta.write(w.metaSnapshot()); err != nil {
				t.Fatalf("write META: %v", err)
			}
		}},
		{name: "after-sidecar-before-meta", prepare: func(t *testing.T, w *WAL, dir string) {
			if _, sealed, err := w.sealSegmentRecord(w.active, true, false); err != nil || !sealed {
				t.Fatalf("seal sidecar: sealed=%v err=%v", sealed, err)
			}
			if err := syncDir(dir); err != nil {
				t.Fatalf("sync directory: %v", err)
			}
		}},
		{name: "after-meta-before-manifest", prepare: func(t *testing.T, w *WAL, dir string) {
			if _, sealed, err := w.sealSegmentRecord(w.active, true, false); err != nil || !sealed {
				t.Fatalf("seal sidecar: sealed=%v err=%v", sealed, err)
			}
			seg, err := createSegmentFileWithoutDirSync(dir, w.nextSeq, w.nextLSN, w.walID, w.opts.fileMode, 0)
			if err != nil {
				t.Fatalf("create next segment: %v", err)
			}
			seg.closeWriter()
			w.nextSeq++
			if err := syncDir(dir); err != nil {
				t.Fatalf("sync directory: %v", err)
			}
			if err := w.meta.write(w.metaSnapshot()); err != nil {
				t.Fatalf("write META: %v", err)
			}
		}},
		{name: "after-sealed-manifest-before-created", prepare: func(t *testing.T, w *WAL, dir string) {
			rec, sealed, err := w.sealSegmentRecord(w.active, true, false)
			if err != nil || !sealed {
				t.Fatalf("seal sidecar: sealed=%v err=%v", sealed, err)
			}
			seg, err := createSegmentFileWithoutDirSync(dir, w.nextSeq, w.nextLSN, w.walID, w.opts.fileMode, 0)
			if err != nil {
				t.Fatalf("create next segment: %v", err)
			}
			seg.closeWriter()
			w.nextSeq++
			if err := syncDir(dir); err != nil {
				t.Fatalf("sync directory: %v", err)
			}
			if err := w.meta.write(w.metaSnapshot()); err != nil {
				t.Fatalf("write META: %v", err)
			}
			if err := w.manifest.append(rec); err != nil {
				t.Fatalf("append sealed manifest record: %v", err)
			}
		}},
	}
	for _, stage := range stages {
		stage := stage
		t.Run(stage.name, func(t *testing.T) {
			w, dir, keys := openRotationFixture(t)
			stage.prepare(t, w, dir)
			img := crashImage(t, dir)
			if err := w.Close(); err != nil {
				t.Fatalf("close source: %v", err)
			}
			verifyRotationImage(t, img, keys)
		})
	}

	t.Run("after-complete-rotation", func(t *testing.T) {
		w, dir, keys := openRotationFixture(t)
		if err := w.Rotate(); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		img := crashImage(t, dir)
		if err := w.Close(); err != nil {
			t.Fatalf("close source: %v", err)
		}
		verifyRotationImage(t, img, keys)
	})

	t.Run("sidecar-missing", func(t *testing.T) {
		w, dir, keys := openRotationFixture(t)
		if err := w.Rotate(); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		if err := os.Remove(sidecarPath(dir, 1)); err != nil {
			t.Fatalf("remove sidecar: %v", err)
		}
		img := crashImage(t, dir)
		if err := w.Close(); err != nil {
			t.Fatalf("close source: %v", err)
		}
		verifyRotationImage(t, img, keys)
	})

	t.Run("sidecar-torn", func(t *testing.T) {
		w, dir, keys := openRotationFixture(t)
		if err := w.Rotate(); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		path := sidecarPath(dir, 1)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read sidecar: %v", err)
		}
		if err := os.WriteFile(path, data[:len(data)/2], 0o600); err != nil {
			t.Fatalf("tear sidecar: %v", err)
		}
		img := crashImage(t, dir)
		if err := w.Close(); err != nil {
			t.Fatalf("close source: %v", err)
		}
		verifyRotationImage(t, img, keys)
	})

	t.Run("partial-next-segment-header", func(t *testing.T) {
		w, dir, keys := openRotationFixture(t)
		if err := os.WriteFile(segmentPath(dir, w.nextSeq), []byte("partial"), 0o600); err != nil {
			t.Fatalf("write partial segment: %v", err)
		}
		img := crashImage(t, dir)
		if err := w.Close(); err != nil {
			t.Fatalf("close source: %v", err)
		}
		verifyRotationImage(t, img, keys)
	})

	for _, lost := range []struct {
		name   string
		remove func(t *testing.T, dir string)
	}{
		{name: "manifest-missing", remove: func(t *testing.T, dir string) {
			if err := os.RemoveAll(filepath.Join(dir, manifestDirName)); err != nil {
				t.Fatalf("remove manifest: %v", err)
			}
		}},
		{name: "meta-missing", remove: func(t *testing.T, dir string) {
			for _, name := range []string{metaFileName, metaMirrorName} {
				if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
					t.Fatalf("remove %s: %v", name, err)
				}
			}
		}},
		{name: "meta-and-manifest-missing", remove: func(t *testing.T, dir string) {
			for _, name := range []string{metaFileName, metaMirrorName} {
				if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
					t.Fatalf("remove %s: %v", name, err)
				}
			}
			if err := os.RemoveAll(filepath.Join(dir, manifestDirName)); err != nil {
				t.Fatalf("remove manifest: %v", err)
			}
		}},
		{name: "anchor-missing", remove: func(t *testing.T, dir string) {
			if err := os.Remove(anchorPath(dir)); err != nil && !os.IsNotExist(err) {
				t.Fatalf("remove anchor: %v", err)
			}
		}},
	} {
		lost := lost
		t.Run(lost.name, func(t *testing.T) {
			w, dir, keys := openRotationFixture(t)
			if err := w.Rotate(); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			if err := w.Rotate(); err != nil {
				t.Fatalf("second rotate: %v", err)
			}
			img := crashImage(t, dir)
			if err := w.Close(); err != nil {
				t.Fatalf("close source: %v", err)
			}
			lost.remove(t, img)
			verifyRotationImage(t, img, keys)
		})
	}
}

// manifestRecordsForTest decodes every record in the manifest shards. |
// manifestRecordsForTest 解码 MANIFEST 分片中的全部记录。
func manifestRecordsForTest(t *testing.T, dir string) []manifestRecord {
	t.Helper()
	mdir := filepath.Join(dir, manifestDirName)
	entries, err := os.ReadDir(mdir)
	if err != nil {
		t.Fatalf("read manifest dir: %v", err)
	}
	var names []string
	for _, e := range entries {
		if _, ok := parseManifestShardIndex(e.Name()); ok {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []manifestRecord
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(mdir, name))
		if err != nil {
			t.Fatalf("read shard %s: %v", name, err)
		}
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			rec, err := decodeManifestRecord(data[off : off+int(manifestHeaderSize)])
			if err != nil {
				t.Fatalf("decode shard %s offset %d: %v", name, off, err)
			}
			out = append(out, rec)
		}
	}
	return out
}

// TestRotationAnchorPreservesNoSyncHighWaterBeforeMeta verifies the pre-seal
// anchor and META copy keep the LSN high-water when the unsynced tail is lost and
// the rotation never reaches its second META write. Reopening in NoSync mode must
// allocate the next LSN above the lost range, never reusing one already returned.
// | 验证封段前的锚点与 META 副本在未同步尾部丢失且轮转未到达第二次 META 写时仍
// 保留 LSN 高水位。以 NoSync 模式重开必须在丢失区间之上分配下一个 LSN，绝不复用
// 已返回过的 LSN。
func TestRotationAnchorPreservesNoSyncHighWaterBeforeMeta(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSyncPolicy(SyncNever()), WithSyncOnRotate(false),
		WithSegmentMaxBytes(1<<30))
	if err != nil {
		t.Fatal(err)
	}
	var last uint64
	for i := 0; i < 4; i++ {
		last, err = w.Append(ctx, Record{Data: []byte{byte('a' + i)}})
		if err != nil {
			t.Fatal(err)
		}
	}
	// A NoSync rotation persists the anchor and META before sealing. |
	// NoSync 轮转在封段前持久化锚点与 META。
	if err := w.persistAnchorIfChanged(); err != nil {
		t.Fatal(err)
	}
	if err := w.meta.write(w.metaSnapshot()); err != nil {
		t.Fatal(err)
	}
	img := crashImage(t, dir)
	if err := w.Close(); err != nil {
		t.Fatalf("close source: %v", err)
	}
	// A power loss discarded every unsynced byte of the active segment. |
	// 掉电丢弃了活动分段的全部未同步字节。
	if err := os.Truncate(segmentPath(img, 1), int64(segmentHeaderSize)); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(img, WithSyncOnRotate(false))
	if err != nil {
		t.Fatalf("open after NoSync loss: %v", err)
	}
	defer w2.Close()
	if err := w2.Verify(ctx); err != nil {
		t.Fatalf("verify after NoSync loss: %v", err)
	}
	lsn, err := w2.Append(ctx, Record{Data: []byte("after-gap")})
	if err != nil {
		t.Fatalf("append after gap: %v", err)
	}
	if lsn <= last {
		t.Fatalf("reused LSN %d after losing the tail through %d", lsn, last)
	}
}

// TestRotationCrashAfterMetaWithoutManifest covers the same crash window when
// the MANIFEST is disabled: META.nextSeq already names the new segment, whose
// directory entry was synced, but no kind=5 record exists. Recovery must probe
// META.nextSeq-1 and open the file instead of reporting a missing head. |
// TestRotationCrashAfterMetaWithoutManifest 覆盖关闭 MANIFEST 时的同一崩溃窗口：
// META.nextSeq 已指向目录项已同步的新段，但不存在 kind=5 记录。恢复必须探测
// META.nextSeq-1 并打开该文件，而不是报告头部缺失。
func TestRotationCrashAfterMetaWithoutManifest(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithManifest(false), WithSegmentMaxBytes(1<<30),
		WithCheckpointBytes(1<<30), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	keys := make([][]byte, 6)
	for i := range keys {
		keys[i] = []byte(fmt.Sprintf("no-manifest-%02d", i))
		if _, err := w.Append(ctx, Record{Key: keys[i], Data: []byte("payload")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, sealed, err := w.sealSegmentRecord(w.active, true, false); err != nil || !sealed {
		t.Fatalf("seal sidecar: sealed=%v err=%v", sealed, err)
	}
	seg, err := createSegmentFileWithoutDirSync(dir, w.nextSeq, w.nextLSN, w.walID, w.opts.fileMode, 0)
	if err != nil {
		t.Fatal(err)
	}
	seg.closeWriter()
	w.nextSeq++
	if err := syncDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := w.meta.write(w.metaSnapshot()); err != nil {
		t.Fatal(err)
	}
	img := crashImage(t, dir)
	if err := w.Close(); err != nil {
		t.Fatalf("close source: %v", err)
	}
	verifyRotationImage(t, img, keys)
}

// TestRotateManifestBatchCommitsSealedAndCreated verifies that one rotation
// durably records both kind=1 and kind=5 records, including the DataSynced
// evidence, and that a one-record shard limit splits the batch safely. |
// 验证一次轮转持久写入 kind=1 与 kind=5 记录（含 DataSynced 证据），并验证每片一条
// 记录的分片上限会安全拆分批次。
func TestRotateManifestBatchCommitsSealedAndCreated(t *testing.T) {
	for _, shardRecords := range []int{64, 1} {
		t.Run(fmt.Sprintf("shards-%d", shardRecords), func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			w, err := Open(dir, WithSegmentMaxBytes(1<<30), WithManifestShardRecords(shardRecords))
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 4; i++ {
				if _, err := w.Append(ctx, Record{Key: []byte{byte('a' + i)}, Data: []byte("v")}); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Rotate(); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			var sealed, created bool
			for _, rec := range manifestRecordsForTest(t, dir) {
				switch {
				case rec.kind == manifestKindSegment && rec.seq == 1:
					sealed = true
					if rec.flags&manifestFlagDataSynced == 0 {
						t.Fatal("sealed record lost the DataSynced evidence")
					}
				case rec.kind == manifestKindCreated && rec.seq == 2:
					created = true
				}
			}
			if !sealed {
				t.Fatal("sealed kind=1 record for seq 1 is missing")
			}
			if !created {
				t.Fatal("created kind=5 record for seq 2 is missing")
			}
			w2, err := Open(dir)
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			defer w2.Close()
			if err := w2.Verify(ctx); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if gots := readAllLSNs(t, w2); len(gots) != 4 {
				t.Fatalf("records after reopen = %d, want 4", len(gots))
			}
		})
	}
}

// TestRotateDataSyncFaultKeepsAcknowledgedRecords injects a failure into the
// rotation's data fsync. The rotation must fail and poison the WAL, while an
// immediate reopen must still verify and expose the records written before the
// fault. | 在轮转数据 fsync 注入失败：轮转必须失败并 poison WAL，立即重开仍须通过
// Verify 并读到故障前写入的记录。
func TestRotateDataSyncFaultKeepsAcknowledgedRecords(t *testing.T) {
	ctx := context.Background()
	engine := &faultEngine{}
	engine.failSync.Store(1)
	dir := t.TempDir()
	w, err := Open(dir, WithIOEngine(engine), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := w.Append(ctx, Record{Data: []byte{byte('a' + i)}}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if err := w.Rotate(); !errors.Is(err, ErrStorage) {
		t.Fatalf("rotate with injected sync fault = %v, want ErrStorage", err)
	}
	if !w.Stats().Poisoned {
		t.Fatal("rotation sync failure did not poison the WAL")
	}
	_ = w.Close()
	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer w2.Close()
	if err := w2.Verify(ctx); err != nil {
		t.Fatalf("verify after rotation sync fault: %v", err)
	}
	if got := w2.LastLSN(); got != 3 {
		t.Fatalf("LastLSN after rotation sync fault = %d, want 3", got)
	}
}

// TestRotateBufferedWriteFaultKeepsEarlierRecords injects a failure while
// rotation flushes buffered appends. The WAL must poison, and the previously
// synchronized record must survive the reopen. | 在轮转刷新缓冲追加时注入写失败：
// WAL 必须 poison，先前已同步的记录必须在重开后存活。
func TestRotateBufferedWriteFaultKeepsEarlierRecords(t *testing.T) {
	ctx := context.Background()
	engine := &faultEngine{}
	w, dir := openBufferedWAL(t, WithIOEngine(engine))
	if _, err := w.Append(ctx, Record{Data: []byte("durable")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("buffered")}); err != nil {
		t.Fatal(err)
	}
	engine.failWrite.Store(2)
	if err := w.Rotate(); !errors.Is(err, ErrStorage) {
		t.Fatalf("rotate with injected write fault = %v, want ErrStorage", err)
	}
	if !w.Stats().Poisoned {
		t.Fatal("rotation write failure did not poison the WAL")
	}
	_ = w.Close()
	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer w2.Close()
	if err := w2.Verify(ctx); err != nil {
		t.Fatalf("verify after rotation write fault: %v", err)
	}
	rec, err := w2.Read(1)
	if err != nil || !bytes.Equal(rec.Data, []byte("durable")) {
		t.Fatalf("durable record = %q/%v", rec.Data, err)
	}
}

// TestRotateMETAWriteCountHybrid pins the hybrid META cost: a fully
// synchronized rotation writes META once (the merged head record), while a NoSync
// rotation writes it twice because the pre-seal copy preserves the LSN/commitSeq
// high-water of unsynced acknowledged records. | 固定混合 META 成本：完全同步的
// 轮转只写一次 META（合并后的头部记录）；NoSync 轮转写两次，因为封段前的副本要保留
// 未同步已确认记录的 LSN/commitSeq 高水位。
func TestRotateMETAWriteCountHybrid(t *testing.T) {
	ctx := context.Background()
	t.Run("synced-single-write", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithSyncPolicy(SyncNever()), WithSegmentMaxBytes(1<<30))
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if _, err := w.Append(ctx, Record{Data: []byte("synced")}); err != nil {
			t.Fatal(err)
		}
		if err := w.Sync(); err != nil {
			t.Fatal(err)
		}
		before := w.meta.state.generation
		if err := w.Rotate(); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		if got := w.meta.state.generation; got != before+1 {
			t.Fatalf("synced rotation wrote META %d times, want 1", got-before)
		}
	})

	t.Run("nosync-pre-seal-plus-head", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithSyncPolicy(SyncNever()), WithSyncOnRotate(false),
			WithSegmentMaxBytes(1<<30))
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if _, err := w.Append(ctx, Record{Data: []byte("unsynced")}); err != nil {
			t.Fatal(err)
		}
		before := w.meta.state.generation
		if err := w.Rotate(); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		if got := w.meta.state.generation; got != before+2 {
			t.Fatalf("NoSync rotation wrote META %d times, want 2", got-before)
		}
	})
}

// TestRotationAnchorDueForUnsyncedAndAmortizedForSynced verifies that an
// unsynchronized rotation always persists the anchor high-water, while fully
// synchronized rotations amortize anchor writes. | 验证未同步轮转总是持久化锚点
// 高水位，而完全同步的轮转摊销锚点写入。
func TestRotationAnchorDueForUnsyncedAndAmortizedForSynced(t *testing.T) {
	ctx := context.Background()
	t.Run("unsynced-persists-high-water", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithSyncPolicy(SyncNever()), WithSyncOnRotate(false),
			WithSegmentMaxBytes(1<<30))
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		last, err := w.Append(ctx, Record{Data: []byte("unsynced")})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Rotate(); err != nil {
			t.Fatalf("rotate: %v", err)
		}
		st, ok, err := loadAnchor(dir)
		if err != nil || !ok {
			t.Fatalf("load anchor: ok=%v err=%v", ok, err)
		}
		if st.nextLSN <= last {
			t.Fatalf("anchor nextLSN = %d, want > %d to preserve the NoSync high-water",
				st.nextLSN, last)
		}
	})

	t.Run("synced-rotations-amortize", func(t *testing.T) {
		dir := t.TempDir()
		w, err := Open(dir, WithSyncPolicy(SyncNever()), WithSegmentMaxBytes(1<<30))
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		rotateSynced := func() {
			t.Helper()
			if _, err := w.Append(ctx, Record{Data: []byte("synced")}); err != nil {
				t.Fatal(err)
			}
			if err := w.Sync(); err != nil {
				t.Fatal(err)
			}
			if err := w.Rotate(); err != nil {
				t.Fatal(err)
			}
		}
		rotateSynced()
		base, ok, err := loadAnchor(dir)
		if err != nil || !ok {
			t.Fatalf("load anchor: ok=%v err=%v", ok, err)
		}
		for i := 0; i < 12; i++ {
			rotateSynced()
		}
		after, ok, err := loadAnchor(dir)
		if err != nil || !ok {
			t.Fatalf("load anchor after rotations: ok=%v err=%v", ok, err)
		}
		if writes := after.generation - base.generation; writes >= 6 {
			t.Fatalf("anchor written %d times over 12 synced rotations, want amortized", writes)
		}
		if after.nextLSN < base.nextLSN {
			t.Fatalf("anchor high-water regressed: %d -> %d", base.nextLSN, after.nextLSN)
		}
	})
}
