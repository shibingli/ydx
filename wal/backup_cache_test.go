package wal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDirBackupCachesUnchangedTargets verifies that an explicitly configured
// verification TTL lets repeated BackupNow/Verify calls reuse a recent
// verification for unchanged targets, while a modified target invalidates the
// cache. | 验证显式配置校验 TTL 后，重复 BackupNow/Verify 会复用近期校验结果，
// 不重复读取与计算未变化目标的 CRC；目标被修改时缓存失效。
func TestDirBackupCachesUnchangedTargets(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	backupDir := t.TempDir()
	db := DirBackup(backupDir).(*dirBackup)
	w, err := Open(src, WithBackup(db), WithBackupWorkers(1), WithBackupVerifyCacheTTL(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte("c"), 128)}); err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := w.FlushBackups(ctx); err != nil {
		t.Fatal(err)
	}
	seg := w.segBySeq[1]
	if seg == nil {
		t.Fatal("segment 1 missing")
	}
	seg.metaMu.RLock()
	meta := SegmentMeta{
		Seq: seg.seq, BaseLSN: seg.baseLSN, LastLSN: seg.lastLSN,
		Records: seg.recordCount, Bytes: uint64(seg.size), SegmentCRC: seg.crc,
		WalID: seg.walID,
	}
	seg.metaMu.RUnlock()
	// Reconcile the cache with the same target the WAL used. | 用与 WAL 相同的目标
	// 对齐缓存。
	if err := db.Verify(ctx, meta); err != nil {
		t.Fatalf("initial Verify: %v", err)
	}
	before := db.crcChecks.Load()
	if err := db.Verify(ctx, meta); err != nil {
		t.Fatalf("cached Verify: %v", err)
	}
	if got := db.crcChecks.Load(); got != before {
		t.Fatalf("unchanged target re-CRCed: %d -> %d", before, got)
	}
	if err := w.BackupNow(ctx); err != nil {
		t.Fatalf("BackupNow: %v", err)
	}
	before = db.crcChecks.Load()
	if err := w.BackupNow(ctx); err != nil {
		t.Fatalf("second BackupNow: %v", err)
	}
	if got := db.crcChecks.Load(); got != before {
		t.Fatalf("second BackupNow re-CRCed unchanged segments: %d -> %d", before, got)
	}
	// Corrupt the target with the same size; the cache must be invalidated. |
	// 以相同大小破坏目标；缓存必须失效。
	target := segmentPath(backupDir, 1)
	f, err := os.OpenFile(target, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if err := readAtFull(f, one[:], int64(segmentHeaderSize)+1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	one[0] ^= 0xff
	if _, err := f.WriteAt(one[:], int64(segmentHeaderSize)+1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(target, future, future)
	if err := db.Verify(ctx, meta); err == nil {
		t.Fatal("Verify trusted a modified target")
	}
	if got := db.crcChecks.Load(); got == before {
		t.Fatal("modified target did not trigger a CRC check")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestDirBackupDefaultVerifyHasNoCrossCallTrust verifies the safe default: no
// cross-call verification cache, so an in-place corruption that preserves size
// and modification time is still detected, while one BackupNow reads each
// referenced target at most once (verify and snapshot share a batch cache). |
// 验证安全默认值：不跨调用缓存校验结果，因此保持大小与修改时间的就地损坏仍会被
// 检测；同时单次 BackupNow 对每个引用目标最多读取一次（校验与快照共享批次缓存）。
func TestDirBackupDefaultVerifyHasNoCrossCallTrust(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	backupDir := t.TempDir()
	db := DirBackup(backupDir).(*dirBackup)
	w, err := Open(src, WithBackup(db), WithBackupWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte("d"), 128)}); err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := w.FlushBackups(ctx); err != nil {
		t.Fatal(err)
	}
	seg := w.segBySeq[1]
	if seg == nil {
		t.Fatal("segment 1 missing")
	}
	seg.metaMu.RLock()
	meta := SegmentMeta{
		Seq: seg.seq, BaseLSN: seg.baseLSN, LastLSN: seg.lastLSN,
		Records: seg.recordCount, Bytes: uint64(seg.size), SegmentCRC: seg.crc,
		WalID: seg.walID,
	}
	seg.metaMu.RUnlock()
	// One BackupNow must read the only referenced target exactly once: the
	// verify phase full-CRCs it and the snapshot phase reuses that result. |
	// 单次 BackupNow 对唯一引用目标必须只读一次：校验阶段计算完整 CRC，快照阶段
	// 复用该结果。
	before := db.crcChecks.Load()
	if err := w.BackupNow(ctx); err != nil {
		t.Fatalf("BackupNow: %v", err)
	}
	if delta := db.crcChecks.Load() - before; delta != 1 {
		t.Fatalf("BackupNow target CRC reads = %d, want exactly 1", delta)
	}
	stats := w.Stats()
	if stats.BackupVerifyCRCReads < 1 || stats.BackupVerifyCacheHits < 1 {
		t.Fatalf("verify stats = crc %d/cache %d, want both nonzero",
			stats.BackupVerifyCRCReads, stats.BackupVerifyCacheHits)
	}
	// Corrupt the target in place and preserve size and modification time. The
	// default (zero TTL) must not trust the earlier verification. |
	// 就地破坏目标并保持大小与修改时间；默认（零 TTL）不得信任之前的校验。
	target := segmentPath(backupDir, 1)
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(target, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if err := readAtFull(f, one[:], int64(segmentHeaderSize)+1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	one[0] ^= 0xff
	if _, err := f.WriteAt(one[:], int64(segmentHeaderSize)+1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if err := os.Chtimes(target, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	before = db.crcChecks.Load()
	if err := db.Verify(ctx, meta); err == nil {
		t.Fatal("default Verify trusted an in-place corrupted target")
	}
	if db.crcChecks.Load() == before {
		t.Fatal("default Verify did not perform a full CRC read")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestDirBackupVerifiesCopiedTarget verifies that a copied target is only
// cached after its bytes are CRC-verified. Corrupt source bytes with an intact
// sealed summary must make Backup fail and leave no verified cache entry, so a
// later snapshot cannot publish a non-restore-complete set. |
// 验证复制后的目标只有在字节 CRC 校验通过后才进入缓存。源字节损坏而封段摘要完好
// 时，Backup 必须失败且不留下已校验缓存项，使后续快照无法发布不可完整恢复的集合。
func TestDirBackupVerifiesCopiedTarget(t *testing.T) {
	ctx := context.Background()
	backupDir := t.TempDir()
	db := DirBackup(backupDir).(*dirBackup)
	data := bytes.Repeat([]byte("corrupt-source"), 32)
	meta := SegmentMeta{
		Seq: 7, BaseLSN: 1, LastLSN: 1, Bytes: uint64(len(data)),
		SegmentCRC: 0x12345678,
	}
	bundle := SegmentBundle{Meta: meta, Data: bytes.NewReader(data)}
	if err := db.Backup(ctx, bundle); !errors.Is(err, ErrBackup) {
		t.Fatalf("Backup of corrupt source err = %v, want ErrBackup", err)
	}
	target := segmentPath(backupDir, 7)
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("copied target missing: %v", err)
	}
	if db.cachedVerified(meta.Seq, int64(meta.Bytes), meta.SegmentCRC, info) {
		t.Fatal("corrupt copied target was cached as verified")
	}
	if err := db.Verify(ctx, meta); err == nil {
		t.Fatal("Verify accepted a corrupt copied target")
	}
}

// TestBackupNowRejectsCorruptedActiveSegment verifies the end-to-end contract:
// corrupting the active segment before BackupNow (whose seal summary still
// reflects the in-memory bytes) must prevent BACKUP.snap publication. |
// 验证端到端契约：在 BackupNow 前破坏活动段（其封段摘要仍反映内存中的字节）必须
// 阻止 BACKUP.snap 发布。
func TestBackupNowRejectsCorruptedActiveSegment(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	src := t.TempDir()
	backupDir := t.TempDir()
	db := DirBackup(backupDir).(*dirBackup)
	w, err := Open(src, WithBackup(db), WithBackupWorkers(1), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte("x"), 256)}); err != nil {
		t.Fatal(err)
	}
	// Corrupt the active segment payload after the writer encoded it. | 在写入方
	// 编码后破坏活动段负载。
	path := segmentPath(src, 1)
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	pos := int64(segmentHeaderSize) + int64(recordHeaderSize) + 1
	var one [1]byte
	if err := readAtFull(f, one[:], pos); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	one[0] ^= 0xff
	if _, err := f.WriteAt(one[:], pos); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if err := w.BackupNow(ctx); err == nil {
		t.Fatal("BackupNow published a set from a corrupted segment")
	}
	if _, err := os.Stat(filepath.Join(backupDir, backupSnapshotName)); !os.IsNotExist(err) {
		t.Fatalf("BACKUP.snap exists after corrupted-source backup (err=%v)", err)
	}
	if db.crcChecks.Load() == 0 {
		t.Fatal("copied target was never CRC-verified")
	}
}

// TestBackupPendingCountAndDeletedWait verifies O(1) pending accounting and the
// strict wait contract for a segment deleted before it was backed up. |
// 验证 O(1) 待办计数以及"上传前已被删除"分段的严格等待语义。
func TestBackupPendingCountAndDeletedWait(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	seg := &segment{seq: 99}
	seg.metaMu.Lock()
	seg.baseLSN, seg.lastLSN, seg.size = 1, 1, int64(segmentHeaderSize)+10
	seg.metaMu.Unlock()
	w.backupMu.Lock()
	w.backupItems = map[uint64]*backupItem{99: {seg: seg}}
	w.backupPendingN = 1
	w.backupMu.Unlock()
	if got := w.backupPendingCount(); got != 1 {
		t.Fatalf("pending = %d, want 1", got)
	}
	w.markBackupDeleted(99)
	if got := w.backupPendingCount(); got != 0 {
		t.Fatalf("pending after delete = %d, want 0", got)
	}
	set := &BackupSet{Segments: []SegmentMeta{{Seq: 99}}}
	if err := w.waitBackups(ctx, []uint64{99}, set); !errors.Is(err, ErrNotFound) {
		t.Fatalf("strict wait err = %v, want ErrNotFound", err)
	}
	if err := w.waitBackups(ctx, []uint64{99}, nil); err != nil {
		t.Fatalf("non-strict wait err = %v, want nil", err)
	}
}
