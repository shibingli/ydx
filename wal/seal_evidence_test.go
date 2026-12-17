package wal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestNoSyncRescansUnmarkedSealedSegments verifies that a sealed segment whose
// bytes were never proven durable is rescanned at Open with SyncOnRotate=false,
// and that a lost unsynced tail is truncated instead of trusted by size. |
// 验证 SyncOnRotate=false 时，字节从未证明持久化的封段会在 Open 时被重扫；丢失的
// 未同步尾部会被截断，而不是按大小信任。
func TestNoSyncRescansUnmarkedSealedSegments(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opts := []Option{WithSyncPolicy(SyncNever()), WithSyncOnRotate(false), WithSegmentMaxBytes(300)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("n"), 100)
	for i := 0; i < 8; i++ {
		if _, err := w.Append(ctx, Record{Data: payload}); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.Stats().SealedSegments; got == 0 {
		_ = w.Close()
		t.Fatalf("sealed segments = %d, want at least one", got)
	}
	// Drain the writer queue so the last triggered rotation and its creation
	// record are complete before the directory is copied. The sealed metadata
	// still lacks the synced-at-seal marker. | 排空写入队列，使最后一次触发的
	// 轮转及其创建记录在复制目录前完成；封段元数据仍缺少"封印已同步"标记。
	if err := w.Sync(); err != nil {
		_ = w.Close()
		t.Fatal(err)
	}
	// Copy before Close: Close synchronizes and marks the tail as synced. |
	// 在 Close 前复制：Close 会同步并把尾部标记为已同步。
	copyDir := copyWALDirForTest(t, dir)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := segmentPath(copyDir, 1)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, info.Size()-1); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(copyDir, opts...)
	if err != nil {
		t.Fatalf("reopen after unmarked sealed tail loss: %v", err)
	}
	defer w2.Close()
	// The first record survives; the torn last batch of segment 1 does not. |
	// 第一条记录保留；分段 1 被撕裂的最后批次不再存在。
	if _, err := w2.Read(1); err != nil {
		t.Fatalf("read surviving head record: %v", err)
	}
	if got := w2.Stats().RecoveryGapIntervals; got == 0 {
		t.Fatalf("recovery gap evidence missing after unsynced tail loss")
	}
	if _, err := w2.Append(ctx, Record{Data: []byte("after")}); err != nil {
		t.Fatalf("append after repair: %v", err)
	}
}

// TestMissingMiddleSealedSegmentIsEvidence verifies that Open stat-checks live
// sealed segments instead of trusting MANIFEST alone. A deleted middle segment
// fails strictly by default and becomes gap evidence with WithAllowLSNGaps. |
// 验证 Open 会对存活封段做 stat，而不是只信任 MANIFEST。删除中间封段时默认严格
// 失败；WithAllowLSNGaps 下转为缺口证据。
func TestMissingMiddleSealedSegmentIsEvidence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte{byte('a' + i)}, Data: []byte{byte('0' + i)}}); err != nil {
			t.Fatal(err)
		}
		if err := w.Rotate(); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	remove := copyWALDirForTest(t, dir)
	if err := os.Remove(segmentPath(remove, 2)); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var reports []error
	handler := func(err error) {
		mu.Lock()
		reports = append(reports, err)
		mu.Unlock()
	}
	strictDir := copyWALDirForTest(t, remove)
	_, err = Open(strictDir, WithErrorHandler(handler))
	if !errors.Is(err, ErrMissingSegment) {
		t.Fatalf("Open with deleted middle segment err = %v, want ErrMissingSegment", err)
	}
	// The strict failure must name the sequence and exact LSN range, and the
	// recovery report must carry the same evidence. | 严格失败必须给出序号与精确
	// LSN 区间，恢复报告也必须携带同样证据。
	if !strings.Contains(err.Error(), "sealed segment 2 is missing") || !strings.Contains(err.Error(), "[2,2]") {
		t.Fatalf("strict ErrMissingSegment lacks seq/LSN range: %v", err)
	}
	mu.Lock()
	strictReports := append([]error(nil), reports...)
	mu.Unlock()
	found := false
	for _, rep := range strictReports {
		if errors.Is(rep, ErrMissingSegment) && strings.Contains(rep.Error(), "segment 2") {
			found = true
		}
	}
	if !found {
		t.Fatalf("strict Open delivered no ErrMissingSegment recovery report: %v", strictReports)
	}
	lax, err := Open(copyWALDirForTest(t, remove), WithAllowLSNGaps(true), WithErrorHandler(handler))
	if err != nil {
		t.Fatalf("lossy Open: %v", err)
	}
	defer lax.Close()
	if got := lax.Stats().RecoveryMissingSegments; got != 1 {
		t.Fatalf("RecoveryMissingSegments = %d, want 1", got)
	}
	if lax.Stats().RecoveryGapIntervals == 0 {
		t.Fatal("deleted middle segment produced no gap evidence")
	}
	if _, err := lax.Read(2); !errors.Is(err, ErrMissingSegment) {
		t.Fatalf("Read(2) err = %v, want ErrMissingSegment", err)
	}
	for _, lsn := range []uint64{1, 3, 4} {
		if _, err := lax.Read(lsn); err != nil {
			t.Fatalf("Read(%d): %v", lsn, err)
		}
	}
	next, err := lax.Append(ctx, Record{Data: []byte("next")})
	if err != nil || next != 5 {
		t.Fatalf("append = %d/%v, want LSN 5 (no LSN reuse after loss)", next, err)
	}
}

// TestLostEmptyActiveSegmentIsAdopted verifies that Close leaves durable sealed
// evidence for a created-but-never-written active segment, so losing that file
// does not make Open fail. | 验证 Close 为"已创建但从未写入"的活动段留下持久封段
// 证据，使丢失该文件不会导致 Open 失败。
func TestLostEmptyActiveSegmentIsAdopted(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("one")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(segmentPath(dir, 2))
	if err != nil {
		t.Fatalf("empty active segment not created: %v", err)
	}
	if info.Size() != int64(segmentHeaderSize) {
		t.Fatalf("segment 2 size = %d, want header only", info.Size())
	}
	if err := os.Remove(segmentPath(dir, 2)); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after losing the empty sealed segment: %v", err)
	}
	defer w2.Close()
	if got := w2.LastLSN(); got != 1 {
		t.Fatalf("LastLSN = %d, want 1", got)
	}
	lsn, err := w2.Append(ctx, Record{Data: []byte("two")})
	if err != nil || lsn != 2 {
		t.Fatalf("append = %d/%v, want LSN 2", lsn, err)
	}
}

// TestAllowLSNGapsManifestOnlyMissingSealedLast verifies that a lossy open
// honors a missing sealed last segment when only MANIFEST survives: no
// META/anchor means openLastSegment cannot use its fast stat path, so the
// already-accepted gap must prevent a hard ErrMissingSegment. |
// 验证仅有 MANIFEST 存活时，有损打开仍接受缺失的最后一个封段：没有 META/锚点时
// openLastSegment 无法走 stat 快速路径，已接受的缺口必须阻止硬性 ErrMissingSegment。
func TestAllowLSNGapsManifestOnlyMissingSealedLast(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("only")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	base := copyWALDirForTest(t, dir)
	for _, path := range []string{
		filepath.Join(base, metaFileName),
		filepath.Join(base, metaMirrorName),
		anchorPath(base),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if err := os.Remove(segmentPath(base, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(copyWALDirForTest(t, base)); !errors.Is(err, ErrMissingSegment) {
		t.Fatalf("strict MANIFEST-only Open err = %v, want ErrMissingSegment", err)
	}
	lax, err := Open(copyWALDirForTest(t, base), WithAllowLSNGaps(true))
	if err != nil {
		t.Fatalf("lossy MANIFEST-only Open: %v", err)
	}
	defer lax.Close()
	if got := lax.Stats().RecoveryMissingSegments; got != 1 {
		t.Fatalf("RecoveryMissingSegments = %d, want 1", got)
	}
	if lax.Stats().RecoveryGapIntervals == 0 {
		t.Fatal("accepted ghost produced no gap evidence")
	}
	if _, err := lax.Read(1); !errors.Is(err, ErrMissingSegment) {
		t.Fatalf("Read(1) err = %v, want ErrMissingSegment", err)
	}
	lsn, err := lax.Append(ctx, Record{Data: []byte("next")})
	if err != nil || lsn != 2 {
		t.Fatalf("append = %d/%v, want LSN 2 (no reuse)", lsn, err)
	}
}

// TestUnconfirmedMarkerAfterTornRecordIsTruncated verifies the commit-marker
// corroboration rule: a marker after a torn record that durable metadata does
// not cover is an unconfirmed tail, not confirmed corruption. The torn tail is
// therefore truncated instead of making Open fail forever. |
// 验证提交标记佐证规则：持久元数据未覆盖的"撕裂记录之后的标记"属于未确认尾部，
// 而不是已确认损坏；因此会截断撕裂尾部，而不是让 Open 永久失败。
func TestUnconfirmedMarkerAfterTornRecordIsTruncated(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	opts := []Option{WithSyncPolicy(SyncNever()), WithSyncOnRotate(false)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte{byte('a' + i)}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	copyDir := copyWALDirForTest(t, dir)
	_ = w.Close()
	path := segmentPath(copyDir, 1)
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	hdr, off := firstRecordHeader(t, f)
	pos := off + int64(hdr.headerLen) + 1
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
	w2, err := Open(copyDir, opts...)
	if err != nil {
		t.Fatalf("Open must treat the uncovered marker as an unconfirmed tail: %v", err)
	}
	defer w2.Close()
	if got := w2.LastLSN(); got != 0 {
		t.Fatalf("LastLSN = %d, want 0 after truncating the unconfirmed tail", got)
	}
	if _, err := w2.Append(ctx, Record{Data: []byte("ok")}); err != nil {
		t.Fatalf("append after truncation: %v", err)
	}
}
