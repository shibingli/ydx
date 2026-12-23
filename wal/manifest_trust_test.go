package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// Regression tests for MANIFEST trust. In an authenticated directory only a v9
// manifest whose .mac tags verified may drive membership, retirement, deletion,
// watermarks or the empty-directory gate; an unsigned or forged shard falls back
// to the directory scan.

type manifestSegMeta struct {
	seq, base, last uint64
	size            int64
}

func manifestTestOpen(t *testing.T, dir string, opts ...Option) ([]manifestSegMeta, [16]byte) {
	t.Helper()
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 48)}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	var out []manifestSegMeta
	for _, seg := range w.segments {
		seg.metaMu.RLock()
		out = append(out, manifestSegMeta{seq: seg.seq, base: seg.baseLSN, last: seg.lastLSN, size: seg.size})
		seg.metaMu.RUnlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	id := w.walID
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return out, id
}

func manifestShards(t *testing.T, dir string) [][]byte {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, manifestDirName))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".mf" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out [][]byte
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, manifestDirName, name))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, data)
	}
	return out
}

func manifestWriteOnly(t *testing.T, dir string, shards [][]byte) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, manifestDirName))
	if err == nil {
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".mf" {
				_ = os.Remove(filepath.Join(dir, manifestDirName, e.Name()))
			}
		}
	} else if err := os.MkdirAll(filepath.Join(dir, manifestDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	for i, data := range shards {
		if err := writeFileAtomic(filepath.Join(dir, manifestDirName, manifestShardName(i)), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func manifestDecode(t *testing.T, shards [][]byte) []manifestRecord {
	t.Helper()
	var records []manifestRecord
	for _, data := range shards {
		for off := 0; off+int(manifestHeaderSize) <= len(data); off += int(manifestHeaderSize) {
			r, err := decodeManifestRecord(data[off : off+int(manifestHeaderSize)])
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			records = append(records, r)
		}
	}
	return records
}

func manifestEncode(t *testing.T, records []manifestRecord) []byte {
	t.Helper()
	var raw []byte
	var rec [manifestHeaderSize]byte
	for _, r := range records {
		encodeManifestRecord(rec[:], r)
		raw = append(raw, rec[:]...)
	}
	return raw
}

func manifestTrustOptions() []Option {
	return []Option{
		WithSegmentMaxBytes(240),
		WithCheckpointBytes(1 << 20),
		WithMetadataKey([]byte("0123456789abcdef0123456789abcdef")),
	}
}

// TestForgedManifestRetireCannotDeleteSegments: a forged CRC-valid retire
// record must not remove a live segment from the readable set, advance
// FirstLSN, or delete its file. | 伪造的 CRC 合法 retire 记录不得把存活分段从可读
// 集合移除、推进 FirstLSN 或删除文件。
func TestForgedManifestRetireCannotDeleteSegments(t *testing.T) {
	dir := t.TempDir()
	opts := manifestTrustOptions()
	metas, walID := manifestTestOpen(t, dir, opts...)
	if len(metas) < 3 {
		t.Fatalf("segments = %d, want >= 3", len(metas))
	}
	genuine := manifestShards(t, dir)
	victim := metas[1]
	records := manifestDecode(t, genuine)
	records = append(records, manifestRecord{kind: manifestKindRetire, seq: victim.seq, walID: walID})
	manifestWriteOnly(t, dir, [][]byte{manifestEncode(t, records)})

	// The forged record carries no MAC flag, so the shard is unauthenticated and
	// recovery falls back to the directory scan; the forged retirement must not
	// remove a live segment or advance FirstLSN. | 伪造记录没有 MAC 标志，分片因此
	// 未认证并回退目录扫描；伪造的退休记录不得移除存活分段或推进 FirstLSN。
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open rejected a forged retire record: %v", err)
	}
	if w.FirstLSN() > victim.base {
		t.Fatalf("FirstLSN advanced to %d past live segment base %d", w.FirstLSN(), victim.base)
	}
	rec, err := w.Read(victim.base)
	if err != nil {
		t.Fatalf("Read(%d) after forged retire: %v", victim.base, err)
	}
	if rec.LSN != victim.base {
		t.Fatalf("Read LSN = %d, want %d", rec.LSN, victim.base)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(segmentPath(dir, victim.seq)); err != nil {
		t.Fatalf("segment %d was deleted: %v", victim.seq, err)
	}
	// Restoring the genuine manifest must not resurrect a deletion either. The
	// first Open rewrote the shards with fresh tags, so the restored .mf bytes
	// are paired with no .mac and recover through the directory scan. |
	// 恢复真实 MANIFEST 也不得让删除重新生效。第一次 Open 已用新标签重写分片，
	// 因此恢复的 .mf 不配任何 .mac，通过目录扫描恢复。
	manifestWriteOnly(t, dir, genuine)
	removeManifestMACFiles(t, dir)
	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer w2.Close()
	if _, err := os.Stat(segmentPath(dir, victim.seq)); err != nil {
		t.Fatalf("segment %d was deleted on the second open: %v", victim.seq, err)
	}
}

// TestForgedManifestOnlyRetireCannotHideSegments: a manifest containing only a
// retire record must not make an authenticated directory look empty. |
// 仅含 retire 记录的 MANIFEST 不得让已认证目录看起来为空。
func TestForgedManifestOnlyRetireCannotHideSegments(t *testing.T) {
	dir := t.TempDir()
	opts := manifestTrustOptions()
	metas, walID := manifestTestOpen(t, dir, opts...)
	if len(metas) < 2 {
		t.Fatalf("segments = %d, want >= 2", len(metas))
	}
	manifestWriteOnly(t, dir, [][]byte{manifestEncode(t,
		[]manifestRecord{{kind: manifestKindRetire, seq: metas[0].seq, walID: walID}})})
	// The forged shard has no MAC flag while the genuine .mac remains, so the
	// manifest is unauthenticated and the directory scan keeps every segment. |
	// 伪造分片没有 MAC 标志而真实 .mac 仍在，因此 MANIFEST 未认证，目录扫描保留
	// 所有分段。
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer w.Close()
	if w.FirstLSN() != metas[0].base {
		t.Fatalf("FirstLSN = %d, want %d", w.FirstLSN(), metas[0].base)
	}
	if _, err := w.Read(metas[0].base); err != nil {
		t.Fatalf("Read(%d): %v", metas[0].base, err)
	}
	for _, m := range metas {
		if _, err := os.Stat(segmentPath(dir, m.seq)); err != nil {
			t.Fatalf("segment %d was deleted or hidden: %v", m.seq, err)
		}
	}
}

// TestForgedManifestCannotBypassNoWitnessGate: with every authenticated witness
// deleted, a forged empty manifest must not turn a non-empty directory into a
// fresh WAL. | 删除全部已认证见证后，伪造的空 MANIFEST 不得把非空目录变成全新 WAL。
func TestForgedManifestCannotBypassNoWitnessGate(t *testing.T) {
	dir := t.TempDir()
	opts := manifestTrustOptions()
	metas, walID := manifestTestOpen(t, dir, opts...)
	if len(metas) < 2 {
		t.Fatalf("segments = %d, want >= 2", len(metas))
	}
	_ = os.Remove(filepath.Join(dir, metaFileName))
	_ = os.Remove(filepath.Join(dir, metaMirrorName))
	_ = os.Remove(anchorPath(dir))
	manifestWriteOnly(t, dir, [][]byte{manifestEncode(t,
		[]manifestRecord{{kind: manifestKindRetire, seq: 1, walID: walID}})})
	if _, err := Open(dir, opts...); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open err = %v, want ErrAuth", err)
	}
}

// TestForgedSealedSummaryCannotRaiseHighWater: a CRC-valid segment summary that
// claims a synced seal and a huge lastLSN must be ignored; the directory scan
// supplies the real watermark. | CRC 合法但声称已同步封印且 lastLSN 巨大的分段摘要
// 必须被忽略；真实水位来自目录扫描。
func TestForgedSealedSummaryCannotRaiseHighWater(t *testing.T) {
	dir := t.TempDir()
	opts := manifestTrustOptions()
	metas, _ := manifestTestOpen(t, dir, opts...)
	if len(metas) < 2 {
		t.Fatalf("segments = %d, want >= 2", len(metas))
	}
	realLast := metas[len(metas)-1].last
	records := manifestDecode(t, manifestShards(t, dir))
	forged := false
	for i := range records {
		if records[i].kind == manifestKindSegment && records[i].seq == metas[len(metas)-1].seq {
			records[i].lastLSN = realLast + 1_000_000
			records[i].flags |= manifestFlagDataSynced
			forged = true
		}
	}
	if !forged {
		t.Fatal("no segment summary to forge")
	}
	manifestWriteOnly(t, dir, [][]byte{manifestEncode(t, records)})
	// The genuine .mac no longer covers the altered record, so the forged
	// summary is rejected before it can drive any watermark. |
	// 真实 .mac 已不覆盖被改动的记录，因此伪造摘要在驱动任何水位之前即被拒绝。
	if _, err := Open(dir, opts...); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open err = %v, want ErrAuth", err)
	}
	if _, err := os.Stat(segmentPath(dir, metas[len(metas)-1].seq)); err != nil {
		t.Fatalf("segment was deleted after rejected forged summary: %v", err)
	}
}

// TestTruncatedLegacySegmentIsPreserved: a short YDRWAL01 file may hold
// acknowledged records and must never be deleted as a creation artifact. |
// 截断的 YDRWAL01 文件可能含已确认记录，绝不能作为创建残片删除。
func TestTruncatedLegacySegmentIsPreserved(t *testing.T) {
	dir := t.TempDir()
	path := segmentPath(dir, 1)
	if err := os.WriteFile(path, []byte("YDRWAL01\x01\x02"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open err = %v, want ErrUnsupported", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("legacy segment was deleted: %v", err)
	}
}

// TestUnknownSegmentFlagsRejected: version 1 defines no segment flags, so a
// CRC-valid nonzero value is a newer writer's header. | 版本 1 未定义段 flags，
// CRC 有效的非零值是更新写入方的段头。
func TestUnknownSegmentFlagsRejected(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := segmentPath(dir, 1)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(data[segOffFlags:], 1)
	binary.LittleEndian.PutUint32(data[segOffCRC:], checksum(data[:segmentCRCOffset]))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open err = %v, want ErrUnsupported", err)
	}
}

// TestFutureSidecarVersionRejected: rebuilding a newer sidecar as the current
// layout would silently drop fields, so Open fails closed. | 按当前布局重建更新的
// 侧车会静默丢弃字段，因此 Open 失败关闭。
func TestFutureSidecarVersionRejected(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := sidecarPath(dir, 1)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("sidecar not written: %v", err)
	}
	binary.LittleEndian.PutUint16(data[idxOffVersion:], FormatVersion+1)
	binary.LittleEndian.PutUint32(data[len(data)-sidecarTrailer:], checksum(data[:len(data)-sidecarTrailer]))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// Force the sidecar to be consulted: the MANIFEST fast path never reads it,
	// and the guarantee is that a consulted newer sidecar is never rebuilt. |
	// 强制读取侧车：MANIFEST 快路径不会读取它；保证是“被读取的更新侧车绝不被重建”。
	if err := os.RemoveAll(filepath.Join(dir, manifestDirName)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open err = %v, want ErrUnsupported", err)
	}
}
