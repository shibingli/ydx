package wal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// writeManifestShardForTest writes raw records as shard 0. | writeManifestShardForTest
// 把原始记录写为分片 0。
func writeManifestShardForTest(t *testing.T, dir string, records ...[]byte) string {
	t.Helper()
	mdir := filepath.Join(dir, manifestDirName)
	if err := os.MkdirAll(mdir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(mdir, manifestShardName(0))
	var raw []byte
	for _, rec := range records {
		raw = append(raw, rec...)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// manifestRecordBytesForTest encodes one valid record. | manifestRecordBytesForTest
// 编码一条有效记录。
func manifestRecordBytesForTest(extra byte) []byte {
	rec := make([]byte, manifestHeaderSize)
	encodeManifestRecordFlags(rec, manifestRecord{
		kind: manifestKindSegment, seq: 1, baseLSN: 1, lastLSN: 1,
		segmentBytes: uint64(segmentHeaderSize), recordCount: 1,
		walID: [16]byte{1}, createdNano: 1, commitSeq: 1,
	}, extra)
	return rec
}

// TestFutureManifestRecordAfterCorruptTailFailsClosed ensures a writable open
// never truncates a CRC-valid record written by a newer binary, even when it
// follows damaged bytes. | TestFutureManifestRecordAfterCorruptTailFailsClosed
// 保证可写打开绝不截断更新写入方的 CRC 有效记录，即使它位于损坏字节之后。
func TestFutureManifestRecordAfterCorruptTailFailsClosed(t *testing.T) {
	dir := t.TempDir()
	valid := manifestRecordBytesForTest(0)
	corrupt := make([]byte, manifestHeaderSize)
	future := manifestRecordBytesForTest(0)
	binary.LittleEndian.PutUint16(future[mfOffVersion:], FormatVersion+1)
	fixManifestRecordCRCForTest(future)
	path := writeManifestShardForTest(t, dir, valid, corrupt, future)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err = openManifest(dir, true, 1024, 0.5, 0o600, false, manifestAuth{})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("openManifest err = %v, want ErrUnsupported", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != before.Size() {
		t.Fatalf("manifest shard was truncated from %d to %d bytes", before.Size(), after.Size())
	}
}

// TestManifestLegacyDataVersionZeroIsV1 ensures v7-v8 records written before
// the data-version field existed are interpreted as BackupDataVersion 1 instead
// of being rejected by the compatibility window; a v6 record is outside the
// window and must fail closed. |
// TestManifestLegacyDataVersionZeroIsV1 保证数据版本字段出现之前的 v7-v8
// 记录按 BackupDataVersion 1 解释，而不是被兼容窗口拒绝；v6 记录在窗口之外，
// 必须失败关闭。
func TestManifestLegacyDataVersionZeroIsV1(t *testing.T) {
	rec := manifestRecordBytesForTest(0)
	for _, version := range []uint16{7, 8} {
		patched := append([]byte(nil), rec...)
		binary.LittleEndian.PutUint16(patched[mfOffVersion:], version)
		binary.LittleEndian.PutUint16(patched[mfOffDataVersion:], 0)
		fixManifestRecordCRCForTest(patched)
		got, err := decodeManifestRecord(patched)
		if err != nil {
			t.Fatalf("v%d record: %v", version, err)
		}
		if got.dataVersion != 1 {
			t.Fatalf("v%d dataVersion = %d, want 1", version, got.dataVersion)
		}
	}
	patched := append([]byte(nil), rec...)
	binary.LittleEndian.PutUint16(patched[mfOffVersion:], 6)
	binary.LittleEndian.PutUint16(patched[mfOffDataVersion:], 0)
	fixManifestRecordCRCForTest(patched)
	if _, err := decodeManifestRecord(patched); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("v6 record err = %v, want ErrUnsupported", err)
	}
}

// TestManifestMACFlagWithoutKeyFailsClosed ensures a shard claiming per-record
// authentication cannot be accepted as a CRC-only witness when no metadata key
// was configured. | TestManifestMACFlagWithoutKeyFailsClosed 保证未配置元数据
// 密钥时，声明逐记录认证的分片不会被当作仅 CRC 见证接受。
func TestManifestMACFlagWithoutKeyFailsClosed(t *testing.T) {
	dir := t.TempDir()
	writeManifestShardForTest(t, dir, manifestRecordBytesForTest(manifestFlagMAC))
	_, _, _, _, err := openManifest(dir, true, 1024, 0.5, 0o600, false, manifestAuth{})
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("openManifest err = %v, want ErrAuth", err)
	}
}

// TestSidecarUnknownFlagsFailsClosed ensures a CRC-valid sidecar with flag bits
// from a newer writer is ErrUnsupported instead of being silently rebuilt. |
// TestSidecarUnknownFlagsFailsClosed 保证带更新写入方 flag 位的 CRC 有效侧车
// 返回 ErrUnsupported，而不是被静默重建。
func TestSidecarUnknownFlagsFailsClosed(t *testing.T) {
	dir := t.TempDir()
	raw := encodeSidecar(&sidecar{
		seq: 1, baseLSN: 1, lastLSN: 1, recordCount: 1,
		segmentBytes: uint64(segmentHeaderSize), walID: [16]byte{1},
	})
	flags := binary.LittleEndian.Uint16(raw[idxOffFlags:])
	binary.LittleEndian.PutUint16(raw[idxOffFlags:], flags|(1<<9))
	binary.LittleEndian.PutUint32(raw[len(raw)-4:], checksum(raw[:len(raw)-4]))
	path := filepath.Join(dir, zeroPad20(1)+indexSuffix)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := sidecarVersionAt(path)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("sidecarVersionAt err = %v, want ErrUnsupported", err)
	}
}

// TestBackupSnapshotLegacyDataVersionZeroIsV1 ensures a v6-v8 snapshot whose
// reserved data-version slot is zero decodes as v1. |
// TestBackupSnapshotLegacyDataVersionZeroIsV1 保证保留数据版本槽为零的 v6-v8
// 快照按 v1 解码。
func TestBackupSnapshotLegacyDataVersionZeroIsV1(t *testing.T) {
	set := BackupSet{
		WalID: [16]byte{1}, CreatedNano: 1, FirstLSN: 1, LastLSN: 0,
		NextLSN: 1, NextSeq: 1, CommitSeq: 0, DataVersion: BackupDataVersion,
	}
	raw, err := EncodeBackupSet(set)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(raw[bsOffVersion:], 8)
	binary.LittleEndian.PutUint16(raw[bsOffReserved:], 0)
	binary.LittleEndian.PutUint32(raw[len(raw)-4:], checksum(raw[:len(raw)-4]))
	got, err := DecodeBackupSet(raw)
	if err != nil {
		t.Fatalf("DecodeBackupSet: %v", err)
	}
	if got.DataVersion != 1 {
		t.Fatalf("DataVersion = %d, want 1", got.DataVersion)
	}
}

// TestBackupSnapshotTornVersionIsCorrupt ensures a torn version byte is
// reported as corruption, not as an unsupported future format. |
// TestBackupSnapshotTornVersionIsCorrupt 保证撕裂的版本字节报告为损坏，而不是
// 不支持的未来格式。
func TestBackupSnapshotTornVersionIsCorrupt(t *testing.T) {
	raw, err := EncodeBackupSet(BackupSet{
		WalID: [16]byte{1}, FirstLSN: 1, LastLSN: 0, NextLSN: 1, NextSeq: 1,
		DataVersion: BackupDataVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Change the version without repairing the CRC. | 修改版本但不修复 CRC。
	binary.LittleEndian.PutUint16(raw[bsOffVersion:], 0x7fff)
	if _, err := DecodeBackupSet(raw); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("DecodeBackupSet err = %v, want ErrCorrupt", err)
	}
}

// countSegmentFiles returns the number of .wal files in dir. | countSegmentFiles
// 返回目录中的 .wal 文件数。
func countSegmentFiles(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if _, ok := parseSequence(e.Name(), segmentSuffix); ok {
			n++
		}
	}
	return n
}

// TestUnauthenticatedMetaCannotRetireAuthenticatedSegments reproduces the
// keyless deletion attack: with an authenticated MANIFEST present, deleting the
// anchor and replacing META with a CRC-only slot whose firstLSN equals nextLSN
// must not retire any sealed segment. |
// TestUnauthenticatedMetaCannotRetireAuthenticatedSegments 复现无密钥删除攻击：
// 已认证 MANIFEST 存在时，删除锚点并把 META 替换为 firstLSN 等于 nextLSN 的仅
// CRC 槽，绝不能退休任何封段。
func TestUnauthenticatedMetaCannotRetireAuthenticatedSegments(t *testing.T) {
	dir := t.TempDir()
	ring, err := NewKeyRing(1, Key{ID: 1, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x11}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	opts := []Option{WithSegmentMaxBytes(1024), WithEncryption(ring), WithMetadataMAC(true)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		if _, err := w.Append(t.Context(), Record{Data: bytes.Repeat([]byte{byte(i)}, 256)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	before := countSegmentFiles(t, dir)
	if before < 2 {
		t.Fatalf("test needs sealed segments, got %d", before)
	}
	// Read the final authenticated META, then write it back as a CRC-only slot
	// with the whole log marked truncated. | 读取最终已认证 META，再以仅 CRC 槽
	// 写回，并把整个日志标记为已截断。
	anchorMAC, err := metadataMACForOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := openMetaStore(dir, 0o600, anchorMAC)
	if err != nil {
		t.Fatal(err)
	}
	st := ms.state
	st.firstLSN = st.nextLSN
	st.generation++
	st.flags &^= metaFlagAuthenticated
	var slot [metaSlotSize]byte
	encodeMetaSlot(slot[:], st)
	var forged [metaSlotSize * 2]byte
	copy(forged[:metaSlotSize], slot[:])
	copy(forged[metaSlotSize:], slot[:])
	for _, name := range []string{metaFileName, metaMirrorName} {
		if err := os.WriteFile(filepath.Join(dir, name), forged[:], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(anchorPath(dir)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	w, err = Open(dir, opts...)
	if err != nil {
		t.Fatalf("reopen after forged META: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if after := countSegmentFiles(t, dir); after != before {
		t.Fatalf("forged META retired segments: %d -> %d", before, after)
	}
}

// TestEmptyActiveSegmentOldVersionUpgraded ensures a writable open rewrites an
// empty last segment header at the current format version before appending new
// records. | TestEmptyActiveSegmentOldVersionUpgraded 保证可写打开在追加新记录
// 前把空末段头重写为当前格式版本。
func TestEmptyActiveSegmentOldVersionUpgraded(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(t.Context(), Record{Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	nextBase := w.LastLSN() + 1
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen and close to leave an empty active segment after the sealed one. |
	// 重新打开再关闭，在封段之后留下一个空活动段。
	w, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []uint64
	for _, e := range entries {
		if seq, ok := parseSequence(e.Name(), segmentSuffix); ok {
			seqs = append(seqs, seq)
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	last := seqs[len(seqs)-1]
	raw, err := os.ReadFile(segmentPath(dir, last))
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := decodeSegmentHeader(raw[:segmentHeaderSize])
	if err != nil {
		t.Fatal(err)
	}
	// Create the empty active segment a writable open would append to, then
	// downgrade its header to an old version. | 创建可写打开将追加的空活动段，并把
	// 其段头降级为旧版本。
	seg, err := createSegmentFile(dir, last+1, nextBase, hdr.walID, 0o600, 0)
	if err != nil {
		t.Fatal(err)
	}
	seg.closeWriter()
	path := segmentPath(dir, last+1)
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != int(segmentHeaderSize) {
		t.Fatalf("last segment is %d bytes, want an empty header", len(raw))
	}
	binary.LittleEndian.PutUint16(raw[segOffVersion:], 8)
	binary.LittleEndian.PutUint32(raw[segOffCRC:], checksum(raw[:segmentCRCOffset]))
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	w, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(t.Context(), Record{Data: []byte("y")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(raw[segOffVersion:]); got != FormatVersion {
		t.Fatalf("last segment version = %d, want %d", got, FormatVersion)
	}
}
