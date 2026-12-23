package wal

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestFormatVersionPolicy pins the unified version rule: one version sequence,
// a three-minor-version read window, writers at the highest version, and a
// fail-closed result outside the window or without the unified marker. |
// TestFormatVersionPolicy 固定统一版本规则：单一版本序列、向前 3 个小版本读取窗口、
// 写方使用最高版本，窗口外或缺少统一标记一律失败关闭。
func TestFormatVersionPolicy(t *testing.T) {
	if FormatVersion < MinCompatibleFormatVersion {
		t.Fatalf("FormatVersion %d is below the minimum %d", FormatVersion, MinCompatibleFormatVersion)
	}
	if FormatVersion-MinCompatibleFormatVersion != FormatCompatibilityWindow {
		t.Fatalf("compatibility window = %d, want %d",
			FormatVersion-MinCompatibleFormatVersion, FormatCompatibilityWindow)
	}
	if err := checkFormatVersion(FormatVersion, formatFlagUnified); err != nil {
		t.Fatalf("current version rejected: %v", err)
	}
	if err := checkFormatVersion(MinCompatibleFormatVersion, formatFlagUnified); err != nil {
		t.Fatalf("oldest compatible version rejected: %v", err)
	}
	if err := checkFormatVersion(MinCompatibleFormatVersion-1, formatFlagUnified); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("below-window version err = %v, want ErrUnsupported", err)
	}
	if err := checkFormatVersion(FormatVersion+1, formatFlagUnified); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("future version err = %v, want ErrUnsupported", err)
	}
	if err := checkFormatVersion(FormatVersion, 0); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("pre-unification artifact err = %v, want ErrUnsupported", err)
	}
	// Backup data semantics have their own version and the same window. |
	// 备份数据语义有独立版本，并使用同样的窗口。
	if err := checkBackupDataVersion(BackupDataVersion); err != nil {
		t.Fatalf("current backup data version rejected: %v", err)
	}
	if err := checkBackupDataVersion(MinCompatibleBackupDataVersion()); err != nil {
		t.Fatalf("oldest compatible backup data version rejected: %v", err)
	}
	if err := checkBackupDataVersion(MinCompatibleBackupDataVersion() - 1); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("below-window backup data version err = %v, want ErrUnsupported", err)
	}
	if err := checkBackupDataVersion(BackupDataVersion + 1); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("future backup data version err = %v, want ErrUnsupported", err)
	}
}

// TestAuthenticatedWritersEmitUnifiedVersion verifies the MAC variants of every
// artifact carry the same versions and unified marker as the plaintext paths. |
// TestAuthenticatedWritersEmitUnifiedVersion 验证每个产物的 MAC 变体与明文路径
// 携带相同的版本与统一标记。
func TestAuthenticatedWritersEmitUnifiedVersion(t *testing.T) {
	key := metadataTestKey(0x5A)
	o := defaultOptions()
	o.metadataKey = append([]byte(nil), key...)
	o.metadataMAC = true
	mac, err := newMetadataMAC(&o)
	if err != nil {
		t.Fatal(err)
	}
	defer mac.close()

	var meta [metaSlotSize]byte
	if err := encodeMetaSlotMAC(meta[:], metaState{
		generation: 1, nextSeq: 1, nextLSN: 1, firstLSN: 1, walID: [16]byte{1},
	}, mac); err != nil {
		t.Fatal(err)
	}
	checkMetaArtifact(t, "MAC META", meta[:])

	if _, err := encodeAnchorMAC(anchorState{
		generation: 1, nextSeq: 1, nextLSN: 1, firstLSN: 1, walID: [16]byte{1},
	}, mac); err != nil {
		t.Fatal(err)
	}
	anc, err := encodeAnchorMAC(anchorState{
		generation: 1, nextSeq: 1, nextLSN: 1, firstLSN: 1, walID: [16]byte{1},
	}, mac)
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(anc[ancOffVersion:]); v != FormatVersion {
		t.Fatalf("MAC anchor version = %d", v)
	}
	if f := binary.LittleEndian.Uint16(anc[ancOffFlags:]); f&formatFlagUnified == 0 {
		t.Fatalf("MAC anchor flags 0x%04x lack the unified marker", f)
	}

	var tail [hwmSlotSize]byte
	if err := encodeHWMState(tail[:], hwmState{
		generation: 1, firstLSN: 1, nextLSN: 1, walID: [16]byte{1},
	}, mac, 0); err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(tail[8:]); v != FormatVersion {
		t.Fatalf("MAC TAIL version = %d", v)
	}
	if f := binary.LittleEndian.Uint16(tail[10:]); f&formatFlagUnified == 0 {
		t.Fatalf("MAC TAIL flags 0x%04x lack the unified marker", f)
	}

	sc := &sidecar{
		seq: 1, baseLSN: 1, lastLSN: 1, recordCount: 1, segmentBytes: 128,
		walID: [16]byte{1}, hasKeyIndex: true, keyIndexComplete: true,
		keyIndex: map[string][]uint64{"k": {1}},
		sparse:   []sparseEntry{{lsn: 1, offset: 64}},
	}
	macSidecar, err := encodeSidecarMAC(sc, mac, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(macSidecar[idxOffVersion:]); v != FormatVersion {
		t.Fatalf("MAC sidecar version = %d", v)
	}
	if f := binary.LittleEndian.Uint16(macSidecar[idxOffFlags:]); f&formatFlagUnified == 0 || f&sidecarFlagMAC == 0 {
		t.Fatalf("MAC sidecar flags 0x%04x", f)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "2.bak")
	if err := writeBackupMarker(path, [16]byte{2}, SegmentMeta{
		Seq: 1, SegmentCRC: 3, WalID: [16]byte{1},
	}, 0o600, mac, 0); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(data[8:]); v != FormatVersion {
		t.Fatalf("MAC marker version = %d", v)
	}
	if f := binary.LittleEndian.Uint16(data[backupOffFlags:]); f&formatFlagUnified == 0 || f&backupFlagMAC == 0 {
		t.Fatalf("MAC marker flags 0x%04x", f)
	}
	if v := binary.LittleEndian.Uint16(data[backupOffDataVer:]); v != BackupDataVersion {
		t.Fatalf("MAC marker data version = %d", v)
	}

	set := backupSetCodecBaseForTest()
	set.macKey = append([]byte(nil), key...)
	snap, err := EncodeBackupSet(set)
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(snap[bsOffVersion:]); v != FormatVersion {
		t.Fatalf("MAC snapshot version = %d", v)
	}
	if f := binary.LittleEndian.Uint16(snap[bsOffFlags:]); f&formatFlagUnified == 0 || f&metaFlagAuthenticated == 0 {
		t.Fatalf("MAC snapshot flags 0x%04x", f)
	}
	if v := binary.LittleEndian.Uint16(snap[bsOffReserved:]); v != BackupDataVersion {
		t.Fatalf("MAC snapshot data version = %d", v)
	}
}

// TestStatsReportsFormatVersions verifies operators can compare the format and
// backup data versions across replicas after an upgrade. |
// TestStatsReportsFormatVersions 验证运维可在升级后跨副本比较格式版本与备份数据版本。
func TestStatsReportsFormatVersions(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	stats := w.Stats()
	if stats.FormatVersion != FormatVersion {
		t.Fatalf("Stats.FormatVersion = %d, want %d", stats.FormatVersion, FormatVersion)
	}
	if stats.BackupDataVersion != BackupDataVersion {
		t.Fatalf("Stats.BackupDataVersion = %d, want %d", stats.BackupDataVersion, BackupDataVersion)
	}
}

// TestWritersEmitUnifiedVersion verifies every on-disk artifact writes the same
// version and the unified marker. | TestWritersEmitUnifiedVersion 验证每个磁盘
// 产物都写入同一个版本与统一标记。
func TestWritersEmitUnifiedVersion(t *testing.T) {
	// Segment header. | 分段头。
	var seg [segmentHeaderSize]byte
	encodeSegmentHeader(seg[:], segmentHeader{seq: 1, baseLSN: 1, walID: [16]byte{1}})
	if v := binary.LittleEndian.Uint16(seg[segOffVersion:]); v != FormatVersion {
		t.Fatalf("segment version = %d, want %d", v, FormatVersion)
	}
	if f := binary.LittleEndian.Uint16(seg[segOffFlags:]); f&formatFlagUnified == 0 {
		t.Fatalf("segment flags 0x%04x lack the unified marker", f)
	}

	// MANIFEST record. | MANIFEST 记录。
	var man [manifestHeaderSize]byte
	encodeManifestRecord(man[:], manifestRecord{
		kind: manifestKindSegment, seq: 1, baseLSN: 1, lastLSN: 1, walID: [16]byte{1},
	})
	if v := binary.LittleEndian.Uint16(man[mfOffVersion:]); v != FormatVersion {
		t.Fatalf("manifest version = %d, want %d", v, FormatVersion)
	}
	if man[mfOffFlags]&manifestFlagUnified == 0 {
		t.Fatalf("manifest flags 0x%02x lack the unified marker", man[mfOffFlags])
	}

	// META slot (both plaintext and authenticated). | META 槽（明文与已认证）。
	var meta [metaSlotSize]byte
	encodeMetaSlot(meta[:], metaState{generation: 1, nextSeq: 1, nextLSN: 1, firstLSN: 1, walID: [16]byte{1}})
	checkMetaArtifact(t, "plaintext META", meta[:])

	// Recovery anchor. | 恢复锚点。
	anc := encodeAnchor(anchorState{
		generation: 1, nextSeq: 1, nextLSN: 1, firstLSN: 1, walID: [16]byte{1},
	})
	if v := binary.LittleEndian.Uint16(anc[ancOffVersion:]); v != FormatVersion {
		t.Fatalf("anchor version = %d, want %d", v, FormatVersion)
	}
	if f := binary.LittleEndian.Uint16(anc[ancOffFlags:]); f&formatFlagUnified == 0 {
		t.Fatalf("anchor flags 0x%04x lack the unified marker", f)
	}

	// TAIL slot. | TAIL 槽。
	var tail [hwmSlotSize]byte
	if err := encodeHWMState(tail[:], hwmState{
		generation: 1, firstLSN: 1, nextLSN: 1, walID: [16]byte{1},
	}, nil, 0); err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(tail[8:]); v != FormatVersion {
		t.Fatalf("TAIL version = %d, want %d", v, FormatVersion)
	}
	if f := binary.LittleEndian.Uint16(tail[10:]); f&formatFlagUnified == 0 {
		t.Fatalf("TAIL flags 0x%04x lack the unified marker", f)
	}

	// Sidecar (plaintext and authenticated). | 侧车（明文与已认证）。
	sc := &sidecar{
		seq: 1, baseLSN: 1, lastLSN: 1, recordCount: 1, segmentBytes: 128,
		walID: [16]byte{1}, hasKeyIndex: true, keyIndexComplete: true,
		keyIndex: map[string][]uint64{"k": {1}},
		sparse:   []sparseEntry{{lsn: 1, offset: 64}},
	}
	plain := encodeSidecar(sc)
	if v := binary.LittleEndian.Uint16(plain[idxOffVersion:]); v != FormatVersion {
		t.Fatalf("sidecar version = %d, want %d", v, FormatVersion)
	}
	if f := binary.LittleEndian.Uint16(plain[idxOffFlags:]); f&formatFlagUnified == 0 || f&sidecarFlagMAC != 0 {
		t.Fatalf("plaintext sidecar flags 0x%04x", f)
	}

	// Backup marker. | 备份标记。
	dir := t.TempDir()
	path := filepath.Join(dir, "1.bak")
	if err := writeBackupMarker(path, [16]byte{2}, SegmentMeta{
		Seq: 1, SegmentCRC: 3, WalID: [16]byte{1},
	}, 0o600, nil, 0); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(data[8:]); v != FormatVersion {
		t.Fatalf("backup marker version = %d, want %d", v, FormatVersion)
	}
	if f := binary.LittleEndian.Uint16(data[backupOffFlags:]); f&formatFlagUnified == 0 {
		t.Fatalf("backup marker flags 0x%04x lack the unified marker", f)
	}
	if v := binary.LittleEndian.Uint16(data[backupOffDataVer:]); v != BackupDataVersion {
		t.Fatalf("backup marker data version = %d, want %d", v, BackupDataVersion)
	}

	// BACKUP.snap. | BACKUP.snap。
	set := backupSetCodecBaseForTest()
	snap, err := EncodeBackupSet(set)
	if err != nil {
		t.Fatal(err)
	}
	if v := binary.LittleEndian.Uint16(snap[bsOffVersion:]); v != FormatVersion {
		t.Fatalf("BACKUP.snap version = %d, want %d", v, FormatVersion)
	}
	if f := binary.LittleEndian.Uint16(snap[bsOffFlags:]); f&formatFlagUnified == 0 || f&metaFlagAuthenticated != 0 {
		t.Fatalf("plaintext BACKUP.snap flags 0x%04x", f)
	}
	if v := binary.LittleEndian.Uint16(snap[bsOffReserved:]); v != BackupDataVersion {
		t.Fatalf("BACKUP.snap data version = %d, want %d", v, BackupDataVersion)
	}
	decoded, err := DecodeBackupSet(snap)
	if err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if decoded.DataVersion != BackupDataVersion {
		t.Fatalf("decoded data version = %d, want %d", decoded.DataVersion, BackupDataVersion)
	}
}

// TestBackupDataVersionWriterRejectsMismatch verifies a writer never relabels
// a data set with a different semantics version. |
// TestBackupDataVersionWriterRejectsMismatch 验证写方绝不用不同语义版本重新标记
// 数据集。
func TestBackupDataVersionWriterRejectsMismatch(t *testing.T) {
	set := backupSetCodecBaseForTest()
	set.DataVersion = BackupDataVersion + 1
	if _, err := EncodeBackupSet(set); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("future data version encode err = %v, want ErrUnsupported", err)
	}
	set.DataVersion = BackupDataVersion
	if _, err := EncodeBackupSet(set); err != nil {
		t.Fatalf("current data version encode: %v", err)
	}
}

// TestBackupDataVersionWindow verifies restore rejects snapshots whose data
// semantics are outside the window while accepting the oldest one. |
// TestBackupDataVersionWindow 验证恢复拒绝数据语义在窗口外的快照，并接受窗口最旧值。
func TestBackupDataVersionWindow(t *testing.T) {
	data, err := EncodeBackupSet(backupSetCodecBaseForTest())
	if err != nil {
		t.Fatal(err)
	}
	withVersion := func(v uint16) []byte {
		cp := append([]byte(nil), data...)
		binary.LittleEndian.PutUint16(cp[bsOffReserved:], v)
		body := cp[:len(cp)-backupSnapshotTrailer]
		binary.LittleEndian.PutUint32(cp[len(cp)-backupSnapshotTrailer:], checksum(body))
		return cp
	}
	if _, err := DecodeBackupSet(withVersion(MinCompatibleBackupDataVersion())); err != nil {
		t.Fatalf("oldest compatible data version rejected: %v", err)
	}
	for _, v := range []uint16{0, MinCompatibleBackupDataVersion() - 1, BackupDataVersion + 1} {
		if _, err := DecodeBackupSet(withVersion(v)); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("data version %d err = %v, want ErrUnsupported", v, err)
		}
	}
}

func checkMetaArtifact(t *testing.T, what string, slot []byte) {
	t.Helper()
	if v := binary.LittleEndian.Uint16(slot[metaOffVersion:]); v != FormatVersion {
		t.Fatalf("%s version = %d, want %d", what, v, FormatVersion)
	}
	if f := binary.LittleEndian.Uint16(slot[metaOffFlags:]); f&formatFlagUnified == 0 {
		t.Fatalf("%s flags 0x%04x lack the unified marker", what, f)
	}
}
