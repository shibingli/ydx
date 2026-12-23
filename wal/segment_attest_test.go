package wal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// deleteAttestations removes every .att file in dir. | deleteAttestations 删除目录中的全部 .att。
func deleteAttestations(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), attestSuffix); !ok {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
		n++
	}
	return n
}

// clearAttestedFlagMeta rewrites both authenticated META files without the
// sticky attestation bit so a test can exercise the migration path. |
// clearAttestedFlagMeta 重写两个已认证 META 文件并清除粘性认证位，供测试迁移路径。
func clearAttestedFlagMeta(t *testing.T, dir string, derived []byte) {
	t.Helper()
	for _, name := range []string{metaFileName, metaMirrorName} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for off := 0; off+metaSlotSize <= len(data); off += metaSlotSize {
			slot := data[off : off+metaSlotSize]
			if string(slot[metaOffMagic:metaOffMagic+8]) != metaMagic {
				continue
			}
			flags := binary.LittleEndian.Uint16(slot[metaOffFlags:])
			flags &^= metaFlagAttested
			binary.LittleEndian.PutUint16(slot[metaOffFlags:], flags)
			tag := hmacSHA256(derived, metadataMACDomainMeta, slot[:metaMACOffset])
			copy(slot[metaMACOffset:metaMACOffset+metaMACSize], tag[:metaMACSize])
			binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Remove(anchorPath(dir))
}

// attestationNames returns the .att files in dir. | attestationNames 返回目录中的 .att 文件。
func attestationNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), attestSuffix); ok {
			names = append(names, e.Name())
		}
	}
	return names
}

// TestSegmentAttestationLifecycle verifies a metadata-key WAL attests every
// durably sealed segment, publishes the sticky flag, and fails closed when an
// attestation is missing or altered. |
// TestSegmentAttestationLifecycle 验证启用元数据密钥的 WAL 认证每个已持久封印的
// 分段、发布粘性标志，并在认证缺失或被改动时失败关闭。
func TestSegmentAttestationLifecycle(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	opts := []Option{
		WithMetadataKey(key), WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20),
	}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Data: bytes.Repeat([]byte{'a'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	atts := attestationNames(t, dir)
	if len(atts) == 0 {
		t.Fatal("no sealed segment was attested")
	}
	derived, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	mac := &metadataMAC{explicit: derived, candidates: [][]byte{derived}, enabled: true}
	for _, name := range atts {
		seq, _ := parseSequence(name, attestSuffix)
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		a, err := decodeSegmentAttestation(data, mac)
		if err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
		if a.seq != seq || a.size < uint64(segmentHeaderSize) {
			t.Fatalf("attestation %s has seq %d size %d", name, a.seq, a.size)
		}
	}
	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("reopen attested directory: %v", err)
	}
	if !w2.attested {
		t.Fatal("reopen did not recover the sticky attestation flag")
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(dir, atts[0])
	original, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	original[attOffHMAC] ^= 0x01
	if err := os.WriteFile(victim, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, opts...); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open with a tampered .att err = %v, want ErrAuth", err)
	}
	if err := os.WriteFile(victim, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(victim); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, opts...); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open with a missing .att err = %v, want ErrAuth", err)
	}
}

// TestSegmentAttestationMigration verifies a directory whose flag was lost (for
// example after migrating v9 metadata) is attested by a writable Open, while a
// read-only Open neither rewrites nor requires the files. |
// TestSegmentAttestationMigration 验证认证标志丢失（例如迁移 v9 元数据后）的目录
// 由可写 Open 建立认证，而只读 Open 既不重写也不要求这些文件。
func TestSegmentAttestationMigration(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	opts := []Option{
		WithMetadataKey(key), WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20),
	}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Data: bytes.Repeat([]byte{'b'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	attestedBefore := len(attestationNames(t, dir))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if attestedBefore == 0 {
		t.Fatal("fixture sealed no segment")
	}
	removed := deleteAttestations(t, dir)
	if removed < attestedBefore {
		t.Fatalf("removed %d attestations, had %d", removed, attestedBefore)
	}
	derived, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	clearAttestedFlagMeta(t, dir, derived)

	ro, err := Open(dir, append(append([]Option(nil), opts...), WithReadOnly(true))...)
	if err != nil {
		t.Fatalf("read-only Open without attestations: %v", err)
	}
	if err := ro.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(attestationNames(t, dir)); got != 0 {
		t.Fatalf("read-only Open wrote %d attestations", got)
	}

	rw, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	if !rw.attested {
		t.Fatal("writable Open did not publish the attestation flag")
	}
	if _, err := rw.Read(1); err != nil {
		t.Fatalf("read after migration: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	if got := len(attestationNames(t, dir)); got != removed {
		t.Fatalf("migrated attestations = %d, want %d", got, removed)
	}
	// A second writable Open must leave the files byte-identical. |
	// 第二次可写打开必须保持文件字节不变。
	before, err := os.ReadFile(filepath.Join(dir, attestationNames(t, dir)[0]))
	if err != nil {
		t.Fatal(err)
	}
	rw2, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := rw2.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir, attestationNames(t, dir)[0]))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("clean reopen rewrote an attestation")
	}
}

// TestSegmentAttestationKeyRotation verifies SetActiveKey re-signs .att so the
// previous key can be retired. | TestSegmentAttestationKeyRotation 验证
// SetActiveKey 重签 .att，使旧密钥可以退役。
func TestSegmentAttestationKeyRotation(t *testing.T) {
	dir := t.TempDir()
	ring12, err := NewKeyRing(1,
		Key{ID: 1, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x11}, 32)},
		Key{ID: 2, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x22}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	opts := []Option{WithSegmentMaxBytes(240), WithEncryption(ring12), WithMetadataMAC(true)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Data: bytes.Repeat([]byte{'c'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.SetActiveKey(2); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	atts := attestationNames(t, dir)
	if len(atts) == 0 {
		t.Fatal("no attestations after rotation")
	}
	for _, name := range atts {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := binary.LittleEndian.Uint32(data[attOffKeyID:]); got != 2 {
			t.Fatalf("%s keyID = %d after rotation, want 2", name, got)
		}
	}
	only2, err := NewKeyRing(2, Key{ID: 2, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x22}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir, WithSegmentMaxBytes(240), WithEncryption(only2), WithMetadataMAC(true))
	if err != nil {
		t.Fatalf("Open after retiring the old key: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestOrphanAttestationWithoutSealedMetadataIgnored verifies the crash window
// between the .att write and the sidecar/MANIFEST seal: an unsealed segment
// with no sidecar is rescanned and its orphan .att is not treated as evidence
// of a sealed segment. |
// TestOrphanAttestationWithoutSealedMetadataIgnored 验证 .att 写入与侧车/MANIFEST
// 封印之间的崩溃窗口：没有侧车的未封印分段会被重扫，孤儿 .att 不会被当作封段证据。
func TestOrphanAttestationWithoutSealedMetadataIgnored(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	opts := []Option{WithMetadataKey(key), WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if _, err := w.Append(context.Background(), Record{Data: bytes.Repeat([]byte{'i'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// Remove the MANIFEST so recovery scans the directory, then drop the newest
	// segment's sidecar while keeping its .att. | 删除 MANIFEST 让恢复扫描目录，
	// 再删除最新分段的侧车但保留其 .att。
	if err := os.RemoveAll(filepath.Join(dir, manifestDirName)); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var newest uint64
	for _, e := range entries {
		if seq, ok := parseSequence(e.Name(), segmentSuffix); ok && seq > newest {
			newest = seq
		}
	}
	if err := os.Remove(sidecarPath(dir, newest)); err != nil {
		t.Fatal(err)
	}
	rw, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open with an orphan .att: %v", err)
	}
	if _, err := rw.Read(1); err != nil {
		t.Fatalf("read after orphan .att recovery: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestSegmentAttestationBackupRestore verifies backup carries .att and restore
// regenerates it under the restore key. |
// TestSegmentAttestationBackupRestore 验证备份携带 .att，恢复在恢复密钥下重新生成。
func TestSegmentAttestationBackupRestore(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	src, backupDir := t.TempDir(), t.TempDir()
	opts := []Option{
		WithMetadataKey(key), WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20),
		WithBackup(DirBackup(backupDir)), WithBackupWorkers(1),
	}
	w, err := Open(src, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte{'d'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.BackupNow(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if len(attestationNames(t, backupDir)) == 0 {
		t.Fatal("backup target received no .att")
	}
	dst := filepath.Join(t.TempDir(), "restored")
	rw, err := RestoreBackup(ctx, backupDir, dst, WithMetadataKey(key))
	if err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	atts := attestationNames(t, dst)
	if len(atts) == 0 {
		t.Fatal("restored directory has no .att")
	}
	ro, err := Open(dst, WithMetadataKey(key), WithReadOnly(true))
	if err != nil {
		t.Fatalf("read-only Open of restored directory: %v", err)
	}
	if !ro.attested {
		t.Fatal("restored directory did not recover the attestation flag")
	}
	if err := ro.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestSegmentAttestationEmptyHeaderOnly verifies an empty sealed segment can be
// attested by its header alone. | TestSegmentAttestationEmptyHeaderOnly 验证空封段
// 可以仅凭头部建立认证。
func TestSegmentAttestationEmptyHeaderOnly(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	derived, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	mac := &metadataMAC{explicit: derived, candidates: [][]byte{derived}, enabled: true}
	a := segmentAttestation{seq: 1, baseLSN: 1, size: uint64(segmentHeaderSize), walID: [16]byte{1}}
	data, err := encodeSegmentAttestation(a, mac)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeSegmentAttestation(data, mac)
	if err != nil {
		t.Fatal(err)
	}
	if got.size != uint64(segmentHeaderSize) || got.seq != 1 {
		t.Fatalf("decoded empty attestation = %+v", got)
	}
}

// TestBackupSegmentHMACRejectsTamper verifies the v3 segment tag covers the
// complete segment bytes. | TestBackupSegmentHMACRejectsTamper 验证 v3 分段标签
// 覆盖完整分段字节。
func TestBackupSegmentHMACRejectsTamper(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	opts := []Option{WithMetadataKey(key), WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte{'e'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	var meta SegmentMeta
	var path string
	for _, seg := range w.segments {
		if seg.currentState() == segmentSealed {
			seg.metaMu.RLock()
			meta = SegmentMeta{Seq: seg.seq, BaseLSN: seg.baseLSN, LastLSN: seg.lastLSN,
				Bytes: uint64(seg.size), SegmentCRC: seg.crc, WalID: seg.walID}
			seg.metaMu.RUnlock()
			path = seg.path
			break
		}
	}
	if path == "" {
		t.Fatal("no sealed segment")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	derived, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	mac := &metadataMAC{explicit: derived, candidates: [][]byte{derived}, enabled: true}
	tag, err := segmentFileHMAC(ctx, path, meta, derived)
	if err != nil {
		t.Fatal(err)
	}
	meta.SegmentHMAC = tag
	if err := verifyBackupSegmentHMACFile(ctx, path, meta, mac); err != nil {
		t.Fatalf("valid segment tag rejected: %v", err)
	}
	meta.SegmentHMAC[0] ^= 0x01
	if err := verifyBackupSegmentHMACFile(ctx, path, meta, mac); !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered segment tag err = %v, want ErrAuth", err)
	}
}

// TestRestoreRequiresSegmentHMAC verifies an authenticated restore refuses a
// snapshot whose entries carry no segment HMAC unless the caller explicitly
// allows legacy segments. | TestRestoreRequiresSegmentHMAC 验证已认证恢复拒绝没有
// 分段 HMAC 的快照，除非调用方显式允许旧分段。
func TestRestoreRequiresSegmentHMAC(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	src, backupDir := t.TempDir(), t.TempDir()
	opts := []Option{
		WithMetadataKey(key), WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20),
		WithBackup(DirBackup(backupDir)), WithBackupWorkers(1),
	}
	w, err := Open(src, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(ctx, Record{Data: bytes.Repeat([]byte{'f'}, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.BackupNow(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(backupDir, backupSnapshotName)
	data, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a v2 snapshot: zero every segment HMAC and relabel the data
	// version, then re-authenticate the snapshot bytes with the metadata key. |
	// 模拟 v2 快照：清零每个分段 HMAC、重标数据版本，再用元数据密钥重新认证快照字节。
	derived, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	segCount := int(binary.LittleEndian.Uint32(data[bsOffSegmentCount:]))
	off := int(backupSnapshotHeaderSize)
	for i := 0; i < segCount; i++ {
		for j := 0; j < 32; j++ {
			data[off+backupSegmentHMACOffset+j] = 0
		}
		off += backupSegmentEntrySize
	}
	binary.LittleEndian.PutUint16(data[bsOffReserved:], 2)
	resealAuthenticatedSnapshotForTest(t, data, derived)
	if err := os.WriteFile(snapPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "refused")
	rw, err := RestoreBackup(ctx, backupDir, dst, WithMetadataKey(key))
	if rw != nil {
		_ = rw.Close()
	}
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("restore without segment HMAC err = %v, want ErrAuth", err)
	}
	dst2 := filepath.Join(t.TempDir(), "allowed")
	rw2, err := RestoreBackup(ctx, backupDir, dst2,
		WithMetadataKey(key), WithAllowLegacyBackupSegments(true))
	if err != nil {
		t.Fatalf("explicit legacy restore: %v", err)
	}
	if err := rw2.Close(); err != nil {
		t.Fatal(err)
	}
	if len(attestationNames(t, dst2)) == 0 {
		t.Fatal("legacy restore did not regenerate .att")
	}
}

// resealAuthenticatedSnapshotForTest recomputes the trailing CRC and the
// snapshot HMAC after a hostile patch. |
// resealAuthenticatedSnapshotForTest 在恶意篡改后重新计算尾部 CRC 与快照 HMAC。
func resealAuthenticatedSnapshotForTest(t *testing.T, data, key []byte) {
	t.Helper()
	body := data[:len(data)-backupSnapshotTrailer-backupSnapshotMACSize]
	binary.LittleEndian.PutUint32(data[len(data)-backupSnapshotTrailer-backupSnapshotMACSize:], checksum(body))
	tag := hmacSHA256(key, metadataMACDomainBackup, data[:len(data)-backupSnapshotMACSize])
	copy(data[len(data)-backupSnapshotMACSize:], tag[:backupSnapshotMACSize])
	if !hmac.Equal(tag[:backupSnapshotMACSize], data[len(data)-backupSnapshotMACSize:]) {
		t.Fatal("snapshot reseal did not verify")
	}
}
