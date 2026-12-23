package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestMetadataMACRejectsWholeSlotDowngrade reproduces the case where every META
// slot is replaced with a self-consistent CRC-only v2 slot. Without an
// authenticated witness Open must fail before recovery can retire segments. |
// TestMetadataMACRejectsWholeSlotDowngrade 复现把全部 META 槽替换为自洽的仅 CRC
// v2 槽。没有已认证见证时 Open 必须在恢复删除分段之前失败。
func TestMetadataMACRejectsWholeSlotDowngrade(t *testing.T) {
	key := metadataTestKey(0xD1)
	dir := t.TempDir()
	w, err := Open(dir, WithMetadataKey(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("keep-me")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Forge every slot: clear the authenticated flag and MAC, downgrade the
	// version, raise firstLSN, and recompute the CRC so each slot is internally
	// consistent. | 伪造全部槽：清除已认证标志与 MAC、降级版本、抬高 firstLSN，
	// 并重算 CRC，使每个槽内部自洽。
	_, raw, off, _ := topMetaSlot(t, dir)
	slot := append([]byte(nil), raw[off:off+metaSlotSize]...)
	binary.LittleEndian.PutUint16(slot[metaOffVersion:], FormatVersion)
	flags := binary.LittleEndian.Uint16(slot[metaOffFlags:]) &^ metaFlagAuthenticated
	binary.LittleEndian.PutUint16(slot[metaOffFlags:], flags)
	binary.LittleEndian.PutUint64(slot[metaOffFirstLSN:], 2)
	clear(slot[metaMACOffset : metaMACOffset+metaMACSize])
	binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
	forged := make([]byte, metaFileSize)
	copy(forged[:metaSlotSize], slot)
	copy(forged[metaSlotSize:], slot)
	for _, name := range []string{metaFileName, metaMirrorName} {
		if err := os.WriteFile(filepath.Join(dir, name), forged, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	segment := filepath.Join(dir, "00000000000000000001.wal")
	if _, err := os.Stat(segment); err != nil {
		t.Fatalf("segment missing before Open: %v", err)
	}

	if _, err := Open(dir, WithMetadataKey(key)); !errors.Is(err, ErrAuth) && !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open forged downgrade err = %v, want ErrAuth/ErrCorrupt", err)
	}
	if _, err := os.Stat(segment); err != nil {
		t.Fatalf("Open retired the live segment before authentication: %v", err)
	}
}

// TestDurableHighWaterTailOnlyRollbackRejected verifies that deleting every
// data and metadata file while leaving TAIL cannot silently restart at LSN 1. |
// TestDurableHighWaterTailOnlyRollbackRejected 验证删除全部数据与元数据文件但保留
// TAIL 时不能静默从 LSN 1 重新开始。
func TestDurableHighWaterTailOnlyRollbackRejected(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := w.Append(context.Background(), Record{Data: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == hwmFileName {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir, WithDurableHighWater(true)); !errors.Is(err, ErrLSNRollback) {
		t.Fatalf("Open with TAIL-only rollback err = %v, want ErrLSNRollback", err)
	}
	reset, err := Open(dir, WithDurableHighWater(true), WithResetStaleHighWater(true))
	if err != nil {
		t.Fatalf("Open with explicit reset: %v", err)
	}
	defer reset.Close()
	lsn, err := reset.Append(context.Background(), Record{Data: []byte("new")})
	if err != nil {
		t.Fatal(err)
	}
	if lsn != 1 {
		t.Fatalf("reset append lsn = %d, want 1", lsn)
	}
}

// TestRestoreRejectsUnauthenticatedBackupWithKey verifies that supplying a
// metadata key rejects a CRC-only v1 BACKUP.snap instead of trusting it. |
// TestRestoreRejectsUnauthenticatedBackupWithKey 验证提供元数据密钥时拒绝仅 CRC 的
// v1 BACKUP.snap，而不是信任它。
func TestRestoreRejectsUnauthenticatedBackupWithKey(t *testing.T) {
	data, err := EncodeBackupSet(backupSetCodecBaseForTest())
	if err != nil {
		t.Fatal(err)
	}
	key := metadataTestKey(0xA7)
	if _, err := DecodeBackupSetWithMetadataKey(data, key); !errors.Is(err, ErrAuth) {
		t.Fatalf("DecodeBackupSetWithMetadataKey err = %v, want ErrAuth", err)
	}
	backupDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(backupDir, backupSnapshotName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreDirWithMetadataKey(context.Background(), backupDir, filepath.Join(t.TempDir(), "restored"), key); !errors.Is(err, ErrAuth) {
		t.Fatalf("RestoreDirWithMetadataKey err = %v, want ErrAuth", err)
	}
}

// TestTornMetadataSlotFallsBackToMirror verifies that a CRC-invalid slot with a
// damaged version does not brick Open; the redundant copy must still be used. |
// TestTornMetadataSlotFallsBackToMirror 验证版本损坏且 CRC 无效的槽不会使 Open 失败；
// 冗余副本仍必须被使用。
func TestTornMetadataSlotFallsBackToMirror(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("torn")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, metaFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(raw[metaOffVersion:], 0)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	path = hwmPath(dir)
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(raw[8:], 0)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatalf("Open after torn versions: %v", err)
	}
	defer reopened.Close()
	rec, err := reopened.Read(1)
	if err != nil || !bytes.Equal(rec.Data, []byte("torn")) {
		t.Fatalf("read after torn versions = %q, %v", rec.Data, err)
	}
}

// TestAtomicWriteDoesNotFollowSymlink verifies that a pre-planted temporary
// symlink cannot redirect an atomic metadata write outside the directory. |
// TestAtomicWriteDoesNotFollowSymlink 验证预置的临时符号链接无法把原子元数据写入
// 重定向到目录之外。
func TestAtomicWriteDoesNotFollowSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevation on Windows | Windows 创建符号链接需要提权")
	}
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, metaFileName+tempSuffix)); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(dir, metaFileName), []byte("new-metadata"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Fatalf("victim changed to %q through a temporary symlink", got)
	}
}

// TestUnauthenticatedSidecarCannotHideQueryResults verifies that a CRC-valid
// v2 sidecar cannot silently hide records from Query when metadata MACs are in
// use; the reader rejects it and rebuilds the index from the segment. |
// TestUnauthenticatedSidecarCannotHideQueryResults 验证使用元数据 MAC 时，CRC
// 有效的 v2 侧车不能从 Query 中静默隐藏记录；读者拒绝它并从分段重建索引。
func TestUnauthenticatedSidecarCannotHideQueryResults(t *testing.T) {
	ctx := context.Background()
	key := metadataTestKey(0x5C)
	dir := t.TempDir()
	w, err := Open(dir, WithMetadataKey(key), WithKeyIndex(true))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte("hit"), Data: []byte{byte(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	derived, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	mac := &metadataMAC{explicit: derived, candidates: [][]byte{derived}, enabled: true}
	data, err := os.ReadFile(sidecarPath(dir, 1))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := decodeSidecarWithMAC(data, mac)
	if err != nil {
		t.Fatal(err)
	}
	// An attacker without the key can still compute the CRC of a v2 sidecar.
	// Removing the key index makes Query return only records still held by the
	// in-memory index unless the reader distrusts the file. |
	// 没有密钥的攻击者仍可计算 v2 侧车的 CRC。清空 Key 索引会让 Query 只返回内存索引
	// 仍保留的记录，除非读者不信任该文件。
	sc.hasKeyIndex = false
	sc.keyIndex = nil
	sc.keyOrder = nil
	if err := os.WriteFile(sidecarPath(dir, 1), encodeSidecar(sc), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, WithMetadataKey(key), WithKeyIndex(true))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	count, err := reopened.Query(ctx, Query{Key: []byte("hit")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("Query count = %d, want 3 after rejecting an unauthenticated sidecar", count)
	}
}

// TestSetActiveKeyRewritesAuthenticatedSlots verifies that rotating the active
// key rewrites both META slots, the anchor, and TAIL so the old key can be
// retired after the rotation. | TestSetActiveKeyRewritesAuthenticatedSlots 验证
// 轮换活动密钥会重写两个 META 槽、锚点与 TAIL，使轮换后可以退役旧密钥。
func TestSetActiveKeyRewritesAuthenticatedSlots(t *testing.T) {
	dir := t.TempDir()
	ring12, err := NewKeyRing(1,
		Key{ID: 1, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x11}, 32)},
		Key{ID: 2, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x22}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir, WithEncryption(ring12), WithMetadataMAC(true), WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("rotate")}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetActiveKey(2); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	only2, err := NewKeyRing(2, Key{ID: 2, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x22}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, WithEncryption(only2), WithMetadataMAC(true))
	if err != nil {
		t.Fatalf("Open with only the new key after rotation: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}
