package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// metadataTestKey returns a deterministic test key. | metadataTestKey 返回确定性测试密钥。
func metadataTestKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// topMetaSlot locates the highest-generation META slot across both files. |
// topMetaSlot 在两个 META 文件中定位 generation 最高的槽。
func topMetaSlot(t *testing.T, dir string) (path string, data []byte, off int, generation uint64) {
	t.Helper()
	for _, name := range []string{metaFileName, metaMirrorName} {
		p := filepath.Join(dir, name)
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for slot := 0; slot < 2; slot++ {
			lo := slot * metaSlotSize
			if lo+metaSlotSize > len(raw) {
				continue
			}
			gen := binary.LittleEndian.Uint64(raw[lo+metaOffGeneration:])
			if gen > generation {
				path, data, off, generation = p, raw, lo, gen
			}
		}
	}
	if generation == 0 {
		t.Fatal("no META slot found")
	}
	return path, data, off, generation
}

// tamperTopMeta edits the newest META slot and refreshes its CRC. | tamperTopMeta
// 修改最新 META 槽并刷新 CRC。
func tamperTopMeta(t *testing.T, dir string, mutate func([]byte)) {
	t.Helper()
	path, raw, off, _ := topMetaSlot(t, dir)
	out := append([]byte(nil), raw...)
	slot := out[off : off+metaSlotSize]
	mutate(slot)
	binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// topAnchorSlot locates the highest-generation anchor slot. | topAnchorSlot
// 定位 generation 最高的锚点槽。
func topAnchorSlot(t *testing.T, dir string) (data []byte, off int, generation uint64) {
	t.Helper()
	raw, err := os.ReadFile(anchorPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	for slot := 0; slot < 2; slot++ {
		lo := slot * anchorSlotMaxSize
		if lo+int(anchorHeaderSize) > len(raw) {
			continue
		}
		gen := binary.LittleEndian.Uint64(raw[lo+ancOffGeneration:])
		if gen > generation {
			data, off, generation = raw, lo, gen
		}
	}
	if generation == 0 {
		t.Fatal("no anchor slot found")
	}
	return data, off, generation
}

// TestMetadataMACExplicitKey verifies that an explicit key authenticates META,
// that opening without the key or with a wrong key fails closed, and that
// tampering with key fields is detected even after a CRC refresh. | 验证显式密钥
// 认证 META；缺少密钥或密钥错误时失败关闭；刷新 CRC 后篡改关键字段仍被检测。
func TestMetadataMACExplicitKey(t *testing.T) {
	ctx := context.Background()
	key := metadataTestKey(0xA5)
	dir := t.TempDir()
	w, err := Open(dir, WithMetadataKey(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("authenticated")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, off, _ := topMetaSlot(t, dir)
	raw, err := os.ReadFile(filepath.Join(dir, metaFileName))
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(raw[off+metaOffVersion:]); got != metaVersionMAC {
		t.Fatalf("META version = %d, want %d", got, metaVersionMAC)
	}

	if _, err := Open(dir); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open without key err = %v, want ErrAuth", err)
	}
	if _, err := Open(dir, WithMetadataKey(metadataTestKey(0xB6))); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open with wrong key err = %v, want ErrAuth", err)
	}
	w2, err := Open(dir, WithMetadataKey(key))
	if err != nil {
		t.Fatalf("Open with key: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	tamperCases := []struct {
		name   string
		mutate func([]byte)
	}{
		{name: "nextLSN", mutate: func(slot []byte) {
			binary.LittleEndian.PutUint64(slot[metaOffNextLSN:], binary.LittleEndian.Uint64(slot[metaOffNextLSN:])+1)
		}},
		{name: "activeKeyID", mutate: func(slot []byte) {
			binary.LittleEndian.PutUint32(slot[metaOffActiveKeyID:], 1)
		}},
		{name: "activeKCV", mutate: func(slot []byte) {
			binary.LittleEndian.PutUint64(slot[metaOffActiveKeyKCV:], 1)
		}},
		{name: "tag erased", mutate: func(slot []byte) {
			for i := metaMACOffset; i < metaMACOffset+metaMACSize; i++ {
				slot[i] = 0
			}
		}},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			copyDir := copyWALDirForTest(t, dir)
			tamperTopMeta(t, copyDir, tc.mutate)
			if _, err := Open(copyDir, WithMetadataKey(key)); !errors.Is(err, ErrAuth) {
				t.Fatalf("Open err = %v, want ErrAuth", err)
			}
		})
	}
}

// TestMetadataMACUpgradesLegacyMeta verifies that an old CRC-only META remains
// readable, is upgraded to the authenticated version, and cannot be read
// afterwards without the key. | 验证旧仅 CRC META 仍可读、会升级为已认证版本，
// 之后缺少密钥无法读取。
func TestMetadataMACUpgradesLegacyMeta(t *testing.T) {
	ctx := context.Background()
	key := metadataTestKey(0xC7)
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("legacy")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_, raw, off, _ := topMetaSlot(t, dir)
	if got := binary.LittleEndian.Uint16(raw[off+metaOffVersion:]); got != metaVersion {
		t.Fatalf("legacy META version = %d, want %d", got, metaVersion)
	}
	if _, err := Open(dir, WithMetadataKey(key)); !errors.Is(err, ErrAuth) {
		t.Fatalf("legacy upgrade without opt-in err = %v, want ErrAuth", err)
	}
	w2, err := Open(dir, WithMetadataKey(key), WithAllowUnauthenticatedMetadata(true))
	if err != nil {
		t.Fatalf("upgrade open: %v", err)
	}
	rec, err := w2.Read(1)
	if err != nil || !bytes.Equal(rec.Data, []byte("legacy")) {
		t.Fatalf("read after upgrade: %q, %v", rec.Data, err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	_, raw, off, _ = topMetaSlot(t, dir)
	if got := binary.LittleEndian.Uint16(raw[off+metaOffVersion:]); got != metaVersionMAC {
		t.Fatalf("upgraded META version = %d, want %d", got, metaVersionMAC)
	}
	if _, err := Open(dir); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open upgraded WAL without key err = %v, want ErrAuth", err)
	}
}

// TestMetadataMACAnchor verifies authenticated anchors: META loss is healed
// from a valid anchor, a forged anchor is rejected, a missing anchor does not
// weaken META authentication, and deleting all authenticated metadata while a
// key is supplied fails closed. | 验证已认证锚点：META 丢失可从有效锚点自愈；
// 伪造锚点被拒绝；锚点缺失不降低 META 认证；提供密钥却删除全部已认证元数据时
// 失败关闭。
func TestMetadataMACAnchor(t *testing.T) {
	ctx := context.Background()
	key := metadataTestKey(0xD8)

	newWAL := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		w, err := Open(dir, WithMetadataKey(key))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Append(ctx, Record{Data: []byte("anchor")}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("META loss heals from anchor", func(t *testing.T) {
		dir := newWAL(t)
		raw, _, gen := topAnchorSlot(t, dir)
		if gen == 0 {
			t.Fatal("anchor missing")
		}
		if got := binary.LittleEndian.Uint16(raw[ancOffVersion:]); got != anchorVersionMAC {
			t.Fatalf("anchor version = %d, want %d", got, anchorVersionMAC)
		}
		_ = os.Remove(filepath.Join(dir, metaFileName))
		_ = os.Remove(filepath.Join(dir, metaMirrorName))
		w, err := Open(dir, WithMetadataKey(key))
		if err != nil {
			t.Fatalf("open via anchor: %v", err)
		}
		if _, err := w.Read(1); err != nil {
			t.Fatalf("read via anchor: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("forged anchor fails", func(t *testing.T) {
		dir := newWAL(t)
		raw, _, _ := topAnchorSlot(t, dir)
		out := append([]byte(nil), raw...)
		// Corrupt both slots: a single torn tag is recoverable from the other
		// authenticated generation, so rejection must be tested with no survivor.
		// | 破坏两个槽：单个撕裂标签可由另一已认证代次恢复，因此拒绝场景必须
		// 没有幸存槽。
		for slot := 0; slot < 2; slot++ {
			off := slot * anchorSlotMaxSize
			gapCount := int(binary.LittleEndian.Uint32(out[off+ancOffGapCount:]))
			macOff := off + int(anchorHeaderSize) + gapCount*ancGapSize + anchorTrailerSize
			out[macOff] ^= 0xff
		}
		if err := os.WriteFile(anchorPath(dir), out, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(filepath.Join(dir, metaFileName))
		_ = os.Remove(filepath.Join(dir, metaMirrorName))
		if _, err := Open(dir, WithMetadataKey(key)); !errors.Is(err, ErrAuth) {
			t.Fatalf("Open err = %v, want ErrAuth", err)
		}
	})

	t.Run("missing anchor keeps META protection", func(t *testing.T) {
		dir := newWAL(t)
		_ = os.Remove(anchorPath(dir))
		w, err := Open(dir, WithMetadataKey(key))
		if err != nil {
			t.Fatalf("open without anchor: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir); !errors.Is(err, ErrAuth) {
			t.Fatalf("Open without key err = %v, want ErrAuth", err)
		}
	})

	t.Run("all authenticated metadata deleted fails", func(t *testing.T) {
		dir := newWAL(t)
		for _, path := range []string{
			filepath.Join(dir, metaFileName), filepath.Join(dir, metaMirrorName), anchorPath(dir),
		} {
			_ = os.Remove(path)
		}
		if _, err := Open(dir, WithMetadataKey(key)); !errors.Is(err, ErrAuth) {
			t.Fatalf("Open err = %v, want ErrAuth", err)
		}
	})
}

// TestMetadataMACEncryptedDerived verifies HKDF metadata-key derivation from an
// encryption key ring and wrong-ring rejection. | 验证从加密密钥环经 HKDF 派生
// 元数据密钥，以及错误密钥环被拒绝。
func TestMetadataMACEncryptedDerived(t *testing.T) {
	ctx := context.Background()
	master := bytes.Repeat([]byte{1}, 32)
	ring, err := NewKeyRing(1, Key{ID: 1, Suite: SuiteAESGCM, Bytes: master})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	w, err := Open(dir, WithEncryption(ring), WithMetadataMAC(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("encrypted")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, _, genBefore := topMetaSlot(t, dir)
	w2, err := Open(dir, WithEncryption(ring), WithMetadataMAC(true))
	if err != nil {
		t.Fatalf("reopen with same ring: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, genAfter := topMetaSlot(t, dir); genAfter != genBefore {
		t.Fatalf("clean reopen rewrote META generation %d -> %d", genBefore, genAfter)
	}
	wrong, err := NewKeyRing(1, Key{ID: 1, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{2}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, WithEncryption(wrong), WithMetadataMAC(true)); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong ring err = %v, want ErrAuth", err)
	}
	if _, err := Open(dir, WithEncryption(ring)); !errors.Is(err, ErrAuth) {
		t.Fatalf("missing WithMetadataMAC err = %v, want ErrAuth", err)
	}
}

// TestMetadataMACRejectsUnauthenticatedAnchorInjection verifies that a v1
// CRC-only anchor cannot be injected as the surviving witness in an
// authenticated directory and then re-signed. | TestMetadataMACRejectsUnauthenticatedAnchorInjection
// 验证已认证目录中不能注入仅 CRC 的 v1 锚点作为幸存见证后再签名。
func TestMetadataMACRejectsUnauthenticatedAnchorInjection(t *testing.T) {
	key := metadataTestKey(0x5A)
	dir := t.TempDir()
	w, err := Open(dir, WithMetadataKey(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("payload")}); err != nil {
		t.Fatal(err)
	}
	walID := w.walID
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	forged := anchorState{
		generation: 1, walID: walID, createdNano: 1, nextSeq: 1,
		nextLSN: 1 << 40, firstLSN: 1,
	}
	if err := writeAnchorFile(anchorPath(dir), forged, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, metaFileName))
	_ = os.Remove(filepath.Join(dir, metaMirrorName))
	_ = os.RemoveAll(filepath.Join(dir, manifestDirName))
	if _, err := Open(dir, WithMetadataKey(key)); !errors.Is(err, ErrAuth) {
		t.Fatalf("Open with injected v1 anchor err = %v, want ErrAuth", err)
	}
	// Even the explicit legacy-upgrade option must not accept a forged high
	// water that the recovered records cannot prove. | 即使显式允许旧式元数据，
	// 也不得接受恢复记录无法证明的伪造高水位。
	if _, err := Open(dir, WithMetadataKey(key), WithAllowUnauthenticatedMetadata(true)); !errors.Is(err, ErrAuth) {
		t.Fatalf("explicit upgrade err = %v, want ErrAuth; a v1 anchor must not supply a high water", err)
	}
}

// TestMetadataMACBackupSnapshot verifies BACKUP.snap authentication, key-aware
// restore, and rejection of a snapshot whose segment metadata was altered with
// a refreshed CRC. | 验证 BACKUP.snap 认证、带密钥恢复，以及刷新 CRC 后篡改
// 分段元数据仍被拒绝。
func TestMetadataMACBackupSnapshot(t *testing.T) {
	ctx := context.Background()
	key := metadataTestKey(0xE9)
	dir, backupDir := t.TempDir(), t.TempDir()
	w, err := Open(dir, WithMetadataKey(key), WithBackup(DirBackup(backupDir)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("backed-up")}); err != nil {
		t.Fatal(err)
	}
	if err := w.BackupNow(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(backupDir, backupSnapshotName))
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(data[bsOffVersion:]); got != backupSnapshotVersionMAC {
		t.Fatalf("BACKUP.snap version = %d, want %d", got, backupSnapshotVersionMAC)
	}
	if _, err := DecodeBackupSet(data); !errors.Is(err, ErrAuth) {
		t.Fatalf("DecodeBackupSet err = %v, want ErrAuth", err)
	}
	if _, err := DecodeBackupSetWithMetadataKey(data, key); err != nil {
		t.Fatalf("DecodeBackupSetWithMetadataKey: %v", err)
	}
	if _, err := DecodeBackupSetWithMetadataKey(data, metadataTestKey(0x11)); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong key decode err = %v, want ErrAuth", err)
	}

	restored := filepath.Join(t.TempDir(), "restored")
	if err := RestoreDir(ctx, backupDir, restored); !errors.Is(err, ErrAuth) {
		t.Fatalf("RestoreDir err = %v, want ErrAuth", err)
	}
	if err := RestoreDirWithMetadataKey(ctx, backupDir, restored, key); err != nil {
		t.Fatalf("RestoreDirWithMetadataKey: %v", err)
	}
	rw, err := Open(restored, WithMetadataKey(key))
	if err != nil {
		t.Fatalf("open restored: %v", err)
	}
	rec, err := rw.Read(1)
	if err != nil || !bytes.Equal(rec.Data, []byte("backed-up")) {
		t.Fatalf("read restored: %q, %v", rec.Data, err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}

	// RestoreBackup extracts the key from Open options. | RestoreBackup 从 Open
	// 选项提取密钥。
	restored2 := filepath.Join(t.TempDir(), "restored2")
	rw2, err := RestoreBackup(ctx, backupDir, restored2, WithMetadataKey(key))
	if err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if err := rw2.Close(); err != nil {
		t.Fatal(err)
	}

	t.Run("tampered snapshot", func(t *testing.T) {
		copyBackup := t.TempDir()
		copyTreeForTest(t, backupDir, copyBackup)
		tampered, err := os.ReadFile(filepath.Join(copyBackup, backupSnapshotName))
		if err != nil {
			t.Fatal(err)
		}
		bodyLen := len(tampered) - backupSnapshotTrailer - backupSnapshotMACSize
		tampered[bsOffNextLSN] ^= 0x01
		binary.LittleEndian.PutUint32(tampered[bodyLen:], checksum(tampered[:bodyLen]))
		if err := os.WriteFile(filepath.Join(copyBackup, backupSnapshotName), tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeBackupSetWithMetadataKey(tampered, key); !errors.Is(err, ErrAuth) {
			t.Fatalf("tampered decode err = %v, want ErrAuth", err)
		}
		dst := filepath.Join(t.TempDir(), "restored-tampered")
		if err := RestoreDirWithMetadataKey(ctx, copyBackup, dst, key); !errors.Is(err, ErrAuth) {
			t.Fatalf("tampered restore err = %v, want ErrAuth", err)
		}
	})
}

// TestMetadataMACFormatCompatibility pins the format boundaries that let a
// v0.3.13 reader reject new metadata instead of misreading it: META keeps its
// 128-byte slot and 256-byte file, the new version is unknown to old readers,
// and the durable-high-water flag uses a bit outside the historical mask. |
// 固定格式边界，使 v0.3.13 读者拒绝而不是误读新元数据：META 保持 128 字节槽与
// 256 字节文件；新版本号对旧读者未知；持久高水位位位于历史掩码之外。
func TestMetadataMACFormatCompatibility(t *testing.T) {
	if metaSlotSize != 128 || metaHeaderSize != 128 || metaFileSize != 256 {
		t.Fatalf("META layout moved: slot=%d header=%d file=%d", metaSlotSize, metaHeaderSize, metaFileSize)
	}
	if metaVersionMAC == metaVersion || metaVersionMAC == metaVersionV1 {
		t.Fatalf("authenticated META version %d overlaps a released version", metaVersionMAC)
	}
	if anchorVersionMAC <= anchorVersion {
		t.Fatalf("authenticated anchor version %d is not newer than %d", anchorVersionMAC, anchorVersion)
	}
	if backupSnapshotVersionMAC <= backupSnapshotVersion {
		t.Fatalf("authenticated snapshot version %d is not newer than %d", backupSnapshotVersionMAC, backupSnapshotVersion)
	}
	if metaFlagDurableHWM&0x1F != 0 {
		t.Fatalf("durable-high-water flag 0x%04x overlaps the historical known mask 0x001f", metaFlagDurableHWM)
	}
	ctx := context.Background()
	key := metadataTestKey(0x33)
	dir := t.TempDir()
	w, err := Open(dir, WithMetadataKey(key), WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("compat")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, metaFileName))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != metaFileSize {
		t.Fatalf("META file is %d bytes, want %d", len(raw), metaFileSize)
	}
	_, _, off, _ := topMetaSlot(t, dir)
	if got := binary.LittleEndian.Uint16(raw[off+metaOffVersion:]); got != metaVersionMAC {
		t.Fatalf("META version = %d, want %d", got, metaVersionMAC)
	}
	if flags := binary.LittleEndian.Uint16(raw[off+metaOffFlags:]); flags&metaFlagDurableHWM == 0 {
		t.Fatalf("META flags 0x%04x do not record durable high water", flags)
	}
	// A v0.3.13 decoder accepts only v1/v2; this reader rejects v3 without a key,
	// which proves the version check happens before any field interpretation. |
	// v0.3.13 解码器只接受 v1/v2；本读者在缺少密钥时拒绝 v3，证明版本检查先于任何
	// 字段解释。
	if _, _, err := decodeMetaSlot(raw[off : off+metaSlotSize]); err == nil {
		t.Fatal("v3 META slot decoded without a key")
	}
}

// TestMetadataMACLegacyBackupReadable verifies that a v1 CRC-only snapshot is
// readable only without a key; supplying a key demands authentication. |
// 验证 v1 仅 CRC 快照只能在没有密钥时读取；提供密钥即要求认证。
func TestMetadataMACLegacyBackupReadable(t *testing.T) {
	data, err := EncodeBackupSet(backupSetCodecBaseForTest())
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(data[bsOffVersion:]); got != backupSnapshotVersion {
		t.Fatalf("legacy snapshot version = %d, want %d", got, backupSnapshotVersion)
	}
	if _, err := DecodeBackupSet(data); err != nil {
		t.Fatalf("DecodeBackupSet legacy: %v", err)
	}
	if _, err := DecodeBackupSetWithMetadataKey(data, metadataTestKey(0x22)); !errors.Is(err, ErrAuth) {
		t.Fatalf("legacy snapshot with key err = %v, want ErrAuth", err)
	}
}
