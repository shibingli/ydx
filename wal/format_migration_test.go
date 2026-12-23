package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func patchMetaVersion(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+metaSlotSize <= len(data); off += metaSlotSize {
		slot := data[off : off+metaSlotSize]
		if slot[0] == 0 {
			continue
		}
		binary.LittleEndian.PutUint16(slot[metaOffVersion:], MinCompatibleFormatVersion)
		binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func patchAnchorVersion(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+int(anchorHeaderSize) <= len(data); off += anchorSlotMaxSize {
		slot := data[off:]
		if string(slot[ancOffMagic:ancOffMagic+8]) != anchorMagic {
			continue
		}
		gaps := int(binary.LittleEndian.Uint32(slot[ancOffGapCount:]))
		body := int(anchorHeaderSize) + gaps*ancGapSize
		if body+anchorTrailerSize > len(slot) {
			continue
		}
		binary.LittleEndian.PutUint16(slot[ancOffVersion:], MinCompatibleFormatVersion)
		binary.LittleEndian.PutUint32(slot[body:], checksum(slot[:body]))
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func patchTailVersion(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+hwmSlotSize <= len(data); off += hwmSlotSize {
		slot := data[off : off+hwmSlotSize]
		if string(slot[0:8]) != hwmMagic {
			continue
		}
		binary.LittleEndian.PutUint16(slot[8:], MinCompatibleFormatVersion)
		binary.LittleEndian.PutUint32(slot[hwmCRCOffset:], checksum(slot[:hwmCRCOffset]))
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func patchSidecarVersions(t *testing.T, dir string) int {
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
		if _, ok := parseSequence(e.Name(), indexSuffix); !ok {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint16(data[idxOffVersion:], MinCompatibleFormatVersion)
		body := data[:len(data)-sidecarTrailer]
		binary.LittleEndian.PutUint32(data[len(data)-sidecarTrailer:], checksum(body))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		n++
	}
	return n
}

func checkArtifactVersions(t *testing.T, dir string) {
	t.Helper()
	meta, err := os.ReadFile(filepath.Join(dir, metaFileName))
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+metaSlotSize <= len(meta); off += metaSlotSize {
		slot := meta[off : off+metaSlotSize]
		if slot[0] == 0 {
			continue
		}
		if v := binary.LittleEndian.Uint16(slot[metaOffVersion:]); v != FormatVersion {
			t.Fatalf("META version = %d, want %d", v, FormatVersion)
		}
		if f := binary.LittleEndian.Uint16(slot[metaOffFlags:]); f&formatFlagUnified == 0 {
			t.Fatalf("META flags 0x%04x lack the unified marker", f)
		}
	}
	if anc, err := os.ReadFile(anchorPath(dir)); err == nil {
		for off := 0; off+int(anchorHeaderSize) <= len(anc); off += anchorSlotMaxSize {
			slot := anc[off:]
			if string(slot[ancOffMagic:ancOffMagic+8]) != anchorMagic {
				continue
			}
			if v := binary.LittleEndian.Uint16(slot[ancOffVersion:]); v != FormatVersion {
				t.Fatalf("anchor version = %d, want %d", v, FormatVersion)
			}
		}
	}
	if tail, err := os.ReadFile(hwmPath(dir)); err == nil {
		for off := 0; off+hwmSlotSize <= len(tail); off += hwmSlotSize {
			slot := tail[off : off+hwmSlotSize]
			if string(slot[0:8]) != hwmMagic {
				continue
			}
			if v := binary.LittleEndian.Uint16(slot[8:]); v != FormatVersion {
				t.Fatalf("TAIL version = %d, want %d", v, FormatVersion)
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); !ok {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if v := binary.LittleEndian.Uint16(data[idxOffVersion:]); v != FormatVersion {
			t.Fatalf("sidecar %s version = %d, want %d", e.Name(), v, FormatVersion)
		}
	}
}

// TestMetaMACFormatMigratesOnOpen verifies an authenticated META slot written
// at an older compatible version is re-signed at the current version and still
// verifies. | TestMetaMACFormatMigratesOnOpen 验证旧兼容版本写入的已认证 META 槽
// 会被重签为当前版本并继续通过认证。
func TestMetaMACFormatMigratesOnOpen(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	opts := []Option{WithMetadataKey(key)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("mac-migrate")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	derived, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{metaFileName, metaMirrorName} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for off := 0; off+metaSlotSize <= len(data); off += metaSlotSize {
			slot := data[off : off+metaSlotSize]
			if slot[0] == 0 {
				continue
			}
			binary.LittleEndian.PutUint16(slot[metaOffVersion:], MinCompatibleFormatVersion)
			tag := hmacSHA256(derived, metadataMACDomainMeta, slot[:metaMACOffset])
			copy(slot[metaMACOffset:metaMACOffset+metaMACSize], tag[:metaMACSize])
			binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("migrating MAC Open: %v", err)
	}
	if _, err := w2.Read(1); err != nil {
		t.Fatalf("read after MAC migration: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, metaFileName))
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+metaSlotSize <= len(data); off += metaSlotSize {
		slot := data[off : off+metaSlotSize]
		if slot[0] == 0 {
			continue
		}
		if v := binary.LittleEndian.Uint16(slot[metaOffVersion:]); v != FormatVersion {
			t.Fatalf("META version after MAC migration = %d", v)
		}
	}
}

// TestAnchorTornVersionFallsBack verifies a torn version byte in one anchor
// slot is treated as a damaged redundant slot, not a fatal future format. |
// TestAnchorTornVersionFallsBack 验证一个锚点槽的撕裂版本字节被视为损坏的冗余槽，
// 而不是致命的未来格式。
func TestAnchorTornVersionFallsBack(t *testing.T) {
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
	path := anchorPath(dir)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt only the first slot's version; leave its CRC stale.
	if string(data[ancOffMagic:ancOffMagic+8]) != anchorMagic {
		t.Fatal("first anchor slot missing")
	}
	binary.LittleEndian.PutUint16(data[ancOffVersion:], 0xFFFF)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatalf("Open with a torn anchor version: %v", err)
	}
	if _, err := w2.Read(1); err != nil {
		t.Fatalf("read after torn anchor version: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestFutureSidecarFastPathRejected verifies a future-version sidecar is
// rejected even when the MANIFEST fast path would otherwise skip reading it. |
// TestFutureSidecarFastPathRejected 验证即使 MANIFEST 快路径通常会跳过侧车，
// 未来版本侧车仍会被拒绝。
func TestFutureSidecarFastPathRejected(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, WithSegmentMaxBytes(240), WithKeyIndex(true))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Key: []byte("k"), Data: make([]byte, 64)}); err != nil {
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
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); !ok {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint16(data[idxOffVersion:], FormatVersion+1)
		body := data[:len(data)-sidecarTrailer]
		binary.LittleEndian.PutUint32(data[len(data)-sidecarTrailer:], checksum(body))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir, WithSegmentMaxBytes(240), WithKeyIndex(true)); err == nil {
		t.Fatal("future sidecar accepted on the MANIFEST fast path")
	} else if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open err = %v, want ErrUnsupported", err)
	}
}

// TestReadOnlyLeavesOldAnchor verifies a read-only Open of an old-version anchor
// succeeds without rewriting it. | TestReadOnlyLeavesOldAnchor 验证只读打开旧版本
// 锚点成功且不重写。
func TestReadOnlyLeavesOldAnchor(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, WithDurableHighWater(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("ro")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	patchAnchorVersion(t, anchorPath(dir))
	ro, err := Open(dir, WithReadOnly(true))
	if err != nil {
		t.Fatalf("read-only Open with old anchor: %v", err)
	}
	ro.Close()
	data, err := os.ReadFile(anchorPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+int(anchorHeaderSize) <= len(data); off += anchorSlotMaxSize {
		slot := data[off:]
		if string(slot[ancOffMagic:ancOffMagic+8]) != anchorMagic {
			continue
		}
		if v := binary.LittleEndian.Uint16(slot[ancOffVersion:]); v != MinCompatibleFormatVersion {
			t.Fatalf("read-only Open rewrote anchor version to %d", v)
		}
	}
}

// TestAnchorMigrationKeepsAheadHighWater verifies an old-version anchor that
// leads META is max-merged before migration, so no acknowledged LSN is reused.
// | TestAnchorMigrationKeepsAheadHighWater 验证领先于 META 的旧版本锚点在迁移前
// 做最大值合并，已确认 LSN 不会被复用。
func TestAnchorMigrationKeepsAheadHighWater(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithDurableHighWater(true)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	res, err := w.Append(context.Background(), Record{Data: []byte("ahead")})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raised := res + 10
	data, err := os.ReadFile(anchorPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+int(anchorHeaderSize) <= len(data); off += anchorSlotMaxSize {
		slot := data[off:]
		if string(slot[ancOffMagic:ancOffMagic+8]) != anchorMagic {
			continue
		}
		gaps := int(binary.LittleEndian.Uint32(slot[ancOffGapCount:]))
		body := int(anchorHeaderSize) + gaps*ancGapSize
		binary.LittleEndian.PutUint16(slot[ancOffVersion:], MinCompatibleFormatVersion)
		binary.LittleEndian.PutUint64(slot[ancOffNextLSN:], raised)
		binary.LittleEndian.PutUint32(slot[body:], checksum(slot[:body]))
	}
	if err := os.WriteFile(anchorPath(dir), data, 0o600); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	next, err := w2.Append(context.Background(), Record{Data: []byte("after")})
	if err != nil {
		t.Fatal(err)
	}
	if next != raised {
		t.Fatalf("append LSN = %d, want the anchor high water %d", next, raised)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestAnchorMigrationRewritesBothSlots verifies a single old slot triggers a
// rewrite of both slots. | TestAnchorMigrationRewritesBothSlots 验证单个旧槽会
// 触发两个槽的重写。
func TestAnchorMigrationRewritesBothSlots(t *testing.T) {
	dir := t.TempDir()
	opts := []Option{WithDurableHighWater(true)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := anchorPath(dir)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Patch only the second slot.
	off := anchorSlotMaxSize
	slot := data[off:]
	if string(slot[ancOffMagic:ancOffMagic+8]) != anchorMagic {
		t.Fatal("second anchor slot missing")
	}
	gaps := int(binary.LittleEndian.Uint32(slot[ancOffGapCount:]))
	body := int(anchorHeaderSize) + gaps*ancGapSize
	binary.LittleEndian.PutUint16(slot[ancOffVersion:], MinCompatibleFormatVersion)
	binary.LittleEndian.PutUint32(slot[body:], checksum(slot[:body]))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open with one old anchor slot: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for slot := 0; slot < 2; slot++ {
		s := data[slot*anchorSlotMaxSize:]
		if string(s[ancOffMagic:ancOffMagic+8]) != anchorMagic {
			continue
		}
		if v := binary.LittleEndian.Uint16(s[ancOffVersion:]); v != FormatVersion {
			t.Fatalf("anchor slot %d version = %d, want %d", slot, v, FormatVersion)
		}
	}
}

// TestOldUnauthenticatedSidecarRemoved verifies an old sidecar that cannot be
// authenticated under the current metadata key is removed instead of being
// retried on every Open; it is rebuilt on demand. |
// TestOldUnauthenticatedSidecarRemoved 验证在当前元数据密钥下无法认证的旧侧车会被
// 删除，而不是每次 Open 重试；它按需重建。
func TestOldUnauthenticatedSidecarRemoved(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	opts := []Option{WithMetadataKey(key), WithSegmentMaxBytes(240), WithKeyIndex(true)}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Key: []byte("k"), Data: make([]byte, 64)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); !ok {
			continue
		}
		found = true
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint16(data[idxOffVersion:], MinCompatibleFormatVersion)
		body := data[:len(data)-sidecarTrailer-sidecarMACSize]
		binary.LittleEndian.PutUint32(data[len(data)-sidecarTrailer-sidecarMACSize:], checksum(body))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatal("no sidecar written")
	}
	w2, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open with unusable old sidecar: %v", err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := parseSequence(e.Name(), indexSuffix); ok {
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if v := binary.LittleEndian.Uint16(data[idxOffVersion:]); v < FormatVersion {
				t.Fatalf("unusable old sidecar survived: %s version %d", e.Name(), v)
			}
		}
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestMetadataFormatMigratesOnOpen verifies META, anchor, TAIL and sidecars
// written at an older compatible version are rewritten at the current version
// before serving, with the recovered state preserved; read-only Open leaves the
// bytes untouched. | TestMetadataFormatMigratesOnOpen 验证低版本兼容版本写入的
// META、锚点、TAIL 与侧车在服务前重写为当前版本并保留恢复状态；只读 Open 不修改。
func TestMetadataFormatMigratesOnOpen(t *testing.T) {
	newWAL := func() (string, uint64, uint64, int) {
		dir := t.TempDir()
		opts := []Option{
			WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20),
			WithDurableHighWater(true), WithKeyIndex(true),
		}
		w, err := Open(dir, opts...)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 16; i++ {
			if _, err := w.Append(context.Background(), Record{
				Key: []byte{byte('a' + i%4)}, Data: make([]byte, 64),
			}); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Sync(); err != nil {
			t.Fatal(err)
		}
		first, last, segs := w.FirstLSN(), w.LastLSN(), w.Stats().Segments
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return dir, first, last, segs
	}
	patch := func(dir string) {
		for _, name := range []string{metaFileName, metaMirrorName} {
			patchMetaVersion(t, filepath.Join(dir, name))
		}
		patchAnchorVersion(t, anchorPath(dir))
		patchTailVersion(t, hwmPath(dir))
		if n := patchSidecarVersions(t, dir); n == 0 {
			t.Fatal("no sidecar was written")
		}
	}

	dir, first, last, segs := newWAL()
	patch(dir)
	opts := []Option{
		WithSegmentMaxBytes(240), WithCheckpointBytes(1 << 20),
		WithDurableHighWater(true), WithKeyIndex(true),
	}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatalf("migrating Open: %v", err)
	}
	if w.FirstLSN() != first || w.LastLSN() != last || w.Stats().Segments != segs {
		t.Fatalf("state changed: first %d/%d last %d/%d segs %d/%d",
			w.FirstLSN(), first, w.LastLSN(), last, w.Stats().Segments, segs)
	}
	if _, err := w.Read(first); err != nil {
		t.Fatalf("read after migration: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	checkArtifactVersions(t, dir)

	dir2, _, _, _ := newWAL()
	patch(dir2)
	ro, err := Open(dir2, append(opts, WithReadOnly(true))...)
	if err != nil {
		t.Fatalf("read-only Open: %v", err)
	}
	ro.Close()
	data, err := os.ReadFile(filepath.Join(dir2, metaFileName))
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off+metaSlotSize <= len(data); off += metaSlotSize {
		slot := data[off : off+metaSlotSize]
		if slot[0] == 0 {
			continue
		}
		if v := binary.LittleEndian.Uint16(slot[metaOffVersion:]); v != MinCompatibleFormatVersion {
			t.Fatalf("read-only Open rewrote META version to %d", v)
		}
	}
}
