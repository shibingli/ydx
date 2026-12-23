package wal

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestMetaLegacyVersionIsRejected verifies the unified format policy: a slot
// written before the unification (no unified marker) or below the compatibility
// window is rejected instead of being guessed at. | 验证统一格式策略：统一之前
// 写入（缺少统一标记）或低于兼容窗口的槽会被拒绝，而不是被猜测解释。
func TestMetaLegacyVersionIsRejected(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(context.Background(), Record{Data: []byte("legacy")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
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
			// Version 3 was the pre-unification META generation and carries no
			// unified marker. | 版本 3 是统一之前的 META 代次，且没有统一标记。
			binary.LittleEndian.PutUint16(slot[metaOffVersion:], 3)
			binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open err = %v, want ErrUnsupported", err)
	}
}

// TestMetaCompatibilityWindow verifies that a slot at the oldest accepted
// version with the unified marker decodes, while one below the window does
// not. | 验证带统一标记、处于兼容窗口最旧版本の槽可以解码，低于窗口则不行。
func TestMetaCompatibilityWindow(t *testing.T) {
	var slot [metaSlotSize]byte
	encodeMetaSlot(slot[:], metaState{
		generation: 1, nextSeq: 1, nextLSN: 1, createdNano: 1, firstLSN: 1,
		walID: [16]byte{1},
	})
	binary.LittleEndian.PutUint16(slot[metaOffVersion:], MinCompatibleFormatVersion)
	binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
	if _, valid, err := decodeMetaSlot(slot[:]); err != nil || !valid {
		t.Fatalf("oldest compatible slot: valid=%v err=%v", valid, err)
	}
	binary.LittleEndian.PutUint16(slot[metaOffVersion:], MinCompatibleFormatVersion-1)
	binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
	if _, _, err := decodeMetaSlot(slot[:]); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("below-window slot err = %v, want ErrUnsupported", err)
	}
}

// TestSerializableSM3AdoptedFromMeta verifies that the persisted write-key
// hash algorithm is adopted when the caller did not set one, and that an
// explicit conflicting choice is rejected. | 验证调用方未显式选择时采用 META
// 持久化的写键哈希算法，显式冲突则拒绝。
func TestSerializableSM3AdoptedFromMeta(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithHashAlgorithm(HashSM3), WithSerializableDurability(true))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := w.Begin(ctx, WithTxnIsolation(IsolationSerializable))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Append(ctx, Record{Key: []byte("k"), Data: []byte("v")}); err != nil {
		t.Fatal(err)
	}
	if err := tx.WriteKey([]byte("k")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("open without WithHashAlgorithm: %v", err)
	}
	if _, err := w2.Read(1); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, WithHashAlgorithm(HashSHA256)); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("explicit SHA256 err = %v, want ErrInvalidOptions", err)
	}
}

// TestMetaVersionRejectsUnknown verifies that a future META version fails
// closed instead of being parsed as the current layout. | 验证未来 META 版本失败
// 关闭，而不是按当前布局解析。
func TestMetaVersionRejectsUnknown(t *testing.T) {
	var slot [metaSlotSize]byte
	encodeMetaSlot(slot[:], metaState{
		generation: 1, nextSeq: 1, nextLSN: 1, createdNano: 1, firstLSN: 1,
		walID: [16]byte{1},
	})
	binary.LittleEndian.PutUint16(slot[metaOffVersion:], FormatVersion+1)
	binary.LittleEndian.PutUint32(slot[metaCRCOffset:], checksum(slot[:metaCRCOffset]))
	if _, _, err := decodeMetaSlot(slot[:]); err == nil {
		t.Fatal("unknown META version was accepted")
	}
}

// TestMetaWriterUsesUnifiedVersion verifies that every META slot written by
// this build carries the unified version and marker. | 验证本构建写出的每个
// META 槽都携带统一版本与标记。
func TestMetaWriterUsesUnifiedVersion(t *testing.T) {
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
	data, err := os.ReadFile(filepath.Join(dir, metaFileName))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for off := 0; off+metaSlotSize <= len(data); off += metaSlotSize {
		slot := data[off : off+metaSlotSize]
		if slot[0] == 0 {
			continue
		}
		found = true
		if got := binary.LittleEndian.Uint16(slot[metaOffVersion:]); got != FormatVersion {
			t.Fatalf("META version = %d, want %d", got, FormatVersion)
		}
		if flags := binary.LittleEndian.Uint16(slot[metaOffFlags:]); flags&formatFlagUnified == 0 {
			t.Fatalf("META flags 0x%04x lack the unified marker", flags)
		}
	}
	if !found {
		t.Fatal("no META slot written")
	}
}
