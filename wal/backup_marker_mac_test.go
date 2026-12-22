package wal

import (
	"path/filepath"
	"testing"
)

// TestBackupMarkerMAC verifies the authenticated .bak v2 marker rejects a
// modified field and a v1 CRC-only marker while MACs are enabled, and preserves
// v1 compatibility when MACs are disabled. |
// TestBackupMarkerMAC 验证启用 MAC 时认证的 .bak v2 标记会拒绝字段篡改与 v1
// 仅 CRC 标记，同时在 MAC 关闭时保持 v1 兼容。
func TestBackupMarkerMAC(t *testing.T) {
	o := defaultOptions()
	o.metadataKey = make([]byte, 32)
	mac, err := newMetadataMAC(&o)
	if err != nil {
		t.Fatal(err)
	}
	defer mac.close()
	if !mac.enabled {
		t.Fatal("metadata MAC not enabled")
	}
	target := backupTargetID("test-target")
	meta := SegmentMeta{
		Seq: 7, SegmentCRC: 0x12345678,
		WalID: [16]byte{1, 2, 3, 4},
	}
	path := filepath.Join(t.TempDir(), "00000000000000000007.bak")
	if err := writeBackupMarker(path, target, meta, 0o600, mac, 1); err != nil {
		t.Fatal(err)
	}
	if !validBackupMarker(path, target, meta, mac) {
		t.Fatal("valid authenticated marker rejected")
	}
	if validBackupMarker(path, target, meta, nil) {
		t.Fatal("authenticated marker accepted without a key")
	}

	data, err := readFileLimited(path, int64(backupHeaderSizeMAC))
	if err != nil {
		t.Fatal(err)
	}
	data[backupMAGICOffset] ^= 0x80
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if validBackupMarker(path, target, meta, mac) {
		t.Fatal("marker with a modified MAC accepted")
	}

	legacy := filepath.Join(t.TempDir(), "00000000000000000008.bak")
	if err := writeBackupMarker(legacy, target, meta, 0o600, nil, 0); err != nil {
		t.Fatal(err)
	}
	if validBackupMarker(legacy, target, meta, mac) {
		t.Fatal("CRC-only marker accepted while MACs are enabled")
	}
	if !validBackupMarker(legacy, target, meta, nil) {
		t.Fatal("CRC-only marker rejected while MACs are disabled")
	}
}
