package wal

import (
	"bytes"
	"context"
	"testing"
)

func hwmMACKeyRing() *KeyRing {
	r, err := NewKeyRing(1, Key{ID: 1, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x5a}, 32)})
	if err != nil {
		panic(err)
	}
	return r
}

// TestDurableHighWaterWithMetadataMACAndEncryption reproduces the combination of
// an encrypted WAL, authenticated metadata and the durable high-water file. The
// TAIL tag must verify across reopen with a freshly constructed key ring. |
// TestDurableHighWaterWithMetadataMACAndEncryption 复现加密 WAL + 元数据认证 +
// 持久高水位的组合；TAIL 标签必须在用新密钥环重开时通过校验。
func TestDurableHighWaterWithMetadataMACAndEncryption(t *testing.T) {
	dir := t.TempDir()
	open := func() (*WAL, error) {
		return Open(dir,
			WithEncryption(hwmMACKeyRing()),
			WithMetadataMAC(true),
			WithDurableHighWater(true),
			WithSyncPolicy(SyncNever()),
		)
	}
	w, err := open()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := w.Append(ctx, Record{Key: []byte("k"), Data: []byte("v")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := open()
	if err != nil {
		t.Fatalf("reopen encrypted WAL with high water and metadata MAC: %v", err)
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}
}
