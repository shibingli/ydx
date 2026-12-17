package raft

import (
	"errors"
	"testing"
)

// TestKeyRingWipeClearsMaterial verifies wiping a ring zeroes master keys and
// drops cached derived AEADs. | TestKeyRingWipeClearsMaterial 验证清除密钥环会清零
// 主密钥并丢弃缓存的派生 AEAD。
func TestKeyRingWipeClearsMaterial(t *testing.T) {
	ring, active, err := newKeyRing([]EncryptionKey{{
		ID: 1, Suite: EncryptionAES256GCM, Bytes: testEncryptionKey(EncryptionAES256GCM, 0x5a),
	}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := active.contextAEAD(infoSnapshot); err != nil {
		t.Fatal(err)
	}
	if len(active.master) == 0 || len(active.aead) == 0 {
		t.Fatal("key material was not populated before wipe")
	}
	ring.wipe()
	for id, key := range ring.keys {
		if len(key.master) != 0 {
			t.Fatalf("key %d retained %d master bytes after wipe", id, len(key.master))
		}
		if len(key.aead) != 0 {
			t.Fatalf("key %d retained %d derived AEADs after wipe", id, len(key.aead))
		}
	}
	if _, err := active.contextAEAD(infoSnapshot); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("deriving from a wiped key error = %v, want ErrInvalidKey", err)
	}
}

// TestEncryptionConstructorErrorPaths verifies the constructors that build a
// key ring before discovering an unusable option still fail with the documented
// error classes (the ring is wiped on those paths). |
// TestEncryptionConstructorErrorPaths 验证先构建密钥环、后发现不可用选项的构造函数仍
// 返回文档化错误类别（这些路径会清除密钥环）。
func TestEncryptionConstructorErrorPaths(t *testing.T) {
	key := EncryptionKey{ID: 1, Suite: EncryptionAES256GCM,
		Bytes: testEncryptionKey(EncryptionAES256GCM, 0x5b)}
	if _, err := NewEncryptor(EncryptionOptions{
		Keys: []EncryptionKey{key}, ChunkSize: maxEncryptionChunkSize + 1,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewEncryptor invalid chunk error = %v, want ErrInvalidConfig", err)
	}
	chacha := EncryptionKey{ID: 1, Suite: EncryptionChaCha20Poly1305,
		Bytes: testEncryptionKey(EncryptionChaCha20Poly1305, 0x5c)}
	if _, err := NewFileStorage(FileStorageOptions{
		Dir:    t.TempDir(),
		NoSync: true,
		Encryption: EncryptionOptions{
			Keys: []EncryptionKey{chacha}, Targets: EncryptAll,
		},
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewFileStorage WAL-unsupported suite error = %v, want ErrInvalidKey", err)
	}
}
