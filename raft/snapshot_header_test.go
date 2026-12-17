package raft

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"testing"
)

// legacySnapshotFile builds a version 1 or version 2 plaintext image by hand so
// backward compatibility can be tested independently of the writer. |
// legacySnapshotFile 手工构建版本 1 或版本 2 明文镜像，使向后兼容测试不依赖写入器。
func legacySnapshotFile(t *testing.T, version byte, snap *Snapshot) []byte {
	t.Helper()
	conf := appendConfState(nil, snap.ConfState)
	sum := sha256.Sum256(snap.Data)
	out := make([]byte, 0, 128+len(conf)+len(snap.Data))
	out = append(out, snapshotMagic...)
	out = append(out, version)
	out = binary.LittleEndian.AppendUint64(out, snap.Index)
	out = binary.LittleEndian.AppendUint64(out, snap.Term)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(conf)))
	out = append(out, conf...)
	out = binary.LittleEndian.AppendUint64(out, uint64(len(snap.Data)))
	out = binary.LittleEndian.AppendUint32(out, crc32.Checksum(snap.Data, castagnoli))
	if version == snapshotVersionLegacyCRC {
		out = append(out, 0)
	}
	out = append(out, sum[:]...)
	return append(out, snap.Data...)
}

// TestLegacySnapshotVersionsRemainReadable verifies v1 and v2 images still load
// after the writer moved to the digest-bearing version. |
// TestLegacySnapshotVersionsRemainReadable 验证写入器切换到带摘要版本后，v1 与 v2
// 镜像仍可读取。
func TestLegacySnapshotVersionsRemainReadable(t *testing.T) {
	dir := t.TempDir()
	snap := &Snapshot{Index: 6, Term: 2, ConfState: ConfState{Voters: []NodeID{1, 2}},
		Data: []byte("legacy-payload")}
	for _, version := range []byte{snapshotVersionLegacySHA, snapshotVersionLegacyCRC} {
		path := dir + "/legacy-" + string(rune('0'+version)) + ".snap"
		if err := os.WriteFile(path, legacySnapshotFile(t, version, snap), 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := readSnapshotFileWith(path, nil)
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		if !bytes.Equal(loaded.Data, snap.Data) {
			t.Fatalf("version %d payload = %q", version, loaded.Data)
		}
		meta, err := readSnapshotMetadataWith(path, nil)
		if err != nil {
			t.Fatalf("version %d metadata: %v", version, err)
		}
		if meta.Data != nil || meta.dataSize != int64(len(snap.Data)) {
			t.Fatalf("version %d metadata = %+v", version, meta)
		}
	}
}

// TestSnapshotHeaderDigestRejectsTamper verifies the new header digest covers
// index, term, flags and configuration, not only the payload. |
// TestSnapshotHeaderDigestRejectsTamper 验证新头部摘要覆盖索引、任期、标志与配置，
// 而不仅是负载。
func TestSnapshotHeaderDigestRejectsTamper(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{Index: 9, Term: 3, ConfState: ConfState{Voters: []NodeID{1}},
		Data: []byte("header-digest-payload")}
	if err := store.Persist(PersistBatch{HardState: &HardState{Term: 3}, Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	path := store.snapshotPath(9, 3)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if good[8] != snapshotVersion {
		t.Fatalf("version = %d, want %d", good[8], snapshotVersion)
	}
	confLen := len(appendConfState(nil, snap.ConfState))
	flagsOffset := 9 + 20 + confLen + 12
	offsets := map[string]int{
		"index":  9,
		"term":   17,
		"flags":  flagsOffset,
		"digest": len(good) - len(snap.Data) - 1,
	}
	for name, offset := range offsets {
		raw := append([]byte(nil), good...)
		raw[offset] ^= 0x40
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readSnapshotFileWith(path, nil); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%s tamper error = %v, want ErrCorrupt", name, err)
		}
	}
}

// TestEncryptedSnapshotHeaderKCV verifies the version 5 header carries the key
// check value and rejects a same-ID wrong key before opening any chunk. |
// TestEncryptedSnapshotHeaderKCV 验证版本 5 头部携带密钥校验值，并在打开任何分块前
// 拒绝相同 ID 的错误密钥。
func TestEncryptedSnapshotHeaderKCV(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{Index: 7, Term: 4, ConfState: ConfState{Voters: []NodeID{1}},
		Data: []byte("kcv-payload")}
	if err := store.Persist(PersistBatch{HardState: &HardState{Term: 4}, Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	path := store.snapshotPath(7, 4)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if raw[8] != snapshotVersionEncrypted {
		t.Fatalf("version = %d, want %d", raw[8], snapshotVersionEncrypted)
	}
	confLen := len(appendConfState(nil, snap.ConfState))
	kcvOffset := encryptedSnapshotBaseHeader + confLen
	key := store.cipher.ring.keys[1]
	want := key.kcv()
	if !bytes.Equal(raw[kcvOffset:kcvOffset+snapshotKCVSize], want[:]) {
		t.Fatalf("header KCV = %x, want %x", raw[kcvOffset:kcvOffset+snapshotKCVSize], want)
	}
	tampered := append([]byte(nil), raw...)
	tampered[9] ^= 0x40
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSnapshotFileWith(path, store.cipher); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("encrypted header tamper error = %v, want ErrCorrupt", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	bad := opts
	bad.Encryption.Keys = []EncryptionKey{{
		ID: 1, Suite: EncryptionAES256GCM, Bytes: testEncryptionKey(EncryptionAES256GCM, 0x93),
	}}
	reopened, err := NewFileStorage(bad)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Load(); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("wrong snapshot key error = %v, want ErrInvalidKey", err)
	}
}

// TestEncryptedHardStateKCVTamper verifies the hard-state KCV is checked
// independently of the AEAD tag. | TestEncryptedHardStateKCVTamper 验证硬状态
// 密钥校验值会独立于 AEAD 标签被检查。
func TestEncryptedHardStateKCVTamper(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptHardState)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PersistHardState(&HardState{Term: 5, Vote: 1, Commit: 3}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	path := dir + string(os.PathSeparator) + hardStateFileName
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if raw[8] != hardStateVersionEncrypted {
		t.Fatalf("hard state version = %d, want %d", raw[8], hardStateVersionEncrypted)
	}
	raw[14] ^= 0xff
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.Load(); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("tampered KCV error = %v, want ErrInvalidKey", err)
	}
}

// TestKeyMaterialWipedOnClose verifies master keys and the derived-AEAD cache
// are released when the storage closes. | TestKeyMaterialWipedOnClose 验证存储关闭时
// 主密钥与派生 AEAD 缓存被释放。
func TestKeyMaterialWipedOnClose(t *testing.T) {
	dir := t.TempDir()
	opts := testStorageOptions(dir, EncryptionAES256GCM, EncryptSnapshots)
	store, err := NewFileStorage(opts)
	if err != nil {
		t.Fatal(err)
	}
	key := store.cipher.ring.keys[1]
	if _, err := key.contextAEAD(infoSnapshot); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if len(key.master) != 0 {
		t.Fatalf("master key retained %d bytes after close", len(key.master))
	}
	if len(key.aead) != 0 {
		t.Fatalf("derived AEAD cache retained %d entries after close", len(key.aead))
	}
	if store.cipher.activeKey() != nil {
		t.Fatal("active key retained after close")
	}
}

// TestCryptoWritersWipePlaintextBuffers verifies chunk writers zero the
// plaintext they buffered. | TestCryptoWritersWipePlaintextBuffers 验证分块写入器
// 会清零其缓存的明文。
func TestCryptoWritersWipePlaintextBuffers(t *testing.T) {
	cipher, err := newDataCipher(EncryptionOptions{
		Keys:    []EncryptionKey{{ID: 1, Suite: EncryptionAES256GCM, Bytes: testEncryptionKey(EncryptionAES256GCM, 0x71)}},
		Targets: EncryptSnapshots,
	})
	if err != nil {
		t.Fatal(err)
	}
	key := cipher.ring.keys[1]
	var salt [streamSaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		t.Fatal(err)
	}
	meta := &snapshotCrypto{
		cipher: cipher, keyID: 1, suite: EncryptionAES256GCM, salt: salt,
		kcv: key.kcv(), chunkSize: 64, hasKCV: true, index: 1, term: 1,
		prefixHash: snapshotPrefixHash(snapshotVersionEncrypted, 1, 1, 1,
			EncryptionAES256GCM, snapshotFlagSHA256, salt, 64, key.kcv(), true, nil),
	}
	seal, err := newSnapshotSealWriter(io.Discard, meta)
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte("PLAINTEXT-SECRET"), 8)
	if _, err := seal.Write(secret); err != nil {
		t.Fatal(err)
	}
	buf := seal.buf
	if len(buf) == 0 {
		t.Fatal("seal writer buffered no plaintext")
	}
	if err := seal.Close(uint64(len(secret))); err != nil {
		t.Fatal(err)
	}
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("seal buffer byte %d = %d after close", i, b)
		}
	}

	enc, err := NewEncryptor(EncryptionOptions{
		Keys: []EncryptionKey{{ID: 1, Suite: EncryptionAES256GCM, Bytes: testEncryptionKey(EncryptionAES256GCM, 0x72)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := enc.NewEncryptWriter(io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	stream := raw.(*EncryptWriter)
	if _, err := stream.Write(secret); err != nil {
		t.Fatal(err)
	}
	streamBuf := stream.buf
	if len(streamBuf) == 0 {
		t.Fatal("stream writer buffered no plaintext")
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	for i, b := range streamBuf {
		if b != 0 {
			t.Fatalf("stream buffer byte %d = %d after close", i, b)
		}
	}
	cipher.wipe()
}

// TestSnapshotHeaderDigestCoversConfState verifies tampering with the encoded
// configuration is rejected even when the payload is untouched. |
// TestSnapshotHeaderDigestCoversConfState 验证即使负载未变，篡改编码配置也会被拒绝。
func TestSnapshotHeaderDigestCoversConfState(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{Index: 3, Term: 1, ConfState: ConfState{Voters: []NodeID{1, 2, 3}},
		Data: []byte("conf-digest")}
	if err := store.Persist(PersistBatch{HardState: &HardState{Term: 1}, Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	path := store.snapshotPath(3, 1)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The first configuration byte is the voter count varint at offset 29. |
	// 配置的第一个字节是偏移 29 处的投票者数量 varint。
	raw[29] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSnapshotFileWith(path, nil); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("conf tamper error = %v, want ErrCorrupt", err)
	}
}
