package raft

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"

	"github.com/shibingli/ydx/errs"
)

const (
	// hardStateVersionEncryptedLegacy wraps the version 1 record in an AEAD
	// envelope without a key check value. It remains readable. |
	// hardStateVersionEncryptedLegacy 把版本 1 记录封装在无密钥校验值的 AEAD 信封中；
	// 该格式仍可读取。
	hardStateVersionEncryptedLegacy = byte(2)
	// hardStateVersionEncrypted adds the four-byte key check value and is used for
	// every new encrypted hard state. | hardStateVersionEncrypted 增加四字节密钥校验
	// 值，用于所有新写入的加密硬状态。
	hardStateVersionEncrypted = byte(3)
	// hardStateEncryptedLegacyHeaderSize is magic, version, key ID, suite and
	// nonce for the legacy envelope. | hardStateEncryptedLegacyHeaderSize 是旧信封的
	// 魔数、版本、密钥 ID、套件与 nonce 长度。
	hardStateEncryptedLegacyHeaderSize = 8 + 1 + 4 + 1 + encryptionNonceSize
	// hardStateEncryptedHeaderSize is the version 3 header: the legacy fields plus
	// the key check value. | hardStateEncryptedHeaderSize 是版本 3 头部：旧字段再加
	// 密钥校验值。
	hardStateEncryptedHeaderSize = hardStateEncryptedLegacyHeaderSize + 4
	// hardStateEncryptedLegacySize is the legacy encrypted file length. |
	// hardStateEncryptedLegacySize 是旧加密文件长度。
	hardStateEncryptedLegacySize = hardStateEncryptedLegacyHeaderSize + hardStateSize + encryptionTagSize
	// hardStateEncryptedSize is the current encrypted file length. |
	// hardStateEncryptedSize 是当前加密文件长度。
	hardStateEncryptedSize = hardStateEncryptedHeaderSize + hardStateSize + encryptionTagSize
)

// encodeHardState serializes term, vote and commit, encrypting the version 1
// record when the hard-state target is enabled. The key check value lets a
// reader distinguish a wrong key from corrupt ciphertext before opening the
// envelope. | encodeHardState 序列化任期、选票与提交索引；启用硬状态加密目标时对
// 版本 1 记录加密。密钥校验值使读取方能在打开信封前区分泌钥错误与密文损坏。
func (s *FileStorage) encodeHardState(hs HardState) ([]byte, error) {
	plain := encodeHardStateFile(hs)
	if !s.cipher.encrypts(EncryptHardState) {
		return plain, nil
	}
	key := s.cipher.activeKey()
	if key == nil {
		return nil, errs.Detail(ErrInvalidKey, "hard state encryption key is unavailable | 硬状态加密密钥不可用")
	}
	aead, err := key.contextAEAD(infoHardState)
	if err != nil {
		return nil, err
	}
	kcv := key.kcv()
	var header [hardStateEncryptedHeaderSize]byte
	copy(header[:8], hardStateMagic)
	header[8] = hardStateVersionEncrypted
	binary.LittleEndian.PutUint32(header[9:13], key.id)
	header[13] = byte(key.suite)
	copy(header[14:18], kcv[:])
	if _, err := rand.Read(header[18:]); err != nil {
		return nil, errs.Wrap(err, ErrRandom)
	}
	out := make([]byte, 0, hardStateEncryptedSize)
	out = append(out, header[:]...)
	out = aead.Seal(out, header[18:], plain, header[:])
	// The encoded hard state is not secret by itself, but wiping removes an
	// unnecessary plaintext copy from the heap. | 硬状态记录本身并非秘密，清零可避免
	// 堆中留下多余的明文副本。
	zero(plain)
	return out, nil
}

// decodeHardState parses a plaintext version 1 file or decrypts a version 2/3
// envelope. The version 3 key check value is verified against the selected key
// before decryption. | decodeHardState 解析版本 1 明文文件或解密版本 2/3 信封。版本 3
// 会在解密前用选中的密钥校验密钥校验值。
func (s *FileStorage) decodeHardState(data []byte) (HardState, error) {
	if len(data) < 9 || string(data[:8]) != hardStateMagic {
		return HardState{}, errs.Detail(ErrCorrupt, "bad hard state magic | 硬状态魔数错误")
	}
	version := data[8]
	if version == hardStateVersion {
		if s.cipher.encrypts(EncryptHardState) && !s.cipher.allowPlaintextFiles {
			return HardState{}, errs.Detail(ErrInvalidConfig,
				"plaintext hard state with hard-state encryption enabled | 启用硬状态加密时遇到明文硬状态")
		}
		return decodeHardStateFile(data)
	}
	if version != hardStateVersionEncrypted && version != hardStateVersionEncryptedLegacy {
		return HardState{}, errs.Detail(ErrUnsupported,
			"hard state version %d | 硬状态版本 %d", version, version)
	}
	headerSize := hardStateEncryptedHeaderSize
	wantSize := hardStateEncryptedSize
	if version == hardStateVersionEncryptedLegacy {
		headerSize = hardStateEncryptedLegacyHeaderSize
		wantSize = hardStateEncryptedLegacySize
	}
	if len(data) != wantSize {
		return HardState{}, errs.Detail(ErrCorrupt,
			"encrypted hard state size %d, want %d | 加密硬状态长度 %d，期望 %d",
			len(data), wantSize, len(data), wantSize)
	}
	if s.cipher == nil {
		return HardState{}, errs.Detail(ErrInvalidConfig,
			"encrypted hard state requires encryption keys | 加密硬状态需要加密密钥")
	}
	header := data[:headerSize]
	keyID := binary.LittleEndian.Uint32(header[9:13])
	suite := EncryptionSuite(header[13])
	if !suite.valid() {
		return HardState{}, errs.Detail(ErrCorrupt, "unknown suite %d | 未知套件 %d", header[13], header[13])
	}
	key, ok := s.cipher.ring.keys[keyID]
	if !ok {
		return HardState{}, errs.Detail(ErrKeyNotFound,
			"hard state key ID %[1]d is not in the ring | 硬状态密钥 ID %[1]d 不在密钥环中", keyID)
	}
	if key.suite != suite {
		return HardState{}, errs.Detail(ErrCorrupt,
			"hard state key %d suite differs from header suite | 硬状态密钥 %d 套件与头部套件不一致", keyID, keyID)
	}
	nonceOffset := hardStateEncryptedLegacyHeaderSize - encryptionNonceSize
	if version == hardStateVersionEncrypted {
		wantKCV := key.kcv()
		if subtle.ConstantTimeCompare(header[14:18], wantKCV[:]) != 1 {
			return HardState{}, errs.Detail(ErrInvalidKey,
				"hard state key %d check value mismatch | 硬状态密钥 %d 校验值不匹配", keyID, keyID)
		}
		nonceOffset = hardStateEncryptedHeaderSize - encryptionNonceSize
	}
	aead, err := key.contextAEAD(infoHardState)
	if err != nil {
		return HardState{}, err
	}
	plain, err := aead.Open(nil, header[nonceOffset:nonceOffset+encryptionNonceSize],
		data[headerSize:], header)
	if err != nil {
		return HardState{}, errs.WrapDetail(err, ErrCorrupt, "hard state authentication failed | 硬状态认证失败")
	}
	hs, err := decodeHardStateFile(plain)
	zero(plain)
	return hs, err
}
