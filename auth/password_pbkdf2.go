package auth

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"hash"
	"strconv"
	"strings"

	"github.com/shibingli/ydx/base64"
	"github.com/shibingli/ydx/errs"
)

// PBKDF2Config configures PBKDF2-HMAC password hashing. | PBKDF2Config 配置 PBKDF2-HMAC 口令哈希。
type PBKDF2Config struct {
	// Iterations is the PBKDF2 work factor; values below 100000 are refused. | Iterations 是 PBKDF2 工作因子；低于 100000 会被拒绝。
	Iterations int
	// SaltLength is the random salt size in bytes; defaults to 16. | SaltLength 是随机盐字节数；默认 16。
	SaltLength int
	// KeyLength is the derived key size in bytes; defaults to 32. | KeyLength 是派生密钥字节数；默认 32。
	KeyLength int
	// Hash selects SHA-256 (default) or SHA-512. | Hash 选择 SHA-256（默认）或 SHA-512。
	Hash string
}

// PBKDF2Hasher implements PasswordHasher with PBKDF2-HMAC. | PBKDF2Hasher 用 PBKDF2-HMAC 实现 PasswordHasher。
type PBKDF2Hasher struct {
	config PBKDF2Config
}

// DefaultPBKDF2Config returns the current recommended PBKDF2 parameters. | DefaultPBKDF2Config 返回当前推荐的 PBKDF2 参数。
func DefaultPBKDF2Config() PBKDF2Config {
	return PBKDF2Config{Iterations: 600000, SaltLength: 16, KeyLength: 32, Hash: "sha256"}
}

// NewPBKDF2Hasher returns a PBKDF2 hasher, applying defaults for zero fields. | NewPBKDF2Hasher 返回 PBKDF2 哈希器，为零值字段应用默认值。
func NewPBKDF2Hasher(config PBKDF2Config) (*PBKDF2Hasher, error) {
	if config.Iterations == 0 {
		config.Iterations = DefaultPBKDF2Config().Iterations
	}
	if config.SaltLength == 0 {
		config.SaltLength = 16
	}
	if config.KeyLength == 0 {
		config.KeyLength = 32
	}
	if config.Hash == "" {
		config.Hash = "sha256"
	}
	config.Hash = strings.ToLower(config.Hash)
	if config.Iterations < 100000 || config.Iterations > maxPBKDF2Iterations {
		return nil, errs.Detail(ErrInvalidConfig, "PBKDF2 iterations %[1]d outside 100000..%[2]d | PBKDF2 迭代次数 %[1]d 超出 100000..%[2]d", config.Iterations, maxPBKDF2Iterations)
	}
	if config.SaltLength < 8 || config.SaltLength > maxSaltLength {
		return nil, errs.Detail(ErrInvalidConfig, "PBKDF2 salt length %[1]d | PBKDF2 盐长度 %[1]d", config.SaltLength)
	}
	if config.KeyLength < 16 || config.KeyLength > maxKeyLength {
		return nil, errs.Detail(ErrInvalidConfig, "PBKDF2 key length %[1]d | PBKDF2 密钥长度 %[1]d", config.KeyLength)
	}
	if config.Hash != "sha256" && config.Hash != "sha512" {
		return nil, errs.Detail(ErrInvalidConfig, "PBKDF2 hash %[1]q | PBKDF2 哈希 %[1]q", config.Hash)
	}
	return &PBKDF2Hasher{config: config}, nil
}

// Algorithm returns "pbkdf2-sha256" or "pbkdf2-sha512". | Algorithm 返回 "pbkdf2-sha256" 或 "pbkdf2-sha512"。
func (h *PBKDF2Hasher) Algorithm() string { return "pbkdf2-" + h.config.Hash }

// hashFunc returns the configured hash constructor. | hashFunc 返回配置的哈希构造器。
func (h *PBKDF2Hasher) hashFunc() func() hash.Hash {
	if h.config.Hash == "sha512" {
		return sha512.New
	}
	return sha256.New
}

// Hash returns an encoded PBKDF2 hash. | Hash 返回编码后的 PBKDF2 哈希。
func (h *PBKDF2Hasher) Hash(password string) (string, error) {
	if password == "" {
		return "", errs.Detail(ErrInvalidRequest, "empty password | 空口令")
	}
	salt := make([]byte, h.config.SaltLength)
	if err := fillRandom(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(h.hashFunc(), password, salt, h.config.Iterations, h.config.KeyLength)
	if err != nil {
		return "", errs.Wrap(err, ErrPasswordHash)
	}
	return "$" + h.Algorithm() + "$i=" + strconv.Itoa(h.config.Iterations) +
		",l=" + strconv.Itoa(h.config.KeyLength) + "$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(key), nil
}

// Verify reports whether password matches encoded. | Verify 报告 password 是否匹配 encoded。
func (h *PBKDF2Hasher) Verify(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != h.Algorithm() {
		return false, ErrPasswordHash
	}
	iterations, keyLength, err := parsePBKDF2Params(parts[2])
	if err != nil {
		return false, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false, errs.Wrap(err, ErrPasswordHash)
	}
	if len(salt) < 8 || len(salt) > maxSaltLength {
		return false, ErrPasswordHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errs.Wrap(err, ErrPasswordHash)
	}
	if len(want) != keyLength {
		return false, ErrPasswordHash
	}
	got, err := pbkdf2.Key(h.hashFunc(), password, salt, iterations, keyLength)
	if err != nil {
		return false, errs.Wrap(err, ErrPasswordHash)
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// parsePBKDF2Params parses "i=N,l=N". | parsePBKDF2Params 解析 "i=N,l=N"。
func parsePBKDF2Params(s string) (int, int, error) {
	var iterations, keyLength int
	for _, field := range strings.Split(s, ",") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			return 0, 0, ErrPasswordHash
		}
		n, err := strconv.Atoi(value)
		if err != nil || n <= 0 {
			return 0, 0, ErrPasswordHash
		}
		switch key {
		case "i":
			iterations = n
		case "l":
			keyLength = n
		default:
			return 0, 0, ErrPasswordHash
		}
	}
	if iterations < 100000 || iterations > maxPBKDF2Iterations || keyLength < 16 || keyLength > maxKeyLength {
		return 0, 0, ErrPasswordHash
	}
	return iterations, keyLength, nil
}

// NeedsRehash reports whether encoded uses parameters weaker than the current configuration. | NeedsRehash 报告 encoded 是否弱于当前配置。
func (h *PBKDF2Hasher) NeedsRehash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != h.Algorithm() {
		return true
	}
	iterations, keyLength, err := parsePBKDF2Params(parts[2])
	if err != nil {
		return true
	}
	if !validHashMaterial(parts[3], parts[4], keyLength) {
		return true
	}
	return iterations != h.config.Iterations || keyLength != h.config.KeyLength
}
