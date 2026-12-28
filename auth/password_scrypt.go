package auth

import (
	"crypto/subtle"
	"strconv"
	"strings"

	"github.com/shibingli/ydx/base64"
	"github.com/shibingli/ydx/errs"
	"golang.org/x/crypto/scrypt"
)

// ScryptConfig configures scrypt password hashing. | ScryptConfig 配置 scrypt 口令哈希。
type ScryptConfig struct {
	// N is the CPU/memory cost; defaults to 1<<15. | N 是 CPU/内存成本；默认 1<<15。
	N int
	// R is the block size; defaults to 8. | R 是块大小；默认 8。
	R int
	// P is the parallelism; defaults to 1. | P 是并行度；默认 1。
	P int
	// KeyLength is the derived key size; defaults to 32. | KeyLength 是派生密钥字节数；默认 32。
	KeyLength int
	// SaltLength is the random salt size; defaults to 16. | SaltLength 是随机盐字节数；默认 16。
	SaltLength int
}

// DefaultScryptConfig returns the current recommended scrypt parameters. | DefaultScryptConfig 返回当前推荐的 scrypt 参数。
func DefaultScryptConfig() ScryptConfig {
	return ScryptConfig{N: 1 << 15, R: 8, P: 1, KeyLength: 32, SaltLength: 16}
}

// ScryptHasher implements PasswordHasher with scrypt. | ScryptHasher 用 scrypt 实现 PasswordHasher。
type ScryptHasher struct {
	config ScryptConfig
}

// NewScryptHasher returns a scrypt hasher, applying defaults for zero fields. | NewScryptHasher 返回 scrypt 哈希器，为零值字段应用默认值。
func NewScryptHasher(config ScryptConfig) (*ScryptHasher, error) {
	def := DefaultScryptConfig()
	if config.N == 0 {
		config.N = def.N
	}
	if config.R == 0 {
		config.R = def.R
	}
	if config.P == 0 {
		config.P = def.P
	}
	if config.KeyLength == 0 {
		config.KeyLength = def.KeyLength
	}
	if config.SaltLength == 0 {
		config.SaltLength = def.SaltLength
	}
	if config.N < 1<<14 || config.N > 1<<maxScryptLogN || config.N&(config.N-1) != 0 ||
		config.R < 8 || config.R > maxScryptR ||
		config.P < 1 || config.P > maxScryptP || config.KeyLength < 16 || config.KeyLength > maxKeyLength ||
		config.SaltLength < 8 || config.SaltLength > maxSaltLength {
		return nil, errDetailConfig("scrypt parameters are out of range | scrypt 参数超出范围")
	}
	if scryptMemory(config.N, config.R) > maxScryptMemory {
		return nil, errDetailConfig("scrypt memory cost exceeds %[1]d bytes | scrypt 内存成本超过 %[1]d 字节", maxScryptMemory)
	}
	return &ScryptHasher{config: config}, nil
}

// Algorithm returns "scrypt". | Algorithm 返回 "scrypt"。
func (h *ScryptHasher) Algorithm() string { return "scrypt" }

// Hash returns an encoded scrypt hash. | Hash 返回编码后的 scrypt 哈希。
func (h *ScryptHasher) Hash(password string) (string, error) {
	if password == "" {
		return "", errs.Detail(ErrInvalidRequest, "empty password | 空口令")
	}
	salt := make([]byte, h.config.SaltLength)
	if err := fillRandom(salt); err != nil {
		return "", err
	}
	key, err := scrypt.Key([]byte(password), salt, h.config.N, h.config.R, h.config.P, h.config.KeyLength)
	if err != nil {
		return "", errs.Wrap(err, ErrPasswordHash)
	}
	return "$scrypt$ln=" + strconv.Itoa(log2(h.config.N)) +
		",r=" + strconv.Itoa(h.config.R) +
		",p=" + strconv.Itoa(h.config.P) + "$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(key), nil
}

// Verify reports whether password matches encoded. | Verify 报告 password 是否匹配 encoded。
func (h *ScryptHasher) Verify(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "scrypt" {
		return false, ErrPasswordHash
	}
	n, r, p, err := parseScryptParams(parts[2])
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
	if len(want) < 16 || len(want) > maxKeyLength {
		return false, ErrPasswordHash
	}
	got, err := scrypt.Key([]byte(password), salt, n, r, p, len(want))
	if err != nil {
		return false, errs.Wrap(err, ErrPasswordHash)
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// parseScryptParams parses "ln=N,r=N,p=N". | parseScryptParams 解析 "ln=N,r=N,p=N"。
func parseScryptParams(s string) (int, int, int, error) {
	var ln, r, p int
	for _, field := range strings.Split(s, ",") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			return 0, 0, 0, ErrPasswordHash
		}
		n, err := strconv.Atoi(value)
		if err != nil || n <= 0 {
			return 0, 0, 0, ErrPasswordHash
		}
		switch key {
		case "ln":
			ln = n
		case "r":
			r = n
		case "p":
			p = n
		default:
			return 0, 0, 0, ErrPasswordHash
		}
	}
	if ln < 14 || ln > maxScryptLogN || r < 1 || r > maxScryptR || p < 1 || p > maxScryptP {
		return 0, 0, 0, ErrPasswordHash
	}
	n := 1 << ln
	if scryptMemory(n, r) > maxScryptMemory {
		return 0, 0, 0, ErrPasswordHash
	}
	return n, r, p, nil
}

// scryptMemory returns the approximate memory cost in bytes for N and r. | scryptMemory 返回 N 与 r 的近似内存成本（字节）。
func scryptMemory(n, r int) uint64 {
	return 128 * uint64(n) * uint64(r)
}

// NeedsRehash reports whether encoded uses parameters weaker than the current configuration. | NeedsRehash 报告 encoded 是否弱于当前配置。
func (h *ScryptHasher) NeedsRehash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "scrypt" {
		return true
	}
	n, r, p, err := parseScryptParams(parts[2])
	if err != nil {
		return true
	}
	if !validHashMaterial(parts[3], parts[4], 0) {
		return true
	}
	return n < h.config.N || r < h.config.R || p < h.config.P
}
