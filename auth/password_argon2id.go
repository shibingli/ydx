package auth

import (
	"crypto/subtle"
	"strconv"
	"strings"

	"github.com/shibingli/ydx/base64"
	"github.com/shibingli/ydx/errs"
	"golang.org/x/crypto/argon2"
)

// Argon2idConfig configures Argon2id password hashing. | Argon2idConfig 配置 Argon2id 口令哈希。
type Argon2idConfig struct {
	// Time is the number of passes; defaults to 3. | Time 是迭代轮数；默认 3。
	Time uint32
	// Memory is the memory cost in KiB; defaults to 65536 (64 MiB). | Memory 是内存成本（KiB）；默认 65536（64 MiB）。
	Memory uint32
	// Threads is the parallelism; defaults to 4. | Threads 是并行度；默认 4。
	Threads uint8
	// KeyLength is the derived key size in bytes; defaults to 32. | KeyLength 是派生密钥字节数；默认 32。
	KeyLength uint32
	// SaltLength is the random salt size in bytes; defaults to 16. | SaltLength 是随机盐字节数；默认 16。
	SaltLength int
}

// DefaultArgon2idConfig returns the current recommended Argon2id parameters. | DefaultArgon2idConfig 返回当前推荐的 Argon2id 参数。
func DefaultArgon2idConfig() Argon2idConfig {
	return Argon2idConfig{Time: 3, Memory: 64 * 1024, Threads: 4, KeyLength: 32, SaltLength: 16}
}

// Argon2idHasher implements PasswordHasher with Argon2id. | Argon2idHasher 用 Argon2id 实现 PasswordHasher。
type Argon2idHasher struct {
	config Argon2idConfig
}

// NewArgon2idHasher returns an Argon2id hasher, applying defaults for zero fields. | NewArgon2idHasher 返回 Argon2id 哈希器，为零值字段应用默认值。
func NewArgon2idHasher(config Argon2idConfig) (*Argon2idHasher, error) {
	if config.Time == 0 {
		config.Time = 3
	}
	if config.Memory == 0 {
		config.Memory = 64 * 1024
	}
	if config.Threads == 0 {
		config.Threads = 4
	}
	if config.KeyLength == 0 {
		config.KeyLength = 32
	}
	if config.SaltLength == 0 {
		config.SaltLength = 16
	}
	if config.Time < 1 || config.Time > maxArgon2Time || config.Memory < 8*1024 || config.Memory > maxArgon2Memory ||
		config.Threads < 1 || config.Threads > maxArgon2Threads || config.KeyLength < 16 || config.KeyLength > maxKeyLength {
		return nil, errDetailConfig("Argon2id parameters are out of range | Argon2id 参数超出范围")
	}
	if config.SaltLength < 8 || config.SaltLength > maxSaltLength {
		return nil, errDetailConfig("Argon2id salt length %[1]d | Argon2id 盐长度 %[1]d", config.SaltLength)
	}
	return &Argon2idHasher{config: config}, nil
}

// Algorithm returns "argon2id". | Algorithm 返回 "argon2id"。
func (h *Argon2idHasher) Algorithm() string { return "argon2id" }

// Hash returns an encoded Argon2id hash. | Hash 返回编码后的 Argon2id 哈希。
func (h *Argon2idHasher) Hash(password string) (string, error) {
	if password == "" {
		return "", errs.Detail(ErrInvalidRequest, "empty password | 空口令")
	}
	salt := make([]byte, h.config.SaltLength)
	if err := fillRandom(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, h.config.Time, h.config.Memory, h.config.Threads, h.config.KeyLength)
	return "$argon2id$v=19$m=" + strconv.FormatUint(uint64(h.config.Memory), 10) +
		",t=" + strconv.FormatUint(uint64(h.config.Time), 10) +
		",p=" + strconv.FormatUint(uint64(h.config.Threads), 10) + "$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(key), nil
}

// Verify reports whether password matches encoded. | Verify 报告 password 是否匹配 encoded。
func (h *Argon2idHasher) Verify(password, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, ErrPasswordHash
	}
	memory, timeCost, threads, err := parseArgon2Params(parts[3])
	if err != nil {
		return false, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errs.Wrap(err, ErrPasswordHash)
	}
	if len(salt) < 8 || len(salt) > maxSaltLength {
		return false, ErrPasswordHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, errs.Wrap(err, ErrPasswordHash)
	}
	if len(want) < 16 || len(want) > maxKeyLength {
		return false, ErrPasswordHash
	}
	got := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// parseArgon2Params parses "m=N,t=N,p=N". | parseArgon2Params 解析 "m=N,t=N,p=N"。
func parseArgon2Params(s string) (uint32, uint32, uint8, error) {
	var memory, timeCost uint32
	var threads uint8
	for _, field := range strings.Split(s, ",") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			return 0, 0, 0, ErrPasswordHash
		}
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil || n == 0 {
			return 0, 0, 0, ErrPasswordHash
		}
		switch key {
		case "m":
			memory = uint32(n)
		case "t":
			timeCost = uint32(n)
		case "p":
			if n > 255 {
				return 0, 0, 0, ErrPasswordHash
			}
			threads = uint8(n)
		default:
			return 0, 0, 0, ErrPasswordHash
		}
	}
	if memory < 8*1024 || memory > maxArgon2Memory || timeCost < 1 || timeCost > maxArgon2Time ||
		threads < 1 || threads > maxArgon2Threads {
		return 0, 0, 0, ErrPasswordHash
	}
	return memory, timeCost, threads, nil
}

// NeedsRehash reports whether encoded uses parameters weaker than the current configuration. | NeedsRehash 报告 encoded 是否弱于当前配置。
func (h *Argon2idHasher) NeedsRehash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return true
	}
	memory, timeCost, threads, err := parseArgon2Params(parts[3])
	if err != nil {
		return true
	}
	if !validHashMaterial(parts[4], parts[5], 0) {
		return true
	}
	return memory < h.config.Memory || timeCost < h.config.Time || threads < h.config.Threads
}
