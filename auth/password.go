package auth

import (
	"crypto/rand"
	"strings"

	"github.com/shibingli/ydx/base64"
	"github.com/shibingli/ydx/errs"
)

// ErrPasswordHash reports an unparsable or unsupported password hash. | ErrPasswordHash 表示无法解析或不支持的口令哈希。
var ErrPasswordHash = errs.New("auth: invalid password hash | auth：口令哈希非法")

// Upper bounds for parameters read from stored hashes. A hash string comes from a database and may
// be attacker-controlled after a compromise, so verifying it must not be able to request unbounded
// CPU or memory. | 从存储哈希读取的参数上限。哈希字符串来自数据库，库被攻破后可能由攻击者控制，
// 因此校验它不得请求无上限的 CPU 或内存。
const (
	maxPBKDF2Iterations = 10_000_000
	maxArgon2Memory     = 256 << 10 // 256 MiB in KiB | 256 MiB，单位 KiB
	maxArgon2Time       = 64
	maxArgon2Threads    = 32
	maxScryptLogN       = 20
	maxScryptR          = 32
	maxScryptP          = 16
	maxScryptMemory     = 256 << 20 // 256 MiB | 256 MiB
	maxSaltLength       = 64
	maxKeyLength        = 128
)

// PasswordHasher encodes and verifies passwords. | PasswordHasher 编码与校验口令。
//
// Implementations must be safe for concurrent use and must never return the plaintext password in an
// error. | 实现必须可并发安全使用，且错误中绝不能返回明文口令。
type PasswordHasher interface {
	// Hash returns an encoded hash of password. | Hash 返回 password 的编码哈希。
	Hash(password string) (string, error)
	// Verify reports whether password matches encoded. | Verify 报告 password 是否匹配 encoded。
	Verify(password, encoded string) (bool, error)
	// NeedsRehash reports whether encoded uses outdated parameters. | NeedsRehash 报告 encoded 是否使用过时参数。
	NeedsRehash(encoded string) bool
	// Algorithm returns the PHC identifier this hasher writes. | Algorithm 返回该哈希器写入的 PHC 标识。
	Algorithm() string
}

// validHashMaterial reports whether the encoded salt and key have plausible lengths. When exactKey
// is positive, the decoded key must have exactly that length. | validHashMaterial 报告编码盐与密钥长度
// 是否合理。exactKey 为正时，解码后的密钥长度必须恰好等于它。
func validHashMaterial(encodedSalt, encodedKey string, exactKey int) bool {
	salt, err := base64.RawStdEncoding.DecodeString(encodedSalt)
	if err != nil || len(salt) < 8 || len(salt) > maxSaltLength {
		return false
	}
	key, err := base64.RawStdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) < 16 || len(key) > maxKeyLength {
		return false
	}
	if exactKey > 0 && len(key) != exactKey {
		return false
	}
	return true
}

// log2 returns floor(log2(n)) for n > 0. | log2 返回 n > 0 时的 floor(log2(n))。
func log2(n int) int {
	out := 0
	for n > 1 {
		n >>= 1
		out++
	}
	return out
}

// fillRandom fills b from the operating system random source. | fillRandom 用操作系统随机源填充 b。
func fillRandom(b []byte) error {
	if _, err := rand.Read(b); err != nil {
		return errs.Wrap(err, ErrRandomSource)
	}
	return nil
}

// PasswordHashManager verifies several hash formats and writes one default format. | PasswordHashManager 校验多种哈希格式并写入一种默认格式。
//
// It exists so a migration from bcrypt, scrypt or PBKDF2 to Argon2id can verify old hashes and
// transparently upgrade them after a successful login. | 它使从 bcrypt、scrypt 或 PBKDF2 迁移到
// Argon2id 的过程可以校验旧哈希，并在登录成功后透明升级。
type PasswordHashManager struct {
	// Default is used by Hash. | Default 由 Hash 使用。
	Default PasswordHasher
	// Hashers are tried in order by Verify. | Hashers 由 Verify 按顺序尝试。
	Hashers []PasswordHasher
}

// NewPasswordHashManager returns a manager. When defaultHasher is nil, Argon2id with recommended
// parameters is used. | NewPasswordHashManager 返回管理器。defaultHasher 为空时使用推荐参数的 Argon2id。
func NewPasswordHashManager(defaultHasher PasswordHasher, extra ...PasswordHasher) (*PasswordHashManager, error) {
	if defaultHasher == nil {
		h, err := NewArgon2idHasher(DefaultArgon2idConfig())
		if err != nil {
			return nil, err
		}
		defaultHasher = h
	}
	m := &PasswordHashManager{Default: defaultHasher}
	seen := make(map[string]bool, len(extra)+1)
	for _, h := range append([]PasswordHasher{defaultHasher}, extra...) {
		if h == nil || seen[h.Algorithm()] {
			continue
		}
		seen[h.Algorithm()] = true
		m.Hashers = append(m.Hashers, h)
	}
	return m, nil
}

// Algorithm returns the default algorithm identifier. | Algorithm 返回默认算法标识。
func (m *PasswordHashManager) Algorithm() string {
	if m == nil || m.Default == nil {
		return ""
	}
	return m.Default.Algorithm()
}

// Hash returns a hash in the default format. | Hash 返回默认格式的哈希。
func (m *PasswordHashManager) Hash(password string) (string, error) {
	if m == nil || m.Default == nil {
		return "", errDetailConfig("password hash manager has no default | 口令哈希管理器没有默认算法")
	}
	return m.Default.Hash(password)
}

// Verify tries every configured hasher and reports whether one matches. | Verify 尝试每个配置的哈希器并报告是否有一个匹配。
func (m *PasswordHashManager) Verify(password, encoded string) (bool, error) {
	if m == nil || len(m.Hashers) == 0 {
		return false, ErrPasswordHash
	}
	var lastErr error
	for _, h := range m.Hashers {
		ok, err := h.Verify(password, encoded)
		if err == nil {
			return ok, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ErrPasswordHash
	}
	return false, lastErr
}

// NeedsRehash reports whether encoded should be replaced by the default format. | NeedsRehash 报告 encoded 是否应替换为默认格式。
func (m *PasswordHashManager) NeedsRehash(encoded string) bool {
	if m == nil || m.Default == nil {
		return true
	}
	if !strings.HasPrefix(encoded, "$") && !strings.HasPrefix(encoded, "$2") {
		return true
	}
	for _, h := range m.Hashers {
		if strings.HasPrefix(encoded, "$"+h.Algorithm()+"$") || (h.Algorithm() == "bcrypt" && isBcryptHash(encoded)) {
			return h.NeedsRehash(encoded) || h.Algorithm() != m.Default.Algorithm()
		}
	}
	return true
}

// isBcryptHash reports whether encoded looks like a bcrypt hash. | isBcryptHash 报告 encoded 是否形如 bcrypt 哈希。
func isBcryptHash(encoded string) bool {
	return strings.HasPrefix(encoded, "$2a$") || strings.HasPrefix(encoded, "$2b$") ||
		strings.HasPrefix(encoded, "$2x$") || strings.HasPrefix(encoded, "$2y$")
}
