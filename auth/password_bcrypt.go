package auth

import (
	"errors"

	"github.com/shibingli/ydx/errs"
	"golang.org/x/crypto/bcrypt"
)

// BcryptConfig configures bcrypt password hashing. | BcryptConfig 配置 bcrypt 口令哈希。
type BcryptConfig struct {
	// Cost is the bcrypt cost; defaults to 12 and must be between 10 and 31. | Cost 是 bcrypt 成本；默认 12，必须位于 10 到 31。
	Cost int
}

// BcryptHasher implements PasswordHasher with bcrypt for compatibility with existing user tables. | BcryptHasher 用 bcrypt 实现 PasswordHasher，以兼容既有用户表。
type BcryptHasher struct {
	cost int
}

// NewBcryptHasher returns a bcrypt hasher. | NewBcryptHasher 返回 bcrypt 哈希器。
func NewBcryptHasher(config BcryptConfig) (*BcryptHasher, error) {
	if config.Cost == 0 {
		config.Cost = 12
	}
	if config.Cost < 10 || config.Cost > 31 {
		return nil, errDetailConfig("bcrypt cost %[1]d must be between 10 and 31 | bcrypt 成本 %[1]d 必须位于 10 到 31", config.Cost)
	}
	return &BcryptHasher{cost: config.Cost}, nil
}

// Algorithm returns "bcrypt". | Algorithm 返回 "bcrypt"。
func (h *BcryptHasher) Algorithm() string { return "bcrypt" }

// Hash returns an encoded bcrypt hash. | Hash 返回编码后的 bcrypt 哈希。
func (h *BcryptHasher) Hash(password string) (string, error) {
	if len(password) > 72 {
		return "", errs.Detail(ErrInvalidRequest, "bcrypt password exceeds 72 bytes | bcrypt 口令超过 72 字节")
	}
	out, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		return "", errs.Wrap(err, ErrPasswordHash)
	}
	return string(out), nil
}

// Verify reports whether password matches encoded. | Verify 报告 password 是否匹配 encoded。
func (h *BcryptHasher) Verify(password, encoded string) (bool, error) {
	if len(password) > 72 {
		return false, nil
	}
	err := bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return false, nil
	}
	return false, errs.Wrap(err, ErrPasswordHash)
}

// NeedsRehash reports whether encoded uses a lower cost than configured. | NeedsRehash 报告 encoded 的成本是否低于配置。
func (h *BcryptHasher) NeedsRehash(encoded string) bool {
	cost, err := bcrypt.Cost([]byte(encoded))
	return err != nil || cost < h.cost
}
