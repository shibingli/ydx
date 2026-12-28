package auth

import (
	"context"
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
)

// MemoryTokenStore is a concurrency-safe in-memory TokenStore. | MemoryTokenStore 是并发安全的内存 TokenStore。
type MemoryTokenStore struct {
	mu     sync.RWMutex
	tokens map[string]*OneTimeToken
}

// NewMemoryTokenStore returns an empty in-memory one-time token store. | NewMemoryTokenStore 返回空的内存一次性令牌存储。
func NewMemoryTokenStore() *MemoryTokenStore {
	return &MemoryTokenStore{tokens: make(map[string]*OneTimeToken)}
}

// tokenKey joins a token hash and purpose. | tokenKey 拼接令牌哈希与用途。
func tokenKey(hash, purpose string) string {
	return purpose + "\x00" + hash
}

// CreateToken stores a new token. | CreateToken 保存新令牌。
func (s *MemoryTokenStore) CreateToken(_ context.Context, token *OneTimeToken) error {
	if token == nil || token.Hash == "" || token.Purpose == "" {
		return errs.Detail(ErrInvalidRequest, "token fields are empty | 令牌字段为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[tokenKey(token.Hash, token.Purpose)] = token.Clone()
	return nil
}

// ConsumeToken atomically marks a token used. | ConsumeToken 原子地标记令牌已用。
func (s *MemoryTokenStore) ConsumeToken(_ context.Context, hash, purpose string, now time.Time) (*OneTimeToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.tokens[tokenKey(hash, purpose)]
	if !ok {
		return nil, ErrTokenInvalid
	}
	if !token.UsedAt.IsZero() {
		return nil, ErrTokenUsed
	}
	if !token.ExpiresAt.IsZero() && !now.Before(token.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	token.UsedAt = now
	return token.Clone(), nil
}

// PeekToken returns a token without consuming it. | PeekToken 返回令牌但不消费。
func (s *MemoryTokenStore) PeekToken(_ context.Context, hash, purpose string, now time.Time) (*OneTimeToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	token, ok := s.tokens[tokenKey(hash, purpose)]
	if !ok {
		return nil, ErrTokenInvalid
	}
	if !token.UsedAt.IsZero() {
		return nil, ErrTokenUsed
	}
	if !token.ExpiresAt.IsZero() && !now.Before(token.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	return token.Clone(), nil
}

// DeleteTokensByUser removes every token of a user and purpose. | DeleteTokensByUser 删除用户某用途的全部令牌。
func (s *MemoryTokenStore) DeleteTokensByUser(_ context.Context, userID, purpose string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for key, token := range s.tokens {
		if token.UserID == userID && token.Purpose == purpose {
			delete(s.tokens, key)
			n++
		}
	}
	return n, nil
}
