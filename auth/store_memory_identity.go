package auth

import (
	"context"
	"sort"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// MemoryIdentityStore is a concurrency-safe in-memory IdentityStore. | MemoryIdentityStore 是并发安全的内存 IdentityStore。
type MemoryIdentityStore struct {
	mu         sync.RWMutex
	identities map[string]*Identity
}

// NewMemoryIdentityStore returns an empty in-memory identity store. | NewMemoryIdentityStore 返回空的内存身份关联存储。
func NewMemoryIdentityStore() *MemoryIdentityStore {
	return &MemoryIdentityStore{identities: make(map[string]*Identity)}
}

// identityKey joins provider and subject without ambiguity. | identityKey 无歧义地拼接提供方与 subject。
func identityKey(provider, subject string) string {
	return provider + "\x00" + subject
}

// CreateIdentity stores a new link. | CreateIdentity 保存新关联。
func (s *MemoryIdentityStore) CreateIdentity(_ context.Context, identity *Identity) error {
	if identity == nil || identity.Provider == "" || identity.Subject == "" || identity.UserID == "" {
		return errs.Detail(ErrInvalidRequest, "identity fields are empty | 身份字段为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := identityKey(identity.Provider, identity.Subject)
	if _, ok := s.identities[key]; ok {
		return errs.Detail(ErrIdentityExists, "provider %[1]q subject %[2]q | 提供方 %[1]q subject %[2]q", identity.Provider, identity.Subject)
	}
	s.identities[key] = identity.Clone()
	return nil
}

// GetIdentity returns a link by provider and subject. | GetIdentity 按提供方与 subject 返回关联。
func (s *MemoryIdentityStore) GetIdentity(_ context.Context, provider, subject string) (*Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	identity, ok := s.identities[identityKey(provider, subject)]
	if !ok {
		return nil, errs.Detail(ErrIdentityNotFound, "provider %[1]q subject %[2]q | 提供方 %[1]q subject %[2]q", provider, subject)
	}
	return identity.Clone(), nil
}

// ListIdentitiesByUser returns every link of a user. | ListIdentitiesByUser 返回用户的全部关联。
func (s *MemoryIdentityStore) ListIdentitiesByUser(_ context.Context, userID string) ([]*Identity, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Identity, 0, 4)
	for _, identity := range s.identities {
		if identity.UserID == userID {
			out = append(out, identity.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Provider == out[j].Provider {
			return out[i].Subject < out[j].Subject
		}
		return out[i].Provider < out[j].Provider
	})
	return out, nil
}

// UpdateIdentity replaces an existing link. | UpdateIdentity 替换已有链接。
func (s *MemoryIdentityStore) UpdateIdentity(_ context.Context, identity *Identity) error {
	if identity == nil || identity.Provider == "" || identity.Subject == "" {
		return errs.Detail(ErrInvalidRequest, "identity fields are empty | 身份字段为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := identityKey(identity.Provider, identity.Subject)
	if _, ok := s.identities[key]; !ok {
		return errs.Detail(ErrIdentityNotFound, "provider %[1]q subject %[2]q | 提供方 %[1]q subject %[2]q", identity.Provider, identity.Subject)
	}
	s.identities[key] = identity.Clone()
	return nil
}

// DeleteIdentity removes a link. | DeleteIdentity 删除关联。
func (s *MemoryIdentityStore) DeleteIdentity(_ context.Context, provider, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := identityKey(provider, subject)
	if _, ok := s.identities[key]; !ok {
		return errs.Detail(ErrIdentityNotFound, "provider %[1]q subject %[2]q | 提供方 %[1]q subject %[2]q", provider, subject)
	}
	delete(s.identities, key)
	return nil
}
