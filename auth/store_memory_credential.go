package auth

import (
	"context"
	"sort"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// MemoryCredentialStore is a concurrency-safe in-memory CredentialStore. | MemoryCredentialStore 是并发安全的内存 CredentialStore。
type MemoryCredentialStore struct {
	mu          sync.RWMutex
	credentials map[string]*Credential
}

// NewMemoryCredentialStore returns an empty in-memory credential store. | NewMemoryCredentialStore 返回空的内存凭据存储。
func NewMemoryCredentialStore() *MemoryCredentialStore {
	return &MemoryCredentialStore{credentials: make(map[string]*Credential)}
}

// CreateCredential stores a new factor. | CreateCredential 保存新因素。
func (s *MemoryCredentialStore) CreateCredential(_ context.Context, credential *Credential) error {
	if credential == nil || credential.ID == "" || credential.UserID == "" {
		return errs.Detail(ErrInvalidRequest, "credential fields are empty | 凭据字段为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.credentials[credential.ID]; ok {
		return errs.Detail(ErrCredentialExists, "id %[1]q | ID %[1]q", credential.ID)
	}
	s.credentials[credential.ID] = credential.Clone()
	return nil
}

// GetCredential returns a factor by ID. | GetCredential 按 ID 返回因素。
func (s *MemoryCredentialStore) GetCredential(_ context.Context, id string) (*Credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	credential, ok := s.credentials[id]
	if !ok {
		return nil, errs.Detail(ErrCredentialNotFound, "id %[1]q | ID %[1]q", id)
	}
	return credential.Clone(), nil
}

// UpdateCredential replaces an existing factor. | UpdateCredential 替换已有因素。
func (s *MemoryCredentialStore) UpdateCredential(_ context.Context, credential *Credential) error {
	if credential == nil || credential.ID == "" {
		return errs.Detail(ErrInvalidRequest, "credential or id is empty | 凭据或 ID 为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.credentials[credential.ID]; !ok {
		return errs.Detail(ErrCredentialNotFound, "id %[1]q | ID %[1]q", credential.ID)
	}
	s.credentials[credential.ID] = credential.Clone()
	return nil
}

// DeleteCredential removes a factor. | DeleteCredential 删除因素。
func (s *MemoryCredentialStore) DeleteCredential(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.credentials[id]; !ok {
		return errs.Detail(ErrCredentialNotFound, "id %[1]q | ID %[1]q", id)
	}
	delete(s.credentials, id)
	return nil
}

// ListCredentialsByUser returns every factor of a user. | ListCredentialsByUser 返回用户的全部因素。
func (s *MemoryCredentialStore) ListCredentialsByUser(_ context.Context, userID string) ([]*Credential, error) {
	return s.list(func(c *Credential) bool { return c.UserID == userID }), nil
}

// ListCredentialsByUserType returns the factors of a user with one type. | ListCredentialsByUserType 返回用户某一类型的因素。
func (s *MemoryCredentialStore) ListCredentialsByUserType(_ context.Context, userID string, typ CredentialType) ([]*Credential, error) {
	return s.list(func(c *Credential) bool { return c.UserID == userID && c.Type == typ }), nil
}

// list returns cloned credentials matching keep, ordered by creation time. | list 按创建时间返回匹配 keep 的凭据副本。
func (s *MemoryCredentialStore) list(keep func(*Credential) bool) []*Credential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Credential, 0, 4)
	for _, credential := range s.credentials {
		if keep(credential) {
			out = append(out, credential.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}
