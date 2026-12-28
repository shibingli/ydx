package auth

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// MemoryUserStore is a concurrency-safe in-memory UserStore. | MemoryUserStore 是并发安全的内存 UserStore。
type MemoryUserStore struct {
	// mu guards every map below. | mu 保护下面的每个映射。
	mu sync.RWMutex
	// users indexes records by internal identifier. | users 按内部标识索引记录。
	users map[string]*User
	// usernames, emails and phones map normalized identifiers to user IDs. | usernames、emails 与 phones 把规范化标识映射到用户 ID。
	usernames map[string]string
	emails    map[string]string
	phones    map[string]string
}

// NewMemoryUserStore returns an empty in-memory user store. | NewMemoryUserStore 返回空的内存用户存储。
func NewMemoryUserStore() *MemoryUserStore {
	return &MemoryUserStore{
		users:     make(map[string]*User),
		usernames: make(map[string]string),
		emails:    make(map[string]string),
		phones:    make(map[string]string),
	}
}

// CreateUser stores a new user. | CreateUser 保存新用户。
func (s *MemoryUserStore) CreateUser(_ context.Context, user *User) error {
	if user == nil || user.ID == "" {
		return errs.Detail(ErrInvalidRequest, "user or id is empty | 用户或 ID 为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[user.ID]; ok {
		return errs.Detail(ErrUserExists, "id %[1]q | ID %[1]q", user.ID)
	}
	if id, key, ok := s.lookupUsername(user.Username); ok && id != "" {
		return errs.Detail(ErrUserExists, "username %[1]q | 用户名 %[1]q", key)
	}
	if id, key, ok := s.lookupEmail(user.Email); ok && id != "" {
		return errs.Detail(ErrUserExists, "email %[1]q | 邮箱 %[1]q", key)
	}
	if id, key, ok := s.lookupPhone(user.Phone); ok && id != "" {
		return errs.Detail(ErrUserExists, "phone %[1]q | 手机号 %[1]q", key)
	}
	c := user.Clone()
	s.users[c.ID] = c
	s.index(c)
	return nil
}

// lookupUsername returns the existing owner of a normalized username. | lookupUsername 返回规范化用户名的现有属主。
func (s *MemoryUserStore) lookupUsername(username string) (id, key string, ok bool) {
	key = SanitizeIdentifier(username)
	if key == "" {
		return "", "", false
	}
	id, ok = s.usernames[key]
	return id, key, ok
}

// lookupEmail returns the existing owner of a normalized email. | lookupEmail 返回规范化邮箱的现有属主。
func (s *MemoryUserStore) lookupEmail(email string) (id, key string, ok bool) {
	key = SanitizeIdentifier(email)
	if key == "" {
		return "", "", false
	}
	id, ok = s.emails[key]
	return id, key, ok
}

// lookupPhone returns the existing owner of a normalized phone. | lookupPhone 返回规范化手机号的现有属主。
func (s *MemoryUserStore) lookupPhone(phone string) (id, key string, ok bool) {
	key, valid := normalizePhone(phone)
	if !valid {
		return "", "", false
	}
	id, ok = s.phones[key]
	return id, key, ok
}

// index adds the unique indexes of u. | index 添加 u 的唯一索引。
func (s *MemoryUserStore) index(u *User) {
	if key := SanitizeIdentifier(u.Username); key != "" {
		s.usernames[key] = u.ID
	}
	if key := SanitizeIdentifier(u.Email); key != "" {
		s.emails[key] = u.ID
	}
	if key, ok := normalizePhone(u.Phone); ok {
		s.phones[key] = u.ID
	}
}

// unindex removes the unique indexes of u. | unindex 移除 u 的唯一索引。
func (s *MemoryUserStore) unindex(u *User) {
	if key := SanitizeIdentifier(u.Username); key != "" && s.usernames[key] == u.ID {
		delete(s.usernames, key)
	}
	if key := SanitizeIdentifier(u.Email); key != "" && s.emails[key] == u.ID {
		delete(s.emails, key)
	}
	if key, ok := normalizePhone(u.Phone); ok && s.phones[key] == u.ID {
		delete(s.phones, key)
	}
}

// GetUser returns a user by ID. | GetUser 按 ID 返回用户。
func (s *MemoryUserStore) GetUser(_ context.Context, id string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[id]
	if !ok {
		return nil, errs.Detail(ErrUserNotFound, "id %[1]q | ID %[1]q", id)
	}
	return u.Clone(), nil
}

// GetUserByUsername returns a user by login name. | GetUserByUsername 按登录名返回用户。
func (s *MemoryUserStore) GetUserByUsername(_ context.Context, username string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, _, ok := s.lookupUsername(username)
	if !ok {
		return nil, errs.Detail(ErrUserNotFound, "username %[1]q | 用户名 %[1]q", username)
	}
	return s.users[id].Clone(), nil
}

// GetUserByEmail returns a user by email address. | GetUserByEmail 按邮箱地址返回用户。
func (s *MemoryUserStore) GetUserByEmail(_ context.Context, email string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, _, ok := s.lookupEmail(email)
	if !ok {
		return nil, errs.Detail(ErrUserNotFound, "email %[1]q | 邮箱 %[1]q", email)
	}
	return s.users[id].Clone(), nil
}

// GetUserByPhone returns a user by phone number. | GetUserByPhone 按手机号返回用户。
func (s *MemoryUserStore) GetUserByPhone(_ context.Context, phone string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, _, ok := s.lookupPhone(phone)
	if !ok {
		return nil, errs.Detail(ErrUserNotFound, "phone %[1]q | 手机号 %[1]q", phone)
	}
	return s.users[id].Clone(), nil
}

// UpdateUser replaces an existing user. | UpdateUser 替换已有用户。
func (s *MemoryUserStore) UpdateUser(_ context.Context, user *User) error {
	if user == nil || user.ID == "" {
		return errs.Detail(ErrInvalidRequest, "user or id is empty | 用户或 ID 为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.users[user.ID]
	if !ok {
		return errs.Detail(ErrUserNotFound, "id %[1]q | ID %[1]q", user.ID)
	}
	if key := SanitizeIdentifier(user.Username); key != "" {
		if owner, exists := s.usernames[key]; exists && owner != user.ID {
			return errs.Detail(ErrUserExists, "username %[1]q | 用户名 %[1]q", key)
		}
	}
	if key := SanitizeIdentifier(user.Email); key != "" {
		if owner, exists := s.emails[key]; exists && owner != user.ID {
			return errs.Detail(ErrUserExists, "email %[1]q | 邮箱 %[1]q", key)
		}
	}
	if key, valid := normalizePhone(user.Phone); valid {
		if owner, exists := s.phones[key]; exists && owner != user.ID {
			return errs.Detail(ErrUserExists, "phone %[1]q | 手机号 %[1]q", key)
		}
	}
	s.unindex(old)
	c := user.Clone()
	s.users[c.ID] = c
	s.index(c)
	return nil
}

// DeleteUser removes a user. | DeleteUser 删除用户。
func (s *MemoryUserStore) DeleteUser(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return errs.Detail(ErrUserNotFound, "id %[1]q | ID %[1]q", id)
	}
	s.unindex(u)
	delete(s.users, id)
	return nil
}

// ListUsers returns a filtered page. | ListUsers 返回过滤后的一页。
func (s *MemoryUserStore) ListUsers(_ context.Context, query UserQuery) ([]*User, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*User, 0, len(s.users))
	needle := strings.ToLower(strings.TrimSpace(query.Query))
	for _, u := range s.users {
		if query.Status != "" && u.Status != query.Status {
			continue
		}
		if needle != "" {
			haystack := strings.ToLower(u.Username + "\x00" + u.Email + "\x00" + u.DisplayName)
			if !strings.Contains(haystack, needle) {
				continue
			}
		}
		out = append(out, u.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	total := len(out)
	start, end := pageBounds(query.Offset, query.Limit, total)
	return out[start:end], total, nil
}
