package auth

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
)

// MemorySessionStore is a concurrency-safe in-memory SessionStore. | MemorySessionStore 是并发安全的内存 SessionStore。
type MemorySessionStore struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

// NewMemorySessionStore returns an empty in-memory session store. | NewMemorySessionStore 返回空的内存会话存储。
func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{sessions: make(map[string]*Session)}
}

// CreateSession stores a new session. | CreateSession 保存新会话。
func (s *MemorySessionStore) CreateSession(_ context.Context, session *Session) error {
	if session == nil || session.ID == "" {
		return errs.Detail(ErrInvalidRequest, "session or id is empty | 会话或 ID 为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[session.ID]; ok {
		return errs.Detail(ErrConflict, "session id %[1]q | 会话 ID %[1]q", session.ID)
	}
	s.sessions[session.ID] = session.Clone()
	return nil
}

// GetSession returns a session by ID. | GetSession 按 ID 返回会话。
func (s *MemorySessionStore) GetSession(_ context.Context, id string) (*Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, ok := s.sessions[id]
	if !ok {
		return nil, errs.Detail(ErrSessionNotFound, "id %[1]q | ID %[1]q", id)
	}
	return session.Clone(), nil
}

// UpdateSession replaces an existing session. | UpdateSession 替换已有会话。
func (s *MemorySessionStore) UpdateSession(_ context.Context, session *Session) error {
	if session == nil || session.ID == "" {
		return errs.Detail(ErrInvalidRequest, "session or id is empty | 会话或 ID 为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[session.ID]; !ok {
		return errs.Detail(ErrSessionNotFound, "id %[1]q | ID %[1]q", session.ID)
	}
	s.sessions[session.ID] = session.Clone()
	return nil
}

// DeleteSession removes a session. | DeleteSession 删除会话。
func (s *MemorySessionStore) DeleteSession(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[id]; !ok {
		return errs.Detail(ErrSessionNotFound, "id %[1]q | ID %[1]q", id)
	}
	delete(s.sessions, id)
	return nil
}

// ListSessionsByUser returns every session of a user. | ListSessionsByUser 返回用户的全部会话。
func (s *MemorySessionStore) ListSessionsByUser(_ context.Context, userID string) ([]*Session, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Session, 0, 4)
	for _, session := range s.sessions {
		if session.UserID == userID {
			out = append(out, session.Clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

// DeleteSessionsByUser removes every session of a user. | DeleteSessionsByUser 删除用户的全部会话。
func (s *MemorySessionStore) DeleteSessionsByUser(_ context.Context, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, session := range s.sessions {
		if session.UserID == userID {
			delete(s.sessions, id)
			n++
		}
	}
	return n, nil
}

// DeleteExpiredSessions removes sessions whose absolute deadline passed. | DeleteExpiredSessions 删除绝对期限已过的会话。
func (s *MemorySessionStore) DeleteExpiredSessions(_ context.Context, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, session := range s.sessions {
		if !session.ExpiresAt.IsZero() && !now.Before(session.ExpiresAt) {
			delete(s.sessions, id)
			n++
		}
	}
	return n, nil
}
