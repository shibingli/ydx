package auth

import (
	"context"
	"sort"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// MemoryAuditStore is a concurrency-safe in-memory AuditStore. | MemoryAuditStore 是并发安全的内存 AuditStore。
type MemoryAuditStore struct {
	mu     sync.RWMutex
	events []*AuditEvent
	// maxEvents is the retained event cap; zero or negative means unlimited. | maxEvents 是保留事件
	// 上限；零或负数表示不限。
	maxEvents int
}

// NewMemoryAuditStore returns an empty in-memory audit store. | NewMemoryAuditStore 返回空的内存审计存储。
func NewMemoryAuditStore() *MemoryAuditStore {
	return &MemoryAuditStore{}
}

// RecordAudit appends an event. | RecordAudit 追加事件。
func (s *MemoryAuditStore) RecordAudit(_ context.Context, event *AuditEvent) error {
	if event == nil {
		return errs.Detail(ErrInvalidRequest, "event is nil | 事件为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event.Clone())
	s.trimLocked()
	return nil
}

// ListAudit returns a filtered page ordered by time. | ListAudit 返回按时间排序的过滤后一页。
func (s *MemoryAuditStore) ListAudit(_ context.Context, query AuditQuery) ([]*AuditEvent, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*AuditEvent, 0, len(s.events))
	for _, event := range s.events {
		if query.Type != "" && event.Type != query.Type {
			continue
		}
		if query.UserID != "" && event.UserID != query.UserID {
			continue
		}
		if query.ActorID != "" && event.ActorID != query.ActorID {
			continue
		}
		if query.Outcome != "" && event.Outcome != query.Outcome {
			continue
		}
		if !query.Since.IsZero() && event.At.Before(query.Since) {
			continue
		}
		if !query.Until.IsZero() && event.At.After(query.Until) {
			continue
		}
		out = append(out, event.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].At.Equal(out[j].At) {
			return out[i].ID < out[j].ID
		}
		return out[i].At.Before(out[j].At)
	})
	if query.Descending {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	total := len(out)
	start, end := pageBounds(query.Offset, query.Limit, total)
	return out[start:end], total, nil
}
