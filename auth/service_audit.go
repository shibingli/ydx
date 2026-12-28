package auth

import (
	"context"

	"github.com/shibingli/ydx/log"
)

// Audit records an event through the service audit store. | Audit 通过服务审计存储记录事件。
func (s *Service) Audit(ctx context.Context, event *AuditEvent) {
	s.audit(ctx, event)
}

// audit normalizes and stores an event. | audit 规范化并存储事件。
func (s *Service) audit(ctx context.Context, event *AuditEvent) {
	if event == nil || s.stores.Audits == nil {
		return
	}
	if event.ID == "" {
		event.ID = NewID("evt")
	}
	if event.At.IsZero() {
		event.At = s.nowTime()
	}
	if err := s.stores.Audits.RecordAudit(ctx, event); err != nil {
		if s.logger != nil {
			s.logger.Warn("auth: audit write failed | auth：审计写入失败", log.Err(err))
		}
		return
	}
	if s.config.Hooks.AfterAudit != nil {
		s.config.Hooks.AfterAudit(ctx, event)
	}
}

// cloneStrings returns a copy of m. | cloneStrings 返回 m 的副本。
func cloneStrings(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// clientIP returns the client IP or an empty string. | clientIP 返回客户端 IP 或空串。
func clientIP(client *ClientInfo) string {
	if client == nil {
		return ""
	}
	return client.IP
}

// clientUserAgent returns the client user agent or an empty string. | clientUserAgent 返回客户端
// User-Agent 或空串。
func clientUserAgent(client *ClientInfo) string {
	if client == nil {
		return ""
	}
	return client.UserAgent
}
