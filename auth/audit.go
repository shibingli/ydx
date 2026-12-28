package auth

import (
	"time"
)

// AuditEvent is an append-only security-relevant event. | AuditEvent 是只追加的安全相关事件。
type AuditEvent struct {
	// ID is the event identifier. | ID 是事件标识。
	ID string `json:"id"`
	// Type is a stable event name such as "login.succeeded". | Type 是稳定事件名，例如 "login.succeeded"。
	Type string `json:"type"`
	// ActorID is the user or client that caused the event. | ActorID 是触发事件的用户或客户端。
	ActorID string `json:"actorId,omitempty"`
	// UserID is the affected user. | UserID 是受影响的用户。
	UserID string `json:"userId,omitempty"`
	// SessionID and ClientID identify the session and client context. | SessionID 与 ClientID 标识会话与客户端上下文。
	SessionID string `json:"sessionId,omitempty"`
	// ClientID is the application or OAuth client involved in the event. | ClientID 是事件涉及的应用或 OAuth 客户端。
	ClientID string `json:"clientId,omitempty"`
	// IP and UserAgent describe the request source. | IP 与 UserAgent 描述请求来源。
	IP string `json:"ip,omitempty"`
	// UserAgent is the request User-Agent. | UserAgent 是请求 User-Agent。
	UserAgent string `json:"userAgent,omitempty"`
	// Outcome is "success", "failure" or "denied". | Outcome 取值为 "success"、"failure" 或 "denied"。
	Outcome string `json:"outcome,omitempty"`
	// Detail holds event-specific scalar attributes and must never contain secrets. | Detail 保存事件相关的标量属性，绝不能包含密钥。
	Detail map[string]string `json:"detail,omitempty"`
	// At is the event time. | At 是事件时间。
	At time.Time `json:"at"`
}

// Clone returns a deep copy of e. | Clone 返回 e 的深拷贝。
func (e *AuditEvent) Clone() *AuditEvent {
	if e == nil {
		return nil
	}
	c := *e
	if len(e.Detail) > 0 {
		c.Detail = make(map[string]string, len(e.Detail))
		for k, v := range e.Detail {
			c.Detail[k] = v
		}
	}
	return &c
}

// AuditQuery filters audit records. | AuditQuery 过滤审计记录。
type AuditQuery struct {
	// Type filters by event type. | Type 按事件类型过滤。
	Type string
	// UserID filters by affected user. | UserID 按受影响用户过滤。
	UserID string
	// ActorID filters by actor. | ActorID 按触发者过滤。
	ActorID string
	// Outcome filters by outcome. | Outcome 按结果过滤。
	Outcome string
	// Since and Until bound the event time. | Since 与 Until 限定事件时间。
	Since time.Time
	// Until is the inclusive upper time bound when non-zero. | Until 是非零时的包含式时间上限。
	Until time.Time
	// Offset and Limit paginate the result; Limit 0 means the store default. | Offset 与 Limit 分页；Limit 为 0 表示存储默认值。
	Offset int
	// Limit is the maximum page size; 0 means the store default. | Limit 是最大页大小；0 表示存储默认值。
	Limit int
	// Descending reverses the chronological order. | Descending 反转时间顺序。
	Descending bool
}
