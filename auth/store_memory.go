package auth

// NewMemoryStores returns a complete in-memory persistence set. | NewMemoryStores 返回完整的内存持久化集合。
//
// It is intended for tests, embedded single-process deployments and examples. A multi-process or
// durable deployment must provide its own implementations of the interfaces in store.go. | 它用于测试、
// 单进程嵌入式部署与示例。多进程或需要持久化的部署必须自行实现 store.go 中的接口。
func NewMemoryStores() Stores {
	return Stores{
		Users:       NewMemoryUserStore(),
		Sessions:    NewMemorySessionStore(),
		Identities:  NewMemoryIdentityStore(),
		Credentials: NewMemoryCredentialStore(),
		Audits:      NewMemoryAuditStore(),
		Tokens:      NewMemoryTokenStore(),
	}
}

// pageBounds applies a zero-based offset and a positive limit to total. | pageBounds 把从零开始的偏移与正数上限应用到 total。
func pageBounds(offset, limit, total int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	if limit <= 0 {
		return offset, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return offset, end
}
