package raft

import (
	"context"
	"io"
	"sync"
)

// preAuthReadChunk bounds one budget reservation. Charging the requested read
// buffer size instead of the declared Content-Length means a client that sends
// no body consumes no budget, while a client that actually streams bytes pays
// for exactly what the server retains. | preAuthReadChunk 限制单次预算预留。
// 按实际读取缓冲区而非声明的 Content-Length 记账，使不发送 body 的客户端不消耗
// 预算，而真正传输字节的客户端只为服务端实际保留的字节付费。
const preAuthReadChunk = 64 << 10

// preAuthGate bounds the total request-body bytes that unauthenticated HTTP
// handlers may retain at once. | preAuthGate 限制未认证 HTTP 处理器同一时刻可
// 保留的请求体总字节数。
type preAuthGate struct {
	mu      sync.Mutex
	limit   int64
	used    int64
	waiters []chan struct{}
	closed  bool
}

// newPreAuthGate returns a gate with the given byte limit. | newPreAuthGate
// 返回具有给定字节上限的闸门。
func newPreAuthGate(limit int64) *preAuthGate {
	if limit < 1 {
		limit = 1
	}
	return &preAuthGate{limit: limit}
}

// acquire reserves n bytes, waiting until the budget can satisfy the request.
// A request larger than the whole budget is charged the whole budget so one
// legitimate maximum-sized frame can always make progress. Cancellation
// removes the waiter without closing its channel; release and close own every
// close, which prevents a double close when cancellation races a wakeup. |
// acquire 预留 n 字节，预算不足时等待。大于整个预算的请求按整个预算计入，使一张
// 合法的最大帧始终能推进。取消会移除等待者但不关闭其通道；关闭只由 release 与
// close 负责，避免取消与唤醒竞态导致重复关闭。
func (g *preAuthGate) acquire(ctx context.Context, n int64) error {
	if n < 1 {
		n = 1
	}
	if n > g.limit {
		n = g.limit
	}
	for {
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return ErrStopped
		}
		if g.used+n <= g.limit {
			g.used += n
			g.mu.Unlock()
			return nil
		}
		ch := make(chan struct{})
		g.waiters = append(g.waiters, ch)
		g.mu.Unlock()
		select {
		case <-ch:
			// The budget changed; retry from the top. | 预算已变化，重新尝试。
		case <-ctx.Done():
			g.removeWaiter(ch)
			return ctx.Err()
		}
	}
}

// removeWaiter drops a canceled waiter if it is still queued. | removeWaiter
// 在等待者仍排队时将其移除。
func (g *preAuthGate) removeWaiter(ch chan struct{}) {
	g.mu.Lock()
	for i, waiter := range g.waiters {
		if waiter == ch {
			g.waiters = append(g.waiters[:i], g.waiters[i+1:]...)
			break
		}
	}
	g.mu.Unlock()
}

// release returns n reserved bytes and wakes every waiter. | release 归还 n 个
// 预留字节并唤醒所有等待者。
func (g *preAuthGate) release(n int64) {
	if n <= 0 {
		return
	}
	g.mu.Lock()
	g.used -= n
	if g.used < 0 {
		g.used = 0
	}
	waiters := g.waiters
	g.waiters = nil
	g.mu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

// close stops the gate and wakes every waiter with ErrStopped. | close 停止闸门，
// 并以 ErrStopped 唤醒所有等待者。
func (g *preAuthGate) close() {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return
	}
	g.closed = true
	waiters := g.waiters
	g.waiters = nil
	g.mu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

// chargedReader reserves budget for each actual read chunk and reports the total
// bytes retained. It deliberately ignores the request's declared Content-Length:
// a slow client that never sends its body must not be able to reserve a
// maximum-sized frame. The caller releases charged bytes after the frame has
// been authenticated and dispatched. | chargedReader 为每次实际读取的块预留预算，
// 并报告累计保留字节。它刻意忽略请求声明的 Content-Length：从不发送 body 的慢
// 客户端不得预留一张最大帧。调用方在帧完成认证与分发后归还累计字节。
type chargedReader struct {
	r       io.Reader
	gate    *preAuthGate
	ctx     context.Context
	charged int64
}

// Read reads at most one chunk, then charges exactly the bytes returned. It
// reads before charging so an EOF read costs no budget and can never deadlock
// behind a full budget; the transient uncharged window is one chunk per active
// handler. | Read 最多读取一个分块，然后按实际返回的字节记账。先读后记账使 EOF
// 读取不消耗预算，也绝不会在预算已满时死锁；未记账的瞬时窗口为每个活跃处理器
// 一个分块。
func (c *chargedReader) Read(p []byte) (int, error) {
	if len(p) > preAuthReadChunk {
		p = p[:preAuthReadChunk]
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := c.r.Read(p)
	if n > 0 {
		if aerr := c.gate.acquire(c.ctx, int64(n)); aerr != nil {
			return 0, aerr
		}
		c.charged += int64(n)
	}
	return n, err
}
