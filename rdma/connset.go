package rdma

import (
	"context"
	"net"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// usable reports whether the device was opened successfully and has not been
// closed. It is the common precondition for sharing a device between Conns. |
// usable 报告设备是否成功打开且尚未关闭，是在 Conn 之间共享设备的前提。
func (d *Device) usable() bool {
	return d != nil && d.state != nil && !d.closed.Load()
}

// DialFromDevice establishes one Conn on a caller-owned device. The caller
// keeps ownership: Conn.Close releases only the connection's queue pair,
// completion queue, memory regions and pools, never dev. Each Conn created
// this way has its own CQ, MRs and pools; only the device context and
// protection domain are shared. Multiple goroutines may dial on the same
// device concurrently. Device-level Config fields (Device, Port, GIDIndex,
// MTU, VerbsLibrary) come from the device; cfg supplies the per-connection
// fields such as SlotSize, Slots, QPAccess and the timeouts. | DialFromDevice
// 在调用方拥有的设备上建立一个 Conn。所有权仍归调用方：Conn.Close 只释放连接
// 自身的队列对、完成队列、内存区与内存池，绝不关闭 dev。以此建立的每个 Conn
// 拥有独立的 CQ、MR 与内存池，只有设备上下文与保护域共享。多个协程可并发在同一
// 设备上拨号。设备级 Config 字段（Device、Port、GIDIndex、MTU、VerbsLibrary）
// 来自设备；cfg 提供 SlotSize、Slots、QPAccess 与超时等每连接字段。
func DialFromDevice(dev *Device, addr string, cfg ConnConfig) (*Conn, error) {
	return DialFromDeviceContext(context.Background(), dev, addr, cfg)
}

// DialFromDeviceContext is DialFromDevice with a context. ctx bounds the TCP
// control dial; the queue-pair handshake that follows stays bounded by
// cfg.HandshakeTimeout because libibverbs has no cancellation hook. |
// DialFromDeviceContext 是带上下文的 DialFromDevice。ctx 限制 TCP 控制拨号；随后
// 的队列对握手仍由 cfg.HandshakeTimeout 限制，因为 libibverbs 没有取消钩子。
func DialFromDeviceContext(ctx context.Context, dev *Device, addr string, cfg ConnConfig) (*Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !dev.usable() {
		return nil, ErrClosed
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, errs.Wrap(err, ErrNetwork)
	}
	dialer := net.Dialer{Timeout: cfg.HandshakeTimeout}
	tcp, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, errs.Wrap(err, ErrNetwork)
	}
	c, err := newConn(dev, tcp, cfg, false)
	if err != nil {
		_ = tcp.Close()
		return nil, err
	}
	return c, nil
}

// ConnSet manages a fixed number of Conns that share one device and protection
// domain. It is the multi-queue counterpart of Dial: instead of opening one
// device per Conn it opens a single device and dials every Conn from it.
//
// Ownership: NewConnSet opens and owns the device, and Close releases Conns
// before the device. NewConnSetFromDevice borrows a caller-owned device and
// never closes it. Close is idempotent, may run concurrently with Dial, and
// waits for an in-flight Dial so the device is never destroyed underneath
// queue-pair setup.
//
// Isolation: every Conn keeps an independent completion queue, memory
// registrations and pools. A shared CQ is deliberately not offered: Conn.Process
// polls its own CQ and decodes completions with per-Conn WRID namespaces, so
// mixing queue pairs on one CQ would require QPN demultiplexing and a shared
// poller before completion isolation could be guaranteed.
//
// Close order: close Conns (or ConnSet) before the borrowed device. A Conn's
// live resources pin the device through its child register, so Device.Close
// returns ErrBusy while a Conn is still open. | ConnSet 管理共享同一设备与保护域
// 的固定数量 Conn，是 Dial 的多队列版本：不再为每个 Conn 打开一个设备，而是打开
// 一个设备并从其拨号全部 Conn。
//
// 所有权：NewConnSet 打开并拥有设备，Close 先释放 Conns 再释放设备。
// NewConnSetFromDevice 借用调用方设备且绝不关闭它。Close 幂等，可与 Dial 并发，
// 并等待在途 Dial，确保队列对建立期间设备不会被销毁。
//
// 隔离：每个 Conn 保留独立的完成队列、内存注册与内存池。刻意不提供共享 CQ：
// Conn.Process 轮询自己的 CQ 并用每 Conn 的 WRID 命名空间解码完成事件，把多个
// 队列对混入同一 CQ 需要先按 QPN 分发并共享轮询器，才能保证完成隔离。
//
// 关闭顺序：先关闭 Conns（或 ConnSet），再关闭借用的设备。Conn 的活动资源通过
// 设备子资源计数钉住设备，因此仍有 Conn 打开时 Device.Close 返回 ErrBusy。
type ConnSet struct {
	dev *Device
	cfg ConnConfig
	// closeDone is closed by the first Close after all resources are released.
	// | closeDone 由首次 Close 在释放全部资源后关闭。
	closeDone chan struct{}
	closeErr  error
	// conns is replaced atomically on a successful Dial. | conns 在 Dial 成功时
	// 原子替换。
	conns []*Conn
	// dialWG tracks an in-flight Dial so Close can wait for it. | dialWG 跟踪
	// 在途 Dial，供 Close 等待。
	dialWG sync.WaitGroup
	n      int
	mu     sync.Mutex
	// ownsDevice reports whether Close must close dev. | ownsDevice 报告 Close
	// 是否必须关闭 dev。
	ownsDevice bool
	dialing    bool
	dialed     bool
	closed     bool
}

// NewConnSet opens one device from cfg.Config and prepares to dial n Conns on
// it. The set owns the device: ConnSet.Close releases every Conn and then the
// device. cfg supplies both the device configuration and the per-connection
// defaults used by Dial. | NewConnSet 按 cfg.Config 打开一个设备并准备在其上
// 拨号 n 个 Conn。连接组拥有设备：ConnSet.Close 先释放全部 Conn，再释放设备。
// cfg 同时提供设备配置与 Dial 使用的每连接默认值。
func NewConnSet(cfg ConnConfig, n int) (*ConnSet, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	if n < 1 {
		return nil, errs.Detail(ErrInvalidConfig, "conn set size %d | 连接组大小 %d", n, n)
	}
	dev, err := Open(cfg.Config)
	if err != nil {
		return nil, err
	}
	set, err := NewConnSetFromDevice(dev, cfg, n)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	set.ownsDevice = true
	return set, nil
}

// NewConnSetFromDevice prepares a set of n Conns on a caller-owned device. The
// set never closes dev; the caller must keep it open until ConnSet.Close
// returns and must close it afterwards. | NewConnSetFromDevice 在调用方拥有的
// 设备上准备 n 个 Conn 的连接组。连接组绝不关闭 dev；调用方必须保持设备打开直到
// ConnSet.Close 返回，并在之后自行关闭设备。
func NewConnSetFromDevice(dev *Device, cfg ConnConfig, n int) (*ConnSet, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	if n < 1 {
		return nil, errs.Detail(ErrInvalidConfig, "conn set size %d | 连接组大小 %d", n, n)
	}
	if !dev.usable() {
		return nil, ErrClosed
	}
	return &ConnSet{dev: dev, cfg: cfg, n: n, closeDone: make(chan struct{})}, nil
}

// Device returns the shared device. | Device 返回共享设备。
func (s *ConnSet) Device() *Device {
	if s == nil {
		return nil
	}
	return s.dev
}

// Conns returns a snapshot of the Conns created by a successful Dial. It is
// empty before Dial succeeds. | Conns 返回成功 Dial 建立的 Conn 快照；Dial
// 成功前为空。
func (s *ConnSet) Conns() []*Conn {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Conn, len(s.conns))
	copy(out, s.conns)
	return out
}

// Dial establishes the set's Conns sequentially against addr and returns them.
// On a failure at the k-th Conn the Conns already built by this call are
// closed and the error is returned; the device (owned or borrowed) stays open,
// so the caller may retry or Close. Dial may be attempted only once after it
// succeeds; a set dialed twice returns ErrInvalidConfig. ctx bounds each TCP
// control dial and is checked between Conns. | Dial 对 addr 顺序建立连接组的
// Conns 并返回。第 k 个 Conn 失败时，本次调用已建立的 Conns 会被关闭并返回错误；
// 设备（自有或借用）保持打开，调用方可重试或 Close。Dial 成功后不可再次拨号，
// 二次拨号返回 ErrInvalidConfig。ctx 限制每次 TCP 控制拨号并在 Conn 之间检查。
func (s *ConnSet) Dial(ctx context.Context, addr string) ([]*Conn, error) {
	if s == nil {
		return nil, ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrClosed
	}
	if s.dialed || s.dialing {
		s.mu.Unlock()
		return nil, errs.Detail(ErrInvalidConfig, "connection set already dialed | 连接组已完成拨号")
	}
	s.dialing = true
	s.dialWG.Add(1)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.dialing = false
		s.mu.Unlock()
		s.dialWG.Done()
	}()
	built := make([]*Conn, 0, s.n)
	for i := 0; i < s.n; i++ {
		if err := ctx.Err(); err != nil {
			_ = closeConnList(built)
			return nil, errs.Wrap(err, ErrNetwork)
		}
		conn, err := DialFromDeviceContext(ctx, s.dev, addr, s.cfg)
		if err != nil {
			_ = closeConnList(built)
			return nil, err
		}
		built = append(built, conn)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = closeConnList(built)
		return nil, ErrClosed
	}
	s.conns = built
	s.dialed = true
	s.mu.Unlock()
	out := make([]*Conn, len(built))
	copy(out, built)
	return out, nil
}

// Close closes every Conn created by Dial and, when the set opened it, the
// device. A set built on a caller-owned device leaves that device open. Close
// waits for an in-flight Dial and is safe to call concurrently; later calls
// return the first call's result. | Close 关闭 Dial 建立的全部 Conn；若设备由
// 连接组打开，还会关闭设备。基于调用方设备的连接组保持该设备打开。Close 等待在途
// Dial 且可并发调用；后续调用返回首次调用的结果。
func (s *ConnSet) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		done := s.closeDone
		s.mu.Unlock()
		if done != nil {
			<-done
		}
		s.mu.Lock()
		err := s.closeErr
		s.mu.Unlock()
		return err
	}
	s.closed = true
	s.mu.Unlock()
	// An in-flight Dial holds child resources on the device; wait for its
	// rollback before closing the Conns and the device. | 在途 Dial 持有设备的
	// 子资源；先等待其回滚，再关闭 Conns 与设备。
	s.dialWG.Wait()
	s.mu.Lock()
	conns := make([]*Conn, len(s.conns))
	copy(conns, s.conns)
	s.mu.Unlock()
	first := closeConnList(conns)
	if s.ownsDevice && s.dev != nil {
		if err := s.dev.Close(); err != nil && first == nil {
			first = err
		}
	}
	s.mu.Lock()
	s.closeErr = first
	close(s.closeDone)
	s.mu.Unlock()
	return first
}

// closeConnList closes every Conn and returns the first error. |
// closeConnList 关闭全部 Conn 并返回首个错误。
func closeConnList(conns []*Conn) error {
	var first error
	for _, c := range conns {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
