//go:build linux && rdma && (amd64 || arm64)

package raft

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
	ydxrdma "github.com/shibingli/ydx/rdma"
)

// RDMA message tuning. A frame is chunked into one registered slot at a time;
// the defaults keep per-connection registration small while amortizing chunk
// headers over useful payload. | RDMA 消息调优。帧按一个注册槽位分块；默认值让
// 每连接注册内存保持较小，同时用有效负载摊薄分块头。
const (
	defaultRDMASlots    = 64
	defaultRDMASlotSize = 64 << 10
	maxRDMASlots        = 512
	rdmaSendBatch       = 32
)

// RDMAAvailable reports whether libibverbs can be loaded in this build. | RDMAAvailable
// 报告当前构建能否加载 libibverbs。
func RDMAAvailable() bool { return ydxrdma.Supported() }

// NewRDMATransport binds an RDMA message listener and returns a stream-framed
// transport. It requires Linux/amd64 or Linux/arm64 with -tags rdma; ydx/rdma is
// pure Go and does not require cgo. Every peer must serve on its own
// ListenAddr. PeerIdentity enables pairwise X25519 sender authentication; RDMA
// does not encrypt, so use IPsec/MACsec for confidentiality. |
// NewRDMATransport 绑定 RDMA 消息监听并返回流式帧传输。它需要 Linux/amd64 或
// Linux/arm64 与 -tags rdma；ydx/rdma 为纯 Go，不需要 cgo。每个对端都必须在其
// ListenAddr 上服务。PeerIdentity 启用 X25519 成对发送方认证；RDMA 不加密，保密性
// 请使用 IPsec/MACsec。
func NewRDMATransport(opts RDMATransportOptions) (*RDMATransport, error) {
	// Validate options before probing the device so bad authentication options
	// fail closed on every platform, matching TCP and HTTP. | 在探测设备前校验选项，
	// 使错误的认证配置在所有平台都与 TCP/HTTP 一样直接拒绝。
	if err := validateRDMAOptions(opts); err != nil {
		return nil, err
	}
	if !RDMAAvailable() {
		return nil, errs.Detail(ErrUnsupported, "libibverbs is not available | libibverbs 不可用")
	}
	frameAge, err := resolveFrameMaxAge(opts.FrameMaxAge,
		len(opts.SharedSecret) > 0 || len(opts.GroupSecrets) > 0 || opts.PeerIdentity != nil)
	if err != nil {
		return nil, err
	}
	backend := &rdmaBackend{opts: opts}
	keys, err := newFrameKeyringIdentity(opts.SharedSecret, opts.DerivePerGroupKeys, opts.GroupSecrets, opts.PeerIdentity)
	if err != nil {
		return nil, err
	}
	st, err := newStreamTransport(backend, opts.ListenAddr, keys, opts.Queue, opts.MaxFrameBytes, opts.MaxConns, opts.DialTimeout, frameAge)
	if err != nil {
		return nil, err
	}
	return &RDMATransport{streamTransport: st}, nil
}

// rdmaBackend implements streamBackend over ydx/rdma message connections.
// | rdmaBackend 基于 ydx/rdma 消息连接实现 streamBackend。
type rdmaBackend struct {
	opts RDMATransportOptions
}

// connConfig converts transport options to a ydx/rdma connection configuration.
// The returned chunk size is the payload capacity of one chunk. | connConfig 将
// 传输配置转换为 ydx/rdma 连接配置。返回的分块大小是单个分块的有效负载容量。
func (b *rdmaBackend) connConfig() (ydxrdma.ConnConfig, int, error) {
	cfg := ydxrdma.DefaultConnConfig()
	cfg.Device = b.opts.Device
	if b.opts.DevicePort > 0 {
		cfg.Port = b.opts.DevicePort
	}
	if b.opts.GIDIndex > 0 {
		cfg.GIDIndex = b.opts.GIDIndex
	}
	slots := b.opts.QueueDepth
	if slots <= 0 {
		slots = defaultRDMASlots
	}
	if slots > maxRDMASlots {
		slots = maxRDMASlots
	}
	slotSize := b.opts.BufferSize
	if slotSize <= 0 {
		slotSize = defaultRDMASlotSize
	}
	if slotSize < 4096 {
		slotSize = 4096
	}
	if slotSize > 1<<20 {
		slotSize = 1 << 20
	}
	slotSize = (slotSize + 63) &^ 63
	cfg.Slots = slots
	cfg.SlotSize = slotSize
	cfg.QueueDepth = slots
	cfg.CQDepth = slots * 2
	cfg.HugePages = true
	cfg.SendTimeout = 5 * time.Second
	readTimeout := b.opts.ReadTimeout
	switch {
	case readTimeout == 0:
		readTimeout = defaultReadTimeout
	case readTimeout < 0:
		readTimeout = -1
	}
	cfg.RecvTimeout = readTimeout
	cfg.MaxBatch = rdmaSendBatch
	if b.opts.DialTimeout > 0 {
		cfg.HandshakeTimeout = b.opts.DialTimeout
	}
	chunk := slotSize - rdmaChunkHeaderLen
	if chunk <= 0 {
		return ydxrdma.ConnConfig{}, 0, errs.Detail(ErrInvalidConfig, "RDMA slot size %d", slotSize)
	}
	return cfg, chunk, nil
}

// mapRDMAError classifies a ydx/rdma error. | mapRDMAError 归类 ydx/rdma 错误。
func mapRDMAError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ydxrdma.ErrUnsupported), errors.Is(err, ydxrdma.ErrNoDevice),
		errors.Is(err, ydxrdma.ErrNoGID):
		return errs.Wrap(err, ErrUnsupported)
	case errors.Is(err, ydxrdma.ErrInvalidConfig):
		return errs.Wrap(err, ErrInvalidConfig)
	case errors.Is(err, ydxrdma.ErrMessageTooLarge):
		return errs.Wrap(err, ErrTooLarge)
	case errors.Is(err, ydxrdma.ErrTimeout):
		return errs.Wrap(err, ErrTimeout)
	default:
		return errs.Wrap(err, ErrNetwork)
	}
}

// listen implements streamBackend. | listen 实现 streamBackend。
func (b *rdmaBackend) listen(addr string) (streamListener, error) {
	cfg, chunk, err := b.connConfig()
	if err != nil {
		return nil, err
	}
	l, err := ydxrdma.Listen(addr, cfg)
	if err != nil {
		return nil, mapRDMAError(err)
	}
	return &rdmaListener{l: l, chunk: chunk}, nil
}

// dial implements streamBackend. | dial 实现 streamBackend。
func (b *rdmaBackend) dial(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
	cfg, chunk, err := b.connConfig()
	if err != nil {
		return nil, err
	}
	timeout := b.opts.DialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, context.DeadlineExceeded
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	cfg.HandshakeTimeout = timeout
	c, err := ydxrdma.Dial(addr, cfg)
	if err != nil {
		return nil, mapRDMAError(err)
	}
	return &rdmaFrameConn{c: c, chunk: chunk}, nil
}

// rdmaFrameConn exchanges one complete stream frame as a sequence of RDMA
// messages. Outbound connections are used only by the peer's writer goroutine
// and inbound connections only by its reader goroutine, which matches
// ydx/rdma's single-goroutine Conn model. SetReadDeadline installs an absolute
// per-frame watchdog that closes the connection on expiry, so a stalled peer
// cannot pin a reader even when ydx/rdma's per-receive timeout is disabled. |
// rdmaFrameConn 将完整流帧作为一串 RDMA 消息交换。出站连接只由对端写协程使用，
// 入站连接只由读协程使用，符合 ydx/rdma 的单协程 Conn 模型。SetReadDeadline 安装
// 绝对逐帧看门狗，到期即关闭连接，因此即使 ydx/rdma 的逐次接收超时被禁用，停滞对端
// 也无法占住读取者。
type rdmaFrameConn struct {
	c     *ydxrdma.Conn
	chunk int

	deadlineMu    sync.Mutex
	deadlineTimer *time.Timer
}

// Read implements io.Reader. RDMA uses message mode. | Read 实现 io.Reader。RDMA
// 使用消息模式。
func (c *rdmaFrameConn) Read([]byte) (int, error) {
	return 0, errs.Detail(ErrUnsupported, "RDMA transport uses message frames | RDMA 传输使用消息帧")
}

// Write implements io.Writer. RDMA uses message mode. | Write 实现 io.Writer。RDMA
// 使用消息模式。
func (c *rdmaFrameConn) Write([]byte) (int, error) {
	return 0, errs.Detail(ErrUnsupported, "RDMA transport uses message frames | RDMA 传输使用消息帧")
}

// SetReadDeadline implements the deadline interface used by the stream reader.
// A non-zero deadline arms a watchdog that closes the connection when the whole
// frame has not completed; a zero deadline disarms it. | SetReadDeadline 实现流
// 读取使用的截止时间接口。非零截止时间启用看门狗，在整帧未完成时关闭连接；零值撤销。
func (c *rdmaFrameConn) SetReadDeadline(deadline time.Time) error {
	c.deadlineMu.Lock()
	if c.deadlineTimer != nil {
		c.deadlineTimer.Stop()
		c.deadlineTimer = nil
	}
	if !deadline.IsZero() {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			c.deadlineMu.Unlock()
			_ = c.c.Close()
			return nil
		}
		c.deadlineTimer = time.AfterFunc(remaining, func() {
			// The frame did not complete within its absolute deadline. Closing the
			// connection interrupts a blocked receive and makes the reader exit. |
			// 帧未在绝对截止时间内完成。关闭连接会打断阻塞的接收并让读取者退出。
			_ = c.c.Close()
		})
	}
	c.deadlineMu.Unlock()
	return nil
}

// Close implements io.Closer. | Close 实现 io.Closer。
func (c *rdmaFrameConn) Close() error {
	c.deadlineMu.Lock()
	if c.deadlineTimer != nil {
		c.deadlineTimer.Stop()
		c.deadlineTimer = nil
	}
	c.deadlineMu.Unlock()
	return c.c.Close()
}

// sendFrame sends one frame as consecutive chunk messages. It batches chunks to
// amortize doorbells while keeping each message within one registered slot.
// | sendFrame 将一帧作为连续分块消息发送。它批量提交以摊薄门铃开销，同时让每条
// 消息不超过一个注册槽位。
func (c *rdmaFrameConn) sendFrame(frame []byte) error {
	total := len(frame)
	if total == 0 {
		return errs.Detail(ErrInvalidConfig, "empty RDMA frame")
	}
	if uint64(total) > uint64(^uint32(0)) {
		return errs.Detail(ErrTooLarge, "RDMA frame %d bytes", total)
	}
	bufs := make([]*ydxrdma.Buffer, 0, rdmaSendBatch)
	lens := make([]int, 0, rdmaSendBatch)
	flush := func() error {
		if len(bufs) == 0 {
			return nil
		}
		want := len(bufs)
		posted, err := c.c.SendBatchBuffers(bufs, lens)
		bufs = bufs[:0]
		lens = lens[:0]
		if err != nil {
			return mapRDMAError(err)
		}
		if posted != want {
			return errs.Detail(ErrNetwork, "RDMA posted %d/%d chunks", posted, want)
		}
		return nil
	}
	for offset := 0; offset < total; {
		n := total - offset
		if n > c.chunk {
			n = c.chunk
		}
		b, err := c.c.Alloc(rdmaChunkHeaderLen + n)
		if err != nil {
			for _, held := range bufs {
				held.Release()
			}
			return mapRDMAError(err)
		}
		encodeRDMAChunkHeader(b.Bytes()[:rdmaChunkHeaderLen], uint32(total), uint32(offset))
		copy(b.Bytes()[rdmaChunkHeaderLen:rdmaChunkHeaderLen+n], frame[offset:offset+n])
		bufs = append(bufs, b)
		lens = append(lens, rdmaChunkHeaderLen+n)
		offset += n
		if len(bufs) >= rdmaSendBatch {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

// rdmaFrameInitialCap bounds the buffer allocated from the first chunk header.
// The reassembly buffer grows with chunks actually received, so a peer that
// sends one header claiming a maximum-size frame cannot pin that much memory.
// | rdmaFrameInitialCap 限制首个分块头触发的缓冲区分配。重组缓冲区按实际收到的
// 分块增长，因此只发送一个声明最大帧的头部的对端无法占用那么多内存。
const rdmaFrameInitialCap = 64 << 10

// recvFrame reassembles one frame from consecutive chunk messages. chunk is
// called before each payload is appended with the frame total and payload size;
// returning false aborts reassembly and releases the registered buffer, which
// bounds memory when the transport's pre-authentication budget is exhausted or
// the frame deadline has passed. | recvFrame 从连续分块消息重组一个帧。追加每个
// 负载前调用 chunk，传入帧总大小与负载大小；返回 false 会中止重组并释放注册缓冲区，
// 在传输的认证前预算耗尽或帧截止时间已过时限制内存。
func (c *rdmaFrameConn) recvFrame(max int, chunk func(total, payload int) bool) ([]byte, error) {
	var frame []byte
	var total uint32
	started := false
	for {
		b, n, err := c.c.RecvBuffer()
		if err != nil {
			return nil, mapRDMAError(err)
		}
		if n < rdmaChunkHeaderLen {
			_ = c.c.Release(b)
			return nil, errs.Detail(ErrCorrupt, "RDMA chunk %d bytes", n)
		}
		chunkTotal, offset, err := decodeRDMAChunkHeader(b.Bytes()[:n], max)
		if err != nil {
			_ = c.c.Release(b)
			return nil, err
		}
		if !started {
			started = true
			total = chunkTotal
			capacity := int(total)
			if capacity > rdmaFrameInitialCap {
				capacity = rdmaFrameInitialCap
			}
			frame = make([]byte, 0, capacity)
		}
		if chunkTotal != total || offset != uint32(len(frame)) {
			_ = c.c.Release(b)
			return nil, errs.Detail(ErrCorrupt, "RDMA chunk total=%d offset=%d want %d/%d",
				chunkTotal, offset, total, len(frame))
		}
		payload := n - rdmaChunkHeaderLen
		if payload <= 0 || uint64(offset)+uint64(payload) > uint64(total) {
			_ = c.c.Release(b)
			return nil, errs.Detail(ErrCorrupt, "RDMA chunk payload %d", payload)
		}
		if chunk != nil && !chunk(int(total), payload) {
			_ = c.c.Release(b)
			return nil, errPreAuthBudget
		}
		frame = append(frame, b.Bytes()[rdmaChunkHeaderLen:n]...)
		if rerr := c.c.Release(b); rerr != nil {
			return nil, mapRDMAError(rerr)
		}
		if uint32(len(frame)) == total {
			return frame, nil
		}
	}
}

// rdmaListener adapts ydx/rdma.Listener. | rdmaListener 适配 ydx/rdma.Listener。
type rdmaListener struct {
	l     *ydxrdma.Listener
	chunk int
}

// accept implements streamListener. | accept 实现 streamListener。
func (l *rdmaListener) accept() (io.ReadWriteCloser, error) {
	c, err := l.l.Accept()
	if err != nil {
		return nil, mapRDMAError(err)
	}
	return &rdmaFrameConn{c: c, chunk: l.chunk}, nil
}

// close implements streamListener. | close 实现 streamListener。
func (l *rdmaListener) close() error { return l.l.Close() }

// addr implements streamListener. | addr 实现 streamListener。
func (l *rdmaListener) addr() string { return l.l.Addr().String() }
