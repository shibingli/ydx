package rdma

import (
	"math"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/errs"
)

// txBit marks a completion as belonging to the transmit pool. | txBit 标记完成
// 事件属于发送池。
const txBit = uint64(1) << 63

// oneSidedBit marks a completion as belonging to a Conn.WriteImm or Conn.Read
// operation, which carries its own pending channel instead of a pool slot. |
// oneSidedBit 标记完成事件属于 Conn.WriteImm 或 Conn.Read 操作；该操作使用独立
// 的等待通道而不是池槽位。
const oneSidedBit = uint64(1) << 62

// txIndexMask extracts the send-pool slot index from a transmit WRID. |
// txIndexMask 从发送 WRID 中取出发送池槽位索引。
const txIndexMask = uint64(1)<<32 - 1

// txSeqShift is the bit position of the post sequence in a transmit WRID. |
// txSeqShift 是发送 WRID 中提交序号的位偏移。
const txSeqShift = 32

// txSeqMask bounds the post sequence carried in a transmit WRID. The signed
// comparison window in seqAtOrBefore is half of it, far above any queue depth.
// | txSeqMask 限制发送 WRID 携带的提交序号；seqAtOrBefore 的有符号比较窗口为
// 其一半，远大于任何队列深度。
const txSeqMask = uint32(1)<<30 - 1

// ConnConfig configures a message connection. Zero fields take tuned defaults.
// | ConnConfig 配置消息连接。零值字段使用调优默认值。
type ConnConfig struct {
	// Config configures the underlying device and queue pair. | Config 配置
	// 底层设备与队列对。
	Config
	// SlotSize is the zero-copy message slot size in bytes. Zero means 4096.
	// | SlotSize 是零拷贝消息槽位字节数；零表示 4096。
	SlotSize int
	// Slots is the requested send and receive slots. Zero means 1024. The
	// provider's granted depth and the completion-queue limit may reduce the
	// effective receive slots, and the send window is also capped by the peer's
	// advertised receive slots. | Slots 是请求的发送与接收槽位数量；零表示 1024。
	// 提供方授予的深度与完成队列上限可能降低有效接收槽位；发送窗口还受对端公布的
	// 接收槽位数限制。
	Slots int
	// HandshakeTimeout bounds the TCP parameter exchange. Zero means 5s. |
	// HandshakeTimeout 限制 TCP 参数交换时间；零表示 5 秒。
	HandshakeTimeout time.Duration
	// SendTimeout bounds waiting for a free send slot. Zero means 5s; a
	// negative value waits forever. | SendTimeout 限制等待空闲发送槽位的时间；
	// 零表示 5 秒，负值表示永久等待。
	SendTimeout time.Duration
	// RecvTimeout bounds waiting for a message. Zero means 5s; a negative value
	// waits forever. | RecvTimeout 限制等待消息的时间；零表示 5 秒，负值表示
	// 永久等待。
	RecvTimeout time.Duration
	// MaxBatch caps one SendBatch or Process call. Zero means 64. | MaxBatch
	// 限制单次 SendBatch 或 Process 的数量；零表示 64。
	MaxBatch int
	// CQPollBudget caps one completion-queue poll inside the wait loops of
	// Alloc, Send, Recv, and the one-sided operations. Zero uses MaxBatch, which
	// is the historical behavior. Values above 256 are clamped to the internal
	// completion buffer. | CQPollBudget 限制 Alloc、Send、Recv 与单边操作等待循环中
	// 单次完成队列轮询的数量。零使用 MaxBatch（历史行为）；大于 256 时按内部完成
	// 缓冲区截断。
	CQPollBudget int
	// SpinBeforeGosched is the number of wait-loop iterations before the
	// connection yields with runtime.Gosched. Zero means 4096. BusyPoll=true
	// disables the yield. | SpinBeforeGosched 是等待循环调用 runtime.Gosched 前
	// 的迭代次数；零表示 4096。BusyPoll=true 时禁用让出。
	SpinBeforeGosched int
	// DeadlineCheckSpins is the number of wait-loop iterations between
	// time.Now deadline checks. Zero means 1024. | DeadlineCheckSpins 是等待循环
	// 两次 time.Now 截止时间检查之间的迭代次数；零表示 1024。
	DeadlineCheckSpins int
	// PrePostRecv caps the receive work requests posted during connection
	// setup. Zero posts every granted receive slot, which is the historical
	// behavior. A non-zero value must be at least 2; larger values are clamped
	// to the granted receive slot count. | PrePostRecv 限制连接建立时提交的接收工作
	// 请求数量。零提交全部获授接收槽位（历史行为）；非零值至少为 2，过大时按获授
	// 接收槽位数截断。
	PrePostRecv int
	// QPAccess is the remote access permission granted to the peer on this
	// connection's queue pair. Zero keeps the historical AccessLocalWrite, which
	// rejects peer RDMA WRITE/READ with a remote invalid request. Set
	// AccessRemoteWrite and/or AccessRemoteRead on both peers to enable
	// Conn.WriteImm and Conn.Read. | QPAccess 是本连接队列对授予对端的远端访问
	// 权限。零值保持历史的 AccessLocalWrite，对端 RDMA WRITE/READ 会收到远端非法
	// 请求；要在两端启用 Conn.WriteImm 与 Conn.Read，请在对端与本端都设置
	// AccessRemoteWrite 和/或 AccessRemoteRead。
	QPAccess Access
	// HugePages prefers 2 MiB huge pages for the registered pools. | HugePages
	// 让注册内存池优先使用 2 MiB 大页。
	HugePages bool
	// BusyPoll keeps wait loops spinning without runtime.Gosched. The zero value
	// preserves the historical periodic yield. | BusyPoll 让等待循环持续自旋而不
	// 调用 runtime.Gosched；零值保持历史的周期性让出。
	BusyPoll bool
}

// DefaultConnConfig returns a tuned connection configuration. | DefaultConnConfig
// 返回调优后的连接配置。
func DefaultConnConfig() ConnConfig {
	return ConnConfig{
		Config:           DefaultConfig(),
		SlotSize:         4096,
		Slots:            1024,
		HugePages:        true,
		HandshakeTimeout: 5 * time.Second,
		SendTimeout:      5 * time.Second,
		RecvTimeout:      5 * time.Second,
		MaxBatch:         64,
	}
}

// normalize validates the configuration and fills defaults. | normalize 校验
// 配置并填充默认值。
func (c *ConnConfig) normalize() error {
	if err := c.Config.normalize(); err != nil {
		return err
	}
	if c.SlotSize == 0 {
		c.SlotSize = 4096
	}
	if c.SlotSize < 64 || c.SlotSize%64 != 0 {
		return errs.Detail(ErrInvalidConfig, "slot size %d must be a multiple of 64 | 槽位大小 %d 必须是 64 的倍数", c.SlotSize, c.SlotSize)
	}
	// RC message lengths are at most 2^31-1; larger slots would silently wrap
	// in the ibv_sge length field. | RC 消息长度最大为 2^31-1；更大的槽位会在
	// ibv_sge 长度字段中静默回绕。
	if c.SlotSize > math.MaxInt32 {
		return errs.Detail(ErrInvalidConfig, "slot size %d exceeds message limit | 槽位大小 %d 超过消息上限", c.SlotSize, c.SlotSize)
	}
	if c.Slots > (math.MaxInt-16)/2 {
		return errs.Detail(ErrInvalidConfig, "slots %d overflow completion queue depth | 槽位数 %d 导致完成队列深度溢出", c.Slots, c.Slots)
	}
	if c.Slots == 0 {
		c.Slots = 1024
	}
	if c.Slots < 2 {
		return errs.Detail(ErrInvalidConfig, "slots %d | 槽位数 %d", c.Slots, c.Slots)
	}
	if c.HandshakeTimeout == 0 {
		c.HandshakeTimeout = 5 * time.Second
	}
	if c.HandshakeTimeout < 0 {
		return errs.Detail(ErrInvalidConfig, "handshake timeout %v | 握手超时 %v", c.HandshakeTimeout, c.HandshakeTimeout)
	}
	if c.SendTimeout == 0 {
		c.SendTimeout = 5 * time.Second
	}
	if c.RecvTimeout == 0 {
		c.RecvTimeout = 5 * time.Second
	}
	if c.MaxBatch == 0 {
		c.MaxBatch = 64
	}
	if c.MaxBatch < 1 {
		return errs.Detail(ErrInvalidConfig, "max batch %d | 最大批量 %d", c.MaxBatch, c.MaxBatch)
	}
	if c.CQPollBudget < 0 {
		return errs.Detail(ErrInvalidConfig, "cq poll budget %d | CQ 轮询预算 %d", c.CQPollBudget, c.CQPollBudget)
	}
	if c.SpinBeforeGosched < 0 {
		return errs.Detail(ErrInvalidConfig, "spin before gosched %d | 让出前自旋次数 %d", c.SpinBeforeGosched, c.SpinBeforeGosched)
	}
	if c.DeadlineCheckSpins < 0 {
		return errs.Detail(ErrInvalidConfig, "deadline check spins %d | 截止检查自旋次数 %d", c.DeadlineCheckSpins, c.DeadlineCheckSpins)
	}
	if c.PrePostRecv < 0 || c.PrePostRecv == 1 {
		return errs.Detail(ErrInvalidConfig, "pre-post recv %d must be zero or at least 2 | 预投接收数 %d 必须为零或至少 2", c.PrePostRecv, c.PrePostRecv)
	}
	return nil
}

// Conn is a zero-copy reliable connected message endpoint. A Conn must not be
// used from two goroutines at once; create one Conn per worker. Close is the
// exception: it may be called concurrently with an operation and waits for the
// operation to observe the closed state before releasing resources. | Conn 是
// 零拷贝可靠连接消息端点。同一个 Conn 不得被两个协程同时使用；每个工作协程使用
// 独立 Conn。Close 是例外：它可以与操作并发调用，并在释放资源前等待操作观察到
// 关闭状态。
type Conn struct {
	tcp net.Conn

	localAddr  net.Addr
	remoteAddr net.Addr

	closeErr error

	dev      *Device
	qp       *QP
	cq       *CQ
	tx       *Pool
	rx       *Pool
	ring     *rxRing
	listener *Listener

	err     atomic.Pointer[error]
	opsCond *sync.Cond

	closeDone chan struct{}

	// osPending maps a one-sided operation id to its completion channel. |
	// osPending 把单边操作 id 映射到其完成通道。
	osPending map[uint32]chan Completion

	txBufs      []*Buffer
	rxBufs      []*Buffer
	events      []Completion
	scratch     []SendWR
	scratchRecv []RecvWR

	// immRing buffers RDMA Write-with-immediate notifications in arrival order.
	// | immRing 按到达顺序缓存 RDMA 立即数写通知。
	immRing []uint32

	// txPostedBuf and txPostedSeq form a FIFO of posted send buffers in post
	// order. A signaled completion proves every earlier send finished because
	// RC completions are in order, so the FIFO prefix is released together. |
	// txPostedBuf 与 txPostedSeq 按提交顺序组成已提交发送缓冲区的 FIFO。RC 完成
	// 有序，因此一个请求完成的完成事件证明此前所有发送均已完成，可整段释放前缀。
	txPostedBuf []uint32
	txPostedSeq []uint32

	// repostBufs collects receive buffers consumed by WRITE_WITH_IMM during one
	// Process call so they are re-posted with a single doorbell. | repostBufs
	// 收集一次 Process 中被 WRITE_WITH_IMM 消耗的接收缓冲区，用一次门铃批量补给。
	repostBufs []*Buffer

	cfg     ConnConfig
	oneSend [1]SendWR
	oneRecv [1]RecvWR

	// immHead and immCount are the immRing consumer position and fill level. |
	// immHead 与 immCount 是 immRing 的消费位置与填充数量。
	immHead, immCount int

	ops atomic.Int64

	sendSeq       uint64
	signalEvery   uint64
	txPostedHead  int
	txPostedMask  int
	txPostedCount int

	// osMu guards the pending one-sided completions. | osMu 保护在途单边完成。
	osMu sync.Mutex

	opsMu sync.Mutex

	// osNext allocates one-sided operation ids. | osNext 分配单边操作 id。
	osNext atomic.Uint32

	closed atomic.Bool

	ownsDevice bool
}

// Listener accepts RDMA message connections over a TCP control channel. Every
// accepted Conn shares the listener's device and PD while keeping its own
// completion queue, memory registrations and pools. | Listener 通过 TCP 控制
// 通道接受 RDMA 消息连接。每个被接受的 Conn 共享监听的设备与保护域，同时保留
// 独立的完成队列、内存注册与内存池。
type Listener struct {
	ln        net.Listener
	closeErr  error
	dev       *Device
	conns     map[*Conn]struct{}
	closeDone chan struct{}
	cfg       ConnConfig
	acceptWG  sync.WaitGroup
	mu        sync.Mutex
	closed    atomic.Bool
	// ownsDevice reports whether Close must close dev. Listen sets it; the
	// ListenFromDevice path leaves the caller's device untouched. | ownsDevice
	// 报告 Close 是否必须关闭 dev。Listen 会置位；ListenFromDevice 路径不触碰
	// 调用方的设备。
	ownsDevice bool
}

// Listen binds a TCP control listener and opens the RDMA device. The RDMA
// data path uses the addresses exchanged over this listener. | Listen 绑定 TCP
// 控制监听并打开 RDMA 设备。RDMA 数据路径使用经该监听交换的地址。
func Listen(addr string, cfg ConnConfig) (*Listener, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	dev, err := Open(cfg.Config)
	if err != nil {
		return nil, err
	}
	l, err := ListenFromDevice(dev, addr, cfg)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	l.ownsDevice = true
	return l, nil
}

// ListenFromDevice binds a TCP control listener on a caller-owned device. The
// caller must keep dev open until Close returns; Close closes the listener and
// every accepted Conn but never the device. Accept shares dev and its
// protection domain across all accepted Conns; each Conn still owns an
// independent CQ, MRs and pools, so completions never leak between Conns. |
// ListenFromDevice 在调用方拥有的设备上绑定 TCP 控制监听。调用方必须保持 dev
// 打开直到 Close 返回；Close 关闭监听及所有已接受 Conn，但绝不关闭设备。Accept
// 在所有已接受 Conn 间共享 dev 及其保护域；每个 Conn 仍拥有独立的 CQ、MR 与内存
// 池，因此完成事件不会在 Conn 之间串扰。
func ListenFromDevice(dev *Device, addr string, cfg ConnConfig) (*Listener, error) {
	if !dev.usable() {
		return nil, ErrClosed
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, errs.Wrap(err, ErrNetwork)
	}
	return &Listener{ln: ln, dev: dev, cfg: cfg, conns: make(map[*Conn]struct{}),
		closeDone: make(chan struct{})}, nil
}

// Device returns the shared device. The listener never transfers ownership of
// a device it did not open. | Device 返回共享设备。监听不会转移其未打开的
// 设备的所有权。
func (l *Listener) Device() *Device {
	if l == nil {
		return nil
	}
	return l.dev
}

// Addr returns the TCP control address. | Addr 返回 TCP 控制地址。
func (l *Listener) Addr() net.Addr {
	if l == nil || l.ln == nil {
		return nil
	}
	return l.ln.Addr()
}

// Accept waits for one peer and returns a connected RDMA endpoint. | Accept
// 等待一个对端并返回已连接的 RDMA 端点。
func (l *Listener) Accept() (*Conn, error) {
	if l == nil {
		return nil, ErrClosed
	}
	l.mu.Lock()
	if l.ln == nil || l.closed.Load() {
		l.mu.Unlock()
		return nil, ErrClosed
	}
	l.acceptWG.Add(1)
	l.mu.Unlock()
	defer l.acceptWG.Done()
	tcp, err := l.ln.Accept()
	if err != nil {
		if l.closed.Load() {
			return nil, ErrClosed
		}
		return nil, errs.Wrap(err, ErrNetwork)
	}
	c, err := newConn(l.dev, tcp, l.cfg, false)
	if err != nil {
		_ = tcp.Close()
		return nil, err
	}
	l.mu.Lock()
	if l.closed.Load() {
		l.mu.Unlock()
		_ = c.Close()
		return nil, ErrClosed
	}
	c.listener = l
	l.conns[c] = struct{}{}
	l.mu.Unlock()
	return c, nil
}

// Close closes the listener and every connection it accepted, then releases
// the device when Listen opened it. A listener created by ListenFromDevice
// leaves the caller-owned device open. | Close 关闭监听及其接受的所有连接，并在
// Listen 打开设备时释放它。ListenFromDevice 创建的监听保持调用方拥有的设备打开。
func (l *Listener) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	if l.closed.Load() {
		done := l.closeDone
		l.mu.Unlock()
		if done != nil {
			<-done
		}
		return l.closeErr
	}
	l.closed.Store(true)
	if l.ln != nil {
		_ = l.ln.Close()
	}
	l.mu.Unlock()
	// In-flight Accepts may still be creating a Conn on l.dev. Wait for them
	// before snapshotting connections and destroying the device. | 进行中的 Accept
	// 可能仍在 l.dev 上创建 Conn；在快照连接并销毁设备前等待它们结束。
	l.acceptWG.Wait()
	l.mu.Lock()
	conns := make([]*Conn, 0, len(l.conns))
	for c := range l.conns {
		conns = append(conns, c)
	}
	l.mu.Unlock()
	var first error
	for _, c := range conns {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	if l.ownsDevice && l.dev != nil {
		if err := l.dev.Close(); err != nil && first == nil {
			first = err
		}
	}
	l.mu.Lock()
	l.closeErr = first
	if l.closeDone != nil {
		close(l.closeDone)
	}
	l.mu.Unlock()
	return first
}

// remove drops a closed connection from the listener. | remove 从监听中移除
// 已关闭连接。
func (l *Listener) remove(c *Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
}

// Dial connects to a TCP control listener and establishes the RDMA queue pair.
// | Dial 连接 TCP 控制监听并建立 RDMA 队列对。
func Dial(addr string, cfg ConnConfig) (*Conn, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	dev, err := Open(cfg.Config)
	if err != nil {
		return nil, err
	}
	tcp, err := net.DialTimeout("tcp", addr, cfg.HandshakeTimeout)
	if err != nil {
		_ = dev.Close()
		return nil, errs.Wrap(err, ErrNetwork)
	}
	c, err := newConn(dev, tcp, cfg, true)
	if err != nil {
		_ = tcp.Close()
		_ = dev.Close()
		return nil, err
	}
	return c, nil
}

// newConn creates the completion queue, pools and queue pair, exchanges the
// handshake and connects both sides. | newConn 创建完成队列、内存池与队列对，
// 交换握手并连接两端。
func newConn(dev *Device, tcp net.Conn, cfg ConnConfig, ownsDevice bool) (c *Conn, err error) {
	// A shared device may be closed by its owner at any time; refuse a nil or
	// already closed device before allocating anything. | 共享设备可能随时被其
	// 所有者关闭；在分配任何资源前拒绝 nil 或已关闭的设备。
	if !dev.usable() {
		return nil, ErrClosed
	}
	slots := cfg.Slots
	if maxWR := int(dev.Attr().MaxQPWR); maxWR > 0 && slots > maxWR {
		slots = maxWR
	}
	if slots < 2 {
		slots = 2
	}
	cq, err := dev.NewCQ(slots*2 + 16)
	if err != nil {
		return nil, err
	}
	// NewCQ may clamp to the device's MaxCQE. Keep the pools and both queue
	// directions small enough that receive WRs plus in-flight sends cannot
	// overflow the CQ, which would drop completions and stall the connection.
	// | NewCQ 可能按设备 MaxCQE 截断。让内存池与收发队列足够小，确保接收 WR 加上
	// 在途发送不会溢出 CQ，否则完成事件会丢失并卡死连接。
	if depth := cq.Depth(); depth > 0 {
		if maxSlots := (depth - 16) / 2; slots > maxSlots {
			slots = maxSlots
		}
	}
	if slots < 2 {
		_ = cq.Close()
		return nil, errs.Detail(ErrInvalidConfig, "completion queue too small | 完成队列过小")
	}
	rx, err := dev.NewPool(PoolConfig{Slots: slots, SlotSize: cfg.SlotSize, HugePages: cfg.HugePages, Access: AccessLocalWrite, SingleOwner: true})
	if err != nil {
		_ = cq.Close()
		return nil, err
	}
	// QPAccess zero keeps the historical SEND/RECV-only permission. One-sided
	// callers opt in explicitly on both peers. | QPAccess 零值保持历史的仅
	// SEND/RECV 权限；单边调用方需在两端显式启用。
	qpAccess := cfg.QPAccess
	if qpAccess == 0 {
		qpAccess = AccessLocalWrite
	}
	qp, err := dev.NewQP(QPConfig{
		Type: QPTypeRC, SendCQ: cq, RecvCQ: cq,
		MaxSendWR: slots, MaxRecvWR: slots,
		MaxSendSGE: 1, MaxRecvSGE: 1,
		MaxInline: cfg.MaxInline, SignalAll: false, Access: qpAccess,
	})
	if err != nil {
		_ = rx.Close()
		_ = cq.Close()
		return nil, err
	}
	recvSlots := slots
	if granted := qp.RecvQueueDepth(); granted > 0 && granted < recvSlots {
		recvSlots = granted
	}
	conn := &Conn{
		dev: dev, qp: qp, cq: cq, rx: rx, tcp: tcp, cfg: cfg,
		rxBufs:     make([]*Buffer, recvSlots),
		ring:       newRxRing(recvSlots),
		events:     make([]Completion, 256),
		immRing:    make([]uint32, recvSlots),
		osPending:  make(map[uint32]chan Completion),
		ownsDevice: ownsDevice,
		localAddr:  tcp.LocalAddr(), remoteAddr: tcp.RemoteAddr(),
	}
	conn.opsCond = sync.NewCond(&conn.opsMu)
	conn.closeDone = make(chan struct{})
	success := false
	defer func() {
		if !success {
			_ = conn.closeResources()
		}
	}()
	if recvSlots < 2 {
		return nil, errs.Detail(ErrInvalidConfig,
			"provider granted %d receive slots, need at least 2 | 提供方仅授予 %d 个接收槽位，至少需要 2 个",
			recvSlots, recvSlots)
	}
	// PrePostRecv lets callers cap the receive work requests posted at setup.
	// The zero value keeps the historical behavior of posting every granted
	// receive slot. | PrePostRecv 允许调用方限制建立时提交的接收工作请求；零值保持
	// 提交全部获授接收槽位的历史行为。
	postRecv := recvSlots
	if cfg.PrePostRecv > 0 && cfg.PrePostRecv < postRecv {
		postRecv = cfg.PrePostRecv
	}
	if postRecv < 2 {
		return nil, errs.Detail(ErrInvalidConfig,
			"pre-post recv %d leaves fewer than 2 posted slots | 预投接收数 %d 使已提交槽位少于 2",
			cfg.PrePostRecv, cfg.PrePostRecv)
	}
	recvs := make([]RecvWR, postRecv)
	for i := 0; i < recvSlots; i++ {
		b, ok := rx.Acquire()
		if !ok {
			return nil, errs.Detail(ErrNoBuffer, "acquire receive slot %d | 获取接收槽位 %d 失败", i, i)
		}
		conn.rxBufs[i] = b
		b.rx = true
		b.posted.Store(i < postRecv)
		if i < postRecv {
			recvs[i] = RecvWR{WRID: uint64(i), Addr: b.Addr(), Length: uint32(b.Len()), LKey: b.LKey()}
		}
	}
	psn := cfg.PSN & 0xffffff
	if psn == 0 {
		psn = rand.Uint32() & 0xffffff
		if psn == 0 {
			psn = 1
		}
	}
	local := qp.LocalInfo(psn)
	info := qpInfo{
		QPN: local.QPN, PSN: local.PSN, GID: local.GID, LID: local.LID, MTU: uint16(local.MTU),
		MaxInline: uint32(qp.MaxInline()),
		// The Conn data path is SEND/RECV only; its pools are registered with
		// local-write access and no remote key is advertised. Slots advertises
		// the number of receive work requests actually posted so a sender never
		// outruns an intentionally reduced receive window. | Conn 数据路径只
		// 使用 SEND/RECV；其内存池仅注册本地写权限，不公布远端密钥。Slots 公布实际
		// 提交的接收工作请求数，使发送方不会超过被有意缩小的接收窗口。
		SlotSize: uint32(rx.SlotSize()), Slots: uint32(postRecv),
	}
	remote, err := exchangeQPInfo(tcp, info, cfg.HandshakeTimeout)
	if err != nil {
		return nil, err
	}
	// SEND cannot exceed the receiver's posted slot length. A mismatched slot
	// size would make every large message fail at the remote end after the
	// handshake, so reject it before connecting. | SEND 不能超过接收方已提交的槽位
	// 长度。槽位大小不一致会让每条大消息在握手后于远端失败，因此应在连接前拒绝。
	if remote.SlotSize != uint32(conn.rx.SlotSize()) {
		return nil, errs.Detail(ErrInvalidConfig,
			"remote slot size %d differs from local %d | 远端槽位大小 %d 与本地 %d 不一致",
			remote.SlotSize, conn.rx.SlotSize(), remote.SlotSize, conn.rx.SlotSize())
	}
	if remote.Slots < 2 {
		return nil, errs.Detail(ErrHandshake, "remote slots %d | 远端槽位数 %d", remote.Slots, remote.Slots)
	}
	if remote.MTU > 4096 {
		return nil, errs.Detail(ErrHandshake, "remote MTU %d | 远端 MTU %d", remote.MTU, remote.MTU)
	}
	// Bound outstanding SENDs by the peer's posted receive queue. Without this,
	// an asymmetric configuration lets the sender outrun the receiver and turns
	// every excess message into RNR retries or a fatal RNR-exhaustion error.
	// | 按对端已提交的接收队列限制在途 SEND。否则不对称配置会让发送方超过接收方，
	// 把每条多余消息变成 RNR 重试，甚至触发 RNR 耗尽错误。
	txSlots := slots
	if int(remote.Slots) < txSlots {
		txSlots = int(remote.Slots)
	}
	if granted := qp.SendQueueDepth(); granted > 0 && granted < txSlots {
		txSlots = granted
	}
	tx, err := dev.NewPool(PoolConfig{Slots: txSlots, SlotSize: cfg.SlotSize, HugePages: cfg.HugePages, Access: AccessLocalWrite, SingleOwner: true})
	if err != nil {
		return nil, err
	}
	conn.tx = tx
	conn.txBufs = tx.Buffers()
	conn.signalEvery = uint64(txSlots / 2)
	if conn.signalEvery < 1 {
		conn.signalEvery = 1
	}
	// The post-order FIFO holds at most every acquired send slot once. | 提交
	// 顺序 FIFO 至多同时持有每个已获取发送槽位一次。
	fifo := 1
	for fifo < txSlots {
		fifo <<= 1
	}
	conn.txPostedBuf = make([]uint32, fifo)
	conn.txPostedSeq = make([]uint32, fifo)
	conn.txPostedMask = fifo - 1
	conn.repostBufs = make([]*Buffer, 0, recvSlots)
	remoteInfo := ConnectInfo{
		QPN: remote.QPN, PSN: remote.PSN, GID: remote.GID, LID: remote.LID,
		MTU: int(remote.MTU), QKey: 0x11111111,
	}
	if remoteInfo.MTU == 0 {
		remoteInfo.MTU = cfg.MTU
	}
	if err := qp.Connect(local, remoteInfo); err != nil {
		return nil, err
	}
	// Receive requests are only accepted once the queue pair leaves RESET. |
	// 队列对离开 RESET 后才接受接收请求。
	if n, perr := qp.PostRecv(recvs); perr != nil || n != postRecv {
		return nil, errs.Detail(ErrDevice, "post receive slots %d/%d: %v | 提交接收槽位 %d/%d 失败",
			n, postRecv, perr, n, postRecv)
	}
	success = true
	return conn, nil
}

// rxRing is a single-consumer ring of received buffers. The capacity is
// rounded up to a power of two so indexing uses a mask instead of a division. |
// rxRing 是单消费者接收缓冲区环。容量向上取整为 2 的幂，索引使用掩码而非除法。
type rxRing struct {
	bufs  []*Buffer
	lens  []int
	head  int
	tail  int
	count int
	mask  int
}

// newRxRing creates a ring with at least the given capacity. | newRxRing 创建
// 容量不小于给定值的环。
func newRxRing(size int) *rxRing {
	if size < 1 {
		size = 1
	}
	capacity := 1
	for capacity < size {
		capacity <<= 1
	}
	return &rxRing{bufs: make([]*Buffer, capacity), lens: make([]int, capacity), mask: capacity - 1}
}

// push appends one received buffer. | push 追加一个接收缓冲区。
func (r *rxRing) push(b *Buffer, n int) bool {
	if r.count == len(r.bufs) {
		return false
	}
	r.bufs[r.tail] = b
	r.lens[r.tail] = n
	r.tail = (r.tail + 1) & r.mask
	r.count++
	return true
}

// pop removes the oldest received buffer. | pop 取出最旧的接收缓冲区。
func (r *rxRing) pop() (*Buffer, int, bool) {
	if r.count == 0 {
		return nil, 0, false
	}
	b, n := r.bufs[r.head], r.lens[r.head]
	r.bufs[r.head] = nil
	r.lens[r.head] = 0
	r.head = (r.head + 1) & r.mask
	r.count--
	return b, n, true
}

// Device returns the underlying device. | Device 返回底层设备。
func (c *Conn) Device() *Device { return c.dev }

// QP returns the underlying queue pair. | QP 返回底层队列对。
func (c *Conn) QP() *QP { return c.qp }

// CQ returns the underlying completion queue. | CQ 返回底层完成队列。
func (c *Conn) CQ() *CQ { return c.cq }

// LocalAddr returns the local TCP control address. | LocalAddr 返回本地 TCP
// 控制地址。
func (c *Conn) LocalAddr() net.Addr { return c.localAddr }

// RemoteAddr returns the remote TCP control address. | RemoteAddr 返回远端
// TCP 控制地址。
func (c *Conn) RemoteAddr() net.Addr { return c.remoteAddr }

// setErr records the first fatal error. | setErr 记录首个致命错误。
func (c *Conn) setErr(err error) {
	if err == nil {
		return
	}
	ptr := &err
	c.err.CompareAndSwap(nil, ptr)
}

// lastErr returns the recorded fatal error. | lastErr 返回记录的致命错误。
func (c *Conn) lastErr() error {
	if p := c.err.Load(); p != nil {
		return *p
	}
	return nil
}

// check reports whether the connection is usable. | check 报告连接是否可用。
func (c *Conn) check() error {
	if c == nil || c.closed.Load() || c.qp == nil || c.cq == nil || c.tx == nil || c.rx == nil || c.ring == nil {
		return ErrClosed
	}
	return c.lastErr()
}

// enter registers one public operation so Close cannot free resources while it
// runs. | enter 登记一个公共操作，避免 Close 在操作运行期间释放资源。
func (c *Conn) enter() bool {
	if c == nil || c.closed.Load() {
		return false
	}
	c.ops.Add(1)
	if c.closed.Load() {
		c.leave()
		return false
	}
	return true
}

// leave completes one public operation and wakes a waiting Close. Broadcasting
// is only needed once Close has started; the common open-connection path pays a
// single atomic load instead of a mutex round trip and condition broadcast. The
// closed store in Close happens before it samples ops under opsMu, so a leave
// that decrements last either observes closed and wakes Close, or Close samples
// zero ops and never waits. | leave 结束一个公共操作并唤醒等待中的 Close。只有
// Close 开始后广播才有意义；连接仍打开的常见路径只付一次原子读取，而不是互斥锁
// 往返与条件广播。Close 在持 opsMu 采样 ops 前先置 closed，因此最后递减的 leave
// 要么看到 closed 并唤醒 Close，要么 Close 采样到零，从不等待。
func (c *Conn) leave() {
	if c.ops.Add(-1) == 0 && c.closed.Load() && c.opsCond != nil {
		c.opsMu.Lock()
		c.opsCond.Broadcast()
		c.opsMu.Unlock()
	}
}

// Close tears down the connection and its resources. It waits for in-flight
// operations, but buffers already returned to the caller become invalid; the
// caller must finish consuming them and call Release before Close. | Close 拆除
// 连接及其资源。它会等待在途操作，但已返回给调用方的缓冲区会失效；调用方必须在
// Close 前消费完毕并调用 Release。
func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	if !c.closed.CompareAndSwap(false, true) {
		// A concurrent second Close (for example Listener.Close racing the
		// owning goroutine) must wait for the first one to finish before the
		// device can be destroyed. | 并发的第二次 Close（例如 Listener.Close
		// 与属主协程竞争）必须等待第一次完成，之后设备才能销毁。
		if c.closeDone != nil {
			<-c.closeDone
		}
		return c.closeErr
	}
	// Wait for operations that entered before the flag was set. Their loops
	// observe closed and return quickly; destroying QP/CQ/MRs underneath them
	// would be a use-after-free. | 等待在标志置位前进入的操作结束。它们的循环会
	// 观察到 closed 并快速返回；在其下方销毁 QP/CQ/MR 会造成释放后使用。
	c.opsMu.Lock()
	for c.ops.Load() != 0 && c.opsCond != nil {
		c.opsCond.Wait()
	}
	c.opsMu.Unlock()
	c.closeErr = c.closeResources()
	if c.closeDone != nil {
		close(c.closeDone)
	}
	return c.closeErr
}

// closeResources releases the queue pair, completion queue, pools, TCP control
// channel and, when owned, the device. | closeResources 释放队列对、完成队列、
// 内存池、TCP 控制通道，并在拥有时释放设备。
func (c *Conn) closeResources() error {
	if c == nil {
		return nil
	}
	var first error
	record := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	if c.qp != nil {
		record(c.qp.Close())
	}
	if c.cq != nil {
		record(c.cq.Close())
	}
	if c.tx != nil {
		record(c.tx.Close())
	}
	if c.rx != nil {
		record(c.rx.Close())
	}
	if c.tcp != nil {
		record(c.tcp.Close())
	}
	if c.listener != nil {
		c.listener.remove(c)
	}
	if c.ownsDevice && c.dev != nil {
		record(c.dev.Close())
	}
	return first
}
