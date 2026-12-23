package raft

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/errs"
)

// defaultDialTimeout bounds stream connection establishment. | defaultDialTimeout
// 限制流式连接建立时间。
const defaultDialTimeout = 5 * time.Second

// tcpNetwork is the network name for plain TCP listeners and dialers. |
// tcpNetwork 是纯 TCP 监听与拨号的网络名。
const tcpNetwork = "tcp"

// defaultMaxConns bounds tracked inbound and outbound connections. | defaultMaxConns
// 限制跟踪的入站与出站连接数。
const defaultMaxConns = 256

// defaultReadTimeout closes a connection that sends no complete frame for this
// long, preventing stalled peers from pinning large read buffers. | defaultReadTimeout
// 关闭长时间收不到完整帧的连接，避免停滞对端长期占用大读取缓冲区。
const defaultReadTimeout = 60 * time.Second

// firstFrameTimeout bounds an unauthenticated inbound connection before its
// first complete frame. Without a shorter first-frame window, an attacker can
// occupy every inbound slot with silent connections for the full read timeout
// and deny replication to legitimate peers. | firstFrameTimeout 限制未认证入站
// 连接在首张完整帧之前的存活时间。没有更短的首帧窗口，攻击者可用静默连接占满全部
// 入站名额并持续整个读超时，从而拒绝合法对端的复制。
const firstFrameTimeout = 5 * time.Second

// streamListener is a listener abstraction shared by TCP and RDMA. | streamListener
// 是 TCP 与 RDMA 共用的监听抽象。
type streamListener interface {
	accept() (io.ReadWriteCloser, error)
	close() error
	addr() string
}

// streamBackend supplies dial and listen primitives for one network technology.
// | streamBackend 为一种网络技术提供拨号与监听原语。
type streamBackend interface {
	listen(addr string) (streamListener, error)
	dial(ctx context.Context, addr string) (io.ReadWriteCloser, error)
}

// frameConn is an optional message-oriented connection. RDMA preserves message
// boundaries, so it can exchange one whole frame per SendMsg/RecvMsg instead of
// going through the byte-stream adapter. recvFrame calls chunk once per received
// message before its payload is appended, with the frame total and payload
// size; returning false aborts reassembly (used for the pre-authentication byte
// budget and deadline). | frameConn 是可选的面向消息连接。RDMA 保留消息边界，因此
// 每次 SendMsg/RecvMsg 可直接交换完整帧，而无需经过字节流适配器。recvFrame 在追加
// 每个消息负载前调用 chunk，传入帧总大小与负载大小；返回 false 会中止重组（用于
// 认证前字节预算与截止时间）。
type frameConn interface {
	io.ReadWriteCloser
	sendFrame(frame []byte) error
	recvFrame(max int, chunk func(total, payload int) bool) ([]byte, error)
}

// smallFrameBytes is the largest frame read without the shared pre-auth byte
// budget. Heartbeats, votes and acknowledgements fit easily, so silent or
// header-only large-frame connections cannot delay control traffic. |
// smallFrameBytes 是不占用共享认证前字节预算的最大帧；心跳、投票与确认都能轻松
// 放入，因此静默或只发帧头的大帧连接无法延迟控制流量。
const (
	smallFrameBytes = 4 << 10
)

// preAuthBudget bounds bytes buffered for frames whose HMAC has not been
// verified yet. Tokens are 32 KiB units acquired per body chunk as data
// actually arrives, so a connection that only sends a header holds at most one
// unit and cannot starve a small control frame, which bypasses the budget
// entirely. Capacity is derived from MaxFrameBytes so one maximum-size frame
// can always complete. | preAuthBudget 限制 HMAC 尚未验证的帧所占用的缓冲字节。
// 令牌是 32 KiB 单位，随数据实际到达按帧体分块获取，因此只发送帧头的连接最多占用
// 一个单位，无法饿死完全绕过预算的小型控制帧。容量由 MaxFrameBytes 推导，保证单个
// 最大帧总能完成。
type preAuthBudget struct {
	tokens chan struct{}
}

// newPreAuthBudget returns a budget for the given number of 32 KiB units. |
// newPreAuthBudget 返回指定 32 KiB 单位数的预算。
func newPreAuthBudget(units int) *preAuthBudget {
	if units < 1 {
		units = 1
	}
	return &preAuthBudget{tokens: make(chan struct{}, units)}
}

// acquire reserves n units, waiting until they are available, the transport
// stops, or the absolute frame deadline expires. A nil budget or a nil expire
// channel disables that condition. | acquire 预留 n 个单位，等待其可用、传输停止或
// 绝对帧截止时间到期。nil 预算或 nil 到期通道表示关闭该条件。
func (b *preAuthBudget) acquire(n int, stop <-chan struct{}, expire <-chan time.Time) bool {
	if b == nil || n <= 0 {
		return true
	}
	for i := 0; i < n; i++ {
		select {
		case b.tokens <- struct{}{}:
		case <-stop:
			b.release(i)
			return false
		case <-expire:
			b.release(i)
			return false
		}
	}
	return true
}

// release returns n units. | release 归还 n 个单位。
func (b *preAuthBudget) release(n int) {
	if b == nil || n <= 0 {
		return
	}
	for i := 0; i < n; i++ {
		select {
		case <-b.tokens:
		default:
			return
		}
	}
}

// used reports the number of units currently held. | used 返回当前占用的单位数。
func (b *preAuthBudget) used() int {
	if b == nil {
		return 0
	}
	return len(b.tokens)
}

// writeFrame writes one frame using message mode when available. A positive
// timeout becomes a write deadline so a stalled peer cannot pin the single
// writer goroutine forever. | writeFrame 在可用时使用消息模式写入一个帧；正超时
// 会转换为写截止时间，避免停滞对端永久占住唯一的写协程。
func writeFrame(conn io.ReadWriteCloser, frame []byte, timeout time.Duration) error {
	if timeout > 0 {
		if dc, ok := conn.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = dc.SetWriteDeadline(time.Now().Add(timeout))
		}
	}
	if fc, ok := conn.(frameConn); ok {
		return fc.sendFrame(frame)
	}
	return writeFull(conn, frame)
}

// errPreAuthBudget reports that a frame could not reserve its pre-authentication
// byte budget before the absolute frame deadline or transport stop. |
// errPreAuthBudget 表示帧在绝对帧截止时间或传输停止前无法预留认证前字节预算。
var errPreAuthBudget = errs.New("raft: pre-authentication frame budget unavailable | raft：认证前帧预算不可用")

// readFrame reads one frame using message mode when available. Large frames
// reserve the shared pre-authentication byte budget incrementally as chunks
// arrive; small frames and frames below smallFrameBytes bypass it so silent
// large-frame connections cannot delay control traffic. The frameConn path
// receives a chunk callback so the same budget logic applies to RDMA. |
// readFrame 在可用时使用消息模式读取一个帧。大帧随分块到达增量预留共享认证前字节
// 预算；不超过 smallFrameBytes 的小帧直接绕过预算，使静默的大帧连接无法延迟控制
// 流量。frameConn 路径通过分块回调复用同一预算逻辑，因此 RDMA 同样受约束。
func readFrame(conn io.ReadWriteCloser, keys *frameKeyring, maxFrame int, budget *preAuthBudget, stop <-chan struct{}, deadline time.Time) ([]Message, *frameAuth, error) {
	if fc, ok := conn.(frameConn); ok {
		var acquired int
		var timer *time.Timer
		var expire <-chan time.Time
		release := func() {
			budget.release(acquired)
			acquired = 0
		}
		frame, err := fc.recvFrame(maxFrame, func(total, payload int) bool {
			if budget == nil || total <= smallFrameBytes {
				return true
			}
			if expire == nil && !deadline.IsZero() {
				timer = time.NewTimer(time.Until(deadline))
				expire = timer.C
			}
			units := (payload + frameReadChunk - 1) / frameReadChunk
			if units < 1 {
				units = 1
			}
			if !budget.acquire(units, stop, expire) {
				return false
			}
			acquired += units
			return true
		})
		if timer != nil {
			timer.Stop()
		}
		if err != nil {
			release()
			return nil, nil, err
		}
		msgs, auth, err := decodeStreamFrameKeys(frame, keys, maxFrame)
		release()
		return msgs, auth, err
	}
	return readStreamFrameBudgeted(conn, keys, maxFrame, budget, stop, deadline)
}

// readStreamFrameBudgeted reads one length-prefixed frame, acquiring budget
// units only for chunks of a large body. | readStreamFrameBudgeted 读取一个带长度
// 前缀的帧，只对大帧体的分块获取预算单位。
func readStreamFrameBudgeted(r io.Reader, keys *frameKeyring, maxFrame int, budget *preAuthBudget, stop <-chan struct{}, deadline time.Time) ([]Message, *frameAuth, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || uint64(length)+4 > uint64(maxMessageBytes) ||
		(maxFrame > 0 && uint64(length)+4 > uint64(maxFrame)) {
		return nil, nil, errs.Detail(ErrTooLarge, "stream frame length %d", length)
	}
	if uint64(length)+4 <= smallFrameBytes {
		body := make([]byte, int(length))
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, nil, err
		}
		return verifyStreamBody(header[:], body, keys, maxFrame)
	}
	var timer *time.Timer
	var expire <-chan time.Time
	if budget != nil && !deadline.IsZero() {
		timer = time.NewTimer(time.Until(deadline))
		expire = timer.C
		defer timer.Stop()
	}
	acquired := 0
	defer func() { budget.release(acquired) }()
	body := make([]byte, 0, frameReadChunk)
	for len(body) < int(length) {
		n := int(length) - len(body)
		if n > frameReadChunk {
			n = frameReadChunk
		}
		if budget != nil {
			if !budget.acquire(1, stop, expire) {
				return nil, nil, errPreAuthBudget
			}
			acquired++
		}
		start := len(body)
		body = append(body, make([]byte, n)...)
		if _, err := io.ReadFull(r, body[start:]); err != nil {
			return nil, nil, err
		}
	}
	return verifyStreamBody(header[:], body, keys, maxFrame)
}

// streamTransport implements Transport over length-prefixed, optionally HMAC
// authenticated message frames. TCP and RDMA share it. | streamTransport 在带长度
// 前缀、可选 HMAC 认证的消息帧上实现 Transport；TCP 与 RDMA 共用该实现。
type streamTransport struct {
	backend  streamBackend
	listener streamListener
	peers    map[NodeID]*streamPeer
	conns    map[io.ReadWriteCloser]bool
	budget   *preAuthBudget

	handler atomic.Pointer[func(Message)]
	stopCh  chan struct{}
	keys    *frameKeyring
	wg      sync.WaitGroup
	// keysMu pins the key ring across Send's group checks and Close's wipe. The
	// read and write loops are already covered by wg; Send runs in a caller
	// goroutine and needs its own barrier. | keysMu 在 Send 的组检查与 Close 的
	// 擦除之间固定密钥环。读写协程已由 wg 覆盖；Send 运行在调用方协程，需要独立屏障。
	keysMu      sync.RWMutex
	queue       int
	maxFrame    int
	maxConns    int
	inbound     int
	outbound    int
	timeout     time.Duration
	readTTL     time.Duration
	frameMaxAge time.Duration
	authSeq     atomic.Uint64
	authTS      atomic.Int64
	incarnation uint64
	replay      *replayGuard

	drops atomic.Uint64

	mu        sync.RWMutex
	startOnce sync.Once
	closeOnce sync.Once
	stopped   atomic.Bool
	started   bool
}

// streamPeer owns the ordered outbound queues for one peer. Control traffic
// uses a separate lane so a large replication or snapshot batch cannot delay
// heartbeats and elections. Each lane preserves order; Raft tolerates
// cross-lane reordering. | streamPeer 持有一个对端的有序出站队列。控制流量使用
// 独立通道，避免大批复制或快照阻塞心跳与选举。各通道内部保序；Raft 容忍跨通道
// 重排。
type streamPeer struct {
	ctrl chan []Message
	data chan []Message
	stop chan struct{}
	addr string
	id   NodeID
}

// newStreamTransport binds the listener and returns a stopped-until-Start
// transport. maxConns zero uses defaultMaxConns, a negative value means
// unlimited. keys is copied into a keyring; per-group keys require a non-empty
// secret. | newStreamTransport 绑定监听并返回在 Start 前不投递的传输。
// maxConns 为零时使用 defaultMaxConns，负值表示不限制。keys 会复制进密钥环；
// 按组密钥要求非空共享密钥。
func newStreamTransport(backend streamBackend, listenAddr string, keys *frameKeyring, queue, maxFrame, maxConns int, timeout, frameMaxAge time.Duration) (*streamTransport, error) {
	if queue <= 0 {
		queue = 64
	}
	if maxFrame <= 0 {
		maxFrame = 64 << 20
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if maxConns == 0 {
		maxConns = defaultMaxConns
	}
	if maxConns < 0 {
		maxConns = 0
	}
	if keys == nil {
		keys = newFrameKeyring(nil, false)
	}
	if keys.groupBound() && !keys.secured() {
		return nil, errs.Detail(ErrInvalidConfig, "DerivePerGroupKeys requires SharedSecret")
	}
	if len(keys.master) > 0 && len(keys.master) < 16 {
		return nil, errs.Detail(ErrInvalidConfig, "shared secret must be at least 16 bytes")
	}
	var listener streamListener
	var err error
	if listenAddr != "" {
		listener, err = backend.listen(listenAddr)
		if err != nil {
			return nil, err
		}
	}
	return &streamTransport{
		backend:     backend,
		listener:    listener,
		keys:        keys,
		queue:       queue,
		maxFrame:    maxFrame,
		maxConns:    maxConns,
		timeout:     timeout,
		readTTL:     defaultReadTimeout,
		frameMaxAge: frameMaxAge,
		incarnation: newIncarnation(),
		replay:      newReplayGuard(frameMaxAge),
		peers:       make(map[NodeID]*streamPeer),
		conns:       make(map[io.ReadWriteCloser]bool),
		budget:      newPreAuthBudget(maxFrame/frameReadChunk + 2),
		stopCh:      make(chan struct{}),
	}, nil
}

// Start implements Transport. Peer and accept loops are started under mu and
// only while the transport is not stopped, so a concurrent Close can never race
// a WaitGroup Add with Wait. | Start 实现 Transport。对端与接受协程在 mu 下且
// 仅在传输未停止时启动，因此并发的 Close 不会让 WaitGroup 的 Add 与 Wait 竞争。
func (t *streamTransport) Start(handler func(Message)) error {
	if t.stopped.Load() {
		return ErrStopped
	}
	h := handler
	t.handler.Store(&h)
	t.startOnce.Do(func() {
		t.mu.Lock()
		if t.stopped.Load() {
			t.mu.Unlock()
			return
		}
		t.started = true
		for _, p := range t.peers {
			t.wg.Add(1)
			go t.peerLoop(p)
		}
		if t.listener != nil {
			t.wg.Add(1)
			go t.acceptLoop()
		}
		t.mu.Unlock()
	})
	return nil
}

// UpdatePeer implements Transport. An address change takes effect on the next
// batch: peerLoop compares the dialed address with the current one before every
// write and reconnects immediately instead of waiting for an old connection to
// fail. | UpdatePeer 实现 Transport。地址变更在下一次发送时生效：peerLoop 每次
// 写入前比较已拨号地址与当前地址并立即重连，而不是等待旧连接失败。
func (t *streamTransport) UpdatePeer(id NodeID, addr string) {
	if id == 0 || addr == "" {
		return
	}
	t.mu.Lock()
	// A stopped transport must never create a peer: Close has already begun
	// waiting for the WaitGroup, and adding a loop here would race Wait. |
	// 已停止的传输绝不能创建对端：Close 已开始等待 WaitGroup，此时新增协程会让
	// WaitGroup 的 Add 与 Wait 竞争。
	if t.stopped.Load() {
		t.mu.Unlock()
		return
	}
	p := t.peers[id]
	if p == nil {
		ctrlQueue := t.queue / 4
		if ctrlQueue < 8 {
			ctrlQueue = 8
		}
		p = &streamPeer{
			id: id, addr: addr,
			ctrl: make(chan []Message, ctrlQueue),
			data: make(chan []Message, t.queue),
			stop: make(chan struct{}),
		}
		t.peers[id] = p
		if t.started {
			t.wg.Add(1)
			go t.peerLoop(p)
		}
	} else {
		p.addr = addr
	}
	t.mu.Unlock()
}

// RemovePeer implements PeerRemover. | RemovePeer 实现 PeerRemover。
func (t *streamTransport) RemovePeer(id NodeID) {
	if id == 0 {
		return
	}
	t.mu.Lock()
	p := t.peers[id]
	if p != nil {
		delete(t.peers, id)
		close(p.stop)
	}
	t.mu.Unlock()
}

// UpdatePeerIdentity atomically replaces one peer's X25519 public key and
// recorded key epoch without stopping the transport. The peer's cached
// pairwise keys are invalidated. Inbound frames are verified with the current
// public key and the epoch carried in each authenticated frame header, so
// frames from an epoch-only rotation remain verifiable; a frame that no longer
// authenticates under the installed key fails closed. It returns ErrStopped
// after Close, and ErrInvalidConfig when the transport was built without
// PeerIdentity or the key is not a 32-byte X25519 public key. |
// UpdatePeerIdentity 在不停传输的情况下原子替换某个对端的 X25519 公钥与记录的
// 密钥 epoch，并使该对端缓存的成对密钥失效。入站帧用当前公钥与每个已认证帧头携带的
// epoch 校验，因此仅轮换 epoch 时在途帧仍可验证；在已安装公钥下无法再认证的帧直接
// 失败。Close 后返回 ErrStopped；传输构建时未配置 PeerIdentity 或公钥不是 32 字节
// X25519 公钥时返回 ErrInvalidConfig。
func (t *streamTransport) UpdatePeerIdentity(id NodeID, publicKey []byte, epoch uint64) error {
	return t.mutateIdentity(func(keys *frameKeyring) error {
		return keys.updatePeer(id, publicKey, epoch)
	})
}

// RotateLocalIdentity atomically replaces the local X25519 private key and key
// epoch. Frames encoded after the call carry the new epoch; frames already in
// flight are still verified by their own header epoch. Rotating only the epoch
// with the same private key is transparent to peers; changing the key requires
// every peer to call UpdatePeerIdentity with the new public key, otherwise
// their verification fails closed. It returns ErrStopped after Close and
// ErrInvalidConfig without PeerIdentity or with a non-32-byte private key. |
// RotateLocalIdentity 原子替换本地 X25519 私钥与密钥 epoch。调用后编码的帧携带新
// epoch；已在途帧仍按自身帧头 epoch 校验。使用同一私钥仅轮换 epoch 对对端透明；更换
// 密钥则要求每个对端用新公钥调用 UpdatePeerIdentity，否则其校验直接失败。Close 后
// 返回 ErrStopped；未配置 PeerIdentity 或私钥不是 32 字节时返回 ErrInvalidConfig。
func (t *streamTransport) RotateLocalIdentity(privateKey []byte, epoch uint64) error {
	return t.mutateIdentity(func(keys *frameKeyring) error {
		return keys.rotateLocal(privateKey, epoch)
	})
}

// RevokePeer removes one peer's public key. Inbound frames claiming
// that sender fail with ErrKeyNotFound and Send refuses to queue frames for
// that destination until a new key is installed with UpdatePeerIdentity. It
// returns ErrStopped after Close, ErrInvalidConfig without PeerIdentity, and
// ErrKeyNotFound when the peer has no configured key. |
// RevokePeer 删除某个对端的公钥。声称该发送方的入站帧以 ErrKeyNotFound
// 失败，Send 在通过 UpdatePeerIdentity 安装新公钥前拒绝为该目的方入队。Close 后
// 返回 ErrStopped；未配置 PeerIdentity 返回 ErrInvalidConfig；该对端没有已配置公钥
// 时返回 ErrKeyNotFound。
func (t *streamTransport) RevokePeer(id NodeID) error {
	return t.mutateIdentity(func(keys *frameKeyring) error {
		return keys.revokePeer(id)
	})
}

// mutateIdentity serializes an identity change against Close's wipe and Send's
// key checks. The stopped check is repeated under the lock so a caller racing
// Close never mutates a wiped keyring. | mutateIdentity 将身份变更与 Close 的
// 擦除以及 Send 的密钥检查串行化。持锁后重复检查 stopped，使与 Close 竞争时绝不会
// 修改已擦除的密钥环。
func (t *streamTransport) mutateIdentity(mutate func(*frameKeyring) error) error {
	if t.stopped.Load() {
		return ErrStopped
	}
	t.keysMu.Lock()
	defer t.keysMu.Unlock()
	if t.stopped.Load() || t.keys == nil || t.keys.wiped {
		return ErrStopped
	}
	return mutate(t.keys)
}

// PeerAddress implements PeerDirectory. | PeerAddress 实现 PeerDirectory。
func (t *streamTransport) PeerAddress(id NodeID) (string, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	p := t.peers[id]
	if p == nil {
		return "", false
	}
	return p.addr, true
}

// RequiresPeerAddresses implements PeerAddressTransport. | RequiresPeerAddresses
// 实现 PeerAddressTransport。
func (t *streamTransport) RequiresPeerAddresses() bool { return true }

// Send implements Transport. | Send 实现 Transport。
func (t *streamTransport) Send(_ context.Context, msgs []Message) error {
	if t.stopped.Load() {
		return ErrStopped
	}
	if len(msgs) == 0 {
		return nil
	}
	groups := make(map[NodeID][]Message, 4)
	for i := range msgs {
		groups[msgs[i].To] = append(groups[msgs[i].To], msgs[i])
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	// Hold the key ring stable while batches are checked against it; Close wipes
	// the ring only after taking the write lock. | 校验批次期间保持密钥环稳定；
	// Close 在取得写锁后才会擦除密钥环。
	t.keysMu.RLock()
	defer t.keysMu.RUnlock()
	var firstErr error
	for id, batch := range groups {
		p := t.peers[id]
		if p == nil {
			if firstErr == nil {
				firstErr = errs.Detail(ErrUnknownNode, "stream peer %d has no address", id)
			}
			continue
		}
		if err := t.enqueuePeerBatch(p, id, batch); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// enqueuePeerBatch places one destination batch on the control and data lanes.
// With per-group keys a batch that mixes groups is split so every frame carries
// one authenticated group. | enqueuePeerBatch 将一个目的批次放入控制与数据通道。
// 启用按组密钥时，混合多个组的批次会被拆分，使每个帧只携带一个被认证的组。
func (t *streamTransport) enqueuePeerBatch(p *streamPeer, id NodeID, batch []Message) error {
	// A revoked or unknown peer identity fails before queueing, so Send reports
	// the misconfiguration instead of dropping frames later in peerLoop. |
	// 已撤销或未知的对端身份在入队前失败，使 Send 直接报告配置问题，而不是稍后在
	// peerLoop 中丢弃帧。
	if err := t.keys.checkPeer(id); err != nil {
		t.drops.Add(uint64(len(batch)))
		return err
	}
	var firstErr error
	for _, part := range splitMessagesByGroup(batch, t.keys.groupBound()) {
		if len(part) == 0 {
			continue
		}
		// A group without a configured key fails closed before queueing, so a
		// misconfigured group is reported instead of silently dropped per frame. |
		// 缺少密钥的组在入队前直接失败，使配置错误的组被报告，而不是逐帧静默丢弃。
		if err := t.keys.checkGroup(part[0].Group); err != nil {
			t.drops.Add(uint64(len(part)))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		control, data := splitTransportMessages(part)
		if len(control) > 0 {
			select {
			case p.ctrl <- control:
			default:
				// A full control lane falls back to the data lane; losing an
				// election or acknowledgement message is worse than delaying it. |
				// 控制通道满时回退到数据通道；丢弃选举或确认消息比延迟它更糟。
				select {
				case p.data <- control:
				default:
					t.drops.Add(uint64(len(control)))
					if firstErr == nil {
						firstErr = errs.Detail(ErrProposalDropped, "stream queue for %d is full", id)
					}
				}
			}
		}
		if len(data) > 0 {
			select {
			case p.data <- data:
			default:
				t.drops.Add(uint64(len(data)))
				if firstErr == nil {
					firstErr = errs.Detail(ErrProposalDropped, "stream queue for %d is full", id)
				}
			}
		}
	}
	return firstErr
}

// SendImmediate implements ImmediateTransport. Send only groups and enqueues.
// | SendImmediate 实现 ImmediateTransport。Send 只做分组与入队。
func (t *streamTransport) SendImmediate() bool { return true }

// Addr returns the listener address, or "" for a client-only transport. | Addr
// 返回监听地址；仅客户端传输返回空串。
func (t *streamTransport) Addr() string {
	if t.listener == nil {
		return ""
	}
	return t.listener.addr()
}

// Drops returns frames or batches dropped by queue pressure or network errors.
// | Drops 返回因队列压力或网络错误丢弃的帧或批次。
func (t *streamTransport) Drops() uint64 { return t.drops.Load() }

// FrameLimit reports the maximum encoded frame accepted by this transport, or
// zero when unbounded. | FrameLimit 返回该传输可接受的最大编码帧；无限制时为
// 零。
func (t *streamTransport) FrameLimit() int64 { return int64(t.maxFrame) }

// Close implements Transport. It sets stopped and closes stopCh under mu so
// Start and UpdatePeer can no longer add WaitGroup work after Close begins
// waiting; the listener and tracked connections are then closed to wake
// readers and budget waiters. | Close 实现 Transport。它在 mu 下设置 stopped 并
// 关闭 stopCh，使 Start 与 UpdatePeer 无法在 Close 开始等待后继续增加 WaitGroup
// 工作；随后关闭监听器与已跟踪连接，唤醒读取者与预算等待者。
func (t *streamTransport) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.stopped.Store(true)
		close(t.stopCh)
		conns := make([]io.ReadWriteCloser, 0, len(t.conns))
		for c := range t.conns {
			conns = append(conns, c)
		}
		listener := t.listener
		t.mu.Unlock()
		if listener != nil {
			_ = listener.close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		t.wg.Wait()
		// Every reader, writer and peer loop has exited; a concurrent Send is the
		// only remaining key user and is excluded by the write lock. Zero the key
		// material last so a stopped transport cannot sign or accept frames. |
		// 所有读取、写入与对端协程均已退出；并发的 Send 是唯一剩余的密钥使用者，由写锁
		// 排除。最后清零密钥材料，使已停止的传输无法再签发或接受帧。
		t.keysMu.Lock()
		t.keys.wipe()
		t.keysMu.Unlock()
	})
	return nil
}

// acceptLoop accepts inbound streams. The reader's WaitGroup Add happens under
// mu together with the stopped check, so it cannot race Close's Wait. |
// acceptLoop 接受入站流。读取协程的 WaitGroup Add 与停止检查一起在 mu 下完成，
// 因此不会与 Close 的 Wait 竞争。
func (t *streamTransport) acceptLoop() {
	defer t.wg.Done()
	for {
		conn, err := t.listener.accept()
		if err != nil {
			if t.stopped.Load() {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		t.mu.Lock()
		ok := t.trackLocked(conn, true)
		if ok {
			t.wg.Add(1)
		}
		t.mu.Unlock()
		if !ok {
			_ = conn.Close()
			if t.stopped.Load() {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go t.readLoop(conn)
	}
}

// readLoop decodes frames from one inbound stream. The first authenticated
// frame's sender is bound to the connection: a peer may carry messages for
// many groups, but it may not switch its claimed NodeID on a live connection.
// That keeps the replay guard keyed by a stable identity for the connection's
// lifetime. | readLoop 从一条入站流解码帧。首帧的发送方绑定到该连接：对端可以
// 携带多个组的消息，但不能在一条活动连接上切换声明的 NodeID。这样重放守卫在连接
// 生命周期内始终以稳定身份为键。
func (t *streamTransport) readLoop(conn io.ReadWriteCloser) {
	defer t.wg.Done()
	defer t.untrack(conn)
	defer conn.Close()
	var connFrom NodeID
	haveFrom := false
	for {
		// Give the whole frame an absolute deadline. A silent peer holds no
		// pre-authentication budget while only the length prefix is read, and a
		// large body reserves budget incrementally as chunks arrive, so header-only
		// connections cannot starve control frames. The deadline still closes the
		// connection if the frame never completes. | 为整个帧设置绝对截止时间。静默
		// 对端在只读长度前缀时不占认证前预算，大帧体随分块到达增量预留，因此只发帧头的
		// 连接无法饿死控制帧；帧始终无法完成时截止时间仍会关闭连接。
		ttl := t.readTTL
		if !haveFrom && firstFrameTimeout < ttl {
			// An unauthenticated connection must prove itself quickly; otherwise
			// silent sockets occupy the bounded inbound slots. | 未认证连接必须
			// 快速自证，否则静默套接字会长期占用有界入站名额。
			ttl = firstFrameTimeout
		}
		deadline := time.Now().Add(ttl)
		if dc, ok := conn.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dc.SetReadDeadline(deadline)
		}
		msgs, auth, err := readFrame(conn, t.keys, t.maxFrame, t.budget, t.stopCh, deadline)
		if dc, ok := conn.(interface{ SetReadDeadline(time.Time) error }); ok {
			// Clear the frame deadline (and the RDMA watchdog) once the frame is
			// complete; dispatch time must not count against the next frame. |
			// 帧完成后清除帧截止时间（以及 RDMA 看门狗），分发耗时不计入下一帧。
			_ = dc.SetReadDeadline(time.Time{})
		}
		if err != nil {
			if errors.Is(err, ErrKeyNotFound) {
				// A complete, well-framed frame for a group this transport has no
				// key for is a per-frame configuration error, not a framing fault:
				// drop it and keep the connection serving healthy groups. |
				// 对于完整且帧结构正确的帧，如果本传输没有该组密钥，这是逐帧配置错误
				// 而非帧结构错误：丢弃该帧并保留连接继续服务健康组。
				t.drops.Add(1)
				continue
			}
			return
		}
		if len(msgs) == 0 {
			t.drops.Add(1)
			continue
		}
		from := msgs[0].From
		if !haveFrom {
			connFrom, haveFrom = from, true
		} else if from != connFrom {
			// A live connection may not change sender identity. Closing it also
			// prevents a compromised peer from resetting per-connection state. |
			// 活动连接不得切换发送方身份。关闭连接还能阻止失陷对端重置逐连接状态。
			t.drops.Add(1)
			return
		}
		uniform := true
		for i := 1; i < len(msgs); i++ {
			if msgs[i].From != connFrom {
				uniform = false
				break
			}
		}
		if !uniform {
			t.drops.Add(uint64(len(msgs)))
			return
		}
		if t.frameMaxAge > 0 {
			if auth == nil || !t.replay.accept(connFrom, auth) {
				t.drops.Add(1)
				continue
			}
		}
		h := t.handler.Load()
		if h == nil {
			continue
		}
		for i := range msgs {
			(*h)(msgs[i])
		}
	}
}

// nextAuth returns the next freshness block with a monotonic timestamp. |
// nextAuth 返回带单调时间戳的下一个新鲜度块。
func (t *streamTransport) nextAuth() *frameAuth {
	now := time.Now().UnixNano()
	for {
		last := t.authTS.Load()
		ts := now
		if ts <= last {
			ts = last + 1
		}
		if t.authTS.CompareAndSwap(last, ts) {
			return &frameAuth{timestamp: ts, counter: t.authSeq.Add(1), incarnation: t.incarnation}
		}
	}
}

// peerLoop serializes writes to one peer and reconnects after failures or an
// address change. connAddr records the address the live connection was dialed
// for, so an UpdatePeer takes effect before the next write instead of waiting
// for the old connection to fail. | peerLoop 串行化发往一个对端的写入，并在失败或
// 地址变更后重连。connAddr 记录当前连接拨号时使用的地址，因此 UpdatePeer 会在下
// 一次写入前生效，而不是等待旧连接失败。
func (t *streamTransport) peerLoop(p *streamPeer) {
	defer t.wg.Done()
	var conn io.ReadWriteCloser
	var connAddr string
	defer func() {
		if conn != nil {
			t.untrack(conn)
			_ = conn.Close()
		}
	}()
	for {
		batch, control, ok := t.nextBatchClass(p)
		if !ok {
			return
		}
		select {
		case <-p.stop:
			return
		default:
		}
		batches := [][]Message{batch}
		total := len(batch)
		for len(batches) < maxCoalesceBatches && total < maxCoalesceMessages {
			more, ok := t.tryBatch(p, control)
			if !ok {
				break
			}
			batches = append(batches, more)
			total += len(more)
		}
		t.mu.RLock()
		addr := p.addr
		t.mu.RUnlock()
		if conn != nil && connAddr != addr {
			t.untrack(conn)
			_ = conn.Close()
			conn = nil
		}
		if conn == nil {
			ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
			c, err := t.backend.dial(ctx, addr)
			cancel()
			if err != nil {
				t.drops.Add(uint64(total))
				continue
			}
			if !t.track(c, false) {
				_ = c.Close()
				if t.stopped.Load() {
					return
				}
				t.drops.Add(uint64(total))
				continue
			}
			conn = c
			connAddr = addr
		}
		var auth *frameAuth
		if t.frameMaxAge > 0 {
			auth = t.nextAuth()
		}
		frame, err := encodeStreamFrameBatchesKeys(batches, t.keys, t.maxFrame, auth)
		if err != nil {
			// A merged frame over the transport limit is split back into the
			// original batches; each batch still gets a chance to be written. |
			// 合并帧超过传输上限时拆回原始批次，每个批次仍有机会写出。
			for idx, one := range batches {
				var oneAuth *frameAuth
				if t.frameMaxAge > 0 {
					oneAuth = t.nextAuth()
				}
				frame, err := encodeStreamFrameKeys(one, t.keys, t.maxFrame, oneAuth)
				if err != nil {
					t.drops.Add(uint64(len(one)))
					continue
				}
				if err := writeFrame(conn, frame, t.readTTL); err != nil {
					t.untrack(conn)
					_ = conn.Close()
					conn = nil
					t.drops.Add(uint64(len(one)))
					for _, rest := range batches[idx+1:] {
						t.drops.Add(uint64(len(rest)))
					}
					break
				}
			}
			continue
		}
		if err := writeFrame(conn, frame, t.readTTL); err != nil {
			t.untrack(conn)
			_ = conn.Close()
			conn = nil
			t.drops.Add(uint64(total))
		}
	}
}

// maxCoalesceBatches and maxCoalesceMessages bound one merged frame. Snapshot
// chunks and replication batches are capped by the transport frame limit; if a
// merged frame would exceed it, the sender falls back to the original batches.
// | maxCoalesceBatches 与 maxCoalesceMessages 限制单个合并帧。快照分块与复制批次
// 仍受传输帧上限约束；合并帧超限时回退为原始批次。
const (
	maxCoalesceBatches  = 8
	maxCoalesceMessages = 256
)

// nextBatchClass prefers the control lane and reports which lane supplied the
// batch, so coalescing never mixes a data batch ahead of a queued control batch.
// | nextBatchClass 优先控制通道并报告来源通道，避免合并时把数据批次排到已排队的
// 控制批次之前。
func (t *streamTransport) nextBatchClass(p *streamPeer) ([]Message, bool, bool) {
	select {
	case <-t.stopCh:
		return nil, false, false
	case <-p.stop:
		return nil, false, false
	case batch := <-p.ctrl:
		return batch, true, true
	default:
	}
	select {
	case <-t.stopCh:
		return nil, false, false
	case <-p.stop:
		return nil, false, false
	case batch := <-p.ctrl:
		return batch, true, true
	case batch := <-p.data:
		return batch, false, true
	}
}

// tryBatch drains one more batch from the same lane without blocking. |
// tryBatch 非阻塞地从同一通道再取一个批次。
func (t *streamTransport) tryBatch(p *streamPeer, control bool) ([]Message, bool) {
	ch := p.data
	if control {
		ch = p.ctrl
	}
	select {
	case batch := <-ch:
		return batch, true
	default:
		return nil, false
	}
}

// mergeBatches is retained only for tests that compare the flattened encoding
// with the batch encoder; production paths encode batches in place. |
// mergeBatches 仅供测试比较展平编码与批次编码；生产路径就地编码各批次。
func mergeBatches(batches [][]Message) []Message {
	total := 0
	for _, batch := range batches {
		total += len(batch)
	}
	out := make([]Message, 0, total)
	for _, batch := range batches {
		out = append(out, batch...)
	}
	return out
}

// track registers a live connection for shutdown. Inbound and outbound
// connections each get half of MaxConns, so a peer that opens inbound streams
// cannot consume every slot and silently prevent outbound reconnects. |
// track 注册活动连接以便关闭。入站与出站连接各占 MaxConns 的一半，避免对端用入站
// 流耗尽全部名额、使本地无法重连出站连接。
func (t *streamTransport) track(conn io.ReadWriteCloser, inbound bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.trackLocked(conn, inbound)
}

// trackLocked registers a live connection; the caller must hold mu. |
// trackLocked 注册活动连接；调用方必须持有 mu。
func (t *streamTransport) trackLocked(conn io.ReadWriteCloser, inbound bool) bool {
	if t.stopped.Load() {
		return false
	}
	if t.maxConns > 0 {
		if len(t.conns) >= t.maxConns {
			return false
		}
		inboundCap := t.maxConns / 2
		if inboundCap < 1 {
			inboundCap = 1
		}
		outboundCap := t.maxConns - inboundCap
		if outboundCap < 1 {
			outboundCap = 1
		}
		if inbound && t.inbound >= inboundCap {
			return false
		}
		if !inbound && t.outbound >= outboundCap {
			return false
		}
	}
	t.conns[conn] = inbound
	if inbound {
		t.inbound++
	} else {
		t.outbound++
	}
	return true
}

// untrack removes a connection. | untrack 移除连接。
func (t *streamTransport) untrack(conn io.ReadWriteCloser) {
	t.mu.Lock()
	if inbound, ok := t.conns[conn]; ok {
		delete(t.conns, conn)
		if inbound {
			t.inbound--
		} else {
			t.outbound--
		}
	}
	t.mu.Unlock()
}

// writeFull writes the whole frame, handling short writes. | writeFull 写入完整帧并
// 处理短写。
func writeFull(w io.Writer, frame []byte) error {
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

// frameReadChunk bounds each read while buffering a frame whose HMAC has not
// been verified yet. A frame body is grown as bytes actually arrive instead of
// being allocated at its claimed size after a four-byte header, so a peer that
// sends only a large length prefix pins one chunk, not MaxFrameBytes. |
// frameReadChunk 限制认证前缓冲帧时每次读取的大小。帧体按实际到达的字节增长，而不是
// 在收到四字节帧头后就按声明大小分配，因此只发送大长度前缀的对端只会占用一个分块，
// 而不是 MaxFrameBytes。
const frameReadChunk = 32 << 10

// encodeStreamFrame builds a length-prefixed, CRC-checked, optionally HMAC-signed
// version 1 frame. | encodeStreamFrame 构建带长度前缀、CRC 校验与可选 HMAC 签名的
// 版本 1 帧。
func encodeStreamFrame(msgs []Message, secret []byte, maxFrame int, auth *frameAuth) ([]byte, error) {
	return encodeStreamFrameKeys(msgs, newFrameKeyring(secret, false), maxFrame, auth)
}

// encodeStreamFrameKeys builds one stream frame with the keyring's wire format
// and MAC key. It encodes directly into the final buffer so a large snapshot
// image is not copied twice. | encodeStreamFrameKeys 使用密钥环的线格式与 MAC
// 密钥构建一个流帧。它直接编码到最终缓冲区，避免大快照镜像被复制两次。
func encodeStreamFrameKeys(msgs []Message, keys *frameKeyring, maxFrame int, auth *frameAuth) ([]byte, error) {
	return encodeStreamFrameBatchesKeys([][]Message{msgs}, keys, maxFrame, auth)
}

// encodeStreamFrameBatchesKeys builds one stream frame from ordered message
// batches without a flattened intermediate slice. The resulting bytes are
// identical to encoding the concatenation. | encodeStreamFrameBatchesKeys 从有序
// 消息批次构建一个流帧，不产生展平的中间切片。结果字节与编码其拼接完全相同。
func encodeStreamFrameBatchesKeys(batches [][]Message, keys *frameKeyring, maxFrame int, auth *frameAuth) ([]byte, error) {
	var group GroupID
	var groupPtr *GroupID
	if keys.groupBound() {
		if !keys.secured() {
			return nil, errs.Detail(ErrInvalidConfig, "per-group frame keys require a shared secret")
		}
		haveGroup := false
		for _, batch := range batches {
			for i := range batch {
				if !haveGroup {
					group, haveGroup = batch[i].Group, true
					continue
				}
				if batch[i].Group != group {
					return nil, errs.Detail(ErrInvalidConfig,
						"per-group frame mixes groups %d and %d", group, batch[i].Group)
				}
			}
		}
		if !haveGroup {
			return nil, errs.Detail(ErrInvalidConfig, "per-group frame requires at least one message")
		}
		groupPtr = &group
	}
	binding, err := frameBindingForBatches(batches, keys)
	if err != nil {
		return nil, err
	}
	epoch := uint64(0)
	dest := NodeID(0)
	if binding != nil {
		epoch, dest = binding.epoch, binding.dest
	}
	key, err := keys.frameKey(dest, group, epoch)
	if err != nil {
		return nil, err
	}
	macLen := 0
	if len(key) > 0 {
		macLen = sha256.Size
	}
	out := make([]byte, 4, 4+macLen)
	out, err = encodeFrameSegmentsBound(out, batches, auth, groupPtr, binding)
	if err != nil {
		return nil, err
	}
	length := len(out) - 4 + macLen
	if length > maxMessageBytes || (maxFrame > 0 && 4+length > maxFrame) {
		return nil, errs.Detail(ErrTooLarge, "stream frame %d bytes", 4+length)
	}
	binary.BigEndian.PutUint32(out[:4], uint32(length))
	if macLen > 0 {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(out[:4])
		_, _ = mac.Write(out[4:])
		out = append(out, mac.Sum(nil)...)
	}
	return out, nil
}

// readStreamFrame reads and authenticates one version 1 frame. |
// readStreamFrame 读取并认证一个版本 1 帧。
func readStreamFrame(r io.Reader, secret []byte, maxFrame int) ([]Message, *frameAuth, error) {
	return readStreamFrameKeys(r, newFrameKeyring(secret, false), maxFrame)
}

// readStreamFrameKeys reads and authenticates one frame without the shared
// pre-authentication byte budget (used by tests and by callers that already
// bound concurrency). The length prefix is validated before any body
// allocation; a large body is still read in bounded chunks. |
// readStreamFrameKeys 在不使用共享认证前字节预算的情况下读取并认证一个帧（测试与
// 已自行限制并发的调用方使用）。长度前缀在分配帧体之前校验；大帧体仍按有界分块读取。
func readStreamFrameKeys(r io.Reader, keys *frameKeyring, maxFrame int) ([]Message, *frameAuth, error) {
	return readStreamFrameBudgeted(r, keys, maxFrame, nil, nil, time.Time{})
}

// decodeStreamFrame validates one complete version 1 frame, including its
// optional HMAC. | decodeStreamFrame 校验一个完整的版本 1 帧，包括可选 HMAC。
func decodeStreamFrame(frame, secret []byte, maxFrame int) ([]Message, *frameAuth, error) {
	return decodeStreamFrameKeys(frame, newFrameKeyring(secret, false), maxFrame)
}

// decodeStreamFrameKeys validates one complete frame, including its optional
// HMAC and the per-group wire format when enabled. The body is fully buffered
// by the caller, so the claimed group can be read from the header; it only
// becomes trusted after the HMAC over the whole frame verifies. |
// decodeStreamFrameKeys 校验一个完整帧，包括可选 HMAC 与启用时的按组线格式。调用方
// 已完整缓冲帧体，因此可以读取帧头中声明的组；只有覆盖整个帧的 HMAC 校验通过后，
// 该组才可信。
func decodeStreamFrameKeys(frame []byte, keys *frameKeyring, maxFrame int) ([]Message, *frameAuth, error) {
	if len(frame) < 4 {
		return nil, nil, errs.Detail(ErrCorrupt, "short stream frame")
	}
	length := binary.BigEndian.Uint32(frame[:4])
	if length == 0 || uint64(length) > uint64(maxMessageBytes) || int(length) != len(frame)-4 {
		return nil, nil, errs.Detail(ErrCorrupt, "stream frame length %d, got %d", length, len(frame)-4)
	}
	if maxFrame > 0 && len(frame) > maxFrame {
		return nil, nil, errs.Detail(ErrTooLarge, "stream frame %d bytes", len(frame))
	}
	return verifyStreamBody(frame[:4], frame[4:], keys, maxFrame)
}

// verifyStreamBody authenticates one frame body and decodes it. The MAC covers
// the length prefix and the inner frame, including a version 2 group header. |
// verifyStreamBody 认证一个帧体并解码。MAC 覆盖长度前缀与内层帧，包括版本 2 组头。
func verifyStreamBody(prefix, body []byte, keys *frameKeyring, maxFrame int) ([]Message, *frameAuth, error) {
	if len(prefix) != 4 {
		return nil, nil, errs.Detail(ErrCorrupt, "short stream frame prefix")
	}
	key, err := keys.keyForFrame(body)
	if err != nil {
		return nil, nil, err
	}
	macLen := 0
	if len(key) > 0 {
		macLen = sha256.Size
	}
	if len(body) < macLen {
		return nil, nil, errs.Detail(ErrCorrupt, "short stream frame body")
	}
	payload := body[:len(body)-macLen]
	if macLen > 0 {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(prefix)
		_, _ = mac.Write(payload)
		if !hmac.Equal(mac.Sum(nil), body[len(body)-macLen:]) {
			return nil, nil, errs.Detail(ErrCorrupt, "stream HMAC mismatch")
		}
	}
	msgs, auth, _, err := decodeFrameAuthMode(payload, keys.groupBound())
	if err != nil {
		return nil, nil, err
	}
	if err := validateFrameBinding(payload, msgs); err != nil {
		return nil, nil, err
	}
	return msgs, auth, nil
}

// TCPTransportOptions configures the TCP stream transport. | TCPTransportOptions
// 配置 TCP 流传输。
type TCPTransportOptions struct {
	// ListenAddr is the local bind address. Required. | ListenAddr 是本地绑定地址，
	// 必填。
	ListenAddr string
	// TLSConfig enables TLS when non-nil. The same config is used for listening
	// and dialing; set Certificates for the local certificate and RootCAs to
	// verify peers. Mutual TLS uses one config per node with Certificates (this
	// node's certificate), RootCAs (the CA that signed peers) and ClientCAs plus
	// ClientAuth (for example RequireAndVerifyClientCert) to require a verified
	// client certificate on inbound connections. ServerName may be set for
	// dialing; when empty the dial host is used. | TLSConfig 非空时启用 TLS。
	// 监听与拨号共用该配置；设置 Certificates 提供本地证书，设置 RootCAs 校验对端。
	// 双向 TLS 要求每个节点一份配置：Certificates（本节点证书）、RootCAs（签发对端
	// 证书的 CA），以及 ClientCAs 与 ClientAuth（例如 RequireAndVerifyClientCert）
	// 以要求入站连接提供经过校验的客户端证书。拨号可设置 ServerName；为空时使用拨号
	// 主机名。
	TLSConfig *tls.Config
	// SharedSecret enables frame-level HMAC authentication. It is required unless
	// AllowInsecure is set. | SharedSecret 启用帧级 HMAC 认证。除非设置
	// AllowInsecure，否则必须提供。
	SharedSecret []byte
	// AllowInsecure permits an empty SharedSecret. Use it only on a trusted
	// network or when TLS/mTLS already authenticates both ends outside the
	// transport. | AllowInsecure 允许空的 SharedSecret。仅在可信网络或 TLS/mTLS
	// 已在传输之外双向认证时使用。
	AllowInsecure bool
	// Queue is the per-peer outbound queue length. Default 64. | Queue 是每对端出站
	// 队列长度，默认 64。
	Queue int
	// DialTimeout bounds connection establishment. Default 5s. | DialTimeout 限制
	// 建连时间，默认 5s。
	DialTimeout time.Duration
	// MaxFrameBytes caps one frame. Default 64 MiB. | MaxFrameBytes 限制单帧大小，
	// 默认 64 MiB。
	MaxFrameBytes int
	// MaxConns caps tracked inbound and outbound connections. Zero uses 256; a
	// negative value means unlimited. Each peer normally needs one connection in
	// each direction, so the default fits roughly 128 peers; raise it for larger
	// clusters. | MaxConns 限制跟踪的入站与出站连接总数。零值使用 256，负值表示
	// 不限制。每个对端通常需要一条各方向连接，默认值约可容纳 128 个对端；更大集群
	// 应提高该值。
	MaxConns int
	// FrameMaxAge enables HMAC-covered frame freshness and replay rejection.
	// Zero selects a five-minute window whenever a secret is configured; a
	// negative value disables the check explicitly. A positive value sets the
	// accepted clock window; frames carry a timestamp and a sender-wide
	// monotonic counter. SharedSecret or GroupSecrets is required, and every
	// peer must understand the auth frame flag, so finish upgrading the whole
	// cluster before relying on a custom value. | FrameMaxAge 启用 HMAC 覆盖的帧
	// 新鲜度与重放拒绝。配置密钥时零值选择五分钟窗口；负值显式关闭检查。正值设置
	// 接受的时钟窗口；帧携带时间戳与发送方全局单调计数器。必须配置 SharedSecret 或
	// GroupSecrets，且所有对端都要理解 auth 帧标志，因此自定义值应在全集群升级完成后
	// 使用。
	FrameMaxAge time.Duration
	// DerivePerGroupKeys derives one HKDF-SHA256 HMAC subkey per Raft group from
	// SharedSecret, using the info string "raft/group/<group>". The group ID is
	// carried in the authenticated version 2 frame header, so a frame signed for
	// one group cannot be relabelled as another group. It requires SharedSecret
	// and is a wire-format change: enable it on every peer at once. Mixed
	// deployments are rejected as corrupt instead of falling back to version 1.
	// Group subkeys provide domain separation, not isolation from a peer that
	// already holds the shared secret; use GroupSecrets for that isolation. |
	// DerivePerGroupKeys 使用 info 字符串 "raft/group/<group>" 从 SharedSecret 为
	// 每个 Raft 组派生 HKDF-SHA256 HMAC 子密钥。组 ID 位于被认证的版本 2 帧头中，
	// 因此为某个组签发的帧无法改标为另一个组。它要求 SharedSecret，并且是线格式变更：
	// 必须所有对端同时启用。混合部署会以损坏帧拒绝，而不会回退到版本 1。组子密钥提供
	// 域分离，但不隔离已持有共享密钥的对端；需要这种隔离请使用 GroupSecrets。
	DerivePerGroupKeys bool
	// GroupSecrets assigns an explicit HMAC key to individual Raft groups. A
	// listed group signs and verifies its version 2 frames with its own secret
	// directly, so a peer that holds only group A's secret cannot derive or
	// forge group B's key. Explicit secrets override DerivePerGroupKeys for
	// listed groups; unlisted groups fall back to HKDF(SharedSecret) when a
	// shared secret is configured and otherwise fail closed with ErrKeyNotFound.
	// GroupSecrets implies the authenticated version 2 wire format even when
	// DerivePerGroupKeys is false, so every peer serving these groups must be
	// configured with the same group secrets and wire mode. Each secret must be
	// non-empty and at least 16 bytes; the map and secrets are copied at
	// construction. | GroupSecrets 为单个 Raft 组指定显式 HMAC 密钥。列出的组直接
	// 用自己的密钥签发并校验版本 2 帧，因此只持有 A 组密钥的对端无法派生或伪造 B 组
	// 密钥。显式密钥对列出的组覆盖 DerivePerGroupKeys；未列出的组在配置了共享密钥时
	// 回退到 HKDF(SharedSecret)，否则以 ErrKeyNotFound 直接拒绝。即使
	// DerivePerGroupKeys 为 false，GroupSecrets 也隐含被认证的版本 2 线格式，因此
	// 服务这些组的所有对端都必须配置相同的组密钥与线格式。每个密钥必须非空且至少
	// 16 字节；map 与密钥在构造时复制。
	GroupSecrets map[GroupID][]byte
	// PeerIdentity enables per-node X25519 sender authentication (wire version
	// 3). Every peer must configure the same mode, its own private key and every
	// other member's public key. With PeerIdentity a frame's sender is
	// cryptographically bound, so holding only a shared secret cannot impersonate
	// another member. SharedSecret may be empty when PeerIdentity is set. |
	// PeerIdentity 启用每节点 X25519 发送方认证（线格式版本 3）。每个对端必须配置
	// 相同模式、自己的私钥与其它成员的公钥。启用后帧的发送方被密码学绑定，只持有共享
	// 密钥无法冒充其它成员。配置 PeerIdentity 时 SharedSecret 可为空。
	PeerIdentity *PeerIdentity
}

// TCPTransport is a TCP implementation of Transport with optional TLS and HMAC.
// | TCPTransport 是支持可选 TLS 与 HMAC 的 TCP Transport 实现。
type TCPTransport struct {
	*streamTransport
}

// NewTCPTransport binds the listener and returns a transport. | NewTCPTransport
// 绑定监听并返回传输。
func NewTCPTransport(opts TCPTransportOptions) (*TCPTransport, error) {
	if opts.ListenAddr == "" {
		return nil, errs.Detail(ErrInvalidConfig, "TCP ListenAddr is required")
	}
	if len(opts.SharedSecret) == 0 && len(opts.GroupSecrets) == 0 && opts.PeerIdentity == nil && !opts.AllowInsecure {
		return nil, errs.Detail(ErrInvalidConfig, "shared secret, GroupSecrets or PeerIdentity is required unless AllowInsecure is set")
	}
	frameAge, err := resolveFrameMaxAge(opts.FrameMaxAge,
		len(opts.SharedSecret) > 0 || len(opts.GroupSecrets) > 0 || opts.PeerIdentity != nil)
	if err != nil {
		return nil, err
	}
	if opts.DerivePerGroupKeys && len(opts.SharedSecret) == 0 {
		return nil, errs.Detail(ErrInvalidConfig, "DerivePerGroupKeys requires SharedSecret")
	}
	keys, err := newFrameKeyringIdentity(opts.SharedSecret, opts.DerivePerGroupKeys, opts.GroupSecrets, opts.PeerIdentity)
	if err != nil {
		return nil, err
	}
	backend := &tcpBackend{tlsConfig: opts.TLSConfig, timeout: opts.DialTimeout}
	st, err := newStreamTransport(backend, opts.ListenAddr, keys, opts.Queue, opts.MaxFrameBytes, opts.MaxConns, opts.DialTimeout, frameAge)
	if err != nil {
		return nil, err
	}
	return &TCPTransport{streamTransport: st}, nil
}

// UpdatePeerIdentity atomically replaces one peer's X25519 public key and
// recorded epoch for this TCP transport; see streamTransport.UpdatePeerIdentity.
// | UpdatePeerIdentity 原子替换该 TCP 传输中某个对端的 X25519 公钥与记录的
// epoch；见 streamTransport.UpdatePeerIdentity。
func (t *TCPTransport) UpdatePeerIdentity(id NodeID, publicKey []byte, epoch uint64) error {
	return t.streamTransport.UpdatePeerIdentity(id, publicKey, epoch)
}

// RotateLocalIdentity atomically replaces the local X25519 private key and
// epoch for this TCP transport; see streamTransport.RotateLocalIdentity. |
// RotateLocalIdentity 原子替换该 TCP 传输的本地 X25519 私钥与 epoch；见
// streamTransport.RotateLocalIdentity。
func (t *TCPTransport) RotateLocalIdentity(privateKey []byte, epoch uint64) error {
	return t.streamTransport.RotateLocalIdentity(privateKey, epoch)
}

// RevokePeer removes one peer's public key from this TCP transport; see
// streamTransport.RevokePeer. | RevokePeer 从该 TCP 传输删除某个
// 对端的公钥；见 streamTransport.RevokePeer。
func (t *TCPTransport) RevokePeer(id NodeID) error {
	return t.streamTransport.RevokePeer(id)
}

// tcpBackend implements streamBackend over net.Conn. | tcpBackend 基于 net.Conn
// 实现 streamBackend。
type tcpBackend struct {
	tlsConfig *tls.Config
	timeout   time.Duration
}

// listen implements streamBackend. | listen 实现 streamBackend。
func (b *tcpBackend) listen(addr string) (streamListener, error) {
	ln, err := net.Listen(tcpNetwork, addr)
	if err != nil {
		return nil, errs.Wrap(err, ErrStorage)
	}
	if b.tlsConfig != nil {
		ln = tls.NewListener(ln, b.tlsConfig)
	}
	return &tcpListener{ln: ln}, nil
}

// dial implements streamBackend. | dial 实现 streamBackend。
func (b *tcpBackend) dial(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
	d := net.Dialer{Timeout: b.timeout, KeepAlive: 30 * time.Second}
	raw, err := d.DialContext(ctx, tcpNetwork, addr)
	if err != nil {
		return nil, err
	}
	if b.tlsConfig == nil {
		return raw, nil
	}
	cfg := b.tlsConfig.Clone()
	if cfg.ServerName == "" {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			cfg.ServerName = host
		}
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// tcpListener adapts net.Listener. | tcpListener 适配 net.Listener。
type tcpListener struct {
	ln net.Listener
}

// accept implements streamListener. | accept 实现 streamListener。
func (l *tcpListener) accept() (io.ReadWriteCloser, error) {
	conn, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// close implements streamListener. | close 实现 streamListener。
func (l *tcpListener) close() error { return l.ln.Close() }

// addr implements streamListener. | addr 实现 streamListener。
func (l *tcpListener) addr() string { return l.ln.Addr().String() }
