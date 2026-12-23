package raft

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/errs"
)

const (
	// preAuthBodyTimeout bounds how long an unauthenticated HTTP handler may
	// spend reading one request body. The byte budget bounds retained memory;
	// this deadline bounds the time a slow-body client can hold a handler
	// goroutine and its connection. | preAuthBodyTimeout 限制未认证 HTTP 处理器
	// 读取一个请求体的最长时间。字节预算约束保留内存；该截止时间约束慢速 body
	// 客户端占用处理器协程与连接的时间。
	preAuthBodyTimeout = 60 * time.Second
	// defaultHTTPPath is the endpoint used when HTTPTransportOptions.Path is
	// empty; scheme prefixes are recognized in peer addresses. | defaultHTTPPath
	// 是 HTTPTransportOptions.Path 为空时的端点；scheme 前缀用于识别对端地址。
	defaultHTTPPath   = "/raft/message"
	httpTransportName = "http-transport"
	schemeHTTP        = "http://"
	schemeHTTPS       = "https://"

	httpFrameMagic    = "YDRF"
	httpFrameVersion  = httpFrameVersionLegacy
	httpFlagHMAC      = byte(1)
	httpSignatureHead = "X-Ydx-Raft-Signature"
	maxFrameMessages  = 1 << 16
	// httpFrameHeaderLen is the version 1 header size: magic, version, flags and
	// CRC. | httpFrameHeaderLen 是版本 1 帧头大小：magic、版本、标志与 CRC。
	httpFrameHeaderLen = 10
	// httpFrameGroupHeaderLen is the version 2 header size: magic, version,
	// flags, an eight-byte group ID and CRC. | httpFrameGroupHeaderLen 是版本 2
	// 帧头大小：magic、版本、标志、八字节组 ID 与 CRC。
	httpFrameGroupHeaderLen = 18
	// httpFramePeerHeaderLen is the version 3 header size: magic, version,
	// flags, sender, destination, key epoch and CRC. |
	// httpFramePeerHeaderLen 是版本 3 帧头大小：magic、版本、标志、发送方、目的方、
	// 密钥 epoch 与 CRC。
	httpFramePeerHeaderLen = 34
	// httpFramePeerGroupHeaderLen adds the group ID after the epoch. |
	// httpFramePeerGroupHeaderLen 在 epoch 之后追加组 ID。
	httpFramePeerGroupHeaderLen = 42
	// minMessageWireBytes is the smallest encoded message: protocol version,
	// type, flags and ten one-byte varints. It bounds a claimed batch count
	// before the message slice is allocated. | minMessageWireBytes 是最小编码消息：
	// 协议版本、类型、标志与十个单字节 varint。它在分配消息切片前约束声明的批量数量。
	minMessageWireBytes = 13
	// maxHTTPResponseBytes bounds the response body drained from a peer. Raft
	// frames are acknowledged with an empty body; a compromised peer must not be
	// able to make the sender buffer or wait on an unbounded response. |
	// maxHTTPResponseBytes 限制从对端读取的响应体。Raft 帧只用空响应体确认；失陷
	// 对端不得让发送方缓存或等待无界响应。
	maxHTTPResponseBytes = 64 << 10
	// httpPostTimeout bounds one outbound POST including connection, request and
	// response, so a stalled peer cannot pin its peerLoop goroutine forever. |
	// httpPostTimeout 限制单次出站 POST（含连接、请求与响应），避免停滞对端永久占住
	// peerLoop 协程。
	httpPostTimeout = 30 * time.Second
)

// errUseLastResponse rejects every redirect without following it. | errUseLastResponse
// 拒绝所有重定向，不跟随跳转。
func errUseLastResponse(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// HTTPTransportOptions configures the HTTP transport. | HTTPTransportOptions 配置
// HTTP 传输。
type HTTPTransportOptions struct {
	// Client is the outbound HTTP client. Nil uses a private client with a 30s
	// timeout. Supply a client with TLS configuration for HTTPS peers. Mutual
	// TLS is configured on the client's Transport.TLSClientConfig (Certificates
	// for this node, RootCAs for the server) and on the serving http.Server's
	// TLSConfig (Certificates, ClientCAs and ClientAuth such as
	// RequireAndVerifyClientCert); the transport itself never terminates TLS. |
	// Client 是出站 HTTP 客户端。nil 使用带 30 秒超时的私有客户端。为 HTTPS 对端
	// 提供带 TLS 配置的客户端。双向 TLS 在客户端的 Transport.TLSClientConfig 上配置
	// （Certificates 为本节点证书，RootCAs 校验服务端），并在提供服务的 http.Server
	// 的 TLSConfig 上配置（Certificates、ClientCAs 与 ClientAuth，例如
	// RequireAndVerifyClientCert）；传输本身不终结 TLS。
	Client *http.Client
	// Path is the HTTP endpoint for Raft messages. Default "/raft/message".
	// | Path 是 Raft 消息的 HTTP 端点，默认 "/raft/message"。
	Path string
	// SharedSecret enables HMAC-SHA256 authentication of every frame. It is
	// required unless AllowInsecure is set; HMAC authenticates, TLS encrypts.
	// | SharedSecret 启用每帧 HMAC-SHA256 认证。除非设置 AllowInsecure，否则必须
	// 提供；HMAC 负责认证，TLS 负责加密。
	SharedSecret []byte
	// AllowInsecure permits an empty SharedSecret. Use it only on a trusted
	// network or when TLS/mTLS already authenticates both ends outside the
	// transport. | AllowInsecure 允许空的 SharedSecret。仅在可信网络或 TLS/mTLS
	// 已在传输之外双向认证时使用。
	AllowInsecure bool
	// ID is the local node ID. When non-zero, inbound messages addressed to a
	// different ID are rejected. | ID 是本地节点标识。非零时，拒绝收件人不是本地
	// 节点的入站消息。
	ID NodeID
	// MaxBodyBytes caps inbound frame size. Default 64 MiB. Snapshots must fit.
	// The sender cannot learn a peer's inbound limit: a single batch whose frame
	// exceeds the receiver's MaxBodyBytes is still posted, rejected with 413 and
	// left to Raft retransmission, so keep this value consistent across peers or
	// lower MaxProposalBytes/SnapshotChunkBytes below the smallest peer limit. |
	// MaxBodyBytes 限制入站帧大小，默认 64 MiB；快照必须能放下。发送方无法得知对端
	// 的入站上限：单批次的帧超过接收方 MaxBodyBytes 时仍会被投递，被 413 拒绝后交由
	// Raft 重传；因此请在对端之间保持一致，或把 MaxProposalBytes/SnapshotChunkBytes
	// 降到最小对端上限以下。
	MaxBodyBytes int64
	// MaxPreAuthBytes bounds the total declared size of request bodies buffered
	// before HMAC verification. Zero derives max(2*MaxBodyBytes, 16 MiB), so the
	// default 64 MiB frame limit permits two maximum-sized frames concurrently.
	// The value is raised to MaxBodyBytes when smaller, otherwise one legitimate
	// maximum frame could never be admitted. The body-slot count still applies
	// independently, so many small frames remain concurrent. |
	// MaxPreAuthBytes 限制 HMAC 校验前缓冲的请求体声明总大小。零值推导为
	// max(2*MaxBodyBytes, 16 MiB)，因此默认 64 MiB 帧上限允许两张最大帧并发。小于
	// MaxBodyBytes 时会被抬高到 MaxBodyBytes，否则一张合法的最大帧永远无法进入。
	// 预算按实际到达字节增量记账，不信任 Content-Length。 |
	// MaxPreAuthBytes bounds the total body bytes buffered before HMAC
	// verification. Zero derives max(2*MaxBodyBytes, 16 MiB), so the default
	// 64 MiB frame limit permits two maximum-sized frames. Values below
	// MaxBodyBytes are raised to it. The budget is charged incrementally from
	// bytes actually read, never from Content-Length.
	MaxPreAuthBytes int64
	// BodyReadTimeout bounds one inbound body read. Zero uses 60s. It is a
	// defense-in-depth deadline on top of the server's ReadTimeout: a client
	// that declares a large body and then sends nothing is disconnected instead
	// of holding a handler forever. | BodyReadTimeout 限制单次入站请求体读取。
	// 零值使用 60 秒。它是在服务端 ReadTimeout 之上的纵深防御截止时间：声明大 body
	// 却不发送数据的客户端会被断开，而不是永久占住处理器。
	BodyReadTimeout time.Duration
	// Queue is the per-peer outbound queue length. Default 64. | Queue 是每对端
	// 出站队列长度，默认 64。
	Queue int
	// FrameMaxAge enables HMAC-covered frame freshness and replay rejection.
	// See TCPTransportOptions.FrameMaxAge: zero selects a five-minute window
	// when a secret is configured and a negative value disables it. |
	// FrameMaxAge 启用 HMAC 覆盖的帧新鲜度与重放拒绝；见
	// TCPTransportOptions.FrameMaxAge：配置密钥时零值选择五分钟窗口，负值关闭。
	FrameMaxAge time.Duration
	// DerivePerGroupKeys derives one HKDF-SHA256 HMAC subkey per Raft group from
	// SharedSecret and binds the group ID into the authenticated frame header
	// (wire version 2). See TCPTransportOptions.DerivePerGroupKeys. It requires
	// SharedSecret, changes the wire format, and must be enabled on every peer
	// at once; frames from a peer in the other mode are rejected as corrupt. |
	// DerivePerGroupKeys 从 SharedSecret 为每个 Raft 组派生 HKDF-SHA256 HMAC 子密钥，
	// 并把组 ID 绑定到被认证的帧头（线格式版本 2）。见
	// TCPTransportOptions.DerivePerGroupKeys。它要求 SharedSecret，会改变线格式，且
	// 必须所有对端同时启用；另一模式的对端帧会以损坏帧拒绝。
	DerivePerGroupKeys bool
	// GroupSecrets assigns explicit per-group HMAC keys for true isolation; see
	// TCPTransportOptions.GroupSecrets. Listed groups use their own secret
	// directly, unlisted groups fall back to HKDF(SharedSecret) or fail closed,
	// and GroupSecrets implies the version 2 group-bound wire format. Each secret
	// must be at least 16 bytes and is copied at construction. | GroupSecrets
	// 为单个组指定显式 HMAC 密钥以实现真正隔离；见
	// TCPTransportOptions.GroupSecrets。列出的组直接使用自己的密钥，未列出的组回退到
	// HKDF(SharedSecret) 或直接拒绝，且 GroupSecrets 隐含版本 2 组绑定线格式。每个
	// 密钥至少 16 字节，并在构造时复制。
	GroupSecrets map[GroupID][]byte
	// PeerIdentity enables per-node X25519 sender authentication (wire version
	// 3); see TCPTransportOptions.PeerIdentity. Every peer must configure the same
	// mode and public keys. SharedSecret may be empty when PeerIdentity is set. |
	// PeerIdentity 启用每节点 X25519 发送方认证（线格式版本 3）；见
	// TCPTransportOptions.PeerIdentity。每个对端必须配置相同模式与公钥。配置
	// PeerIdentity 时 SharedSecret 可为空。
	PeerIdentity *PeerIdentity
}

// HTTPTransport carries Raft messages as authenticated binary POST bodies. It is
// easy to mount behind existing HTTP servers, TLS terminators and authentication
// middleware. | HTTPTransport 以带认证的二进制 POST 体传递 Raft 消息，易挂载到现有
// HTTP 服务器、TLS 终结器与认证中间件之后。
type HTTPTransport struct {
	client          *http.Client
	peers           map[NodeID]*httpPeer
	handler         atomic.Pointer[func(Message)]
	stopCh          chan struct{}
	path            string
	keys            *frameKeyring
	id              NodeID
	maxBody         int64
	queue           int
	frameMaxAge     time.Duration
	bodyReadTimeout time.Duration
	authSeq         atomic.Uint64
	authTS          atomic.Int64
	incarnation     uint64
	replay          *replayGuard

	drops atomic.Uint64

	preAuth *preAuthGate
	// keysMu serializes keyring use against Close's wipe. Send, post and the
	// inbound Handler take the read lock around every key selection or MAC; Close
	// takes the write lock after its peer loops have stopped before zeroing the
	// key material. | keysMu 串行化密钥环使用与 Close 的擦除。Send、post 与入站
	// Handler 在每次选择密钥或计算 MAC 时持读锁；Close 在对端协程停止后持写锁清零
	// 密钥材料。
	keysMu    sync.RWMutex
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	mu        sync.RWMutex
	once      sync.Once
	stopped   atomic.Bool
	ownClient bool
}

// httpPeer owns the ordered outbound queues for one peer. Control traffic uses
// a separate lane so a large snapshot POST cannot delay heartbeats. | httpPeer
// 持有一个对端的有序出站队列。控制流量使用独立通道，避免大快照 POST 阻塞心跳。
type httpPeer struct {
	ctrl chan []Message
	data chan []Message
	stop chan struct{}
	addr string
	id   NodeID
}

// NewHTTPTransport returns a transport with a normalized endpoint path. | NewHTTPTransport
// 返回端点路径已规范化的传输。
func NewHTTPTransport(opts HTTPTransportOptions) (*HTTPTransport, error) {
	if opts.Path == "" {
		opts.Path = defaultHTTPPath
	}
	if !strings.HasPrefix(opts.Path, "/") {
		opts.Path = "/" + opts.Path
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 64 << 20
	}
	preAuthBytes := opts.MaxPreAuthBytes
	if preAuthBytes <= 0 {
		preAuthBytes = opts.MaxBodyBytes
		if preAuthBytes <= 1<<62 {
			preAuthBytes *= 2
		}
		if preAuthBytes < 16<<20 {
			preAuthBytes = 16 << 20
		}
	}
	if preAuthBytes < opts.MaxBodyBytes {
		preAuthBytes = opts.MaxBodyBytes
	}
	if opts.BodyReadTimeout == 0 {
		opts.BodyReadTimeout = preAuthBodyTimeout
	}
	if opts.BodyReadTimeout < 0 {
		return nil, errs.Detail(ErrInvalidConfig, "BodyReadTimeout must not be negative")
	}
	if opts.Queue <= 0 {
		opts.Queue = 64
	}
	if len(opts.SharedSecret) > 0 && len(opts.SharedSecret) < 16 {
		return nil, errs.Detail(ErrInvalidConfig, "shared secret must be at least 16 bytes")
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
	ctx, cancel := context.WithCancel(context.Background())
	t := &HTTPTransport{
		id:              opts.ID,
		path:            opts.Path,
		client:          opts.Client,
		keys:            keys,
		maxBody:         opts.MaxBodyBytes,
		queue:           opts.Queue,
		frameMaxAge:     frameAge,
		bodyReadTimeout: opts.BodyReadTimeout,
		incarnation:     newIncarnation(),
		replay:          newReplayGuard(frameAge),
		peers:           make(map[NodeID]*httpPeer),
		stopCh:          make(chan struct{}),
		preAuth:         newPreAuthGate(preAuthBytes),
		ctx:             ctx,
		cancel:          cancel,
	}
	if t.client == nil {
		t.client = &http.Client{Timeout: 30 * time.Second}
		t.ownClient = true
	}
	// Always reject redirects, even for a caller-supplied client: a compromised
	// peer must not be able to bounce an authenticated frame to a third party. |
	// 始终拒绝重定向，即使客户端由调用方提供：失陷对端不得把已认证帧引向第三方。
	client := *t.client
	client.CheckRedirect = errUseLastResponse
	t.client = &client
	return t, nil
}

// Start implements Transport. | Start 实现 Transport。
func (t *HTTPTransport) Start(handler func(Message)) error {
	if t.stopped.Load() {
		return ErrStopped
	}
	h := handler
	t.handler.Store(&h)
	return nil
}

// UpdatePeer implements Transport. | UpdatePeer 实现 Transport。
func (t *HTTPTransport) UpdatePeer(id NodeID, addr string) {
	if id == 0 || addr == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped.Load() {
		return
	}
	if p, ok := t.peers[id]; ok {
		p.addr = addr
		return
	}
	ctrlQueue := t.queue / 4
	if ctrlQueue < 8 {
		ctrlQueue = 8
	}
	p := &httpPeer{
		id: id, addr: addr,
		ctrl: make(chan []Message, ctrlQueue),
		data: make(chan []Message, t.queue),
		stop: make(chan struct{}),
	}
	t.peers[id] = p
	t.wg.Add(1)
	go t.peerLoop(p)
}

// RemovePeer implements PeerRemover. | RemovePeer 实现 PeerRemover。
func (t *HTTPTransport) RemovePeer(id NodeID) {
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
// pairwise keys are invalidated. Inbound requests are verified with the
// current public key and the epoch carried in each authenticated frame header,
// so frames from an epoch-only rotation remain verifiable; a frame that no
// longer authenticates under the installed key fails closed. It returns
// ErrStopped after Close, and ErrInvalidConfig when the transport was built
// without PeerIdentity or the key is not a 32-byte X25519 public key. |
// UpdatePeerIdentity 在不停传输的情况下原子替换某个对端的 X25519 公钥与记录的
// 密钥 epoch，并使该对端缓存的成对密钥失效。入站请求用当前公钥与每个已认证帧头携带
// 的 epoch 校验，因此仅轮换 epoch 时在途帧仍可验证；在已安装公钥下无法再认证的帧
// 直接失败。Close 后返回 ErrStopped；传输构建时未配置 PeerIdentity 或公钥不是
// 32 字节 X25519 公钥时返回 ErrInvalidConfig。
func (t *HTTPTransport) UpdatePeerIdentity(id NodeID, publicKey []byte, epoch uint64) error {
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
func (t *HTTPTransport) RotateLocalIdentity(privateKey []byte, epoch uint64) error {
	return t.mutateIdentity(func(keys *frameKeyring) error {
		return keys.rotateLocal(privateKey, epoch)
	})
}

// RevokePeer removes one peer's public key. Inbound requests claiming
// that sender fail with ErrKeyNotFound and Send refuses to queue frames for
// that destination until a new key is installed with UpdatePeerIdentity. It
// returns ErrStopped after Close, ErrInvalidConfig without PeerIdentity, and
// ErrKeyNotFound when the peer has no configured key. |
// RevokePeer 删除某个对端的公钥。声称该发送方的入站请求以 ErrKeyNotFound
// 失败，Send 在通过 UpdatePeerIdentity 安装新公钥前拒绝为该目的方入队。Close 后
// 返回 ErrStopped；未配置 PeerIdentity 返回 ErrInvalidConfig；该对端没有已配置公钥
// 时返回 ErrKeyNotFound。
func (t *HTTPTransport) RevokePeer(id NodeID) error {
	return t.mutateIdentity(func(keys *frameKeyring) error {
		return keys.revokePeer(id)
	})
}

// mutateIdentity serializes an identity change against Close's wipe, Send's key
// checks and the Handler's signature verification. The stopped check is
// repeated under the lock so a caller racing Close never mutates a wiped
// keyring. | mutateIdentity 将身份变更与 Close 的擦除、Send 的密钥检查以及
// Handler 的签名校验串行化。持锁后重复检查 stopped，使与 Close 竞争时绝不会修改已
// 擦除的密钥环。
func (t *HTTPTransport) mutateIdentity(mutate func(*frameKeyring) error) error {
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
func (t *HTTPTransport) PeerAddress(id NodeID) (string, bool) {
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
func (t *HTTPTransport) RequiresPeerAddresses() bool { return true }

// Send implements Transport. Messages are grouped by destination and enqueued;
// network I/O never blocks the Raft loop. | Send 实现 Transport。消息按目的地分组
// 入队；网络 I/O 从不阻塞 Raft 循环。
func (t *HTTPTransport) Send(_ context.Context, msgs []Message) error {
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
				firstErr = errs.Detail(ErrUnknownNode, "http peer %d has no address", id)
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
// With per-group keys a batch that mixes groups is split so every posted frame
// carries one authenticated group. | enqueuePeerBatch 将一个目的批次放入控制与
// 数据通道。启用按组密钥时，混合多个组的批次会被拆分，使每个 POST 帧只携带一个被
// 认证的组。
func (t *HTTPTransport) enqueuePeerBatch(p *httpPeer, id NodeID, batch []Message) error {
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
		// A group without a configured key fails closed before queueing. |
		// 缺少密钥的组在入队前直接失败。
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
				select {
				case p.data <- control:
				default:
					t.drops.Add(uint64(len(control)))
					if firstErr == nil {
						firstErr = errs.Detail(ErrProposalDropped, "http queue for %d is full", id)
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
					firstErr = errs.Detail(ErrProposalDropped, "http queue for %d is full", id)
				}
			}
		}
	}
	return firstErr
}

// peerLoop serializes posts to one peer, preferring the control lane. | peerLoop
// 串行化发往一个对端的 POST，并优先控制通道。
func (t *HTTPTransport) peerLoop(p *httpPeer) {
	defer t.wg.Done()
	for {
		batch, control, ok := t.nextBatchClass(p)
		if !ok {
			return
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
		var auth *frameAuth
		if t.frameMaxAge > 0 {
			auth = t.nextAuth()
		}
		frame, err := encodeHTTPFrameBatchesKeys(nil, batches, t.keys, auth)
		if err == nil && int64(len(frame)) > t.maxBody {
			// A merged frame that exceeds the receiver's body limit must fall back
			// to the original batches, like an encode failure. | 合并帧超过接收方请求体
			// 上限时，和编码失败一样回退到原始批次。
			err = errs.Detail(ErrTooLarge, "http frame %d bytes exceeds body limit %d",
				len(frame), t.maxBody)
		}
		if err != nil {
			// Split a merged frame that exceeded the body limit. | 合并帧超过请求体
			// 上限时拆回原始批次。
			for _, one := range batches {
				var oneAuth *frameAuth
				if t.frameMaxAge > 0 {
					oneAuth = t.nextAuth()
				}
				frame, err := encodeHTTPFrameKeys(nil, one, t.keys, oneAuth)
				if err != nil {
					t.drops.Add(uint64(len(one)))
					continue
				}
				t.post(addr, frame)
			}
			continue
		}
		t.post(addr, frame)
	}
}

// nextBatchClass prefers the control lane before blocking on either lane and
// reports the lane for coalescing. | nextBatchClass 在阻塞等待任一通道前优先取
// 控制通道，并报告通道以便合并。
func (t *HTTPTransport) nextBatchClass(p *httpPeer) ([]Message, bool, bool) {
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
func (t *HTTPTransport) tryBatch(p *httpPeer, control bool) ([]Message, bool) {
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

// nextAuth returns the next freshness block with a monotonic timestamp. |
// nextAuth 返回带单调时间戳的下一个新鲜度块。
func (t *HTTPTransport) nextAuth() *frameAuth {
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

// post delivers one frame. Failures are left to Raft retransmission. The
// signature key is selected from the frame header so per-group transports sign
// with the group subkey. Redirects are never followed and the response body is
// drained through a hard limit, so a compromised peer cannot bounce the frame
// to a third party or pin peerLoop on an endless response. | post 投递一个帧。
// 失败交由 Raft 重传。签名密钥按帧头选择，因此按组传输会用该组的子密钥签名。绝不
// 跟随重定向，响应体经硬上限读取，因此失陷对端无法把帧引向第三方，也无法用无休止的
// 响应拖住 peerLoop。
func (t *HTTPTransport) post(addr string, frame []byte) {
	t.keysMu.RLock()
	key, err := t.keys.keyForOutboundFrame(frame)
	signature := ""
	if err == nil && len(key) > 0 {
		signature = signFrame(key, frame)
	}
	t.keysMu.RUnlock()
	if err != nil {
		t.drops.Add(1)
		return
	}
	url := t.peerURL(addr)
	ctx, cancel := context.WithTimeout(t.ctx, httpPostTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(frame))
	if err != nil {
		t.drops.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if signature != "" {
		req.Header.Set(httpSignatureHead, signature)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		t.drops.Add(1)
		return
	}
	// Drain only a bounded prefix; closing discards the rest and a peer that
	// streams forever cannot grow this transport's memory or block the loop. |
	// 只读取有界前缀，关闭时丢弃其余数据；无限流的对端无法增长本传输内存或阻塞循环。
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPResponseBytes))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.drops.Add(1)
	}
}

// peerURL combines an address with the endpoint path. | peerURL 将地址与端点路径组合。
func (t *HTTPTransport) peerURL(addr string) string {
	if strings.HasPrefix(addr, schemeHTTP) || strings.HasPrefix(addr, schemeHTTPS) {
		return strings.TrimRight(addr, "/") + t.path
	}
	return schemeHTTP + strings.TrimRight(addr, "/") + t.path
}

// Handler returns the inbound HTTP handler. Mount it with net/http or
// router.HandleRaw.
//
// Handler only manages the request body: it does not configure the surrounding
// http.Server. The server MUST set ReadHeaderTimeout (for example 5s) so a
// slow-header client cannot pin a goroutine before this handler runs, and it
// SHOULD set ReadTimeout large enough to receive one maximum-sized frame (for
// example 60s), WriteTimeout (for example 30s), IdleTimeout, and a
// MaxHeaderBytes bound. The transport additionally bounds actual pre-auth body
// bytes with MaxPreAuthBytes and applies BodyReadTimeout to each body read, so
// a client that declares a large body and sends nothing is disconnected even
// when the surrounding server has no ReadTimeout. | Handler 返回入站 HTTP
// 处理器，可用 net/http 或 router.HandleRaw 挂载。
//
// Handler 只管理请求体，不配置外层 http.Server。服务端必须设置
// ReadHeaderTimeout（例如 5 秒），避免慢速帧头客户端在进入本处理器前占住协程；还应
// 设置足以接收一个最大帧的 ReadTimeout（例如 60 秒）、WriteTimeout（例如 30 秒）、
// IdleTimeout 与 MaxHeaderBytes 上限。传输层还会用 MaxPreAuthBytes 约束实际到达的
// 认证前请求体字节，并对每次读取应用 BodyReadTimeout，因此即使外层服务端未设置
// ReadTimeout，声明大 body 却发送空数据的客户端也会被断开。
func (t *HTTPTransport) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != t.path {
			http.NotFound(w, r)
			return
		}
		if r.ContentLength > t.maxBody {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		// Charge bytes as they actually arrive. The declared Content-Length is
		// deliberately ignored: trusting it lets a client reserve the entire
		// pre-auth budget by declaring a large body and then sending nothing. |
		// 按实际到达的字节记账。刻意忽略声明的 Content-Length：信任它会让客户端通过
		// 声明大 body 却不发送数据来占满整个认证前预算。
		readCtx := r.Context()
		if t.bodyReadTimeout > 0 {
			// The budget wait is not covered by the socket read deadline, so the
			// same deadline must also cancel a handler blocked waiting for budget. |
			// 套接字读截止时间不覆盖预算等待，因此同一截止时间也必须取消正在等待预算
			// 的处理器。
			var cancel context.CancelFunc
			readCtx, cancel = context.WithTimeout(readCtx, t.bodyReadTimeout)
			defer cancel()
		}
		reader := &chargedReader{
			r: http.MaxBytesReader(w, r.Body, t.maxBody), gate: t.preAuth, ctx: readCtx,
		}
		defer func() { t.preAuth.release(reader.charged) }()
		if t.bodyReadTimeout > 0 {
			rc := http.NewResponseController(w)
			if err := rc.SetReadDeadline(time.Now().Add(t.bodyReadTimeout)); err == nil {
				defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
			}
		}
		body, err := io.ReadAll(reader)
		if err != nil {
			var maxErr *http.MaxBytesError
			switch {
			case errors.As(err, &maxErr):
				http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			case errors.Is(err, ErrStopped):
				http.Error(w, "transport stopped", http.StatusServiceUnavailable)
			case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
				return
			default:
				http.Error(w, "cannot read body", http.StatusBadRequest)
			}
			return
		}
		// Select the signature key from the frame's (not yet authenticated)
		// group header. The group label only becomes trusted after this MAC over
		// the whole body verifies. A legacy frame on a per-group transport, or a
		// per-group frame on a legacy transport, is rejected here instead of being
		// reinterpreted. The key ring is pinned with a read lock so Close cannot
		// wipe it between key selection and signature comparison. | 按帧中尚未认证
		// 的组头选择签名密钥。只有覆盖整个请求体的 MAC 校验通过后，组标签才可信。按组
		// 传输上的旧格式帧，或旧传输上的按组帧，会在这里被拒绝，而不是被重新解释。密钥环
		// 在选择密钥与比较签名之间由读锁固定，Close 无法在中间擦除它。
		t.keysMu.RLock()
		requireGroup := t.keys.groupBound()
		if t.keys.secured() {
			key, kerr := t.keys.keyForFrame(body)
			if kerr != nil {
				t.keysMu.RUnlock()
				http.Error(w, "bad frame", http.StatusBadRequest)
				return
			}
			if len(key) > 0 {
				sig := r.Header.Get(httpSignatureHead)
				if !hmac.Equal([]byte(sig), []byte(signFrame(key, body))) {
					t.keysMu.RUnlock()
					http.Error(w, "bad signature", http.StatusUnauthorized)
					return
				}
			}
		}
		t.keysMu.RUnlock()
		msgs, auth, _, err := decodeFrameAuthMode(body, requireGroup)
		if err != nil {
			http.Error(w, "bad frame", http.StatusBadRequest)
			return
		}
		if err := validateFrameBinding(body, msgs); err != nil {
			http.Error(w, "bad frame binding", http.StatusUnauthorized)
			return
		}
		if t.frameMaxAge > 0 {
			if len(msgs) == 0 || !t.replay.accept(msgs[0].From, auth) {
				http.Error(w, "stale or replayed frame", http.StatusUnauthorized)
				return
			}
			for i := 1; i < len(msgs); i++ {
				if msgs[i].From != msgs[0].From {
					http.Error(w, "mixed senders", http.StatusBadRequest)
					return
				}
			}
		}
		h := t.handler.Load()
		if h == nil {
			http.Error(w, "transport not started", http.StatusServiceUnavailable)
			return
		}
		for i := range msgs {
			if t.id != 0 && msgs[i].To != t.id {
				continue
			}
			(*h)(msgs[i])
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// Close implements Transport. | Close 实现 Transport。
func (t *HTTPTransport) Close() error {
	t.once.Do(func() {
		// Set stopped under mu so a concurrent UpdatePeer cannot add a peer loop
		// after Close has started waiting. | 在 mu 下设置 stopped，避免并发的
		// UpdatePeer 在 Close 开始等待后仍启动对端协程。
		t.mu.Lock()
		t.stopped.Store(true)
		close(t.stopCh)
		t.cancel()
		t.mu.Unlock()
		// Wake handlers waiting on the pre-authentication byte budget. |
		// 唤醒等待认证前字节预算的处理器。
		t.preAuth.close()
		// Cancel in-flight POSTs and wait for every peer loop to observe it. |
		// 取消在途 POST，并等待所有对端协程退出。
		t.wg.Wait()
		// No peer loop or in-flight key user remains. The write lock waits out a
		// concurrent Handler or Send that is still selecting a key, then the key
		// material is zeroed so a closed transport cannot be used to forge frames. |
		// 对端协程与在途密钥使用者都已结束。写锁会等待仍在校验密钥的并发 Handler 或
		// Send，随后清零密钥材料，使已关闭的传输无法再用于伪造帧。
		t.keysMu.Lock()
		t.keys.wipe()
		t.keysMu.Unlock()
		if t.ownClient {
			t.client.CloseIdleConnections()
		}
	})
	return nil
}

// SendImmediate implements ImmediateTransport. Send only groups and enqueues.
// | SendImmediate 实现 ImmediateTransport。Send 只做分组与入队。
func (t *HTTPTransport) SendImmediate() bool { return true }

// Drops returns frames dropped by a full queue, encoding failure or HTTP error.
// | Drops 返回因队列满、编码失败或 HTTP 错误而丢弃的帧数。
func (t *HTTPTransport) Drops() uint64 { return t.drops.Load() }

// FrameLimit reports the maximum inbound body accepted by this transport.
// | FrameLimit 返回该传输可接受的最大入站请求体。
func (t *HTTPTransport) FrameLimit() int64 { return t.maxBody }

// encodeHTTPFrame builds a checksummed, optionally authenticated version 1
// frame. | encodeHTTPFrame 构建带校验和、可选认证的版本 1 帧。
func encodeHTTPFrame(msgs []Message) ([]byte, error) {
	return encodeHTTPFrameInto(nil, msgs, nil)
}

// encodeHTTPFrameInto appends one version 1 frame to dst, avoiding an
// intermediate payload copy on the large snapshot path. | encodeHTTPFrameInto
// 将一帧版本 1 帧追加到 dst，避免大快照路径上的中间负载复制。
func encodeHTTPFrameInto(dst []byte, msgs []Message, auth *frameAuth) ([]byte, error) {
	return encodeFrameInto(dst, msgs, auth, nil)
}

// encodeHTTPFrameKeys appends one frame using the keyring's wire format. A
// per-group keyring binds msgs[0].Group into a version 2 header and requires
// every message in the frame to carry that group; the caller splits mixed
// batches first. | encodeHTTPFrameKeys 按密钥环的线格式追加一个帧。按组密钥环把
// msgs[0].Group 绑定到版本 2 帧头，并要求帧内每条消息都携带该组；调用方需先拆分
// 混合批次。
func encodeHTTPFrameKeys(dst []byte, msgs []Message, keys *frameKeyring, auth *frameAuth) ([]byte, error) {
	return encodeHTTPFrameBatchesKeys(dst, [][]Message{msgs}, keys, auth)
}

// encodeHTTPFrameBatchesKeys appends one frame from ordered message batches
// without flattening them into an intermediate slice. The wire bytes are
// identical to encoding the concatenation. | encodeHTTPFrameBatchesKeys 从有序
// 消息批次追加一个帧，不先把它们展平为中间切片。线字节与编码其拼接结果完全相同。
func encodeHTTPFrameBatchesKeys(dst []byte, batches [][]Message, keys *frameKeyring, auth *frameAuth) ([]byte, error) {
	var group *GroupID
	if keys.groupBound() {
		if !keys.secured() {
			return nil, errs.Detail(ErrInvalidConfig, "per-group frame keys require a shared secret")
		}
		var g GroupID
		haveGroup := false
		for _, batch := range batches {
			for i := range batch {
				if !haveGroup {
					g, haveGroup = batch[i].Group, true
					continue
				}
				if batch[i].Group != g {
					return nil, errs.Detail(ErrInvalidConfig,
						"per-group frame mixes groups %d and %d", g, batch[i].Group)
				}
			}
		}
		if !haveGroup {
			return nil, errs.Detail(ErrInvalidConfig, "per-group frame requires at least one message")
		}
		group = &g
	}
	binding, err := frameBindingForBatches(batches, keys)
	if err != nil {
		return nil, err
	}
	return encodeFrameSegmentsBound(dst, batches, auth, group, binding)
}

// frameBindingForBatches derives the version 3 binding from a destination
// batch. Every message in the frame must share one sender and one destination;
// otherwise a frame could carry messages whose authenticated sender header
// disagrees with their own From field. | frameBindingForBatches 从目的批次推导
// 版本 3 绑定。帧内每条消息必须共享同一发送方与目的方；否则帧可携带与已认证发送方
// 帧头不一致的 From 字段。
func frameBindingForBatches(batches [][]Message, keys *frameKeyring) (*frameBinding, error) {
	if !keys.peerBound() {
		return nil, nil
	}
	var sender, dest NodeID
	first := true
	for _, batch := range batches {
		for i := range batch {
			m := &batch[i]
			if first {
				sender, dest, first = m.From, m.To, false
				continue
			}
			if m.From != sender || m.To != dest {
				return nil, errs.Detail(ErrInvalidConfig,
					"peer-bound frame mixes senders or destinations | 对等绑定帧混合了发送方或目的方")
			}
		}
	}
	if first || sender == 0 || dest == 0 {
		return nil, errs.Detail(ErrInvalidConfig, "peer-bound frame requires a sender and destination")
	}
	if sender != keys.identity.local {
		// A transport may only sign frames whose authenticated sender is its own
		// identity. Without this check a misconfigured From produces frames every
		// peer rejects at HMAC verification, which is hard to diagnose. |
		// 传输只能为已认证发送方等于自身身份的帧签名。缺少该检查时，误配的 From 会
		// 产生对端 HMAC 必然拒绝的帧，难以诊断。
		return nil, errs.Detail(ErrInvalidConfig,
			"outbound frame sender %d is not local identity %d | 出站帧发送方 %d 不是本地身份 %d",
			uint64(sender), uint64(keys.identity.local), uint64(sender), uint64(keys.identity.local))
	}
	return &frameBinding{sender: sender, dest: dest, epoch: keys.identity.currentEpoch()}, nil
}

// encodeFrameInto appends one frame. A nil group writes the legacy version 1
// layout with an unchanged byte format; a non-nil group writes a version 2
// header whose group ID is covered by both the CRC and the transport HMAC. |
// encodeFrameInto 追加一个帧。group 为 nil 时写出版本 1 旧布局，字节格式不变；
// group 非空时写出版本 2 帧头，组 ID 由 CRC 与传输层 HMAC 双重覆盖。
func encodeFrameInto(dst []byte, msgs []Message, auth *frameAuth, group *GroupID) ([]byte, error) {
	return encodeFrameSegmentsInto(dst, [][]Message{msgs}, auth, group)
}

// encodeFrameSegmentsInto appends one frame from ordered message segments. It
// sizes the whole frame exactly before writing, so a frame is allocated at most
// once and each message is encoded directly into it; no per-message
// MarshalMessage buffer exists. | encodeFrameSegmentsInto 从有序消息片段追加一个
// 帧。写入前精确计算整帧长度，因此每帧最多分配一次，每条消息直接编码进帧内；不再
// 存在逐消息的 MarshalMessage 缓冲。
func encodeFrameSegmentsInto(dst []byte, segments [][]Message, auth *frameAuth, group *GroupID) ([]byte, error) {
	return encodeFrameSegmentsBound(dst, segments, auth, group, nil)
}

// encodeFrameSegmentsBound appends one frame with an optional sender-bound
// version 3 header. A non-nil binding writes sender, destination and epoch into
// the authenticated header and selects the version 3 layout. |
// encodeFrameSegmentsBound 追加一个帧，可选发送方绑定的版本 3 帧头。binding 非空时
// 把发送方、目的方与 epoch 写入被认证帧头并选择版本 3 布局。
func encodeFrameSegmentsBound(dst []byte, segments [][]Message, auth *frameAuth, group *GroupID, binding *frameBinding) ([]byte, error) {
	count := 0
	payload := 0
	if auth != nil {
		payload += frameAuthLen
	}
	for _, segment := range segments {
		count += len(segment)
		for i := range segment {
			_, size, err := messageWireSize(segment[i])
			if err != nil {
				return nil, err
			}
			payload += uvarintLen(uint64(size)) + size
		}
	}
	if count > maxFrameMessages {
		return nil, errs.Detail(ErrTooLarge, "http frame messages %d", count)
	}
	payload += uvarintLen(uint64(count))
	headerLen := httpFrameHeaderLen
	if group != nil {
		headerLen = httpFrameGroupHeaderLen
	}
	var groupOff int
	if binding != nil {
		if group != nil {
			headerLen = httpFramePeerGroupHeaderLen
		} else {
			headerLen = httpFramePeerHeaderLen
		}
	}
	total := headerLen + payload
	if cap(dst)-len(dst) < total {
		grown := make([]byte, len(dst), len(dst)+total)
		copy(grown, dst)
		dst = grown
	}
	start := len(dst)
	var header [httpFramePeerGroupHeaderLen]byte
	dst = append(dst, header[:headerLen]...)
	payloadStart := len(dst)
	flags := byte(0)
	if auth != nil {
		flags |= flagFrameAuth
		dst = binary.LittleEndian.AppendUint64(dst, uint64(auth.timestamp))
		dst = binary.LittleEndian.AppendUint64(dst, auth.counter)
		dst = binary.LittleEndian.AppendUint64(dst, auth.incarnation)
	}
	if binding != nil {
		flags |= httpFlagPeerKey
		if binding.sender == 0 || binding.dest == 0 {
			return nil, errs.Detail(ErrInvalidConfig, "peer-bound frame needs sender and destination")
		}
		binary.LittleEndian.PutUint64(dst[start+6:start+14], uint64(binding.sender))
		binary.LittleEndian.PutUint64(dst[start+14:start+22], uint64(binding.dest))
		binary.LittleEndian.PutUint64(dst[start+22:start+30], binding.epoch)
	}
	if group != nil {
		flags |= httpFlagGroupKey
		groupOff = start + 6
		if binding != nil {
			groupOff = start + 30
		}
		binary.LittleEndian.PutUint64(dst[groupOff:groupOff+8], uint64(*group))
	}
	dst = binary.AppendUvarint(dst, uint64(count))
	for _, segment := range segments {
		for i := range segment {
			m := &segment[i]
			msgFlags, size, err := messageWireSize(*m)
			if err != nil {
				return nil, err
			}
			dst = binary.AppendUvarint(dst, uint64(size))
			dst = appendMessageWire(dst, *m, msgFlags)
		}
	}
	copy(dst[start:start+4], httpFrameMagic)
	dst[start+5] = flags
	switch {
	case binding != nil && group != nil:
		checksum := crc32.New(castagnoli)
		_, _ = checksum.Write(dst[start+6 : start+38])
		_, _ = checksum.Write(dst[payloadStart:])
		binary.LittleEndian.PutUint32(dst[start+38:start+42], checksum.Sum32())
		dst[start+4] = httpFrameVersionPeerKey
	case binding != nil:
		checksum := crc32.New(castagnoli)
		_, _ = checksum.Write(dst[start+6 : start+30])
		_, _ = checksum.Write(dst[payloadStart:])
		binary.LittleEndian.PutUint32(dst[start+30:start+34], checksum.Sum32())
		dst[start+4] = httpFrameVersionPeerKey
	case group != nil:
		checksum := crc32.New(castagnoli)
		_, _ = checksum.Write(dst[start+6 : start+14])
		_, _ = checksum.Write(dst[payloadStart:])
		binary.LittleEndian.PutUint32(dst[start+14:start+18], checksum.Sum32())
		dst[start+4] = httpFrameVersionGroupKey
	default:
		crc := crc32.Checksum(dst[payloadStart:], castagnoli)
		binary.LittleEndian.PutUint32(dst[start+6:start+10], crc)
		dst[start+4] = httpFrameVersion
	}
	return dst, nil
}

// frameMeta is the validated common part of a frame header. | frameMeta 是帧头中
// 已校验的公共部分。
type frameMeta struct {
	version   byte
	flags     byte
	group     GroupID
	sender    NodeID
	dest      NodeID
	epoch     uint64
	headerLen int
}

// frameBinding carries the authenticated sender, destination and key epoch for
// a version 3 frame. | frameBinding 保存版本 3 帧中被认证的发送方、目的方与
// 密钥 epoch。
type frameBinding struct {
	sender NodeID
	dest   NodeID
	epoch  uint64
}

// parseFrameMeta validates the magic, version and flags and returns the header
// fields. It deliberately does not check the CRC or the payload, so it can
// select the MAC key for a frame whose integrity has not been verified yet. |
// parseFrameMeta 校验 magic、版本与标志并返回帧头字段。它有意不校验 CRC 或负载，
// 因此可以为尚未验证完整性的帧选择 MAC 密钥。
func parseFrameMeta(frame []byte) (frameMeta, error) {
	if len(frame) < 6 {
		return frameMeta{}, errs.Detail(ErrCorrupt, "short http frame header")
	}
	if string(frame[:4]) != httpFrameMagic {
		return frameMeta{}, errs.Detail(ErrCorrupt, "bad http frame magic")
	}
	version := frame[4]
	flags := frame[5]
	switch version {
	case httpFrameVersion:
		if flags&^(httpFlagHMAC|flagFrameAuth) != 0 {
			return frameMeta{}, errs.Detail(ErrCorrupt, "http frame flags %d", flags)
		}
		if len(frame) < httpFrameHeaderLen {
			return frameMeta{}, errs.Detail(ErrCorrupt, "short http frame header")
		}
		return frameMeta{version: version, flags: flags, headerLen: httpFrameHeaderLen}, nil
	case httpFrameVersionGroupKey:
		if flags&^(httpFlagHMAC|flagFrameAuth|httpFlagGroupKey) != 0 {
			return frameMeta{}, errs.Detail(ErrCorrupt, "http frame flags %d", flags)
		}
		if flags&httpFlagGroupKey == 0 {
			return frameMeta{}, errs.Detail(ErrCorrupt, "http frame missing group flag")
		}
		if len(frame) < httpFrameGroupHeaderLen {
			return frameMeta{}, errs.Detail(ErrCorrupt, "short http frame header")
		}
		return frameMeta{
			version: version, flags: flags,
			group:     GroupID(binary.LittleEndian.Uint64(frame[6:14])),
			headerLen: httpFrameGroupHeaderLen,
		}, nil
	case httpFrameVersionPeerKey:
		if flags&^(httpFlagHMAC|flagFrameAuth|httpFlagGroupKey|httpFlagPeerKey) != 0 {
			return frameMeta{}, errs.Detail(ErrCorrupt, "http frame flags %d", flags)
		}
		if flags&httpFlagPeerKey == 0 {
			return frameMeta{}, errs.Detail(ErrCorrupt, "http frame missing peer flag")
		}
		// Validate the full header length before reading any bound field. |
		// 读取任何绑定字段前先校验完整帧头长度。
		required := httpFramePeerHeaderLen
		if flags&httpFlagGroupKey != 0 {
			required = httpFramePeerGroupHeaderLen
		}
		if len(frame) < required {
			return frameMeta{}, errs.Detail(ErrCorrupt, "short http frame header")
		}
		meta := frameMeta{
			version:   version,
			flags:     flags,
			sender:    NodeID(binary.LittleEndian.Uint64(frame[6:14])),
			dest:      NodeID(binary.LittleEndian.Uint64(frame[14:22])),
			epoch:     binary.LittleEndian.Uint64(frame[22:30]),
			headerLen: required,
		}
		if flags&httpFlagGroupKey != 0 {
			meta.group = GroupID(binary.LittleEndian.Uint64(frame[30:38]))
		}
		if meta.sender == 0 || meta.dest == 0 {
			return frameMeta{}, errs.Detail(ErrCorrupt, "invalid peer-bound http frame")
		}
		return meta, nil
	default:
		return frameMeta{}, errs.Detail(ErrUnsupported, "http frame version %d | http 帧版本 %d", version, version)
	}
}

// framePayload validates the checksum and returns the payload after the header.
// The version 2 checksum covers the group ID and the payload so corruption of
// the group label is detected before it reaches the message decoder. |
// framePayload 校验校验和并返回帧头之后的负载。版本 2 的校验和覆盖组 ID 与负载，
// 因此组标签损坏会在进入消息解码器前被发现。
func framePayload(meta frameMeta, frame []byte) ([]byte, error) {
	switch meta.version {
	case httpFrameVersion:
		want := binary.LittleEndian.Uint32(frame[6:10])
		if crc32.Checksum(frame[meta.headerLen:], castagnoli) != want {
			return nil, errs.Detail(ErrCorrupt, "http frame CRC mismatch")
		}
	case httpFrameVersionGroupKey:
		want := binary.LittleEndian.Uint32(frame[14:18])
		checksum := crc32.New(castagnoli)
		_, _ = checksum.Write(frame[6:14])
		_, _ = checksum.Write(frame[meta.headerLen:])
		if checksum.Sum32() != want {
			return nil, errs.Detail(ErrCorrupt, "http frame CRC mismatch")
		}
	case httpFrameVersionPeerKey:
		checksum := crc32.New(castagnoli)
		crcOff := 30
		boundEnd := 30
		if meta.flags&httpFlagGroupKey != 0 {
			crcOff = 38
			boundEnd = 38
		}
		want := binary.LittleEndian.Uint32(frame[crcOff : crcOff+4])
		_, _ = checksum.Write(frame[6:boundEnd])
		_, _ = checksum.Write(frame[meta.headerLen:])
		if checksum.Sum32() != want {
			return nil, errs.Detail(ErrCorrupt, "http frame CRC mismatch")
		}
	default:
		return nil, errs.Detail(ErrCorrupt, "http frame version %d", meta.version)
	}
	return frame[meta.headerLen:], nil
}

// decodeHTTPFrame validates framing, checksum and message payloads. | decodeHTTPFrame
// 校验帧结构、校验和与消息载荷。
func decodeHTTPFrame(frame []byte) ([]Message, error) {
	msgs, _, err := decodeHTTPFrameAuth(frame)
	return msgs, err
}

// decodeHTTPFrameAuth validates a version 1 frame and returns its optional
// freshness metadata. | decodeHTTPFrameAuth 校验版本 1 帧并返回可选的新鲜度元数据。
func decodeHTTPFrameAuth(frame []byte) ([]Message, *frameAuth, error) {
	msgs, auth, _, err := decodeFrameAuthMode(frame, false)
	return msgs, auth, err
}

// validateFrameBinding ensures every decoded message matches the authenticated
// version 3 sender and destination. Without this check the header could name one
// sender while the embedded Raft messages claim another. |
// validateFrameBinding 保证每条已解码消息与版本 3 被认证的发送方和目的方一致。
// 缺少该检查时，帧头可声称一个发送方，而内嵌 Raft 消息声称另一个。
func validateFrameBinding(frame []byte, msgs []Message) error {
	meta, err := parseFrameMeta(frame)
	if err != nil {
		return err
	}
	if meta.version != httpFrameVersionPeerKey {
		return nil
	}
	for i := range msgs {
		if msgs[i].From != meta.sender || msgs[i].To != meta.dest {
			return errs.Detail(ErrCorrupt,
				"message sender/destination %d/%d does not match authenticated frame %d/%d | 消息发送方/目的方 %d/%d 与已认证帧 %d/%d 不一致",
				uint64(msgs[i].From), uint64(msgs[i].To), uint64(meta.sender), uint64(meta.dest),
				uint64(msgs[i].From), uint64(msgs[i].To), uint64(meta.sender), uint64(meta.dest))
		}
	}
	return nil
}

// decodeFrameAuthMode validates one frame and returns its optional freshness
// metadata and authenticated group. requireGroup selects the accepted wire
// version: true accepts only version 2 with a group binding, false only the
// legacy version 1, so a mixed deployment fails explicitly instead of
// reinterpreting frames. For a version 2 frame every decoded message must
// carry the authenticated group; a frame cannot smuggle messages for another
// group. | decodeFrameAuthMode 校验一个帧并返回可选新鲜度元数据与被认证的组。
// requireGroup 选择接受的线格式版本：true 只接受带组绑定的版本 2，false 只接受旧
// 版本 1，因此混合部署会显式失败而不会重新解释帧。版本 2 帧中每条解码消息都必须
// 携带被认证的组；帧不能夹带其它组的消息。
func decodeFrameAuthMode(frame []byte, requireGroup bool) ([]Message, *frameAuth, GroupID, error) {
	meta, err := parseFrameMeta(frame)
	if err != nil {
		return nil, nil, 0, err
	}
	switch {
	case meta.version == httpFrameVersionPeerKey:
		// Version 3 is authenticated by the keyring's pairwise key before this
		// decoder runs; the group flag is part of the bound header. |
		// 版本 3 在本解码器运行前由密钥环的成对密钥认证；组标志属于被绑定帧头。
	case requireGroup:
		if meta.version != httpFrameVersionGroupKey {
			return nil, nil, 0, errs.Detail(ErrCorrupt,
				"per-group keys require frame version %d, got %d",
				httpFrameVersionGroupKey, meta.version)
		}
	case meta.version != httpFrameVersion:
		return nil, nil, 0, errs.Detail(ErrCorrupt,
			"frame version %d requires DerivePerGroupKeys", meta.version)
	}
	payload, err := framePayload(meta, frame)
	if err != nil {
		return nil, nil, 0, err
	}
	d := decoder{src: payload}
	var auth *frameAuth
	if meta.flags&flagFrameAuth != 0 {
		if len(payload) < frameAuthLen {
			return nil, nil, 0, errs.Detail(ErrCorrupt, "short http frame auth")
		}
		auth = &frameAuth{
			timestamp:   int64(binary.LittleEndian.Uint64(payload[0:8])),
			counter:     binary.LittleEndian.Uint64(payload[8:16]),
			incarnation: binary.LittleEndian.Uint64(payload[16:24]),
		}
		d.pos = frameAuthLen
	}
	count := d.uvarint()
	if d.err != nil {
		return nil, nil, 0, d.err
	}
	if count > maxFrameMessages {
		return nil, nil, 0, errs.Detail(ErrTooLarge, "http frame messages %d", count)
	}
	// Reject counts that cannot fit in the remaining payload before allocating
	// the message slice. | 在分配消息切片前拒绝剩余载荷不可能容纳的数量。
	if count > uint64(len(payload)-d.pos)/minMessageWireBytes {
		return nil, nil, 0, errs.Detail(ErrTooLarge, "http frame messages %d for %d bytes",
			count, len(payload)-d.pos)
	}
	// Allocate incrementally. A claimed count that passes the byte check but
	// whose body is truncated can otherwise force an allocation of up to
	// maxFrameMessages Message values (tens of MiB, ~25x amplification) from a
	// few MiB of wire bytes. | 增量分配。通过字节检查但帧体被截断的声明数量，否则可能
	// 仅用几 MiB 线字节就分配最多 maxFrameMessages 个 Message（数十 MiB，约 25 倍
	// 放大）。
	capacity := count
	if capacity > entryInitialCapacity {
		capacity = entryInitialCapacity
	}
	msgs := make([]Message, 0, capacity)
	for i := uint64(0); i < count; i++ {
		length := d.uvarint()
		if d.err != nil {
			return nil, nil, 0, d.err
		}
		if length > maxMessageBytes {
			return nil, nil, 0, errs.Detail(ErrTooLarge, "http message %d bytes", length)
		}
		data := d.take(int(length))
		if d.err != nil {
			return nil, nil, 0, d.err
		}
		m, err := UnmarshalMessage(data)
		if err != nil {
			return nil, nil, 0, err
		}
		msgs = append(msgs, m)
	}
	if d.pos != len(payload) {
		return nil, nil, 0, errs.Detail(ErrCorrupt, "http frame trailing bytes")
	}
	if requireGroup {
		for i := range msgs {
			if msgs[i].Group != meta.group {
				return nil, nil, 0, errs.Detail(ErrCorrupt,
					"frame group %d carries message group %d", meta.group, msgs[i].Group)
			}
		}
	}
	return msgs, auth, meta.group, nil
}

// signFrame returns a hex HMAC-SHA256. | signFrame 返回十六进制 HMAC-SHA256。
func signFrame(secret, frame []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(frame)
	return hex.EncodeToString(mac.Sum(nil))
}

// String renders the transport kind and local ID. | String 输出传输类型与本地标识。
func (t *HTTPTransport) String() string {
	return fmt.Sprintf("%s(%d)", httpTransportName, t.id)
}
