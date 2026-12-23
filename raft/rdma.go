package raft

import (
	"time"

	"github.com/shibingli/ydx/errs"
)

// RDMATransportOptions configures the optional RDMA transport. Real RDMA is
// compiled on Linux/amd64 or Linux/arm64 with the "rdma" build tag; other
// builds return ErrUnsupported. The transport uses ydx/rdma, which is pure Go
// (purego/dlfcn) and does not require cgo. | RDMATransportOptions 配置可选 RDMA
// 传输。真实 RDMA 仅在 Linux/amd64 或 Linux/arm64 与 "rdma" 构建标签下编译；其它
// 构建返回 ErrUnsupported。传输使用 ydx/rdma，它是纯 Go（purego/dlfcn），不需要
// cgo。
type RDMATransportOptions struct {
	// ListenAddr is the local TCP control and RDMA target address, for example
	// "192.168.2.2:2030". It should be on the RDMA-capable interface. Required.
	// | ListenAddr 是本地 TCP 控制与 RDMA 目标地址，例如 "192.168.2.2:2030"，
	// 应位于支持 RDMA 的网卡上。必填。
	ListenAddr string
	// Device selects an RDMA device such as "mlx5_0". Empty lets ydx/rdma choose
	// the first device with an active port. | Device 选择 RDMA 设备，例如 "mlx5_0"；
	// 为空时由 ydx/rdma 选择第一个存在活动端口的设备。
	Device string
	// SharedSecret enables frame-level HMAC-SHA256 authentication. It is required
	// unless AllowInsecure is set or PeerIdentity is configured; RDMA provides
	// reliable delivery, not encryption, so use IPsec/MACsec for encryption. |
	// SharedSecret 启用帧级 HMAC-SHA256 认证，除非设置 AllowInsecure 或配置
	// PeerIdentity，否则必须提供；RDMA 提供可靠传输，不提供加密，加密请使用
	// IPsec/MACsec。
	SharedSecret []byte
	// AllowInsecure permits an empty SharedSecret. Use it only on a trusted fabric
	// or when IPsec/MACsec already authenticates peers outside the transport. |
	// AllowInsecure 允许空的 SharedSecret。仅在可信网络，或 IPsec/MACsec 已在传输之外
	// 完成对端认证时使用。
	AllowInsecure bool
	// GIDIndex selects a GID table entry when positive. Zero lets ydx/rdma prefer
	// a routable RoCE v2 GID. | GIDIndex 为正时选择 GID 表项；零表示由 ydx/rdma
	// 优先选择可路由的 RoCE v2 GID。
	GIDIndex int
	// DevicePort selects the RDMA device port, normally 1. Zero uses the default.
	// | DevicePort 选择 RDMA 设备端口，通常为 1；零使用默认值。
	DevicePort int
	// QueueDepth is the number of registered send/receive slots per connection;
	// it is capped at 512. Zero uses 64. Memory per connection is roughly
	// 2*QueueDepth*BufferSize. | QueueDepth 是每连接注册的发送/接收槽位数，上限
	// 512；零使用 64。每连接内存约为 2*QueueDepth*BufferSize。
	QueueDepth int
	// BufferSize is the registered slot size and the maximum RDMA chunk payload
	// size; larger frames are split into chunks. Values below 4096 are raised to
	// 4096, values above 1 MiB are capped, and the result is rounded up to a
	// multiple of 64. Zero uses 64 KiB. All peers of a cluster must use the same
	// BufferSize and a QueueDepth large enough for one send batch (32 chunks);
	// an RDMA message cannot exceed the receiver's registered slot. | BufferSize
	// 是注册槽位大小及单个 RDMA 分块最大负载；更大的帧会被分块。小于 4096 提升到
	// 4096，大于 1 MiB 截断，并向上取整到 64 的倍数；零使用 64 KiB。同一集群的
	// 所有对端必须使用相同的 BufferSize，且 QueueDepth 足以容纳一个发送批次
	// （32 个分块）；RDMA 消息不能超过接收方注册的槽位。
	BufferSize int
	// Queue is the per-peer outbound queue length. Default 64. | Queue 是每对端出站
	// 队列长度，默认 64。
	Queue int
	// DialTimeout bounds connection establishment. Default 5s. | DialTimeout 限制
	// 建连时间，默认 5s。
	DialTimeout time.Duration
	// MaxFrameBytes caps one reassembled frame. Frames larger than one registered
	// slot are chunked, so this limit is independent of BufferSize. Default
	// 64 MiB. | MaxFrameBytes 限制重组后的单帧大小。超过一个注册槽位的帧会被分块，
	// 因此该限制与 BufferSize 独立。默认 64 MiB。
	MaxFrameBytes int
	// MaxConns caps tracked inbound and outbound connections. Zero uses 256; a
	// negative value means unlimited. Each peer normally needs one connection in
	// each direction, so the default fits roughly 128 peers; raise it for larger
	// clusters. | MaxConns 限制跟踪的入站与出站连接总数。零值使用 256，负值表示
	// 不限制。每个对端通常需要一条各方向连接，默认值约可容纳 128 个对端；更大集群
	// 应提高该值。
	MaxConns int
	// ReadTimeout closes a connection that receives no complete frame for this
	// long, preventing a stalled peer from pinning registered buffers and a
	// reader goroutine forever. Zero uses 60s; a negative value disables the
	// bound. Raft heartbeats keep healthy peers well below the default. |
	// ReadTimeout 关闭长时间收不到完整帧的连接，避免停滞对端永久占用注册缓冲区与
	// 读协程。零值使用 60 秒；负值关闭限制。Raft 心跳会让健康对端的空闲时间远低于
	// 默认值。
	ReadTimeout time.Duration
	// FrameMaxAge enables HMAC-covered frame freshness and replay rejection;
	// see TCPTransportOptions.FrameMaxAge. Zero selects a five-minute window
	// when a secret or PeerIdentity is configured and a negative value disables
	// it. | FrameMaxAge 启用 HMAC 覆盖的帧新鲜度与重放拒绝；见
	// TCPTransportOptions.FrameMaxAge。配置密钥或 PeerIdentity 时零值选择五分钟窗口，
	// 负值关闭。
	FrameMaxAge time.Duration
	// DerivePerGroupKeys derives one HKDF-SHA256 HMAC subkey per Raft group and
	// binds the group ID into the authenticated frame header (wire version 2);
	// see TCPTransportOptions.DerivePerGroupKeys. It requires SharedSecret and
	// must be enabled on every peer at once. | DerivePerGroupKeys 为每个 Raft 组
	// 派生 HKDF-SHA256 HMAC 子密钥，并把组 ID 绑定到被认证的帧头（线格式版本 2）；
	// 见 TCPTransportOptions.DerivePerGroupKeys。它要求 SharedSecret，且必须所有
	// 对端同时启用。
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
	// 3); see TCPTransportOptions.PeerIdentity. Every peer must configure the
	// same mode, its own private key and every other member's public key, so a
	// member that holds only a shared secret cannot forge another sender. When
	// PeerIdentity is set SharedSecret may be empty, every frame must be version
	// 3, and legacy frames are rejected. RDMA still does not encrypt; use
	// IPsec/MACsec for confidentiality. | PeerIdentity 启用每节点 X25519 发送方
	// 认证（线格式版本 3）；见 TCPTransportOptions.PeerIdentity。每个对端必须配置相同
	// 模式、自己的私钥与其它成员的公钥，因此只持有共享密钥的成员无法伪造其它发送方。
	// 配置 PeerIdentity 时 SharedSecret 可为空，所有帧必须是版本 3，旧帧会被拒绝。
	// RDMA 仍不加密；保密性请使用 IPsec/MACsec。
	PeerIdentity *PeerIdentity
	// BusyPoll is retained for compatibility. ydx/rdma polls completion queues on
	// the hot path with a bounded spin before yielding. | BusyPoll 为兼容保留。
	// ydx/rdma 热路径轮询完成队列，并在有限自旋后让出处理器。
	BusyPoll bool
	// UseHandshake is retained for compatibility. ydx/rdma always exchanges queue
	// pair parameters over a TCP control connection; payloads use RDMA. |
	// UseHandshake 为兼容保留。ydx/rdma 始终通过 TCP 控制连接交换队列对参数，
	// 负载走 RDMA。
	UseHandshake bool
}

// validateRDMAOptions validates transport-independent options before the build
// or device probe, so authentication policy fails closed on every platform. |
// validateRDMAOptions 在构建标签或设备探测之前校验与平台无关的选项，使认证策略
// 在所有平台都直接拒绝。
func validateRDMAOptions(opts RDMATransportOptions) error {
	if opts.ListenAddr == "" {
		return errs.Detail(ErrInvalidConfig, "RDMA ListenAddr is required")
	}
	if len(opts.SharedSecret) > 0 && len(opts.SharedSecret) < 16 {
		return errs.Detail(ErrInvalidConfig, "shared secret must be at least 16 bytes")
	}
	// PeerIdentity authenticates with X25519 pairwise keys and needs no shared
	// secret. It accepts an empty secret exactly like the TCP and HTTP paths. |
	// PeerIdentity 使用 X25519 成对密钥认证，不需要共享密钥。与 TCP、HTTP 路径一致，
	// 它允许空的共享密钥。
	if len(opts.SharedSecret) == 0 && len(opts.GroupSecrets) == 0 && opts.PeerIdentity == nil && !opts.AllowInsecure {
		return errs.Detail(ErrInvalidConfig, "shared secret, GroupSecrets or PeerIdentity is required unless AllowInsecure is set")
	}
	if _, err := resolveFrameMaxAge(opts.FrameMaxAge,
		len(opts.SharedSecret) > 0 || len(opts.GroupSecrets) > 0 || opts.PeerIdentity != nil); err != nil {
		return err
	}
	if opts.DerivePerGroupKeys && len(opts.SharedSecret) == 0 {
		return errs.Detail(ErrInvalidConfig, "DerivePerGroupKeys requires SharedSecret")
	}
	// Validate identity and group secrets on every build, including the stub, so
	// a bad key or group map fails closed before the platform check. |
	// 在所有构建（含桩）中校验身份与组密钥，使错误的密钥或组表在平台检查前直接失败。
	if _, err := newFrameKeyringIdentity(opts.SharedSecret, opts.DerivePerGroupKeys, opts.GroupSecrets, opts.PeerIdentity); err != nil {
		return err
	}
	return nil
}

// RDMATransport is the concrete RDMA transport. | RDMATransport 是具体 RDMA 传输。
type RDMATransport struct {
	*streamTransport
}

// UpdatePeerIdentity atomically replaces one peer's X25519 public key and
// recorded epoch for this RDMA transport; see
// streamTransport.UpdatePeerIdentity. RDMA shares the stream frame layer, so
// the change applies to chunked frames exactly like TCP. |
// UpdatePeerIdentity 原子替换该 RDMA 传输中某个对端的 X25519 公钥与记录的 epoch；
// 见 streamTransport.UpdatePeerIdentity。RDMA 共用流式帧层，因此变更对分块帧的作用
// 与 TCP 完全一致。
func (t *RDMATransport) UpdatePeerIdentity(id NodeID, publicKey []byte, epoch uint64) error {
	return t.streamTransport.UpdatePeerIdentity(id, publicKey, epoch)
}

// RotateLocalIdentity atomically replaces the local X25519 private key and
// epoch for this RDMA transport; see streamTransport.RotateLocalIdentity. |
// RotateLocalIdentity 原子替换该 RDMA 传输的本地 X25519 私钥与 epoch；见
// streamTransport.RotateLocalIdentity。
func (t *RDMATransport) RotateLocalIdentity(privateKey []byte, epoch uint64) error {
	return t.streamTransport.RotateLocalIdentity(privateKey, epoch)
}

// RevokePeer removes one peer's public key from this RDMA transport;
// see streamTransport.RevokePeer. | RevokePeer 从该 RDMA 传输
// 删除某个对端的公钥；见 streamTransport.RevokePeer。
func (t *RDMATransport) RevokePeer(id NodeID) error {
	return t.streamTransport.RevokePeer(id)
}
