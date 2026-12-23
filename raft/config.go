package raft

import (
	"io"
	"time"

	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/log"
)

// FSM is the replicated state machine. Apply is called by one goroutine in log
// order; Snapshot and Restore must not run concurrently with it. The returned
// value is delivered to the Future of a proposal. | FSM 是复制状态机。Apply 由单个
// 协程按日志顺序调用；Snapshot 与 Restore 不得与其并发。返回值会交给提案的 Future。
type FSM interface {
	// Apply applies one committed command. | Apply 应用一条已提交命令。
	Apply(index, term uint64, data []byte) any
	// Snapshot returns a consistent image of the state machine. | Snapshot 返回
	// 状态机的一致镜像。
	Snapshot() ([]byte, error)
	// Restore replaces the state machine with a snapshot image. | Restore 用快照
	// 镜像替换状态机。
	Restore(data []byte) error
}

// BatchFSM is an optional fast path that applies a contiguous batch at once.
// The returned slice must have exactly one value per entry. | BatchFSM 是可选的批量
// 快路径，一次性应用连续批次；返回切片必须与日志项一一对应。
type BatchFSM interface {
	FSM
	ApplyBatch(entries []Entry) []any
}

// StreamingFSM is an optional FSM extension that writes a snapshot directly to
// a writer instead of returning a whole []byte image. Implementing it lets a
// FileStorage-backed node keep large images out of the heap and avoid the
// second full copy into the snapshot file. SnapshotTo must be deterministic,
// must write the same bytes Snapshot would return, and must not retain w after
// it returns. The call still runs on the apply goroutine, so a slow disk extends
// the apply pause; implementations should stream in bounded chunks. |
// StreamingFSM 是可选的 FSM 扩展，把快照直接写入 writer，而不是返回完整 []byte
// 镜像。实现它可让基于 FileStorage 的节点避免大镜像驻留堆内存，也避免向快照文件
// 的第二次完整复制。SnapshotTo 必须确定性输出与 Snapshot 相同的字节，且返回后不得
// 保留 w。调用仍运行在 apply 协程上，慢磁盘会延长 apply 暂停；实现应使用有界分块
// 流式写入。
type StreamingFSM interface {
	FSM
	SnapshotTo(w io.Writer) error
}

// StreamingRestoreFSM is an optional FSM extension that restores a snapshot
// from a reader instead of a whole []byte image. A FileStorage-backed node can
// stage large inbound snapshots on disk and hand the file directly to this
// method, keeping the image out of the heap. RestoreFrom runs on the apply
// goroutine, must consume the reader fully, must be deterministic, and must not
// retain the reader after it returns. | StreamingRestoreFSM 是可选的 FSM 扩展，
// 从 reader 还原快照而不是完整 []byte 镜像。基于 FileStorage 的节点可以把大入站
// 快照暂存到磁盘并直接交给该方法，避免镜像驻留堆内存。RestoreFrom 在 apply 协程
// 运行，必须读完 reader、保持确定性，且返回后不得保留 reader。
type StreamingRestoreFSM interface {
	FSM
	RestoreFrom(r io.Reader) error
}

// Config configures a Node. The zero value is not usable: ID, Storage and FSM
// are required. Boolean safety features default to enabled. | Config 配置 Node。零值
// 不可用：ID、Storage 与 FSM 必填。布尔安全特性默认开启。
type Config struct {
	// Storage persists hard state, log entries and snapshots. Required. | Storage
	// 持久化硬状态、日志项与快照。必填。
	Storage Storage
	// FSM is the application state machine. Required. | FSM 是应用状态机。必填。
	FSM FSM
	// Transport carries messages between nodes. It may be nil only when the
	// cluster has exactly one voter, or when RDMA is enabled. | Transport 在节点
	// 间传递消息。仅当集群只有一个投票成员或启用 RDMA 时可以为 nil。
	Transport Transport
	// Logger receives rare lifecycle and error events. Nil disables logging.
	// | Logger 接收少量生命周期与错误事件；nil 表示关闭日志。
	Logger *log.Logger

	// OnConfChange observes membership transitions when they take effect, which
	// in Raft is when the entry enters the log. It is called from the Raft event
	// loop on every replica and must not call back into the Node. | OnConfChange
	// 观察生效的成员变更；按 Raft 规则，变更项进入日志即生效。它由 Raft 事件循环在
	// 每个副本上调用，且不得回调 Node。
	OnConfChange func(ConfState)
	// OnStateChange observes role changes. It is called from the Raft event loop
	// and must not call back into the Node. | OnStateChange 观察角色变化。它由 Raft
	// 事件循环调用，不得回调 Node。
	OnStateChange func(from, to State)

	// senderFilter optionally overrides the membership query used to accept
	// inbound messages. It is unexported so only in-package tests can inject an
	// alternative view; production nodes validate against the active
	// configuration. | senderFilter 可选地覆盖入站消息的成员查询。它不导出，只有包内
	// 测试可注入其他视图；生产节点按生效配置校验。
	senderFilter func(NodeID) bool
	// snapshotSlots is shared by every group of one NodeHost and bounds
	// concurrent chunked snapshot reassembly. Nil means no host-level limit. |
	// snapshotSlots 由同一 NodeHost 的所有组共享，限制并发的分块快照重组数。nil 表示
	// 没有主机级限制。
	snapshotSlots chan struct{}
	// Peers seeds a brand-new cluster. It is ignored for membership when Storage
	// already holds state, but its addresses still seed the transport directory
	// at startup. A Join node has no initial configuration, so it must be started
	// with every existing member's address here; otherwise its replies to the
	// leader cannot be delivered and catch-up never starts. Membership addresses
	// always take precedence over this seed. When bootstrapping a new cluster the
	// local ID is added automatically if absent. | Peers 用于初始化全新集群。
	// Storage 已有状态时它不影响成员配置，但其地址仍会在启动时填充传输层目录。
	// Join 节点初始没有配置，必须在此提供所有现有成员的地址，否则它发给领导者的
	// 回复无法投递，追赶永远不会开始。成员地址始终优先于该种子。初始化全新集群时
	// 本地 ID 缺失会自动加入。
	Peers []Peer
	// RDMAOptions configures the built-in RDMA transport. | RDMAOptions 配置内置
	// RDMA 传输。
	RDMAOptions RDMATransportOptions
	// ID is the local member identifier and must be non-zero. | ID 是本地成员标识，
	// 必须非零。
	ID NodeID
	// Group identifies a NodeHost group. It is zero for a standalone Node and
	// non-zero for NodeHost-managed groups. | Group 标识 NodeHost 组。独立 Node 为
	// 零，NodeHost 管理的组非零。
	Group GroupID

	// TickInterval is the logical clock granularity. Default 100ms, matching the
	// usual etcd-style 100ms heartbeat / 1s election cadence. Lower it only when
	// the network and storage tail latency are known to be much smaller. Values
	// above one hour are rejected. | TickInterval 是逻辑时钟粒度，默认 100ms，与
	// 常见的 etcd 风格 100ms 心跳 / 1s 选举节奏一致。只有在网络与存储尾延迟远低于
	// 该值时才应调低。超过一小时的取值会被拒绝。
	TickInterval time.Duration
	// HeartbeatTicks is the heartbeat period in ticks. Default 1. Values above
	// 32768 are rejected. | HeartbeatTicks 是心跳周期（tick 数），默认 1。超过
	// 32768 的取值会被拒绝。
	HeartbeatTicks int
	// ElectionTicks is the minimum election timeout in ticks. The actual timeout
	// is randomized in [ElectionTicks, 2*ElectionTicks). Default 10. Values above
	// 65536 are rejected, and 2*ElectionTicks*TickInterval plus ElectionStagger
	// must fit a time.Duration. | ElectionTicks 是最小选举超时（tick 数）；实际
	// 超时在 [ElectionTicks, 2*ElectionTicks) 内随机。默认 10。超过 65536 的取值
	// 会被拒绝，且 2*ElectionTicks*TickInterval 加 ElectionStagger 必须能放入
	// time.Duration。
	ElectionTicks int
	// ElectionStagger adds a deterministic delay of rank * ElectionStagger to
	// the fine-grained election timeout, where rank is the zero-based position
	// of this node in the preferred voter order. Lower ranks campaign first; this
	// reduces split votes in large clusters. For NodeHost groups (Group != 0) the
	// sorted voter order is rotated by GroupID so independent groups prefer
	// different hosts; standalone nodes keep the sorted order. Zero disables
	// stagger and keeps purely randomized timeouts. Keep the total stagger well
	// below the election timeout so a failed preferred node does not delay
	// failover excessively. Values must be in [0, 1h], and
	// 2*ElectionTicks*TickInterval + ElectionStagger must fit a time.Duration. |
	// ElectionStagger 在细粒度选举超时上增加 rank * ElectionStagger 的确定性延迟，
	// rank 是节点在首选顺序中的零基位置。较小 rank 优先竞选，可减少大集群的分裂投票。
	// NodeHost 组（Group != 0）按组 ID 轮换 voter 排序，使不同组偏好不同主机；独立
	// 节点保持升序。零值关闭 stagger，保持纯随机超时。总 stagger 应明显小于选举超时，
	// 避免首选节点故障时过度拖慢故障转移。取值必须在 [0, 1h] 内，且
	// 2*ElectionTicks*TickInterval + ElectionStagger 必须能放入 time.Duration。
	ElectionStagger time.Duration
	// PreVoteSubsetThreshold enables bounded pre-vote fanout once the voter set
	// is larger than this value. Zero uses 16. Small clusters always contact
	// every voter. | PreVoteSubsetThreshold 在投票成员数超过该值时启用有界
	// pre-vote 扇出；零表示 16。小集群始终联系所有投票成员。
	PreVoteSubsetThreshold int
	// PreVoteSubsetExtra is the number of extra voters contacted beyond the
	// quorum in the first bounded pre-vote wave. Zero uses 4. The remaining
	// voters are contacted if the first wave cannot reach a quorum or times out.
	// | PreVoteSubsetExtra 是首轮有界 pre-vote 在法定人数之外额外联系的投票成员
	// 数；零表示 4。首轮无法达到多数或超时后会联系其余成员。
	PreVoteSubsetExtra int

	// MaxBatchEntries caps entries in one AppendEntries message. Default 128. |
	// MaxBatchEntries 限制单条 AppendEntries 的日志项数量，默认 128。
	MaxBatchEntries int
	// MaxBatchBytes caps entries' payload bytes in one AppendEntries message.
	// Default 1 MiB. | MaxBatchBytes 限制单条 AppendEntries 的负载字节数，默认 1 MiB。
	MaxBatchBytes int
	// MaxProposalBytes rejects a single proposal larger than this before it
	// enters the log. Default 1 MiB minus one entry header, so it fits the
	// default MaxBatchBytes. Keep it below the transport's frame/body limit
	// (TCP/HTTP MaxFrameBytes/MaxBodyBytes; RDMA chunking has no slot limit) so
	// an accepted entry can always be replicated. MaxBatchBytes must be at least
	// MaxProposalBytes plus one entry header. | MaxProposalBytes 在单条提案进入日志前
	// 拒绝超过该值的负载。默认为 1 MiB 减去一条日志项头，从而放入默认
	// MaxBatchBytes。应低于传输的帧/请求体上限（TCP/HTTP 的
	// MaxFrameBytes/MaxBodyBytes；RDMA 分块不受槽位限制），确保已接受的日志项总能被
	// 复制。MaxBatchBytes 必须至少为 MaxProposalBytes 加一条日志项头。
	MaxProposalBytes int
	// MaxLogBytes caps the estimated heap footprint of the in-memory log window,
	// counting entry payloads, entry headers and segment overhead. Default
	// 256 MiB; zero selects the default and negative values are rejected. When an
	// append would exceed the budget the log is left unchanged: a local proposal
	// fails with ErrBusy (or ErrTooLarge for an entry that can never fit) and an
	// inbound AppendEntries is rejected so the leader retries. A budget rejection
	// also requests the existing automatic snapshot, which compacts applied
	// entries and releases whole segments. Already accepted entries are never
	// dropped to satisfy the budget. | MaxLogBytes 限制内存日志窗口的估算堆占用，
	// 计入日志项负载、日志项头与段开销。默认 256 MiB；零值选择默认值，负值被拒绝。
	// 追加将超限时日志保持不变：本地提案返回 ErrBusy（永远放不下的日志项返回
	// ErrTooLarge），入站 AppendEntries 被拒绝并由领导者重试。预算拒绝还会请求既有的
	// 自动快照，压缩已应用日志项并整段释放内存。已接受的日志项绝不会为满足预算而
	// 被丢弃。
	MaxLogBytes int64
	// MaxLogEntries optionally caps the number of entries retained in the
	// in-memory log window, including the catch-up prefix kept below the snapshot
	// base. Zero disables the count limit; the byte budget still applies. |
	// MaxLogEntries 可选地限制内存日志窗口保留的日志项数量，包括快照基点之下保留的
	// 追赶前缀。零值关闭条数限制；字节预算仍然生效。
	MaxLogEntries uint64
	// MaxInflightMsgs caps pipelined AppendEntries messages per follower.
	// Default 512; values above 1048576 are rejected. A deeper pipeline keeps
	// small-entry replication busy across heartbeat intervals; the byte cap
	// bounds memory for large entries. | MaxInflightMsgs 限制每个跟随者的流水线
	// 消息数，默认 512；超过 1048576 的取值会被拒绝。更深流水线让小日志项复制在心跳
	// 间隔内保持忙碌；大日志项由字节上限约束内存。
	MaxInflightMsgs int
	// MaxInflightBytes caps pipelined entry bytes per follower. Default 16 MiB;
	// values above 1 GiB are rejected. | MaxInflightBytes 限制每个跟随者的流水线
	// 日志字节数，默认 16 MiB；超过 1 GiB 的取值会被拒绝。
	MaxInflightBytes int
	// MaxInboundBytes caps the bytes retained by queued durable batches
	// (AppendEntries entries and snapshot images) before they are persisted.
	// Default 256 MiB; values above 8 GiB are rejected. When the budget is
	// exhausted, new data messages are dropped and the leader retries, instead
	// of letting one authenticated member grow the persist backlog without
	// bound. Decoded messages waiting in the receive lanes are separately
	// bounded by MessageQueue/OutboundQueue and the transport pre-auth budget. |
	// MaxInboundBytes 限制排队等待持久化的字节（AppendEntries 日志项与快照镜像）。
	// 默认 256 MiB；超过 8 GiB 被拒绝。预算耗尽时丢弃新的数据消息并由领导者重试，
	// 而不是让单个已认证成员无界增长持久化积压。仍在接收通道中等待的已解码消息由
	// MessageQueue/OutboundQueue 与传输层认证前预算单独约束。
	MaxInboundBytes int64
	// SnapshotEntries triggers an automatic snapshot after this many applied
	// entries since the last snapshot. Default 10000. | SnapshotEntries 表示距上次
	// 快照累计应用多少日志项后自动创建快照，默认 10000。
	SnapshotEntries uint64
	// SnapshotCatchUpEntries is retained in memory after compaction so a slightly
	// lagging follower can catch up without a full snapshot. The window is not
	// recovered after a restart, where a snapshot may be required. Default 256.
	// | SnapshotCatchUpEntries 是压缩后在内存中保留的日志项数量，使略微落后的
	// 跟随者无需完整快照即可追上。重启后该窗口不会恢复，此时可能仍需快照。默认 256。
	SnapshotCatchUpEntries uint64
	// SnapshotJitter varies the automatic snapshot threshold by ± this percent
	// (0-50). Zero uses the exact SnapshotEntries threshold. A small jitter
	// spreads snapshot bursts across nodes and NodeHost groups so they do not
	// align on the same disk or CPU window; it never changes snapshot safety. |
	// SnapshotJitter 将自动快照阈值上下浮动该百分比（0-50）。零值使用精确的
	// SnapshotEntries 阈值。少量抖动可让不同节点与 NodeHost 组的快照错开，避免同时
	// 压在同一磁盘或 CPU 窗口；不改变快照安全性。
	SnapshotJitter int
	// SnapshotChunkBytes splits a snapshot into ack-gated messages of at most
	// this payload size. Zero disables chunking and sends one whole MsgSnap,
	// which must fit the transport frame limit. Chunking removes that frame-limit
	// restriction and lets a file-backed image be read chunk by chunk instead of
	// materializing the whole payload; it requires every peer to understand
	// MsgSnapChunk. The last chunk may be smaller. | SnapshotChunkBytes 将快照拆成
	// 逐块确认的消息，每条负载不超过该值。零值关闭分块并发送单条完整 MsgSnap，必须
	// 适配传输帧上限。分块消除帧上限限制，并让文件支持的镜像逐块读取而非整体物化；
	// 它要求所有对端都理解 MsgSnapChunk。最后一块可以更小。
	SnapshotChunkBytes int
	// SnapshotAutoChunkBytes enables chunked transfer for a whole image larger
	// than this many bytes when SnapshotChunkBytes is zero, with this value as
	// the chunk payload size. Zero disables the automatic path. The default is
	// defaultSnapshotAutoChunkBytes (4 MiB), so an image larger than 4 MiB, or
	// larger than the transport frame limit when that is smaller, is delivered
	// through ack-gated chunks instead of failing to fit one frame. Enabling it
	// requires every peer to understand MsgSnapChunk; prefer SnapshotChunkBytes
	// for explicit control. Zero selects the default rather than disabling the
	// path; auto chunking is required to deliver an image that cannot fit one
	// transport frame. | SnapshotAutoChunkBytes 在
	// SnapshotChunkBytes 为零时，对超过该字节数的整包镜像自动改用分块传输，并把它作为
	// 分块负载大小。零值选择默认值而非关闭该路径；大于 4 MiB 或大于更小传输帧上限的
	// 镜像会以逐块确认方式投递，而不是无法放入单帧。启用要求所有对端理解
	// MsgSnapChunk；需要显式控制时优先使用 SnapshotChunkBytes。
	SnapshotAutoChunkBytes int
	// DisableSnapshotAutoChunk turns off the automatic chunk path. Use it only
	// while a cluster still contains peers that predate MsgSnapChunk: an image
	// larger than the transport frame limit then fails to send instead of being
	// split. Explicit SnapshotChunkBytes still enables chunking. |
	// DisableSnapshotAutoChunk 关闭自动分块路径。仅在集群仍含不支持 MsgSnapChunk
	// 的旧对端时使用：此时大于传输帧上限的镜像会发送失败而不是被拆分。显式
	// SnapshotChunkBytes 仍可启用分块。
	DisableSnapshotAutoChunk bool
	// MaxSnapshotReceiveBytes caps one inbound snapshot image reassembled from
	// chunks or delivered whole. Zero uses the protocol maximum (256 MiB). A
	// FileStorage-backed node stages chunked images on disk, so this bounds the
	// accepted image and the fallback heap load for an FSM without
	// StreamingRestoreFSM; it does not change what peers may send. |
	// MaxSnapshotReceiveBytes 限制单个入站快照镜像（分块重组或整包）的大小。零值
	// 使用协议上限 256 MiB。基于 FileStorage 的节点把分块镜像暂存到磁盘，因此该值
	// 约束可接受的镜像以及未实现 StreamingRestoreFSM 时的回退堆加载；不改变对端可
	// 发送的大小。
	MaxSnapshotReceiveBytes int64

	// PersistBatchDelay is the base group-commit window for durable writes. The
	// persist goroutine waits up to this long after the first request to merge
	// more concurrent requests into one fsync. The effective window adapts upward
	// with the measured fsync cost and queue depth, bounded to 5ms. It never
	// blocks the Raft event loop; only commit acknowledgement is delayed. Zero
	// disables the extra window and relies on requests already queued. 50-200us
	// is useful on storage whose fsync latency dominates. | PersistBatchDelay 是
	// 持久写的基础组提交窗口。持久化协程在首个请求后最多等待该时长，把更多并发请求
	// 合并到一次 fsync。实际窗口会随实测 fsync 成本与队列深度向上自适应，上限 5ms。
	// 它不阻塞 Raft 事件循环，只延迟提交确认。零值关闭额外等待，仅合并已排队的请求。
	// 在 fsync 延迟占主导的存储上，50-200us 很有用。
	PersistBatchDelay time.Duration
	// ProposalBatchDelay is retained for API compatibility but no longer sleeps
	// on the event loop: that delayed ticks, reads and heartbeats and collapsed
	// throughput at 50µs. Concurrent proposals already coalesce through the
	// proposal queue. Zero and nonzero values behave identically. |
	// ProposalBatchDelay 为兼容保留，但不再在事件循环上睡眠：它会延迟 tick、读与
	// 心跳，实测 50µs 即导致吞吐塌陷。并发提案已通过提案队列合并；零值与非零值行为
	// 相同。
	ProposalBatchDelay time.Duration
	// ProposalQueue is the bounded proposal intake size. The intake is striped
	// across 64 locks; the limit is divided across stripes. A full stripe makes
	// Propose return ErrBusy so callers can apply backpressure. Default 4096;
	// values above 1048576 are rejected. | ProposalQueue 是有界提案入口大小。入口
	// 按 64 个锁分片；限额均分到各分片。分片满时 Propose 返回 ErrBusy，调用方可施加
	// 背压。默认 4096；超过 1048576 的取值会被拒绝。
	ProposalQueue int
	// MessageQueue is the buffered inbound message channel size. Default 8192;
	// values above 1048576 are rejected. | MessageQueue 是入站消息通道缓冲区大小，
	// 默认 8192；超过 1048576 的取值会被拒绝。
	MessageQueue int
	// OutboundQueue is the buffered outbound message channel size. Default 8192;
	// values above 1048576 are rejected. | OutboundQueue 是出站消息通道缓冲区大小，
	// 默认 8192；超过 1048576 的取值会被拒绝。
	OutboundQueue int
	// MaxPendingReads bounds local and, separately, forwarded ReadIndex calls
	// parked until the new leader commits a current-term entry. Zero derives a
	// capacity from MessageQueue: max(256, min(4096, MessageQueue/8)). This is a
	// backpressure bound, not a parallelism target. Negative values and values
	// above 1048576 are rejected. | MaxPendingReads 分别限制本地与转发的
	// ReadIndex 在新领导者提交当前任期日志项前的暂存量。零值时根据 MessageQueue
	// 推导：max(256, min(4096, MessageQueue/8))。这是背压上限，不是并行度目标。
	// 负值与超过 1048576 的取值会被拒绝。
	MaxPendingReads int
	// DisableReadBatch forces every follower read to be forwarded as its own
	// MsgReadIndex. Batching coalesces concurrent follower reads into one wire
	// request and one leadership-confirmation round, removing one RTT per read
	// instead of per call. It is enabled by default; set this only during a
	// rolling upgrade from a release that does not understand MsgReadIndexBatch,
	// because an old leader drops the unknown type and the reads time out. |
	// DisableReadBatch 强制每个跟随者读单独转发为 MsgReadIndex。合批会把并发
	// 跟随者读合并为一次线请求与一次领导权确认轮次，使 RTT 按批而不是按调用支付。
	// 默认开启；仅在从不认识 MsgReadIndexBatch 的版本滚动升级期间设置，因为旧领导者
	// 会丢弃未知类型并导致读超时。
	DisableReadBatch bool
	// MaxReadBatch caps how many forwarded reads one MsgReadIndexBatch carries.
	// Default 64; values outside [1, 255] are rejected. It bounds the leader's
	// per-batch work and the request context size. | MaxReadBatch 限制单条
	// MsgReadIndexBatch 携带的转发读数量，默认 64；超出 [1, 255] 的取值会被拒绝。
	// 它约束领导者单批工作量与请求上下文字节数。
	MaxReadBatch int

	// Join starts an empty node that waits to be added by a leader. Start it with
	// Peers set to the current members and their addresses so its transport can
	// reply before the first configuration arrives. | Join 启动一个空节点，等待
	// 领导者将其加入集群。启动时应把 Peers 设为当前成员及其地址，使传输层在首份
	// 配置到达前就能投递其回复。
	Join bool
	// ForceNewCluster recovers this voter as a new single-node cluster. It is the
	// explicit escape hatch for a group that permanently lost its quorum, such as
	// one of two voters failing before it could be removed. Recovery appends and
	// persists a bootstrap entry that replaces the configuration with this node
	// alone, then campaigns. It must only be set when the other members are known
	// to be gone or will be wiped: if they are still running, they may have
	// committed entries this node does not have, and those entries are lost.
	// Join and ForceNewCluster are mutually exclusive. | ForceNewCluster 把该投票
	// 成员恢复为新的单节点集群。它用于永久失去法定人数（例如两投票成员中对端故障且
	// 尚未移除）时的显式逃生通道。恢复会追加并持久化一条引导日志项，把配置替换为仅含
	// 本节点，然后发起竞选。只有在确认其它成员已消失或将被清除时才能设置：若它们仍在
	// 运行，可能已提交本节点没有的日志项，这些日志项将丢失。Join 与 ForceNewCluster
	// 互斥。
	ForceNewCluster bool
	// RDMA enables the built-in RDMA transport when Transport is nil. It requires
	// a Linux/amd64 or Linux/arm64 build with -tags rdma; other builds return
	// ErrUnsupported. ydx/rdma is pure Go (no cgo). An explicit Transport always
	// takes precedence. | RDMA 在 Transport 为 nil 时启用内置 RDMA 传输。需要
	// Linux/amd64 或 Linux/arm64 与 -tags rdma；其它构建返回 ErrUnsupported。
	// ydx/rdma 为纯 Go（不使用 cgo）。显式 Transport 始终优先。
	RDMA bool

	// DisablePreVote turns off the pre-vote probe. Pre-vote prevents a
	// partitioned member from disrupting a healthy leader; lease reads are also
	// disabled because their safety bound depends on it. | DisablePreVote 关闭
	// 预投票。预投票可避免被分区成员打扰健康领导者；租约读也随之一并禁用，因为其
	// 安全边界依赖预投票。
	DisablePreVote bool
	// DisableCheckQuorum turns off leader quorum checking. | DisableCheckQuorum
	// 关闭领导者法定人数检查。
	DisableCheckQuorum bool
	// DisableLeaseRead forces every linearizable read to confirm leadership with
	// a heartbeat round. | DisableLeaseRead 强制每次线性一致读都通过心跳轮次确认
	// 领导权。
	DisableLeaseRead bool
}

// Hard configuration bounds. They keep derived durations and queue allocations
// sane: every election window (2*ElectionTicks*TickInterval plus
// ElectionStagger) must fit a time.Duration, and no queue may request an
// unbounded channel allocation. | 配置硬上限。它们保证派生时长与队列分配合理：
// 每个选举窗口（2*ElectionTicks*TickInterval 加 ElectionStagger）必须能放入
// time.Duration，且任何队列都不得请求无界的通道分配。
const (
	maxTickInterval      = time.Hour
	maxElectionTicks     = 1 << 16
	maxHeartbeatTicks    = 1 << 15
	maxElectionStagger   = time.Hour
	maxQueueSize         = 1 << 20
	maxPendingReadsLimit = 1 << 20
	maxInflightMsgsLimit = 1 << 20
	maxInflightBytesLim  = 1 << 30
	maxDuration          = time.Duration(1<<63 - 1)
	// defaultSnapshotAutoChunkBytes is the automatic chunk payload size. It keeps
	// a single snapshot message bounded even when the transport frame limit is
	// larger than the protocol snapshot maximum, so a >4 MiB image can always be
	// delivered. Chunking requires every peer to understand MsgSnapChunk. |
	// defaultSnapshotAutoChunkBytes 是自动分块负载大小。即使传输帧上限大于协议快照
	// 上限，它也让单条快照消息保持有界，使大于 4 MiB 的镜像总能被投递。分块要求所有
	// 对端理解 MsgSnapChunk。
	defaultSnapshotAutoChunkBytes = 4 << 20
	// defaultMaxLogBytes is the default in-memory log budget. It bounds a
	// follower that keeps up with a fast writer or a leader pinned by a slow
	// FSM, while leaving ample room for normal replication windows. |
	// defaultMaxLogBytes 是默认内存日志预算。它约束追赶快速写入者的跟随者或被慢速
	// FSM 拖住的领导者，同时为正常复制窗口留出充足空间。
	defaultMaxLogBytes = 256 << 20
	// maxLogBytesLimit rejects absurd budgets that cannot be backed by memory and
	// would overflow the int64 segment accounting. | maxLogBytesLimit 拒绝无法由内存
	// 支撑且会使 int64 段记账溢出的荒谬预算。
	maxLogBytesLimit = int64(1) << 40
)

// defaults fills unset fields. | defaults 填充未设置的字段。
func (c *Config) defaults() {
	if c.TickInterval <= 0 {
		c.TickInterval = 100 * time.Millisecond
	}
	if c.HeartbeatTicks <= 0 {
		c.HeartbeatTicks = 1
	}
	if c.ElectionTicks <= 0 {
		c.ElectionTicks = 10
	}
	// Negative values are caller errors, not "unset": only the zero value selects
	// a default. validate rejects them after defaults have run. | 负值是调用方
	// 错误而非“未设置”：只有零值选择默认值，validate 会在填充默认值后拒绝负数。
	if c.PreVoteSubsetThreshold == 0 {
		c.PreVoteSubsetThreshold = 16
	}
	if c.PreVoteSubsetExtra == 0 {
		c.PreVoteSubsetExtra = 4
	}
	if c.MaxBatchEntries <= 0 {
		c.MaxBatchEntries = 128
	}
	if c.MaxBatchBytes <= 0 {
		c.MaxBatchBytes = 1 << 20
	}
	if c.MaxProposalBytes <= 0 {
		// Leave room for one entry header inside the default batch budget so the
		// largest accepted proposal is always durably replicable. | 在默认批次预算内
		// 预留一条日志项头的空间，使最大的已接受提案总能被持久复制。
		c.MaxProposalBytes = (1 << 20) - entryOverhead
	}
	if c.MaxLogBytes == 0 {
		c.MaxLogBytes = defaultMaxLogBytes
	}
	if c.MaxInflightMsgs <= 0 {
		c.MaxInflightMsgs = 512
	}
	if c.MaxInflightBytes <= 0 {
		c.MaxInflightBytes = 16 << 20
	}
	if c.MaxInboundBytes <= 0 {
		c.MaxInboundBytes = 256 << 20
	}
	if c.SnapshotEntries == 0 {
		c.SnapshotEntries = 10_000
	}
	if c.SnapshotCatchUpEntries == 0 {
		c.SnapshotCatchUpEntries = 256
	}
	if !c.DisableSnapshotAutoChunk && c.SnapshotAutoChunkBytes == 0 && c.SnapshotChunkBytes == 0 {
		// Auto chunking is the safe default: without it a snapshot larger than
		// the transport frame limit can never be delivered, and the leader would
		// retry the same unencodable image forever. An explicit SnapshotChunkBytes
		// selects the chunk size instead; an image that cannot fit one frame is
		// still split so it remains deliverable. | 自动分块是安全默认：没有它，大于
		// 传输帧上限的快照永远无法投递，领导者会永久重试同一份无法编码的镜像。显式
		// SnapshotChunkBytes 会选择分块大小；无法放入单帧的镜像仍会被拆分，以保证可投递。
		c.SnapshotAutoChunkBytes = defaultSnapshotAutoChunkBytes
	}
	if c.ProposalQueue <= 0 {
		c.ProposalQueue = 4096
	}
	if c.MessageQueue <= 0 {
		c.MessageQueue = 8192
	}
	if c.OutboundQueue <= 0 {
		c.OutboundQueue = 8192
	}
	if c.MaxReadBatch == 0 {
		c.MaxReadBatch = 64
	}
}

// validate checks hard requirements. | validate 检查硬性要求。
func (c *Config) validate() error {
	if c.ID == 0 {
		return errs.Detail(ErrInvalidConfig, "ID must be non-zero")
	}
	if c.Storage == nil {
		return errs.Detail(ErrInvalidConfig, "Storage is required")
	}
	if c.FSM == nil {
		return errs.Detail(ErrInvalidConfig, "FSM is required")
	}
	if c.ElectionTicks <= c.HeartbeatTicks {
		return errs.Detail(ErrInvalidConfig, "ElectionTicks must exceed HeartbeatTicks")
	}
	if c.TickInterval <= 0 {
		return errs.Detail(ErrInvalidConfig, "TickInterval must be positive")
	}
	if c.TickInterval > maxTickInterval {
		return errs.Detail(ErrInvalidConfig, "TickInterval %s exceeds limit %s",
			c.TickInterval, maxTickInterval)
	}
	if c.HeartbeatTicks > maxHeartbeatTicks {
		return errs.Detail(ErrInvalidConfig, "HeartbeatTicks %d exceeds limit %d",
			c.HeartbeatTicks, maxHeartbeatTicks)
	}
	if c.ElectionTicks > maxElectionTicks {
		return errs.Detail(ErrInvalidConfig, "ElectionTicks %d exceeds limit %d",
			c.ElectionTicks, maxElectionTicks)
	}
	if c.ElectionStagger < 0 || c.ElectionStagger > maxElectionStagger {
		return errs.Detail(ErrInvalidConfig, "ElectionStagger %s outside [0, %s]",
			c.ElectionStagger, maxElectionStagger)
	}
	if c.PreVoteSubsetThreshold < 0 {
		return errs.Detail(ErrInvalidConfig, "PreVoteSubsetThreshold %d must not be negative",
			c.PreVoteSubsetThreshold)
	}
	if c.PreVoteSubsetExtra < 0 {
		return errs.Detail(ErrInvalidConfig, "PreVoteSubsetExtra %d must not be negative",
			c.PreVoteSubsetExtra)
	}
	// The full election window must fit time.Duration: a leader may add the
	// deterministic stagger on top of 2*ElectionTicks*TickInterval. Both factors
	// are bounded above, so the multiplication itself cannot overflow here. |
	// 完整选举窗口必须能放入 time.Duration：领导者可能在 2*ElectionTicks*TickInterval
	// 之上叠加确定性 stagger。两个因子都已受上限约束，因此此处的乘法本身不会溢出。
	if base := time.Duration(c.ElectionTicks) * c.TickInterval * 2; base <= 0 ||
		base > maxDuration-c.ElectionStagger {
		return errs.Detail(ErrInvalidConfig, "election window 2*%d*%s + %s exceeds time.Duration",
			c.ElectionTicks, c.TickInterval, c.ElectionStagger)
	}
	if c.MaxReadBatch < 1 || c.MaxReadBatch > 255 {
		return errs.Detail(ErrInvalidConfig, "MaxReadBatch %d outside [1, 255]",
			c.MaxReadBatch)
	}
	if c.MaxPendingReads < 0 || c.MaxPendingReads > maxPendingReadsLimit {
		return errs.Detail(ErrInvalidConfig, "MaxPendingReads %d outside [0, %d]",
			c.MaxPendingReads, maxPendingReadsLimit)
	}
	if c.ProposalBatchDelay < 0 || c.ProposalBatchDelay > 5*time.Millisecond {
		return errs.Detail(ErrInvalidConfig, "ProposalBatchDelay %s outside [0, 5ms]",
			c.ProposalBatchDelay)
	}
	if c.PersistBatchDelay < 0 {
		return errs.Detail(ErrInvalidConfig, "PersistBatchDelay %s must not be negative",
			c.PersistBatchDelay)
	}
	if c.ProposalQueue < 1 || c.ProposalQueue > maxQueueSize {
		return errs.Detail(ErrInvalidConfig, "ProposalQueue %d outside [1, %d]",
			c.ProposalQueue, maxQueueSize)
	}
	if c.MaxInboundBytes < 1 || c.MaxInboundBytes > 8<<30 {
		return errs.Detail(ErrInvalidConfig, "MaxInboundBytes %d outside [1, %d]",
			c.MaxInboundBytes, int64(8<<30))
	}
	if c.MessageQueue < 1 || c.MessageQueue > maxQueueSize {
		return errs.Detail(ErrInvalidConfig, "MessageQueue %d outside [1, %d]",
			c.MessageQueue, maxQueueSize)
	}
	if c.OutboundQueue < 1 || c.OutboundQueue > maxQueueSize {
		return errs.Detail(ErrInvalidConfig, "OutboundQueue %d outside [1, %d]",
			c.OutboundQueue, maxQueueSize)
	}
	if c.MaxInflightMsgs > maxInflightMsgsLimit {
		return errs.Detail(ErrInvalidConfig, "MaxInflightMsgs %d exceeds limit %d",
			c.MaxInflightMsgs, maxInflightMsgsLimit)
	}
	if c.MaxInflightBytes > maxInflightBytesLim {
		return errs.Detail(ErrInvalidConfig, "MaxInflightBytes %d exceeds limit %d",
			c.MaxInflightBytes, maxInflightBytesLim)
	}
	if c.MaxProposalBytes > maxEntryBytes {
		return errs.Detail(ErrInvalidConfig, "MaxProposalBytes %d exceeds wire entry limit %d",
			c.MaxProposalBytes, maxEntryBytes)
	}
	if c.MaxLogBytes < 0 {
		return errs.Detail(ErrInvalidConfig, "MaxLogBytes %d must not be negative",
			c.MaxLogBytes)
	}
	if c.MaxLogBytes > maxLogBytesLimit {
		return errs.Detail(ErrInvalidConfig, "MaxLogBytes %d exceeds limit %d",
			c.MaxLogBytes, maxLogBytesLimit)
	}
	if c.MaxLogEntries > maxSafeCounter {
		return errs.Detail(ErrInvalidConfig, "MaxLogEntries %d exceeds counter bound %d",
			c.MaxLogEntries, maxCounter)
	}
	if c.MaxBatchEntries > 1<<20 {
		return errs.Detail(ErrInvalidConfig, "MaxBatchEntries %d exceeds safety limit", c.MaxBatchEntries)
	}
	if c.MaxBatchBytes > maxEntryBytes {
		// The receiver refuses an AppendEntries whose entry payload exceeds
		// maxEntryBytes; a larger sender budget would permanently stall followers.
		// | 接收方拒绝日志负载超过 maxEntryBytes 的 AppendEntries；更大的发送预算会让
		// 跟随者永久无法追平。
		return errs.Detail(ErrInvalidConfig, "MaxBatchBytes %d exceeds wire entry limit %d",
			c.MaxBatchBytes, maxEntryBytes)
	}
	if c.MaxBatchBytes < c.MaxProposalBytes+entryOverhead {
		// Every accepted proposal must fit one AppendEntries including its entry
		// header. With equal default limits the largest proposals would be sent
		// once and then dropped by the receiver's byte budget forever. | 每个被接受的
		// 提案必须连同日志项头一起放入单条 AppendEntries。默认上限相等时，最大的提案
		// 只会被发送一次，随后永远被接收方的字节预算丢弃。
		return errs.Detail(ErrInvalidConfig,
			"MaxBatchBytes %d must be at least MaxProposalBytes+%d (%d) | MaxBatchBytes 必须至少为 MaxProposalBytes+%d（%d）",
			c.MaxBatchBytes, entryOverhead, c.MaxProposalBytes+entryOverhead, entryOverhead, c.MaxProposalBytes+entryOverhead)
	}
	if c.SnapshotChunkBytes < 0 {
		return errs.Detail(ErrInvalidConfig, "SnapshotChunkBytes %d must not be negative",
			c.SnapshotChunkBytes)
	}
	if c.SnapshotChunkBytes > maxSnapshotBytes {
		return errs.Detail(ErrInvalidConfig, "SnapshotChunkBytes %d exceeds wire snapshot limit %d",
			c.SnapshotChunkBytes, maxSnapshotBytes)
	}
	if c.MaxSnapshotReceiveBytes < 0 || c.MaxSnapshotReceiveBytes > maxSnapshotBytes {
		return errs.Detail(ErrInvalidConfig, "MaxSnapshotReceiveBytes %d outside [0, %d]",
			c.MaxSnapshotReceiveBytes, maxSnapshotBytes)
	}
	if c.SnapshotAutoChunkBytes < 0 {
		return errs.Detail(ErrInvalidConfig, "SnapshotAutoChunkBytes must not be negative")
	}
	if c.SnapshotAutoChunkBytes > maxSnapshotBytes {
		return errs.Detail(ErrInvalidConfig, "SnapshotAutoChunkBytes %d exceeds wire snapshot limit %d",
			c.SnapshotAutoChunkBytes, maxSnapshotBytes)
	}
	if c.DisableSnapshotAutoChunk && c.SnapshotAutoChunkBytes > 0 {
		return errs.Detail(ErrInvalidConfig,
			"DisableSnapshotAutoChunk conflicts with SnapshotAutoChunkBytes")
	}
	if c.SnapshotJitter < 0 || c.SnapshotJitter > 50 {
		return errs.Detail(ErrInvalidConfig, "SnapshotJitter %d outside [0, 50]", c.SnapshotJitter)
	}
	if c.Join && c.ForceNewCluster {
		return errs.Detail(ErrInvalidConfig, "Join and ForceNewCluster are mutually exclusive")
	}
	seenID := make(map[NodeID]struct{}, len(c.Peers)+1)
	for _, p := range c.Peers {
		if p.ID == 0 {
			return errs.Detail(ErrInvalidConfig, "peer ID must be non-zero")
		}
		if _, ok := seenID[p.ID]; ok {
			return errs.Detail(ErrInvalidConfig, "duplicate peer ID %d", p.ID)
		}
		seenID[p.ID] = struct{}{}
	}
	// Peer addresses are only transport seeds when storage already holds a
	// configuration. A historical cluster may legitimately contain duplicate
	// canonical addresses from before uniqueness was enforced; rejecting them
	// here would make an upgrade unable to start. New clusters still reject
	// duplicates in bootstrap, and live membership changes always check. |
	// 存储已有配置时，Peers 地址只是传输种子。历史集群可能包含在唯一性校验加入
	// 之前的重复规范地址；在此拒绝会让升级后无法启动。新集群仍由 bootstrap 拒绝
	// 重复地址，运行期成员变更也始终校验。
	return nil
}

// validateNewClusterPeers rejects duplicate canonical addresses for a
// brand-new bootstrap. It is deliberately separate from Config.validate so
// historical Config.Peers seeds can still open an existing cluster; the
// operator can repair an old duplicate with UpdateNodeAddress after startup. |
// validateNewClusterPeers 拒绝全新引导中的重复规范地址。它有意与
// Config.validate 分离，使历史 Config.Peers 种子仍能打开既有集群；运维可在启动后
// 用 UpdateNodeAddress 修复旧重复地址。
func validateNewClusterPeers(peers []Peer) error {
	seen := make(map[string]NodeID, len(peers))
	for _, p := range peers {
		if p.Addr == "" {
			continue
		}
		key := canonicalPeerAddr(p.Addr)
		if key == "" {
			continue
		}
		if other, ok := seen[key]; ok {
			return errs.Detail(ErrInvalidConfig,
				"duplicate peer address %q for nodes %d and %d | 节点 %d 与 %d 的地址 %q 重复",
				p.Addr, other, p.ID, other, p.ID, p.Addr)
		}
		seen[key] = p.ID
	}
	return nil
}

// electionTimeoutTicks draws a timeout in [ElectionTicks, 2*ElectionTicks).
// | electionTimeoutTicks 在 [ElectionTicks, 2*ElectionTicks) 内抽取超时。
func (c *Config) electionTimeoutTicks() int {
	return c.ElectionTicks + int(fastrand()%uint64(c.ElectionTicks))
}

// pendingReadLimit returns the configured or capacity-derived parked-read
// bound. | pendingReadLimit 返回配置的或按容量推导的暂存读上限。
func (c *Config) pendingReadLimit() int {
	if c.MaxPendingReads > 0 {
		return c.MaxPendingReads
	}
	limit := c.MessageQueue / 8
	if limit < 256 {
		limit = 256
	}
	if limit > 4096 {
		limit = 4096
	}
	return limit
}

// electionTimeout returns the current wall-clock timeout estimate. | electionTimeout
// 返回当前墙钟超时估计。
func (c *Config) electionTimeout() time.Duration {
	return time.Duration(c.ElectionTicks*2) * c.TickInterval
}
