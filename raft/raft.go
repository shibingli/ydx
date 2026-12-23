package raft

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/errs"
	ydlog "github.com/shibingli/ydx/log"
)

// Node is one Raft replica. Create it with New; it starts immediately. All
// exported methods are safe for concurrent use except Close, which must not be
// called from a callback running on the Raft event loop. A successfully created
// Node owns its Storage and Transport: Close releases both exactly once. | Node
// 是一个 Raft 副本。用 New 创建后立即启动。除 Close 外所有导出方法都可并发使用；
// Close 不得在 Raft 事件循环的回调中调用。成功创建的 Node 拥有其 Storage 与
// Transport：Close 恰好释放两者一次。
type Node struct {
	futurePool   sync.Pool
	proposalPool sync.Pool

	leaseUntil       time.Time
	electionDeadline time.Time
	// transferLeaseBlocked suppresses new leader leases once a TimeoutNow was
	// sent in this leadership term. The transferee may campaign without
	// pre-vote even after the transfer is aborted, so the old leader must not
	// publish a lease that could serve stale reads. | transferLeaseBlocked 在
	// 本领导任期发送过 TimeoutNow 后抑制新的领导租约。即使转移被中止，目标仍可能
	// 跳过预投票竞选，因此原领导者不得发布可能返回过期读的租约。
	transferLeaseBlocked bool
	// forceCampaign marks the next election as a leadership-transfer request so
	// voters that still hold a leader lease accept it. | forceCampaign 标记下一次
	// 选举来自领导权转移，使仍持有领导租约的投票者接受它。
	forceCampaign bool
	storage       Storage
	transport     Transport
	fsm           FSM
	closeErr      error
	fatalErr      error

	logger  *ydlog.Logger
	metrics *metrics
	futures *futureStore

	// Channels. Sizes come from Config. | 通道；大小来自 Config。
	recvCh          chan *Message
	controlCh       chan *Message
	priorityCh      chan *Message
	proposals       *proposalQueue
	readCh          chan *readRequest
	tickCh          chan struct{}
	outCh           chan outboundBatch
	readBatchCh     chan forwardedRead
	persistNotify   chan struct{}
	persistAckCh    chan persistAck
	hardStateNotify chan struct{}
	hardStateAckCh  chan hardStateAck
	snapshotReadyCh chan snapshotReady
	snapshotFileCh  chan snapshotFileResult
	snapshotStageCh chan snapshotStageRequest
	snapshotConfCh  chan *snapshotConfRequest
	snapshotLoadCh  chan snapshotLoadRequest
	// snapshotChunkReadyCh wakes the event loop when a prefetch worker has a
	// chunk ready to send. It carries no payload, only the transfer identity. |
	// snapshotChunkReadyCh 在预取协程有可发送分块时唤醒事件循环；只携带传输身份，
	// 不携带负载。
	snapshotChunkReadyCh chan *snapshotChunkPrefetch
	snapshotCh           chan *snapshotRequest
	campaignCh           chan *campaignRequest
	transferCh           chan *transferRequest
	statusCh             chan chan Status
	fatalCh              chan error
	stopCh               chan struct{}
	doneCh               chan struct{}
	closeDoneCh          chan struct{}
	applyQueue           *applyQueue
	applyProgressCh      chan struct{}
	applySnapshotCh      chan *snapshotRequest
	applyDoneCh          chan struct{}
	snapshotDoneCh       chan struct{}

	appliedNotify     *appliedNotifier
	remoteReads       *remoteReadStore
	log               *raftLog
	conf              *membership
	confBase          *membership
	progress          map[NodeID]*progress
	votes             map[NodeID]bool
	preVotes          map[NodeID]bool
	preVoteSent       map[NodeID]struct{}
	preVotePending    map[NodeID]struct{}
	pendingConf       *pendingConf
	latestSnapshot    *Snapshot
	activeSnapshotReq *snapshotRequest
	readRound         *readRound
	incomingSnapshot  *incomingSnapshot

	// Event-loop state. | 事件循环状态。
	electionTimer     *time.Timer
	electionRankConf  *membership
	persistQueue      []*persistRequest
	hardStateQueue    []hardStateRequest
	preVoteRemaining  []NodeID
	pendingReads      []*readRequest
	pendingRemoteRead []remoteReadResponse
	confHistory       []confVersion
	transferWaiters   []chan error
	pendingRemoval    []NodeID
	snapshotWaiters   []chan error
	pending           []deferredAction
	// pendingHardState holds protocol actions gated on the dedicated hard-state
	// writer. It is separate from pending so an out-of-order WAL acknowledgement
	// can never release an action whose term or vote is not yet durable. |
	// pendingHardState 保存等待专用硬状态写协程的协议动作。它与 pending 分开，使乱序
	// 到达的 WAL 确认绝不可能放行任期或选票尚未持久化的动作。
	pendingHardState []deferredAction
	outBuf           []Message
	outCtrlBuf       []Message
	outDataBuf       []Message
	scratch          []uint64
	campaignWaiters  []chan error
	preVoteReq       Message
	cfg              Config
	wg               sync.WaitGroup

	preVoteExpandTick uint64
	pendingReadLimit  int

	id           NodeID
	group        GroupID
	termAtomic   atomic.Uint64
	leaderAtomic atomic.Uint64
	commitAtomic atomic.Uint64
	applied      atomic.Uint64
	// commitNotifyPending coalesces every commit advance in one event-loop pass
	// into a single heartbeat broadcast per follower. | commitNotifyPending 把单个
	// 事件循环批次内的所有提交推进合并为每个跟随者一次心跳广播。
	commitNotifyPending bool
	lastSnapshot        atomic.Uint64
	remoteReadSeq       atomic.Uint64
	// inboundBytes counts payload bytes queued for durability but not yet
	// written, bounding memory retained on behalf of peers. | inboundBytes 统计已
	// 排队但尚未写入的负载字节，约束代表对端保留的内存。
	inboundBytes atomic.Int64
	// recvBytes counts payload bytes of decoded messages still waiting in the
	// control, priority, or ordinary receive lanes. Together with inboundBytes
	// and the apply queue's byte cap it closes the gap where MessageQueue entries
	// were bounded only by count. | recvBytes 统计仍等待在控制、优先级或普通接收
	// 通道中的已解码消息负载字节。它与 inboundBytes 及 apply 队列字节上限共同消除
	// MessageQueue 仅按条数约束的缺口。
	recvBytes atomic.Int64
	// leaseDeadline publishes the current leader lease to client goroutines.
	// It is nil unless a quorum round has confirmed the latest heartbeat after
	// the current term committed and no leadership transfer is active. |
	// leaseDeadline 向客户端协程发布当前领导租约。只有当前任期已提交且没有进行中的
	// 领导权转移时，法定人数轮次确认最新心跳后才会非 nil。
	leaseDeadline  atomic.Pointer[time.Time]
	remoteEpoch    uint64
	term           uint64
	vote           NodeID
	leader         NodeID
	committed      uint64
	sentApplied    uint64
	persistedIndex uint64
	// logEpoch increments whenever the log is replaced by a snapshot. Persist
	// callbacks captured before that replacement must not advance persistedIndex
	// or acknowledge entries the snapshot discarded. | logEpoch 在日志被快照替换时
	// 递增。替换前捕获的持久化回调不得推进 persistedIndex，也不得确认已被快照丢弃
	// 的日志项。
	logEpoch uint64
	// durableSnapshotIndex is the highest snapshot base whose image and marker
	// are durable locally. A retried InstallSnapshot may be acknowledged from
	// this index without another write. | durableSnapshotIndex 是本地镜像与标记
	// 已持久化的最高快照基点；重试的 InstallSnapshot 可在该索引以内直接确认而无需
	// 再次写入。
	durableSnapshotIndex uint64
	// installingSnapshotIndex is the base of a snapshot whose image/marker write
	// is still in flight. Duplicate MsgSnap must wait for that write's response
	// instead of acknowledging the base early. | installingSnapshotIndex 是镜像/
	// 标记仍在写入的快照基点；重复 MsgSnap 必须等待该写入的响应，而不是提前确认。
	installingSnapshotIndex uint64
	// persistPendingIndex is the highest log index covered by an append
	// persistence request already queued for the persist loop. A leader retries
	// an append when its acknowledgement is delayed; those retries are already
	// covered by the queued write and must not enqueue duplicate durable writes. |
	// persistPendingIndex 是已排入持久化队列的追加请求覆盖的最高日志索引。确认被
	// 延迟时 leader 会重试追加；这些重试已被排队写入覆盖，不得重复排入持久化写。
	persistPendingIndex uint64
	confBaseIndex       uint64
	jointIndex          uint64
	electionElapsed     int
	heartbeatElapsed    int
	electionTimeout     int
	leadTransferee      NodeID
	transferElapsed     int
	leaveIndex          uint64
	removalIndex        uint64
	readSeq             uint64
	readPos             uint64
	readAckScratch      []uint64
	tickCount           uint64
	termStartIndex      uint64
	appliedTerm         uint64
	persistSeq          uint64
	hardStateSeq        uint64
	outControls         int

	// Config-derived hot fields. | 由配置导出的热字段。
	tickInterval           time.Duration
	heartbeatTicks         int
	electionTicks          int
	maxBatchEntries        int
	maxBatchBytes          int
	maxProposalBytes       int
	proposalBatchDelay     time.Duration
	maxInflightMsgs        int
	maxInflightBytes       int
	snapshotEntries        uint64
	snapshotCatchUp        uint64
	snapshotChunkBytes     int
	snapshotAutoChunkBytes int
	maxSnapshotReceive     int64
	persistLatency         atomic.Int64
	// snapshotChunkPlan caches the fixed header/configuration overhead and chunk
	// limit for the image being transferred. | snapshotChunkPlan 缓存正在传输镜像的
	// 固定头部/配置开销与分块上限。
	snapshotChunkPlan snapshotChunkPlan
	// snapshotChunkOverhead optionally overrides the per-transfer overhead
	// computation; tests use it to count ConfState encodings. | snapshotChunkOverhead
	// 可选地覆盖每次传输的开销计算；测试用它统计 ConfState 编码次数。
	snapshotChunkOverhead func(ConfState) int
	// snapshotChunkLoad optionally overrides the chunk read used by the prefetch
	// worker; tests use it to gate or slow a read. It must be set before the
	// first chunked transfer starts. | snapshotChunkLoad 可选地覆盖预取协程使用的
	// 分块读取；测试用它阻塞或放慢读取。必须在首次分块传输开始前设置。
	snapshotChunkLoad func(*Snapshot, uint64, int) ([]byte, error)
	// snapshotLoadPending tracks peers whose whole-image file load is in flight.
	// | snapshotLoadPending 跟踪整镜像文件加载仍在进行的对端。
	snapshotLoadPending map[NodeID]snapshotLoadKey

	electionRank  int
	closeOnce     sync.Once
	stopOnce      sync.Once
	persistMu     sync.Mutex
	hardStateMu   sync.Mutex
	fatalMu       sync.Mutex
	persistFailed atomic.Bool

	stopped atomic.Bool

	stateAtomic    atomic.Uint32
	transferActive atomic.Bool

	immediateStore     bool
	immediateTransport bool
	hardStateAsync     bool

	state           State
	transferSent    bool
	snapshotting    bool
	autoCampaign    bool
	selfVoteDurable bool
}

// confVersion records the membership produced by one log entry. | confVersion 记录
// 一条日志项产生的成员配置。
type confVersion struct {
	conf       *membership
	index      uint64
	jointIndex uint64
}

// proposal is one client or internal write. | proposal 是一次客户端或内部写请求。
type proposal struct {
	conf   *ConfChange
	future *Future
	data   []byte
}

// readRequest asks for a linearizable read index. The position is assigned when
// the read enters the leader's event loop; a heartbeat acknowledgement can only
// satisfy reads whose position it has actually confirmed. |
// readRequest 请求线性一致读索引。位置在读取进入领导者事件循环时分配；心跳确认只能
// 满足它真正确认过的位置的读请求。
type readRequest struct {
	done chan readResult
	pos  uint64
}

// readResult is the outcome of ReadIndex. | readResult 是 ReadIndex 的结果。
type readResult struct {
	err   error
	index uint64
}

// campaignRequest forces an election. | campaignRequest 强制发起选举。
type campaignRequest struct {
	done chan error
}

// transferRequest asks the leader to hand over to target. | transferRequest 请求领导
// 者将领导权交给 target。
type transferRequest struct {
	done   chan error
	target NodeID
}

// outboundBatch is handed to the sender goroutine. | outboundBatch 交给发送协程。
type outboundBatch struct {
	msgs []Message
}

// pendingConf tracks an in-flight membership change. | pendingConf 跟踪进行中的成员
// 变更。
type pendingConf struct {
	future       *Future
	change       ConfChange
	initialIndex uint64
	leaveIndex   uint64
	resolved     bool
}

// newProposal copies data and wraps it in a new future. | newProposal 复制数据并包装
// 成带新 Future 的提案。
func newProposal(data []byte, owned bool) *proposal {
	return newProposalWithFuture(data, owned, newFuture(0, 0))
}

// newProposalWithFuture copies data and wraps it with f. | newProposalWithFuture
// 复制数据并用 f 包装提案。
func newProposalWithFuture(data []byte, owned bool, f *Future) *proposal {
	if !owned && data != nil {
		data = append([]byte(nil), data...)
	}
	return &proposal{data: data, future: f}
}

// allocProposal returns a proposal, optionally from the synchronous-proposal
// pool. | allocProposal 返回提案，可选地从同步提案池中复用。
func (n *Node) allocProposal(data []byte, owned bool, f *Future, reuse bool) *proposal {
	var p *proposal
	if reuse {
		if v := n.proposalPool.Get(); v != nil {
			p = v.(*proposal)
		}
	}
	if p == nil {
		p = &proposal{}
	}
	if !owned && data != nil {
		data = append([]byte(nil), data...)
	}
	p.data = data
	p.conf = nil
	p.future = f
	return p
}

// releaseProposal clears and recycles a proposal whose outcome is known.
// | releaseProposal 清空并回收结果已知的提案。
func (n *Node) releaseProposal(p *proposal) {
	if p == nil {
		return
	}
	p.data = nil
	p.conf = nil
	p.future = nil
	n.proposalPool.Put(p)
}

// controlQueueSize returns the high-priority queue capacity. Control traffic is
// periodic and small; a fraction of the data queue keeps it independent of a
// saturated replication backlog. | controlQueueSize 返回高优先级队列容量。控制
// 流量周期性且很小；取数据队列的一部分即可让它在复制积压饱和时保持独立。
func controlQueueSize(messageQueue int) int {
	size := messageQueue / 8
	if size < 256 {
		size = 256
	}
	return size
}

// priorityQueueSize returns the read/acknowledgement lane capacity. It is a
// quarter of the data lane with a 512-entry floor: enough to absorb the
// per-follower pipeline window of a large cluster while remaining a small,
// bounded allocation. The lane never blocks the event loop; a full queue drops
// with the ordinary dropped-message counter. | priorityQueueSize 返回读/确认通道
// 容量。它是数据通道容量的四分之一，下限 512：足以吸收大集群中每跟随者的流水线
// 窗口，同时保持小而固定的分配。该通道绝不阻塞事件循环；队列满时按普通丢弃消息
// 计数丢弃。
func priorityQueueSize(messageQueue int) int {
	size := messageQueue / 4
	if size < 512 {
		size = 512
	}
	return size
}

// New creates and starts a node. Recovery, bootstrap and FSM restore happen
// before the first caller receives the node.
//
// Ownership: New takes ownership of cfg.Storage and cfg.Transport only when it
// returns a non-nil Node. On every error path the caller retains ownership and
// must Close both values itself, even though New may already have mutated the
// storage through Load, bootstrap or a partial recovery. New never closes a
// caller-supplied Storage or Transport on failure; only a transport it built
// internally (RDMA) is closed. Node.Close closes the owned storage and
// transport exactly once. | New 创建并启动节点。恢复、引导与 FSM 还原都在返回节点前
// 完成。
//
// 所有权：New 仅在返回非空 Node 时取得 cfg.Storage 与 cfg.Transport 的所有权。任何
// 错误路径下调用方保留所有权，必须自行 Close 两者，即使 New 可能已通过 Load、引导或
// 部分恢复修改了存储。New 在失败时绝不关闭调用方提供的 Storage 或 Transport；只关闭
// 它内部构建的 RDMA 传输。Node.Close 恰好关闭一次已取得所有权的存储与传输。
func New(cfg Config) (*Node, error) {
	cfg.defaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	// Reject an obviously unusable multi-node transport before Load/recover can
	// bootstrap or mutate storage. Without this a failed New leaves a fresh
	// single-voter bootstrap behind. | 在 Load/recover 可能引导或修改存储前拒绝明显
	// 不可用的多节点传输；否则失败的 New 会留下一个全新的单投票成员引导状态。
	if cfg.Transport == nil && !cfg.RDMA && len(cfg.Peers) > 1 {
		return nil, errs.Detail(ErrInvalidConfig, "Transport is required for a multi-node cluster")
	}
	if limiter, ok := cfg.Transport.(interface{ FrameLimit() int64 }); ok {
		if limit := limiter.FrameLimit(); limit > 0 && int64(cfg.MaxBatchBytes) > limit {
			// One AppendEntries batch larger than a frame can never be encoded;
			// the leader would retry the same oversized batch forever. | 单批
			// AppendEntries 超过帧上限时永远无法编码，领导者会永久重试同一超大批次。
			return nil, errs.Detail(ErrInvalidConfig,
				"MaxBatchBytes %d exceeds transport frame limit %d | MaxBatchBytes %d 超过传输帧上限 %d",
				cfg.MaxBatchBytes, limit, cfg.MaxBatchBytes, limit)
		}
		if limit := limiter.FrameLimit(); limit > 0 {
			// MaxBatchBytes counts entry payload/header bytes only. The encoded
			// frame adds its header, auth metadata, HMAC, the message count and one
			// length prefix per entry. A budget equal to the frame limit therefore
			// encodes larger than the limit and the follower stalls forever. |
			// MaxBatchBytes 只统计日志项负载/头字节。编码帧还要加帧头、认证元数据、
			// HMAC、消息计数与每条日志项的长度前缀。预算等于帧上限时编码结果会超限，
			// 跟随者永久停滞。
			overhead := int64(proposalFrameOverhead) + int64(cfg.MaxBatchEntries)*16
			if int64(cfg.MaxBatchBytes)+overhead > limit {
				return nil, errs.Detail(ErrInvalidConfig,
					"MaxBatchBytes %d plus framing overhead %d exceeds transport frame limit %d | MaxBatchBytes %d 加帧开销 %d 超过传输帧上限 %d",
					cfg.MaxBatchBytes, overhead, limit, cfg.MaxBatchBytes, overhead, limit)
			}
		}
		if limit := limiter.FrameLimit(); limit > 0 &&
			int64(cfg.MaxProposalBytes)+proposalFrameOverhead > limit {
			// A single accepted proposal must also fit one frame. Otherwise the
			// proposal enters the log, every send drops the oversized batch, and its
			// Future never completes while the entry pins log memory. | 单条已接受提案
			// 也必须能放入一帧；否则提案进入日志后每次发送都会丢弃超大批次，其 Future
			// 永远无法完成，日志项还会长期占用内存。
			return nil, errs.Detail(ErrInvalidConfig,
				"MaxProposalBytes %d plus framing exceeds transport frame limit %d | MaxProposalBytes %d 加帧开销超过传输帧上限 %d",
				cfg.MaxProposalBytes, limit, cfg.MaxProposalBytes, limit)
		}
	}
	// Build the RDMA transport before Load/recover. Invalid RDMA options must not
	// leave a freshly bootstrapped log behind. | 在 Load/recover 前构建 RDMA 传输。
	// 无效的 RDMA 选项不得留下全新引导的日志。
	var builtTransport Transport
	if cfg.Transport == nil && cfg.RDMA {
		transport, err := NewRDMATransport(cfg.RDMAOptions)
		if err != nil {
			return nil, err
		}
		builtTransport = transport
		cfg.Transport = transport
	}
	rec, err := cfg.Storage.Load()
	if err != nil {
		if builtTransport != nil {
			_ = builtTransport.Close()
		}
		return nil, errs.Wrap(err, ErrStorage)
	}
	maxSnapshotReceive := cfg.MaxSnapshotReceiveBytes
	if maxSnapshotReceive <= 0 {
		maxSnapshotReceive = maxSnapshotBytes
	}
	n := &Node{
		cfg:                    cfg,
		id:                     cfg.ID,
		group:                  cfg.Group,
		storage:                cfg.Storage,
		fsm:                    cfg.FSM,
		logger:                 cfg.Logger,
		metrics:                newMetrics(),
		futures:                newFutureStore(),
		appliedNotify:          newAppliedNotifier(),
		remoteReads:            newRemoteReadStore(),
		remoteEpoch:            newRemoteReadEpoch(),
		recvCh:                 make(chan *Message, cfg.MessageQueue),
		controlCh:              make(chan *Message, controlQueueSize(cfg.MessageQueue)),
		priorityCh:             make(chan *Message, priorityQueueSize(cfg.MessageQueue)),
		proposals:              newProposalQueue(cfg.ProposalQueue),
		readCh:                 make(chan *readRequest, 256),
		tickCh:                 make(chan struct{}, 1),
		readBatchCh:            makeReadBatchChannel(&cfg),
		outCh:                  make(chan outboundBatch, cfg.OutboundQueue),
		persistNotify:          make(chan struct{}, 1),
		persistAckCh:           make(chan persistAck, 256),
		hardStateNotify:        make(chan struct{}, 1),
		hardStateAckCh:         make(chan hardStateAck, 256),
		snapshotReadyCh:        make(chan snapshotReady, 16),
		snapshotFileCh:         make(chan snapshotFileResult, 16),
		snapshotStageCh:        make(chan snapshotStageRequest, 1),
		snapshotLoadCh:         make(chan snapshotLoadRequest, 16),
		snapshotChunkReadyCh:   make(chan *snapshotChunkPrefetch, 64),
		snapshotConfCh:         make(chan *snapshotConfRequest, 16),
		snapshotCh:             make(chan *snapshotRequest, 16),
		campaignCh:             make(chan *campaignRequest, 16),
		transferCh:             make(chan *transferRequest, 16),
		statusCh:               make(chan chan Status, 16),
		fatalCh:                make(chan error, 1),
		stopCh:                 make(chan struct{}),
		doneCh:                 make(chan struct{}),
		closeDoneCh:            make(chan struct{}),
		applyProgressCh:        make(chan struct{}, 1),
		applySnapshotCh:        make(chan *snapshotRequest, 16),
		applyDoneCh:            make(chan struct{}),
		snapshotDoneCh:         make(chan struct{}, 1),
		progress:               make(map[NodeID]*progress),
		snapshotLoadPending:    make(map[NodeID]snapshotLoadKey),
		votes:                  make(map[NodeID]bool),
		preVotes:               make(map[NodeID]bool),
		scratch:                make([]uint64, 0, 16),
		tickInterval:           cfg.TickInterval,
		heartbeatTicks:         cfg.HeartbeatTicks,
		electionTicks:          cfg.ElectionTicks,
		maxBatchEntries:        cfg.MaxBatchEntries,
		maxBatchBytes:          cfg.MaxBatchBytes,
		maxProposalBytes:       cfg.MaxProposalBytes,
		proposalBatchDelay:     cfg.ProposalBatchDelay,
		maxInflightMsgs:        cfg.MaxInflightMsgs,
		maxInflightBytes:       cfg.MaxInflightBytes,
		snapshotEntries:        cfg.SnapshotEntries,
		snapshotCatchUp:        cfg.SnapshotCatchUpEntries,
		snapshotChunkBytes:     cfg.SnapshotChunkBytes,
		snapshotAutoChunkBytes: cfg.SnapshotAutoChunkBytes,
		maxSnapshotReceive:     maxSnapshotReceive,
		pendingReadLimit:       cfg.pendingReadLimit(),
	}
	n.applyQueue = newApplyQueue(cfg.MaxInboundBytes)
	n.autoCampaign = false
	// Recovery arms this timer for every path that has a membership; a Join
	// node with empty storage keeps it stopped until it is added. | 恢复会为所有
	// 有成员配置的路径启动该定时器；空存储的 Join 节点保持停止，直到被加入。
	n.electionTimer = time.NewTimer(time.Hour)
	n.electionTimer.Stop()
	success := false
	defer func() {
		if !success {
			n.stopElectionTimer()
		}
	}()
	if err := n.recover(rec); err != nil {
		// Caller-supplied storage/transport stay owned by the caller on failure.
		// Only the internally built RDMA transport is released. | 失败时调用方提供的
		// 存储/传输仍归调用方所有；只释放内部构建的 RDMA 传输。
		if builtTransport != nil {
			_ = builtTransport.Close()
		}
		return nil, err
	}
	if cfg.ForceNewCluster {
		if err := n.forceNewCluster(); err != nil {
			if builtTransport != nil {
				_ = builtTransport.Close()
			}
			return nil, err
		}
	}
	if n.cfg.Transport == nil {
		if !n.singleVoter() {
			return nil, errs.Detail(ErrInvalidConfig, "Transport is required for a multi-node cluster")
		}
		n.cfg.Transport = noopTransport{}
	}
	n.transport = n.cfg.Transport
	if st, ok := n.storage.(ImmediateStorage); ok && st.PersistImmediate() {
		n.immediateStore = true
	}
	if tr, ok := n.transport.(ImmediateTransport); ok && tr.SendImmediate() {
		n.immediateTransport = true
	}
	// Only a durable store benefits from moving term/vote off the event loop.
	// An immediate store persists in O(1), so its synchronous path is already
	// cheap and avoids a goroutine handoff. | 只有持久存储才需要把 term/vote 移出
	// 事件循环。立即存储的同步路径本就是 O(1)，无需额外协程交接。
	if _, ok := n.storage.(HardStateStorage); ok && !n.immediateStore {
		n.hardStateAsync = true
	}
	if cfg.Join && len(cfg.Peers) == 0 {
		if addr, ok := n.transport.(PeerAddressTransport); ok && addr.RequiresPeerAddresses() {
			n.logf("warn", "raft Join node has no peer seeds and may never answer the leader | raft Join 节点未配置对端种子，可能永远无法回复领导者",
				ydlog.Uint64("node", uint64(n.id)))
		}
	}
	n.seedPeerAddresses()
	n.updatePeerAddresses()
	var startErr error
	if sink, ok := n.transport.(messageSink); ok {
		startErr = sink.StartSink(n.stepPtr)
	} else {
		startErr = n.transport.Start(n.Step)
	}
	if startErr != nil {
		// A failed Start leaves ownership with the caller, which must Close a
		// caller-supplied transport; an internally built RDMA transport is ours. |
		// Start 失败后所有权仍归调用方，调用方必须关闭自己提供的传输；内部构建的
		// RDMA 传输由 New 关闭。
		if builtTransport != nil {
			_ = builtTransport.Close()
		}
		return nil, errs.Wrap(startErr, ErrInvalidConfig)
	}
	n.autoCampaign = n.singleVoter() && !cfg.Join
	workers := 6
	if n.hardStateAsync {
		workers++
	}
	if n.readBatchCh != nil {
		workers++
	}
	n.wg.Add(workers + 1)
	go n.applyLoop()
	go n.persistLoop()
	go n.senderLoop()
	go n.tickerLoop()
	go n.snapshotLoaderLoop()
	go n.snapshotStageLoop()
	if n.readBatchCh != nil {
		go n.readBatchLoop()
	}
	if n.hardStateAsync {
		go n.hardStateLoop()
	}
	success = true
	go n.run()
	return n, nil
}

// recover rebuilds the in-memory log and configuration. | recover 重建内存日志与配置。
func (n *Node) recover(rec Recovery) error {
	hasState := rec.Snapshot != nil || len(rec.Entries) > 0 || rec.HardState.Term > 0
	if !hasState && !n.cfg.Join {
		return n.bootstrap()
	}
	if !hasState {
		l, err := newLog(nil, nil)
		if err != nil {
			return err
		}
		n.installLog(l)
		n.conf = newMembership(nil, nil, nil)
		n.confBase = n.conf
		n.term = 0
		n.applied.Store(0)
		n.sentApplied = 0
		return nil
	}
	var snap *Snapshot
	if rec.Snapshot != nil {
		// Storage.Load returns an image owned by this recovery. FileStorage keeps
		// it file-backed and streams the payload, so no whole local image is
		// materialized here. | Storage.Load 返回归本次恢复所有的镜像。FileStorage
		// 保持其文件支持并流式读取负载，因此这里不物化整份本地镜像。
		snap = rec.Snapshot
		if err := n.restoreSnapshot(snap); err != nil {
			return err
		}
	}
	// Storage.Load hands over fresh slices (see the Storage contract), so the
	// log can take ownership instead of deep-copying a potentially large tail.
	// | Storage.Load 移交全新的切片（见 Storage 契约），因此日志可直接接管，
	// 无需深拷贝可能很大的尾部。
	l, err := newLog(snap, rec.Entries)
	if err != nil {
		return err
	}
	n.installLog(l)
	n.latestSnapshot = snap
	baseIndex := uint64(0)
	n.confBase = newMembership(nil, nil, nil)
	if snap != nil {
		n.confBase = newMembershipFromState(snap.ConfState)
		baseIndex = snap.Index
	}
	n.confBaseIndex = baseIndex
	n.conf = n.confBase
	if n.conf.joint() {
		n.jointIndex = baseIndex
	}
	if err := n.replayConfig(rec.Entries); err != nil {
		return err
	}
	hs := rec.HardState
	if snap != nil && hs.Term < snap.Term {
		hs.Term = snap.Term
	}
	n.term = hs.Term
	n.vote = hs.Vote
	n.termAtomic.Store(hs.Term)
	n.committed = hs.Commit
	if snap != nil && n.committed < snap.Index {
		n.committed = snap.Index
	}
	if n.committed > l.lastIndex {
		n.committed = l.lastIndex
	}
	n.commitAtomic.Store(n.committed)
	applied := uint64(0)
	if snap != nil {
		applied = snap.Index
		n.durableSnapshotIndex = applied
	}
	n.applied.Store(applied)
	n.lastSnapshot.Store(applied)
	n.sentApplied = applied
	n.persistedIndex = l.lastIndex
	n.persistPendingIndex = n.persistedIndex
	if snap != nil {
		n.appliedTerm = snap.Term
	}
	n.state = StateFollower
	n.stateAtomic.Store(uint32(StateFollower))
	n.resetElection()
	return nil
}

// bootstrap creates the initial configuration entry for a brand-new cluster.
// | bootstrap 为全新集群创建初始配置日志项。
func (n *Node) bootstrap() error {
	if err := validateNewClusterPeers(n.cfg.Peers); err != nil {
		return err
	}
	voters := []NodeID{n.id}
	addrs := make(map[NodeID]string, len(n.cfg.Peers))
	for _, p := range n.cfg.Peers {
		if p.ID != n.id {
			voters = append(voters, p.ID)
		}
		if p.Addr != "" {
			addrs[p.ID] = p.Addr
		}
	}
	slices.Sort(voters)
	voters = slices.Compact(voters)
	conf := newMembership(voters, nil, addrs)
	cs := conf.confState()
	entry := Entry{Index: 1, Term: 1, Type: EntryBootstrap, Data: appendConfState(nil, cs)}
	hs := HardState{Term: 1}
	batch := PersistBatch{HardState: &hs, Entries: []Entry{entry}}
	if err := n.storage.Persist(batch); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	l, err := newLog(nil, []Entry{entry})
	if err != nil {
		return err
	}
	n.installLog(l)
	n.confBase = newMembership(nil, nil, nil)
	n.confBaseIndex = 0
	n.conf = conf
	n.confHistory = []confVersion{{index: 1, conf: conf}}
	n.term = 1
	n.termAtomic.Store(1)
	n.committed = 0
	n.applied.Store(0)
	n.lastSnapshot.Store(0)
	n.sentApplied = 0
	n.persistedIndex = 1
	n.persistPendingIndex = n.persistedIndex
	n.state = StateFollower
	n.stateAtomic.Store(uint32(StateFollower))
	n.resetElection()
	return nil
}

// forceNewCluster rewrites the recovered configuration to this node alone. It is
// the explicit recovery path for a group that permanently lost quorum. The new
// bootstrap entry is persisted together with its hard state before the node
// starts campaigning, so a crash during recovery either keeps the old
// configuration or observes the new one, never a torn mix. | forceNewCluster 把
// 恢复出的配置改写为仅含本节点。它是永久失去法定人数的组的显式恢复路径。新的引导
// 日志项与其硬状态一起持久化后节点才开始竞选，因此恢复期间崩溃要么保留旧配置，要么
// 看到新配置，绝不会出现撕裂混合。
func (n *Node) forceNewCluster() error {
	if n.conf == nil || n.conf.empty() {
		// The normal bootstrap path already creates a single-voter cluster. |
		// 常规引导路径已经创建单投票成员集群。
		return nil
	}
	if !n.conf.isVoter(n.id) {
		return errs.Detail(ErrInvalidConfig,
			"ForceNewCluster requires local node %d to be a voter | ForceNewCluster 要求本地节点 %d 是投票成员", n.id, n.id)
	}
	if n.singleVoter() {
		return nil
	}
	if n.term >= maxCounter || n.log.lastIndex >= maxCounter {
		return errs.Detail(ErrTooLarge, "ForceNewCluster term or index exceeds bound | ForceNewCluster 任期或索引超过上限")
	}
	addr := n.conf.addrs[n.id]
	conf := newMembership([]NodeID{n.id}, nil, nil)
	if addr != "" {
		conf.addrs[n.id] = addr
	}
	entry := Entry{
		Index: n.log.lastIndex + 1,
		Term:  n.term + 1,
		Type:  EntryBootstrap,
		Data:  appendConfState(nil, conf.confState()),
	}
	hs := HardState{Term: entry.Term, Vote: n.id, Commit: entry.Index}
	// Check the in-memory budget before the durable write. A budget rejection
	// must leave neither a persisted bootstrap entry nor a half-applied
	// configuration. | 在持久写之前检查内存预算。预算拒绝既不能留下已持久化的引导
	// 日志项，也不能留下半应用的配置。
	if err := n.log.checkAppend([]Entry{entry}); err != nil {
		return err
	}
	if err := n.storage.Persist(PersistBatch{HardState: &hs, Entries: []Entry{entry}}); err != nil {
		return errs.Wrap(err, ErrStorage)
	}
	if err := n.log.append([]Entry{entry}); err != nil {
		if isLogBudgetError(err) {
			return err
		}
		return errs.Wrap(err, ErrStorage)
	}
	n.term = entry.Term
	n.vote = n.id
	n.termAtomic.Store(entry.Term)
	n.committed = entry.Index
	n.commitAtomic.Store(entry.Index)
	n.persistedIndex = entry.Index
	n.persistPendingIndex = entry.Index
	n.conf = conf
	n.confHistory = append(n.confHistory, confVersion{index: entry.Index, conf: conf})
	n.jointIndex = 0
	n.leaveIndex = 0
	n.pendingRemoval = nil
	n.removalIndex = 0
	n.logf("warn", "raft forced a new single-node cluster | raft 强制恢复为新的单节点集群",
		ydlog.Uint64("node", uint64(n.id)),
		ydlog.Uint64("term", entry.Term),
		ydlog.Uint64("index", entry.Index))
	return nil
}

// installLog adopts l and applies the configured in-memory log budget. The
// budget hook asks the apply worker for a snapshot when an append no longer
// fits, so callers observe ErrBusy/ErrTooLarge instead of a silently dropped
// accepted entry. Recovery itself is never budget-checked: a durable tail may
// legitimately exceed the cap until compaction runs. | installLog 接管 l 并应用
// 配置的内存日志预算。追加无法容纳时，预算钩子请求 apply 协程创建快照，使调用方得到
// ErrBusy/ErrTooLarge，而不是静默丢弃已接受的日志项。恢复过程本身不做预算检查：
// 持久尾部在压缩运行前可能合法地超过上限。
func (n *Node) installLog(l *raftLog) {
	l.setLimits(n.cfg.MaxLogBytes, n.cfg.MaxLogEntries, n.requestLogCompaction)
	n.log = l
}

// requestLogCompaction requests an automatic snapshot after a log budget
// rejection. It never blocks: the apply worker captures the image and the
// existing snapshot path compacts applied entries and releases whole segments.
// Concurrent requests coalesce because only one capture may be in flight. |
// requestLogCompaction 在日志预算拒绝后请求自动快照。它绝不阻塞：apply 协程捕获
// 镜像，既有快照路径压缩已应用日志项并整段释放内存。同一时刻只允许一次捕获，因此
// 并发请求会合并。
func (n *Node) requestLogCompaction() {
	if n.snapshotting || n.stopped.Load() {
		return
	}
	n.handleSnapshotRequest(&snapshotRequest{done: make(chan error, 1)})
}

// replayConfig replays bootstrap and membership entries after the snapshot base.
// | replayConfig 重放快照基点之后的引导与成员日志项。
func (n *Node) replayConfig(entries []Entry) error {
	conf := n.confBase
	jointIndex := n.jointIndex
	for i := range entries {
		e := &entries[i]
		switch e.Type {
		case EntryBootstrap:
			cs, err := decodeConfStateBytes(e.Data)
			if err != nil {
				return err
			}
			if err := validateConfState(cs); err != nil {
				return err
			}
			conf = newMembershipFromState(cs)
			jointIndex = 0
		case EntryConfChange:
			cc, err := decodeConfChange(e.Data)
			if err != nil {
				return err
			}
			next, err := conf.applyReplay(cc)
			if err != nil {
				return errs.Wrap(err, ErrCorrupt)
			}
			if !conf.joint() && next.joint() {
				jointIndex = e.Index
			}
			if !next.joint() {
				jointIndex = 0
			}
			conf = next
		default:
			continue
		}
		n.confHistory = append(n.confHistory, confVersion{index: e.Index, conf: conf, jointIndex: jointIndex})
	}
	n.conf = conf
	n.jointIndex = jointIndex
	return nil
}

// configAt returns the configuration as of index. | configAt 返回截至 index 的配置。
func (n *Node) configAt(index uint64) *membership {
	conf := n.confBase
	for i := range n.confHistory {
		if n.confHistory[i].index > index {
			break
		}
		conf = n.confHistory[i].conf
	}
	return conf
}

// truncateConfig drops configuration versions at or after index and restores
// the configuration of the surviving log. | truncateConfig 删除 index 及之后的配置
// 版本，并恢复幸存日志对应的配置。
func (n *Node) truncateConfig(index uint64) {
	oldConf := n.conf
	before := len(n.confHistory)
	cut := len(n.confHistory)
	for i := range n.confHistory {
		if n.confHistory[i].index >= index {
			cut = i
			break
		}
	}
	n.confHistory = n.confHistory[:cut]
	if cut == 0 {
		n.conf = n.confBase
		n.jointIndex = 0
	} else {
		v := n.confHistory[cut-1]
		n.conf = v.conf
		n.jointIndex = v.jointIndex
	}
	if n.conf.joint() && n.jointIndex == 0 {
		n.jointIndex = n.confBaseIndex
	}
	if cut < before {
		// A dropped suffix may have added or removed members. Release transport
		// state for nodes it added and restore addresses for nodes it removed. |
		// 被丢弃的后缀可能增删成员。释放其新增节点的传输状态，并恢复其移除节点的
		// 地址。
		n.removeDepartedPeers(oldConf, n.conf)
		n.updatePeerAddresses()
		if n.cfg.OnConfChange != nil {
			n.cfg.OnConfChange(n.conf.confState())
		}
	}
}

// appendConfig applies membership entries that just entered the log. | appendConfig
// 应用刚刚进入日志的成员变更项。
func (n *Node) appendConfig(entries []Entry, from uint64) error {
	oldConf := n.conf
	conf := n.conf
	if conf == nil {
		conf = newMembership(nil, nil, nil)
	}
	jointIndex := n.jointIndex
	confChanged := false
	for i := range entries {
		e := &entries[i]
		if e.Index < from {
			continue
		}
		switch e.Type {
		case EntryBootstrap:
			cs, err := decodeConfStateBytes(e.Data)
			if err != nil {
				return err
			}
			if err := validateConfState(cs); err != nil {
				return err
			}
			conf = newMembershipFromState(cs)
			jointIndex = 0
			confChanged = true
		case EntryConfChange:
			cc, err := decodeConfChange(e.Data)
			if err != nil {
				return err
			}
			next, err := conf.applyReplay(cc)
			if err != nil {
				return errs.Wrap(err, ErrCorrupt)
			}
			if !conf.joint() && next.joint() {
				jointIndex = e.Index
			}
			if !next.joint() {
				jointIndex = 0
			}
			conf = next
			confChanged = true
		default:
			continue
		}
		n.confHistory = append(n.confHistory, confVersion{index: e.Index, conf: conf, jointIndex: jointIndex})
	}
	if !confChanged {
		// Ordinary appends do not touch the address directory. Pushing every
		// member address on each AppendEntries would add O(members) transport
		// calls to the follower hot path. | 普通追加不修改地址目录。若每次
		// AppendEntries 都推送全部成员地址，会给跟随者热路径增加 O(成员数) 的
		// 传输调用。
		return nil
	}
	n.conf = conf
	n.jointIndex = jointIndex
	n.updateProgressForConfig()
	if n.state != StateLeader {
		// A follower does not replicate to departed members, so their transport
		// state can be released as soon as the configuration enters the log. |
		// 跟随者不向已离开成员复制，因此配置进入日志后即可释放其传输状态。
		n.removeDepartedPeers(oldConf, conf)
	}
	n.updatePeerAddresses()
	if n.cfg.OnConfChange != nil {
		// Membership entries take effect as soon as they enter the log, on
		// followers as well as the leader. | 成员变更项进入日志即生效，跟随者与
		// 领导者同样如此。
		n.cfg.OnConfChange(n.conf.confState())
	}
	return nil
}

// updateProgressForConfig adds progress for new members and removes it for
// members that left the configuration. | updateProgressForConfig 为新成员添加进度，
// 并移除已离开配置成员的进度。
func (n *Node) updateProgressForConfig() {
	if n.state != StateLeader {
		return
	}
	live := make(map[NodeID]struct{}, len(n.conf.voters)+len(n.conf.learners)+len(n.conf.votersOut)+len(n.conf.learnersOut))
	for id := range n.conf.voters {
		live[id] = struct{}{}
	}
	for id := range n.conf.learners {
		live[id] = struct{}{}
	}
	for id := range n.conf.votersOut {
		live[id] = struct{}{}
	}
	for id := range n.conf.learnersOut {
		live[id] = struct{}{}
	}
	for _, id := range n.pendingRemoval {
		live[id] = struct{}{}
	}
	for id := range live {
		if _, ok := n.progress[id]; ok {
			continue
		}
		n.progress[id] = newProgress(n.log.lastIndex+1, n.maxInflightMsgs, n.maxInflightBytes)
	}
	for id := range n.progress {
		if _, ok := live[id]; ok {
			continue
		}
		if id == n.id {
			continue
		}
		delete(n.progress, id)
	}
}

// singleVoter reports whether this node is the only voter. | singleVoter 报告本节点
// 是否为唯一投票成员。
func (n *Node) singleVoter() bool {
	return len(n.conf.voters) == 1 && len(n.conf.votersOut) == 0 &&
		n.conf.isVoter(n.id) && len(n.conf.learners) == 0
}

// setState updates the role and notifies the observer. | setState 更新角色并通知观察者。
func (n *Node) setState(next State) {
	prev := n.state
	if prev == next {
		return
	}
	n.state = next
	n.stateAtomic.Store(uint32(next))
	if n.cfg.OnStateChange != nil {
		n.cfg.OnStateChange(prev, next)
	}
	if next != StateLeader {
		n.transferActive.Store(false)
	}
}

// setTerm updates the term and its atomic mirror. | setTerm 更新任期及其原子镜像。
func (n *Node) setTerm(term uint64) {
	if n.term != term {
		n.metrics.termChanges.Add(1)
	}
	n.term = term
	n.termAtomic.Store(term)
}

// setLeader updates the leader and its atomic mirror. | setLeader 更新领导者及其原子
// 镜像。
func (n *Node) setLeader(leader NodeID) {
	n.leader = leader
	n.leaderAtomic.Store(uint64(leader))
}

// setCommitted updates the commit index and its atomic mirror. | setCommitted 更新
// 提交索引及其原子镜像。
func (n *Node) setCommitted(index uint64) {
	if index > n.committed {
		n.committed = index
		n.commitAtomic.Store(index)
	}
}

// Step enqueues an inbound message. It is the Transport handler and is safe for
// concurrent use. Invalid messages are dropped. | Step 入站消息入队。它是 Transport
// 处理器且可并发调用；非法消息会被丢弃。
func (n *Node) Step(m Message) {
	if n.stopped.Load() || m.To != n.id || m.From == 0 || m.Group != n.group {
		return
	}
	if m.Type < MsgHup || m.Type > maxMessageType {
		return
	}
	// MsgHup is a local event, not a network message. Accepting it here would let
	// any peer that can reach the Raft port force elections and inflate terms.
	// Local campaigns use campaignCh. | MsgHup 是本地事件而非网络消息。在此接受它
	// 会让任何能访问 Raft 端口的对端强制发起选举并膨胀任期；本地竞选走 campaignCh。
	if m.Type == MsgHup {
		n.metrics.messagesDropped.Add(1)
		return
	}
	pm := acquireMessage()
	*pm = m
	n.stepPtr(pm)
}

// stepPtr validates and enqueues one pooled inbound message. Ownership either
// transfers to the event loop or is released here. | stepPtr 校验并入队一条池化
// 入站消息；所有权要么移交给事件循环，要么在此释放。
func (n *Node) stepPtr(m *Message) {
	if m == nil {
		return
	}
	if n.stopped.Load() || m.To != n.id || m.From == 0 || m.Group != n.group {
		releaseMessage(m)
		return
	}
	if m.Type < MsgHup || m.Type > maxMessageType || m.Type == MsgHup {
		n.metrics.messagesDropped.Add(1)
		releaseMessage(m)
		return
	}
	// Drop poisoned counters and malformed entry ranges here, before they can be
	// queued. Handlers never see MaxUint64 terms or indexes. | 在入队前丢弃被毒化的
	// 计数与畸形日志项区间；处理器永远不会看到 MaxUint64 任期或索引。
	if !validInboundLimits(m, n.cfg.MaxBatchBytes, n.cfg.MaxBatchEntries, n.maxSnapshotReceive) {
		n.metrics.messagesDropped.Add(1)
		releaseMessage(m)
		return
	}
	// A member that holds the shared secret must not be able to retain an
	// unbounded persist backlog by sending data faster than the disk persists
	// it. The first budget covers bytes already queued for durability; the
	// second covers decoded messages waiting in a receive lane. Counting both
	// closes the gap where MessageQueue slots multiplied by MaxBatchBytes could
	// retain gigabytes even though the persist budget was empty. Each check is
	// intentionally one-message advisory so a burst can overshoot briefly, but
	// sustained traffic cannot grow either stage without bound. |
	// 持有共享密钥的成员不得以高于磁盘持久化的速率发送数据来保留无界持久化积压。
	// 第一个预算覆盖已排入持久化的字节；第二个覆盖等待在接收通道中的已解码消息。
	// 两者同时记账，消除“空持久预算下 MessageQueue 槽位 × MaxBatchBytes 可保留数 GB”
	// 的缺口。每个检查有意按单条消息近似，允许突发短暂越界，但持续流量不能让任一阶段
	// 无界增长。
	if isDataMessage(m.Type) && n.cfg.MaxInboundBytes > 0 {
		if n.inboundBytes.Load() >= n.cfg.MaxInboundBytes {
			n.metrics.messagesDropped.Add(1)
			releaseMessage(m)
			return
		}
	}
	// Charge only payload-bearing messages. Charging control traffic let a data
	// flood evict the heartbeat/ReadIndex contexts that resolve the very reads
	// waiting behind it; control and priority lanes already have own bounds. |
	// 只对携带负载的消息记账。对控制流量记账会让数据洪泛挤掉解决同一读请求的
	// 心跳/ReadIndex 上下文；控制与优先级通道已有各自上限。
	if isDataMessage(m.Type) {
		if charge := inboundMessageBytes(m); charge > 0 {
			if n.cfg.MaxInboundBytes > 0 &&
				n.recvBytes.Add(charge) > n.cfg.MaxInboundBytes {
				n.recvBytes.Add(-charge)
				n.metrics.messagesDropped.Add(1)
				releaseMessage(m)
				return
			}
			m.recvCharge = charge
		}
	}
	n.metrics.messagesIn.Add(1)
	// Reads and append acknowledgements take their own lane ahead of bulk
	// replication. Routing here, rather than at the event loop, keeps the queue
	// independent of a saturated data backlog. A dropped request under extreme
	// overload surfaces as a caller timeout, which is the same backpressure the
	// bounded queues already apply elsewhere; the event loop is never blocked. |
	// 读与追加确认使用先于批量复制的独立通道。在此处而非事件循环中分流，使该队列不受
	// 饱和数据积压影响。极端过载下被丢弃的请求表现为调用方超时，与其它有界队列已有的
	// 背压一致；事件循环绝不会被阻塞。
	if isPriorityMessage(m.Type) {
		select {
		case n.priorityCh <- m:
		default:
			n.metrics.messagesDropped.Add(1)
			n.releaseInboundMessage(m)
		}
		return
	}
	if isControlMessage(m.Type) {
		select {
		case n.controlCh <- m:
		default:
			n.metrics.messagesDropped.Add(1)
			n.releaseInboundMessage(m)
		}
		return
	}
	select {
	case n.recvCh <- m:
	default:
		n.metrics.messagesDropped.Add(1)
		n.releaseInboundMessage(m)
	}
}

// State returns the current role. | State 返回当前角色。
func (n *Node) State() State { return State(n.stateAtomic.Load()) }

// Term returns the current term. | Term 返回当前任期。
func (n *Node) Term() uint64 { return n.termAtomic.Load() }

// Leader returns the current leader, or 0 when unknown. | Leader 返回当前领导者，
// 未知时为 0。
func (n *Node) Leader() NodeID { return NodeID(n.leaderAtomic.Load()) }

// Commit returns the highest committed log index. | Commit 返回最高已提交日志索引。
func (n *Node) Commit() uint64 { return n.commitAtomic.Load() }

// Applied returns the highest applied log index. | Applied 返回最高已应用日志索引。
func (n *Node) Applied() uint64 { return n.applied.Load() }

// Stats returns a snapshot of node counters. Transport-level drops are merged
// from transports that expose them. | Stats 返回节点计数器快照。暴露计数的传输层
// 会合并其丢弃计数。
func (n *Node) Stats() Stats {
	st := n.metrics.snapshot()
	if reporter, ok := n.transport.(interface{ Drops() uint64 }); ok {
		st.TransportDrops = reporter.Drops()
	}
	return st
}

// ID returns the local node identifier. | ID 返回本地节点标识。
func (n *Node) ID() NodeID { return n.id }

// logf emits a structured lifecycle log when a logger is configured. | logf 在配置
// 日志器时输出结构化生命周期日志。
func (n *Node) logf(level string, msg string, fields ...ydlog.Field) {
	if n.logger == nil {
		return
	}
	fields = append(fields, ydlog.Uint64("group", uint64(n.group)))
	switch level {
	case "warn":
		n.logger.Warn(msg, fields...)
	case "error":
		n.logger.Error(msg, fields...)
	default:
		n.logger.Info(msg, fields...)
	}
}

// fatal records an unrecoverable error and wakes the event loop. | fatal 记录不可恢复
// 错误并唤醒事件循环。
func (n *Node) fatal(err error) {
	if err == nil {
		return
	}
	n.logf("error", "raft unrecoverable error | raft 不可恢复错误",
		ydlog.Uint64("node", uint64(n.id)), ydlog.Err(err))
	n.fatalMu.Lock()
	if n.fatalErr == nil {
		n.fatalErr = err
	}
	n.fatalMu.Unlock()
	select {
	case n.fatalCh <- err:
	default:
	}
}

// Err returns the unrecoverable error that stopped the node, if any. | Err 返回导致
// 节点停止的不可恢复错误（若有）。
func (n *Node) Err() error {
	n.fatalMu.Lock()
	defer n.fatalMu.Unlock()
	return n.fatalErr
}

// Close stops the node, closes its transport and storage, and waits for all
// internal goroutines. It is idempotent and closes the owned transport and
// storage exactly once. The FSM must not block Apply forever. | Close 停止节点，
// 关闭传输与存储，并等待所有内部协程。它幂等，且恰好关闭一次已取得所有权的传输与
// 存储。FSM 不得永久阻塞 Apply。
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		n.stopped.Store(true)
		n.stateAtomic.Store(uint32(StateShutdown))
		n.stop()
		<-n.doneCh
		// The event loop is gone; release any host-wide snapshot install slot
		// held by a partial reassembly. | 事件循环已结束；释放部分重组占用的主机级
		// 快照安装名额。
		n.discardIncomingSnapshot()
		_ = n.transport.Close()
		n.wg.Wait()
		// The staging worker has stopped; no writer can still own the stage. |
		// 暂存协程已停止，不再有写入者持有 stage。
		n.discardIncoming(true)
		n.drainSnapshotStageResults()
		n.closeErr = n.storage.Close()
		n.futures.failAll(ErrStopped)
		close(n.closeDoneCh)
	})
	<-n.closeDoneCh
	return n.closeErr
}

// WaitReady blocks until the node knows a leader or ctx expires. It is
// convenient for clients that start together with the cluster. | WaitReady 阻塞到
// 节点已知领导者或 ctx 到期，适用于与集群一同启动的客户端。
func (n *Node) WaitReady(ctx context.Context) error {
	interval := n.tickInterval
	if interval <= 0 {
		interval = n.cfg.TickInterval
	}
	if interval <= 0 {
		interval = 100 * time.Millisecond
	}
	// One reusable timer replaces a time.After allocation per poll, so a client
	// that starts before the cluster elects its first leader does not churn the
	// runtime timer heap. | 用一个可复用定时器替代每次轮询的 time.After 分配，使早于
	// 集群首次选主启动的客户端不会反复搅动运行时定时器堆。
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		if n.Leader() != 0 || n.State() == StateLeader {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-n.stopCh:
			return ErrStopped
		case <-timer.C:
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(interval)
	}
}
