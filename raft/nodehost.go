package raft

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
	ydlog "github.com/shibingli/ydx/log"

	"github.com/shibingli/ydx/wal"
)

// NodeHostConfig configures a multi-group NodeHost. | NodeHostConfig 配置多组
// NodeHost。
type NodeHostConfig struct {
	// Transport is the shared base transport. The host starts it with a group
	// multiplexer; do not start it yourself. NewNodeHost takes ownership: it
	// closes the base transport exactly once when startup fails and once on
	// Close. | Transport 是共享基础传输。NodeHost 会以组多路复用器启动它；请勿自行
	// 启动。NewNodeHost 取得所有权：启动失败时关闭一次，Close 时再关闭一次。
	Transport Transport
	// Storage creates the durable store for one group. The host takes ownership of
	// the returned Storage and closes it exactly once on every StartGroup path:
	// factory/FSM/validation/Load/recover/transport-start failures, the
	// closed-host insertion race, StopGroup and NodeHost.Close. A factory that
	// returns a non-nil Storage together with an error keeps ownership of
	// nothing: the host closes that store before reporting the error. A nil
	// Storage is rejected without a Close. | Storage 为一个组创建持久存储。主机取得
	// 返回的 Storage 所有权，并在 StartGroup 的每条路径上恰好关闭一次：工厂/FSM/校验/
	// Load/恢复/传输启动失败、主机已关闭的插入竞争、StopGroup 与 NodeHost.Close。
	// 工厂同时返回非空 Storage 与错误时不再保留所有权：主机在报告错误前关闭该存储。
	// nil Storage 会被拒绝且不会触发 Close。
	Storage func(GroupID) (Storage, error)
	// FSM creates the state machine for one group. | FSM 为一个组创建状态机。
	FSM func(GroupID) (FSM, error)
	// Logger is shared by all groups. Nil disables lifecycle logging. | Logger 由
	// 所有组共享；nil 关闭生命周期日志。
	Logger *ydlog.Logger
	// ID is this host's member identifier; it is shared by every group. | ID 是本
	// 主机的成员标识，所有组共用。
	ID NodeID
	// MaxSnapshotInstalls bounds concurrent chunked snapshot reassembly across
	// all groups of this host. Zero uses 2; a negative value disables the bound.
	// A busy slot makes the leader retry later instead of letting every group
	// allocate its own image. | MaxSnapshotInstalls 限制本主机所有组并发的分块快照
	// 重组数。零值使用 2；负值关闭限制。名额繁忙时让领导者稍后重试，避免每个组各自
	// 分配镜像。
	MaxSnapshotInstalls int
}

// GroupConfig starts one Raft group. Zero tuning fields use Config defaults.
// | GroupConfig 启动一个 Raft 组。零值调优字段使用 Config 默认值。
type GroupConfig struct {
	Peers []Peer
	ID    GroupID

	TickInterval             time.Duration
	HeartbeatTicks           int
	ElectionTicks            int
	ElectionStagger          time.Duration
	PreVoteSubsetThreshold   int
	PreVoteSubsetExtra       int
	MaxPendingReads          int
	MaxReadBatch             int
	MaxBatchEntries          int
	MaxBatchBytes            int
	MaxProposalBytes         int
	MaxInflightMsgs          int
	MaxInflightBytes         int
	MaxInboundBytes          int64
	MaxLogBytes              int64
	MaxLogEntries            uint64
	SnapshotEntries          uint64
	SnapshotCatchUpEntries   uint64
	SnapshotChunkBytes       int
	SnapshotAutoChunkBytes   int
	DisableSnapshotAutoChunk bool
	MaxSnapshotReceiveBytes  int64
	SnapshotJitter           int
	DisablePreVote           bool
	DisableCheckQuorum       bool
	DisableLeaseRead         bool
	DisableReadBatch         bool
	PersistBatchDelay        time.Duration
	ProposalBatchDelay       time.Duration
	ProposalQueue            int
	MessageQueue             int
	OutboundQueue            int
	Join                     bool
	ForceNewCluster          bool
}

// groupNodeConfig converts GroupConfig into a Node Config template. | groupNodeConfig
// 将 GroupConfig 转换为 Node Config 模板。
func (g GroupConfig) groupNodeConfig(hostID NodeID, storage Storage, fsm FSM, transport Transport, logger *ydlog.Logger) Config {
	return Config{
		ID: hostID, Group: g.ID, Peers: g.Peers, Join: g.Join, ForceNewCluster: g.ForceNewCluster,
		Storage: storage, FSM: fsm, Transport: transport, Logger: logger,
		TickInterval:   g.TickInterval,
		HeartbeatTicks: g.HeartbeatTicks, ElectionTicks: g.ElectionTicks,
		ElectionStagger:        g.ElectionStagger,
		PreVoteSubsetThreshold: g.PreVoteSubsetThreshold,
		PreVoteSubsetExtra:     g.PreVoteSubsetExtra,
		MaxPendingReads:        g.MaxPendingReads,
		MaxReadBatch:           g.MaxReadBatch,
		MaxBatchEntries:        g.MaxBatchEntries, MaxBatchBytes: g.MaxBatchBytes,
		MaxProposalBytes: g.MaxProposalBytes,
		MaxInflightMsgs:  g.MaxInflightMsgs, MaxInflightBytes: g.MaxInflightBytes,
		MaxInboundBytes: g.MaxInboundBytes,
		MaxLogBytes:     g.MaxLogBytes, MaxLogEntries: g.MaxLogEntries,
		SnapshotEntries: g.SnapshotEntries, SnapshotCatchUpEntries: g.SnapshotCatchUpEntries,
		SnapshotChunkBytes:       g.SnapshotChunkBytes,
		SnapshotAutoChunkBytes:   g.SnapshotAutoChunkBytes,
		DisableSnapshotAutoChunk: g.DisableSnapshotAutoChunk,
		MaxSnapshotReceiveBytes:  g.MaxSnapshotReceiveBytes,
		SnapshotJitter:           g.SnapshotJitter,
		DisablePreVote:           g.DisablePreVote,
		DisableCheckQuorum:       g.DisableCheckQuorum,
		DisableLeaseRead:         g.DisableLeaseRead,
		DisableReadBatch:         g.DisableReadBatch,
		PersistBatchDelay:        g.PersistBatchDelay,
		ProposalBatchDelay:       g.ProposalBatchDelay,
		ProposalQueue:            g.ProposalQueue, MessageQueue: g.MessageQueue,
		OutboundQueue: g.OutboundQueue,
	}
}

// Group is one running Raft group. | Group 是一个运行中的 Raft 组。
type Group struct {
	node      *Node
	transport *GroupTransport
	reporter  MigrationReporter
	ID        GroupID
}

// Node returns the group's Raft node. | Node 返回该组的 Raft 节点。
func (g *Group) Node() *Node { return g.node }

// NodeHost runs many Raft groups on one member. All groups share the base
// transport and node identity, while each group has its own log, WAL, FSM,
// election state, snapshots and replication progress. The host owns every
// factory-created Storage and each group's GroupTransport: it closes both
// exactly once on every StartGroup failure path, on StopGroup, and on Close. |
// NodeHost 在一个成员上运行多个 Raft 组。所有组共享基础传输与节点身份，但每个组拥有
// 独立的日志、WAL、FSM、选举状态、快照与复制进度。主机拥有每个工厂创建的 Storage 与
// 每个组的 GroupTransport：在每条 StartGroup 失败路径、StopGroup 与 Close 上恰好关闭
// 两者一次。
type NodeHost struct {
	mux           *groupMux
	groups        map[GroupID]*Group
	starting      map[GroupID]struct{}
	closeDone     chan struct{}
	cfg           NodeHostConfig
	snapshotSlots chan struct{}
	closeErr      error
	mu            sync.RWMutex
	closed        bool
}

// NewNodeHost creates a host and starts the shared transport. The host owns the
// transport: a failed start closes it once, and a successful host closes it
// once on Close. When the transport implements messageSink, the mux sink
// dispatcher is installed so pooled inbound messages reach each group's Node
// without a value copy. | NewNodeHost 创建 NodeHost 并启动共享传输。主机拥有该
// 传输：启动失败时关闭一次，成功创建的主机在 Close 时关闭一次。传输实现 messageSink
// 时安装多路复用 sink 分发器，使池化入站消息无值复制地到达各组的 Node。
func NewNodeHost(cfg NodeHostConfig) (*NodeHost, error) {
	if cfg.ID == 0 {
		return nil, errs.Detail(ErrInvalidConfig, "NodeHost ID must be non-zero")
	}
	if cfg.Transport == nil {
		return nil, errs.Detail(ErrInvalidConfig, "NodeHost Transport is required")
	}
	if cfg.Storage == nil || cfg.FSM == nil {
		return nil, errs.Detail(ErrInvalidConfig, "NodeHost Storage and FSM factories are required")
	}
	mux := newGroupMux(cfg.Transport)
	var startErr error
	if sink, ok := cfg.Transport.(messageSink); ok {
		startErr = sink.StartSink(mux.dispatchSink)
	} else {
		startErr = cfg.Transport.Start(mux.dispatch)
	}
	if startErr != nil {
		_ = cfg.Transport.Close()
		return nil, errs.Wrap(startErr, ErrInvalidConfig)
	}
	slots := 0
	switch {
	case cfg.MaxSnapshotInstalls < 0:
		slots = 0
	case cfg.MaxSnapshotInstalls == 0:
		slots = 2
	default:
		slots = cfg.MaxSnapshotInstalls
	}
	var snapshotSlots chan struct{}
	if slots > 0 {
		snapshotSlots = make(chan struct{}, slots)
	}
	return &NodeHost{
		cfg: cfg, mux: mux, groups: make(map[GroupID]*Group),
		starting:      make(map[GroupID]struct{}),
		closeDone:     make(chan struct{}),
		snapshotSlots: snapshotSlots,
	}, nil
}

// StartGroup creates and starts one group. The host is the single owner of the
// factory-created Storage and of the group's GroupTransport: every failure path
// and the successful StopGroup/NodeHost.Close path closes each exactly once.
// Node.New never closes caller-supplied values on error, so StartGroup passes
// the factory storage through unchanged (optional interfaces such as
// ImmediateStorage and FileStorage fast paths stay visible) and closes it in
// the failure branches below. | StartGroup 创建并启动一个组。主机是工厂创建的
// Storage 与组 GroupTransport 的唯一所有者：每条失败路径以及成功的
// StopGroup/NodeHost.Close 路径都恰好关闭每个对象一次。Node.New 失败时绝不关闭
// 调用方提供的值，因此 StartGroup 原样传递工厂存储（ImmediateStorage 与 FileStorage
// 快路径等可选接口保持可见），并在下面的失败分支关闭它。
func (h *NodeHost) StartGroup(cfg GroupConfig) (*Group, error) {
	if cfg.ID == 0 {
		return nil, errs.Detail(ErrInvalidConfig, "group ID must be non-zero")
	}
	// Reserve the ID without holding the host lock across storage/FSM
	// construction and WAL recovery. A large group must not stall proposals or
	// reads on already-running groups, and a factory may call back into the
	// host. | 预留组 ID，但不在持有主机锁时构建存储/FSM 或重放 WAL。大组启动不得
	// 阻塞已在运行的组，工厂回调也允许访问主机。
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, ErrStopped
	}
	if _, ok := h.groups[cfg.ID]; ok {
		h.mu.Unlock()
		return nil, errs.Detail(ErrInvalidConfig, "group %d already running", cfg.ID)
	}
	if _, ok := h.starting[cfg.ID]; ok {
		h.mu.Unlock()
		return nil, errs.Detail(ErrInvalidConfig, "group %d is starting", cfg.ID)
	}
	h.starting[cfg.ID] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.starting, cfg.ID)
		h.mu.Unlock()
	}()

	storage, err := h.cfg.Storage(cfg.ID)
	if err != nil {
		// A factory may return a usable store together with an error (the common
		// `return store, err` shape). The host owns it, so release it here; the
		// caller never sees the value and a retry must not inherit its WAL lock. |
		// 工厂可能同时返回可用存储与错误（常见的 `return store, err` 形式）。主机拥有
		// 该存储，因此在此释放；调用方看不到该值，重试也不应继承其 WAL 锁。
		if storage != nil {
			_ = storage.Close()
		}
		return nil, errs.Wrap(err, ErrStorage)
	}
	if storage == nil {
		return nil, errs.Detail(ErrStorage, "Storage factory returned nil for group %d", cfg.ID)
	}
	fsm, err := h.cfg.FSM(cfg.ID)
	if err != nil {
		_ = storage.Close()
		return nil, err
	}
	tr := &GroupTransport{mux: h.mux, group: cfg.ID}
	nodeCfg := cfg.groupNodeConfig(h.cfg.ID, storage, fsm, tr, h.cfg.Logger)
	nodeCfg.snapshotSlots = h.snapshotSlots
	node, err := New(nodeCfg)
	if err != nil {
		// New retains caller ownership on failure, so this is the only Close for
		// the factory storage and the group transport. | New 失败时所有权仍归调用方，
		// 因此这里是对工厂存储与组传输的唯一一次 Close。
		_ = tr.Close()
		_ = storage.Close()
		return nil, err
	}
	g := &Group{ID: cfg.ID, node: node, transport: tr}
	if reporter, ok := storage.(MigrationReporter); ok {
		g.reporter = reporter
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		// Node.Close releases the storage and GroupTransport exactly once. |
		// Node.Close 恰好释放一次存储与 GroupTransport。
		_ = node.Close()
		return nil, ErrStopped
	}
	h.groups[cfg.ID] = g
	h.mu.Unlock()
	return g, nil
}

// MigrationReports returns the migration report of every running group that
// exposes one. Replicas are expected to call this after StartGroup and compare
// the results with wal.CompareMigrationReportGroups before switching a cluster
// to a new release; the reports carry versions and migration completion, not
// WAL content that differs per replica. | MigrationReports 返回每个暴露迁移报告的
// 运行中组的报告。副本应在 StartGroup 后调用并用
// wal.CompareMigrationReportGroups 比较结果，再切换集群版本；报告只包含版本与迁移
// 完成状态，不包含各副本不同的 WAL 内容。
func (h *NodeHost) MigrationReports() map[GroupID]wal.MigrationReport {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[GroupID]wal.MigrationReport, len(h.groups))
	for id, g := range h.groups {
		if g == nil || g.reporter == nil {
			continue
		}
		if report, ok := g.reporter.MigrationReport(); ok {
			out[id] = report
		}
	}
	return out
}

// StopGroup stops one group and closes its storage. The group entry is kept
// until Close completes so a concurrent StartGroup cannot open a second writer
// for the same storage. | StopGroup 停止一个组并关闭其存储。组条目保留到 Close
// 完成，避免并发 StartGroup 为同一存储打开第二个写入者。
func (h *NodeHost) StopGroup(id GroupID) error {
	h.mu.RLock()
	g := h.groups[id]
	h.mu.RUnlock()
	if g == nil {
		return errs.Detail(ErrUnknownGroup, "group %d", id)
	}
	err := g.node.Close()
	h.mu.Lock()
	if h.groups[id] == g {
		delete(h.groups, id)
	}
	h.mu.Unlock()
	return err
}

// Group returns a running group. | Group 返回运行中的组。
func (h *NodeHost) Group(id GroupID) (*Group, bool) {
	h.mu.RLock()
	g := h.groups[id]
	h.mu.RUnlock()
	return g, g != nil
}

// Groups returns the sorted running group IDs. | Groups 返回运行中的组 ID（有序）。
func (h *NodeHost) Groups() []GroupID {
	h.mu.RLock()
	out := make([]GroupID, 0, len(h.groups))
	for id := range h.groups {
		out = append(out, id)
	}
	h.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// nodeFor resolves a group node. | nodeFor 解析组节点。
func (h *NodeHost) nodeFor(id GroupID) (*Node, error) {
	g, ok := h.Group(id)
	if !ok {
		return nil, errs.Detail(ErrUnknownGroup, "group %d", id)
	}
	return g.node, nil
}

// Propose appends a command to one group and waits for apply. | Propose 向一个组追加
// 命令并等待应用。
func (h *NodeHost) Propose(ctx context.Context, id GroupID, data []byte) (Result, error) {
	n, err := h.nodeFor(id)
	if err != nil {
		return Result{}, err
	}
	return n.Propose(ctx, data)
}

// ProposeAsync appends a command to one group. | ProposeAsync 向一个组追加命令。
func (h *NodeHost) ProposeAsync(ctx context.Context, id GroupID, data []byte) (*Future, error) {
	n, err := h.nodeFor(id)
	if err != nil {
		return nil, err
	}
	return n.ProposeAsync(ctx, data)
}

// ProposeOwned appends a command to one group without copying its data. | ProposeOwned
// 向一个组追加命令且不复制数据。
func (h *NodeHost) ProposeOwned(ctx context.Context, id GroupID, data []byte) (*Future, error) {
	n, err := h.nodeFor(id)
	if err != nil {
		return nil, err
	}
	return n.ProposeOwned(ctx, data)
}

// ReadIndex returns a linearizable read index for one group. | ReadIndex 返回一个组的
// 线性一致读索引。
func (h *NodeHost) ReadIndex(ctx context.Context, id GroupID) (uint64, error) {
	n, err := h.nodeFor(id)
	if err != nil {
		return 0, err
	}
	return n.ReadIndex(ctx)
}

// BatchReadIndex returns one linearizable index for a batch of reads in one
// group. | BatchReadIndex 为一个组的批量读返回一个线性一致索引。
func (h *NodeHost) BatchReadIndex(ctx context.Context, id GroupID) (uint64, error) {
	n, err := h.nodeFor(id)
	if err != nil {
		return 0, err
	}
	return n.BatchReadIndex(ctx)
}

// WaitApplied waits for one group's apply index. | WaitApplied 等待一个组的应用索引。
func (h *NodeHost) WaitApplied(ctx context.Context, id GroupID, index uint64) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.WaitApplied(ctx, index)
}

// Barrier performs a linearizable read barrier in one group. | Barrier 在一个组内执行
// 线性一致读屏障。
func (h *NodeHost) Barrier(ctx context.Context, id GroupID) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.Barrier(ctx)
}

// Status returns one group's status. | Status 返回一个组的状态。
func (h *NodeHost) Status(id GroupID) (Status, error) {
	n, err := h.nodeFor(id)
	if err != nil {
		return Status{}, err
	}
	return n.Status(), nil
}

// Stats returns one group's counters. | Stats 返回一个组的计数器。
func (h *NodeHost) Stats(id GroupID) (Stats, error) {
	n, err := h.nodeFor(id)
	if err != nil {
		return Stats{}, err
	}
	return n.Stats(), nil
}

// Drops returns messages dropped by the shared transport and by the group mux.
// Mux drops are inbound messages whose group had no registered handler, which
// includes groups that have been stopped while a frame was already in flight. |
// Drops 返回共享传输与组多路复用器丢弃的消息数。多路复用器的丢弃来自分发时没有
// 注册处理器的组，包括帧已在途时被停止的组。
func (h *NodeHost) Drops() uint64 {
	total := h.mux.drops()
	if reporter, ok := h.cfg.Transport.(interface{ Drops() uint64 }); ok {
		total += reporter.Drops()
	}
	return total
}

// AddNode adds a voter to one group. | AddNode 向一个组增加投票成员。
func (h *NodeHost) AddNode(ctx context.Context, id GroupID, node NodeID, addr string) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.AddNode(ctx, node, addr)
}

// RemoveNode removes a member from one group. | RemoveNode 从一个组移除成员。
func (h *NodeHost) RemoveNode(ctx context.Context, id GroupID, node NodeID) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.RemoveNode(ctx, node)
}

// AddLearner adds a learner to one group. | AddLearner 向一个组增加学习者。
func (h *NodeHost) AddLearner(ctx context.Context, id GroupID, node NodeID, addr string) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.AddLearner(ctx, node, addr)
}

// Promote promotes a learner in one group. | Promote 在一个组内提升学习者。
func (h *NodeHost) Promote(ctx context.Context, id GroupID, node NodeID) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.Promote(ctx, node)
}

// UpdateNodeAddress changes one member's transport address in one group. |
// UpdateNodeAddress 修改一个组内某个成员的传输地址。
func (h *NodeHost) UpdateNodeAddress(ctx context.Context, id GroupID, node NodeID, addr string) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.UpdateNodeAddress(ctx, node, addr)
}

// TransferLeader transfers one group's leadership. | TransferLeader 转移一个组的
// 领导权。
func (h *NodeHost) TransferLeader(ctx context.Context, id GroupID, target NodeID) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.TransferLeader(ctx, target)
}

// Campaign forces one group to campaign. | Campaign 强制一个组竞选。
func (h *NodeHost) Campaign(ctx context.Context, id GroupID) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.Campaign(ctx)
}

// Snapshot captures one group's state machine. | Snapshot 捕获一个组的状态机。
func (h *NodeHost) Snapshot(ctx context.Context, id GroupID) error {
	n, err := h.nodeFor(id)
	if err != nil {
		return err
	}
	return n.Snapshot(ctx)
}

// Close stops every group and closes the shared transport. Close is idempotent
// and closes the base transport exactly once; each group Node closes its own
// Storage and unregisters its GroupTransport without closing the shared
// transport. Factory-created Storage therefore receives exactly one Close from
// either StartGroup's failure path or Node.Close. Concurrent callers wait for
// the same shutdown completion and receive its error; a second caller never
// returns while groups or the base transport are still closing. | Close 停止所有组
// 并关闭共享传输。Close 幂等，基础传输只关闭一次；每个组 Node 关闭自己的 Storage 并
// 注销 GroupTransport，但不会关闭共享传输。工厂创建的 Storage 因此只会由 StartGroup
// 的失败路径或 Node.Close 关闭一次。并发调用方等待同一次关闭完成并收到其错误；第二次
// 调用不会在组或基础传输仍在关闭时提前返回。
func (h *NodeHost) Close() error {
	h.mu.Lock()
	if h.closed {
		done := h.closeDone
		h.mu.Unlock()
		<-done
		h.mu.RLock()
		err := h.closeErr
		h.mu.RUnlock()
		return err
	}
	h.closed = true
	groups := make([]*Group, 0, len(h.groups))
	for _, g := range h.groups {
		groups = append(groups, g)
	}
	h.groups = make(map[GroupID]*Group)
	h.mu.Unlock()
	var joined []error
	for _, g := range groups {
		if err := g.node.Close(); err != nil {
			joined = append(joined, err)
		}
	}
	if err := h.cfg.Transport.Close(); err != nil {
		joined = append(joined, err)
	}
	err := errors.Join(joined...)
	h.mu.Lock()
	h.closeErr = err
	close(h.closeDone)
	h.mu.Unlock()
	return err
}

// GroupDir returns the conventional directory for one group. | GroupDir 返回一个组的
// 约定目录。
func GroupDir(baseDir string, id GroupID) string {
	return filepath.Join(baseDir, groupDirPrefix+strconv.FormatUint(uint64(id), 10))
}

// FileStorageFactory creates one FileStorage per group below baseDir. | FileStorageFactory
// 在 baseDir 下为每个组创建 FileStorage。
func FileStorageFactory(baseDir string, opts FileStorageOptions) func(GroupID) (Storage, error) {
	return func(id GroupID) (Storage, error) {
		o := opts
		o.Dir = GroupDir(baseDir, id)
		// Snapshot names are derived only from index and term, and retention sorts
		// the whole directory. Two groups sharing one SnapshotDir would therefore
		// overwrite or restore each other's images. Relocate explicit WAL and
		// snapshot roots per group as well, so only per-group subdirectories are
		// ever shared. | 快照名只由索引与任期推导，保留策略排序整个目录。两个组共享
		// 同一个 SnapshotDir 会互相覆盖或恢复对方的镜像。显式 WAL 与快照根目录同样
		// 按组重定位，确保共享的只是各组子目录。
		if o.WALDir != "" {
			o.WALDir = GroupDir(o.WALDir, id)
		}
		if o.SnapshotDir != "" {
			o.SnapshotDir = GroupDir(o.SnapshotDir, id)
		}
		return NewFileStorage(o)
	}
}

// ListGroups scans baseDir for group-<id> directories. It is used to recover
// every persisted group after a restart. | ListGroups 扫描 baseDir 下的 group-<id>
// 目录，用于重启后恢复所有已持久化组。
func ListGroups(baseDir string) ([]GroupID, error) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, errs.Wrap(err, ErrStorage)
	}
	var ids []GroupID
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), groupDirPrefix) {
			continue
		}
		raw := strings.TrimPrefix(entry.Name(), groupDirPrefix)
		id, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || id == 0 {
			continue
		}
		ids = append(ids, GroupID(id))
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}
