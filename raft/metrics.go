package raft

import "sync/atomic"

// Stats is a consistent-enough snapshot of node counters. Counters are updated
// with atomics on the hot path and never block Raft. | Stats 是节点计数器的快照。
// 计数器在热路径上以原子操作更新，不会阻塞 Raft。
type Stats struct {
	Proposals        uint64
	ProposalBatches  uint64
	ProposalsDropped uint64
	// FuturesFailed counts proposal futures failed by a leadership change or
	// shutdown, one per future rather than one per event. The inventory covers
	// futures registered in the store, proposals still queued at shutdown, and an
	// in-flight membership future. | FuturesFailed 统计因领导权变化或停机而失败的
	// 提案 Future，按 Future 计数而非按事件计数。统计范围包括存储中已注册的 Future、
	// 停机时仍在排队的提案，以及在途的成员变更 Future。
	FuturesFailed     uint64
	Applies           uint64
	ApplyBatches      uint64
	ApplyErrors       uint64
	Elections         uint64
	PreVotes          uint64
	LeaderChanges     uint64
	TermChanges       uint64
	MessagesIn        uint64
	MessagesOut       uint64
	MessagesDropped   uint64
	TransportDrops    uint64
	AppendsIn         uint64
	AppendsOut        uint64
	HeartbeatsIn      uint64
	HeartbeatsOut     uint64
	SnapshotsCreated  uint64
	SnapshotsApplied  uint64
	SnapshotChunksOut uint64
	SnapshotChunksIn  uint64
	// ReadIndex counts ReadIndex requests served by this leader, including
	// requests forwarded by followers. | ReadIndex 统计本领导者处理的 ReadIndex
	// 请求，包括跟随者转发的请求。
	ReadIndex uint64
	// LeaseReads counts linearizable reads answered from a valid leader lease
	// rather than a heartbeat round. | LeaseReads 统计由有效领导者租约而非心跳轮次
	// 直接应答的线性一致读。
	LeaseReads uint64
	// ProbeBelowStarts counts transitions into a below-match re-probe after a
	// heartbeat reported a shorter log than the leader had acknowledged. A
	// non-zero value means a follower restarted or rolled back while this leader
	// still held its acknowledged match; match itself is never lowered. |
	// ProbeBelowStarts 统计心跳报告比领导者已确认的更短日志后进入 match 之下重新探测
	// 的次数。非零值表示跟随者在领导者仍持有已确认 match 时重启或回滚；match 本身绝不
	// 降低。
	ProbeBelowStarts uint64
	// ProbeBelowRecoveries counts below-match re-probes ended by an AppendEntries
	// acknowledgement at or above the previously matched index, which proves the
	// prefix again. A start without a matching recovery is an operator-visible
	// alert: the follower has not proved the previously acknowledged prefix again.
	// | ProbeBelowRecoveries 统计由达到或超过既有 match 索引的 AppendEntries 确认
	// 结束的 match 之下重新探测，该确认重新证明了前缀。只有 start 没有对应 recovery 是
	// 可告警状态：跟随者尚未重新证明此前确认的前缀。
	ProbeBelowRecoveries uint64
	PersistBatches       uint64
	PersistErrors        uint64
	// HardStateWrites counts dedicated term/vote/commit writes, including the
	// synchronous fallback for immediate stores. | HardStateWrites 统计专用
	// term/vote/commit 写入，包括立即存储的同步回退路径。
	HardStateWrites uint64
	StorageCompacts uint64
}

// metricShards spreads hot read counters across cache lines. A lease read
// previously incremented two counters on the same cache line, so every core
// invalidated it on every read and aggregate throughput flattened at roughly
// 30M reads/s. | metricShards 把热读计数分散到多条缓存行。此前每次租约读都会
// 对同一缓存行上的两个计数器做 RMW，每个核的读都会使其失效，聚合吞吐在约
// 3000 万次/秒处变平。
const metricShards = 64

// metricShard is one padded counter slot: 8 bytes of counter plus 56 bytes of
// padding to occupy a full cache line. | metricShard 是一个带填充的计数槽：8 字节
// 计数器加 56 字节填充，占满一条缓存行。
type metricShard struct {
	value atomic.Uint64
	_     [56]byte
}

// shardedCounter is a low-contention counter for per-request events. Load sums
// every shard, so Stats stays exact. | shardedCounter 是用于逐请求事件的低争用
// 计数器。Load 汇总全部槽位，因此 Stats 仍是精确值。
type shardedCounter struct {
	shards [metricShards]metricShard
}

// Add increments one randomly selected shard. | Add 递增一个随机选择的槽位。
func (c *shardedCounter) Add(delta uint64) {
	c.shards[fastrand()&(metricShards-1)].value.Add(delta)
}

// Load returns the exact total across all shards. | Load 返回全部槽位的精确总和。
func (c *shardedCounter) Load() uint64 {
	var total uint64
	for i := range c.shards {
		total += c.shards[i].value.Load()
	}
	return total
}

// metrics owns atomic counters. | metrics 持有原子计数器。
type metrics struct {
	proposals            atomic.Uint64
	proposalBatches      atomic.Uint64
	proposalsDropped     atomic.Uint64
	futuresFailed        atomic.Uint64
	applies              atomic.Uint64
	applyBatches         atomic.Uint64
	applyErrors          atomic.Uint64
	elections            atomic.Uint64
	preVotes             atomic.Uint64
	leaderChanges        atomic.Uint64
	termChanges          atomic.Uint64
	messagesIn           atomic.Uint64
	messagesOut          atomic.Uint64
	messagesDropped      atomic.Uint64
	appendsIn            atomic.Uint64
	appendsOut           atomic.Uint64
	heartbeatsIn         atomic.Uint64
	heartbeatsOut        atomic.Uint64
	snapshotsCreated     atomic.Uint64
	snapshotsApplied     atomic.Uint64
	snapshotChunksOut    atomic.Uint64
	snapshotChunksIn     atomic.Uint64
	readIndex            shardedCounter
	leaseReads           shardedCounter
	probeBelowStarts     atomic.Uint64
	probeBelowRecoveries atomic.Uint64
	persistBatches       atomic.Uint64
	persistErrors        atomic.Uint64
	hardStateWrites      atomic.Uint64
	storageCompacts      atomic.Uint64
}

// newMetrics returns a zeroed counter set. | newMetrics 返回全零计数器集合。
func newMetrics() *metrics { return &metrics{} }

// snapshot exports the counters. | snapshot 导出计数器。
func (m *metrics) snapshot() Stats {
	return Stats{
		Proposals:            m.proposals.Load(),
		ProposalBatches:      m.proposalBatches.Load(),
		ProposalsDropped:     m.proposalsDropped.Load(),
		FuturesFailed:        m.futuresFailed.Load(),
		Applies:              m.applies.Load(),
		ApplyBatches:         m.applyBatches.Load(),
		ApplyErrors:          m.applyErrors.Load(),
		Elections:            m.elections.Load(),
		PreVotes:             m.preVotes.Load(),
		LeaderChanges:        m.leaderChanges.Load(),
		TermChanges:          m.termChanges.Load(),
		MessagesIn:           m.messagesIn.Load(),
		MessagesOut:          m.messagesOut.Load(),
		MessagesDropped:      m.messagesDropped.Load(),
		AppendsIn:            m.appendsIn.Load(),
		AppendsOut:           m.appendsOut.Load(),
		HeartbeatsIn:         m.heartbeatsIn.Load(),
		HeartbeatsOut:        m.heartbeatsOut.Load(),
		SnapshotsCreated:     m.snapshotsCreated.Load(),
		SnapshotsApplied:     m.snapshotsApplied.Load(),
		SnapshotChunksOut:    m.snapshotChunksOut.Load(),
		SnapshotChunksIn:     m.snapshotChunksIn.Load(),
		ReadIndex:            m.readIndex.Load(),
		LeaseReads:           m.leaseReads.Load(),
		ProbeBelowStarts:     m.probeBelowStarts.Load(),
		ProbeBelowRecoveries: m.probeBelowRecoveries.Load(),
		PersistBatches:       m.persistBatches.Load(),
		PersistErrors:        m.persistErrors.Load(),
		HardStateWrites:      m.hardStateWrites.Load(),
		StorageCompacts:      m.storageCompacts.Load(),
	}
}

// Status is a point-in-time view assembled by the Raft event loop. | Status 是由
// Raft 事件循环组装的即时视图。
type Status struct {
	Voters           []NodeID
	Learners         []NodeID
	VotersOutgoing   []NodeID
	LearnersOutgoing []NodeID
	Peers            []PeerStatus
	ID               NodeID
	Group            GroupID
	Term             uint64
	Leader           NodeID
	Commit           uint64
	Applied          uint64
	LastIndex        uint64
	LastTerm         uint64
	FirstIndex       uint64
	SnapshotIndex    uint64
	LeadTransferee   NodeID
	State            State
	Joint            bool
	Snapshotting     bool
}

// PeerStatus is one follower's replication view. ProbeBelowMatch is true while
// the leader is re-probing a log shorter than the match it previously
// acknowledged; Match keeps the old value until AppendEntries proves the prefix
// again. Operators should alert when it stays true. | PeerStatus 是单个跟随者的
// 复制视图。ProbeBelowMatch 为真表示领导者正在对一份比此前确认的 match 更短的日志
// 重新探测；在 AppendEntries 重新证明前缀之前 Match 保持原值。该状态持续为真时应
// 告警。
type PeerStatus struct {
	Addr            string
	State           string
	SnapshotError   string
	ID              NodeID
	Match           uint64
	Next            uint64
	PendingSnapshot uint64
	InflightMsgs    int
	InflightBytes   int
	RecentActive    bool
	ProbeBelowMatch bool
}
