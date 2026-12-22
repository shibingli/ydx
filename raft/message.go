package raft

// MessageType identifies a Raft RPC. Values are part of the wire format. | MessageType
// 标识一种 Raft RPC；数值属于线格式。
type MessageType uint8

const (
	// MsgHup is a local election trigger. It is never accepted from the network;
	// use Node.Campaign for a local request. | MsgHup 是本地选举触发器，绝不从
	// 网络接受；本地请求请使用 Node.Campaign。
	MsgHup MessageType = iota + 1
	// MsgPreVote probes an election without incrementing the term. | MsgPreVote
	// 在不提升任期的情况下探测选举。
	MsgPreVote
	// MsgPreVoteResp answers MsgPreVote. | MsgPreVoteResp 应答 MsgPreVote。
	MsgPreVoteResp
	// MsgVote requests a vote. | MsgVote 请求选票。
	MsgVote
	// MsgVoteResp answers MsgVote. | MsgVoteResp 应答 MsgVote。
	MsgVoteResp
	// MsgApp replicates log entries and carries the consistency check. | MsgApp
	// 复制日志项并携带一致性检查。
	MsgApp
	// MsgAppResp answers MsgApp. | MsgAppResp 应答 MsgApp。
	MsgAppResp
	// MsgHeartbeat carries the leader's commit index and lease probe. | MsgHeartbeat
	// 携带领导者提交索引与租约探测。
	MsgHeartbeat
	// MsgHeartbeatResp answers MsgHeartbeat. | MsgHeartbeatResp 应答 MsgHeartbeat。
	MsgHeartbeatResp
	// MsgSnap installs a snapshot. | MsgSnap 安装快照。
	MsgSnap
	// MsgSnapResp answers MsgSnap. | MsgSnapResp 应答 MsgSnap。
	MsgSnapResp
	// MsgTransferLeader asks a node to take over leadership. | MsgTransferLeader
	// 请求节点接管领导权。
	MsgTransferLeader
	// MsgTimeoutNow tells an up-to-date follower to campaign immediately.
	// | MsgTimeoutNow 通知已追平的跟随者立即竞选。
	MsgTimeoutNow
	// MsgReadIndex asks the leader to confirm a linearizable read index. | MsgReadIndex
	// 请求领导者确认线性一致读索引。
	MsgReadIndex
	// MsgReadIndexResp answers MsgReadIndex. | MsgReadIndexResp 应答 MsgReadIndex。
	MsgReadIndexResp
	// MsgSnapChunk carries one contiguous slice of a chunked snapshot. LogIndex
	// is the byte offset and LogTerm is the total payload size. |
	// MsgSnapChunk 携带分块快照的一个连续片段。LogIndex 是字节偏移，LogTerm 是
	// 负载总大小。
	MsgSnapChunk
	// MsgSnapChunkResp acknowledges a chunk; Index is the next contiguous byte the
	// follower needs and LogIndex echoes the chunk offset. | MsgSnapChunkResp 确认
	// 一个分块；Index 是跟随者所需的下一连续字节，LogIndex 回显分块偏移。
	MsgSnapChunkResp
	// MsgReadIndexBatch carries multiple forwarded ReadIndex contexts in one
	// request. Each context is answered with its own MsgReadIndexResp, but all
	// share one leadership-confirmation round and one network round trip. |
	// MsgReadIndexBatch 在一条请求中携带多个转发 ReadIndex 上下文。每个上下文都由
	// 独立的 MsgReadIndexResp 应答，但它们共享一次领导权确认轮次与一次网络往返。
	MsgReadIndexBatch
	// MsgReadIndexBatchResp answers a MsgReadIndexBatch with one index for all
	// contexts. Context contains the original N*16-byte request contexts. |
	// MsgReadIndexBatchResp 用同一个索引应答整批 MsgReadIndexBatch；Context 保存
	// 原始的 N*16 字节请求上下文。
	MsgReadIndexBatchResp
)

// maxMessageType is the largest valid wire type. | maxMessageType 是最大合法线类型。
const maxMessageType = MsgReadIndexBatchResp

// RPC names are part of the metrics and log contract. | RPC 名称属于指标与日志契约。
const (
	messageNameHup                = "hup"
	messageNamePreVote            = "prevote"
	messageNamePreVoteResp        = "prevote-resp"
	messageNameVote               = "vote"
	messageNameVoteResp           = "vote-resp"
	messageNameApp                = "append"
	messageNameAppResp            = "append-resp"
	messageNameHeartbeat          = "heartbeat"
	messageNameHeartbeatResp      = "heartbeat-resp"
	messageNameSnap               = "snapshot"
	messageNameSnapResp           = "snapshot-resp"
	messageNameTransferLeader     = "transfer-leader"
	messageNameTimeoutNow         = "timeout-now"
	messageNameReadIndex          = "read-index"
	messageNameReadIndexResp      = "read-index-resp"
	messageNameSnapChunk          = "snapshot-chunk"
	messageNameSnapChunkResp      = "snapshot-chunk-resp"
	messageNameReadIndexBatch     = "read-index-batch"
	messageNameReadIndexBatchResp = "read-index-batch-resp"
	messageNameUnknown            = "unknown"
)

// String renders a stable RPC name. | String 输出稳定的 RPC 名称。
func (m MessageType) String() string {
	switch m {
	case MsgHup:
		return messageNameHup
	case MsgPreVote:
		return messageNamePreVote
	case MsgPreVoteResp:
		return messageNamePreVoteResp
	case MsgVote:
		return messageNameVote
	case MsgVoteResp:
		return messageNameVoteResp
	case MsgApp:
		return messageNameApp
	case MsgAppResp:
		return messageNameAppResp
	case MsgHeartbeat:
		return messageNameHeartbeat
	case MsgHeartbeatResp:
		return messageNameHeartbeatResp
	case MsgSnap:
		return messageNameSnap
	case MsgSnapResp:
		return messageNameSnapResp
	case MsgTransferLeader:
		return messageNameTransferLeader
	case MsgTimeoutNow:
		return messageNameTimeoutNow
	case MsgReadIndex:
		return messageNameReadIndex
	case MsgReadIndexResp:
		return messageNameReadIndexResp
	case MsgSnapChunk:
		return messageNameSnapChunk
	case MsgSnapChunkResp:
		return messageNameSnapChunkResp
	case MsgReadIndexBatch:
		return messageNameReadIndexBatch
	case MsgReadIndexBatchResp:
		return messageNameReadIndexBatchResp
	default:
		return messageNameUnknown
	}
}

// messagePool recycles Message structs on the in-process hot path. Only the
// struct is pooled; Entries and Snapshot slices still reference the sender's
// immutable data and must not be reused by the receiver. | messagePool 在进程内
// 热路径复用 Message 结构体。只复用结构体；Entries 与 Snapshot 切片仍引用发送方的
// 不可变数据，接收方不得复用它们。
// freeMessages is a bounded free list. A channel is used instead of sync.Pool
// because the pool is emptied at every GC cycle; under high message rates that
// turns every handoff into a fresh allocation. | freeMessages 是有界空闲链表。
// 使用通道而非 sync.Pool，因为池会在每次 GC 时清空；高消息速率下这会让每次交接
// 都变成新分配。
var freeMessages = make(chan *Message, 1<<15)

// acquireMessage returns a zeroed message. | acquireMessage 返回清零的消息。
func acquireMessage() *Message {
	select {
	case m := <-freeMessages:
		return m
	default:
		return new(Message)
	}
}

// releaseInboundMessage releases a decoded message's receive-budget charge
// before recycling it. | releaseInboundMessage 在回收消息前释放其接收预算。
func (n *Node) releaseInboundMessage(m *Message) {
	if n != nil && m != nil && m.recvCharge != 0 {
		n.recvBytes.Add(-m.recvCharge)
		m.recvCharge = 0
	}
	releaseMessage(m)
}

// releaseMessage drops the caller's references and recycles the struct. |
// releaseMessage 清除调用方引用并回收结构体。
func releaseMessage(m *Message) {
	if m == nil {
		return
	}
	*m = Message{}
	select {
	case freeMessages <- m:
	default:
	}
}

// Message is one Raft RPC. Entry data and snapshot data are immutable while a
// message is in flight. For MsgSnapChunk, LogIndex is the payload byte offset
// and LogTerm is the total payload size. For MsgSnapChunkResp, Index is the next
// contiguous offset, LogIndex echoes the chunk offset, and Commit echoes the
// snapshot index. | Message 是一条 Raft RPC。消息在途期间日志项与快照数据不可
// 修改。MsgSnapChunk 的 LogIndex 是负载字节偏移，LogTerm 是负载总大小；
// MsgSnapChunkResp 的 Index 是下一连续偏移，LogIndex 回显分块偏移，Commit 回显
// 快照索引。
type Message struct {
	Snapshot   *Snapshot
	Context    []byte
	Entries    []Entry
	From       NodeID
	To         NodeID
	Group      GroupID
	Term       uint64
	LogIndex   uint64
	LogTerm    uint64
	Index      uint64
	Commit     uint64
	RejectHint uint64
	RejectTerm uint64
	Type       MessageType
	Reject     bool
	// recvCharge is the exact inbound-budget reservation held while this
	// decoded message waits in a receive lane. It is released when the event
	// loop steps the message or drops it. | recvCharge 是已解码消息在接收通道
	// 等待期间持有的精确入站预算预留；事件循环处理或丢弃消息时释放。
	recvCharge int64
}

// inboundMessageBytes returns the payload bytes a decoded message retains while
// queued. It counts entry data and snapshot bodies plus their slice/struct
// overhead, not transport framing that is already released. | inboundMessageBytes
// 返回已解码消息排队时保留的负载字节，包含日志项与快照本体及其切片/结构体开销，
// 不包含已经释放的传输帧。
func inboundMessageBytes(m *Message) int64 {
	if m == nil {
		return 0
	}
	total := int64(len(m.Context))
	for i := range m.Entries {
		total += int64(m.Entries[i].size())
	}
	if m.Snapshot != nil {
		total += int64(len(m.Snapshot.Data)) + 64
		// Decoding allocates every voter ID and address string. Omitting them
		// let a nearly empty snapshot pin MiB of ConfState while paying only 64
		// bytes of budget. | 解码会分配每个投票 ID 与地址字符串。漏算它们会让
		// 近似空的快照只付 64 字节预算却钉住 MiB 级 ConfState。
		total += int64(confStateWireSize(m.Snapshot.ConfState))
	}
	return total
}

// isControlMessage reports whether a message belongs on the high-priority
// queue. Elections, heartbeats, leadership transfer and snapshot delivery are
// small, rare and safety-critical; they must not queue behind a saturated
// replication backlog. A dropped snapshot is especially costly because it is
// the only way to recover a follower that fell behind the compacted log. | isControlMessage
// 报告消息是否属于高优先级队列。选举、心跳、领导权转移与快照投递消息小、罕见且关系
// 安全性，不能排在饱和的复制积压之后。快照尤其不能丢，因为它是落后于已压缩日志的
// 跟随者唯一的追赶途径。
func isControlMessage(t MessageType) bool {
	switch t {
	case MsgPreVote, MsgPreVoteResp, MsgVote, MsgVoteResp,
		MsgHeartbeat, MsgHeartbeatResp, MsgTransferLeader, MsgTimeoutNow,
		MsgSnap, MsgSnapResp, MsgSnapChunk, MsgSnapChunkResp:
		return true
	default:
		return false
	}
}

// isPriorityMessage reports whether a message belongs on the dedicated read and
// acknowledgement lane. Append acknowledgements release the leader's commit
// index, and ReadIndex requests/replies gate linearizable reads; all three are
// tiny and latency-critical, so they must not queue behind a saturated
// replication backlog on the ordinary inbound lane. | isPriorityMessage 报告消息
// 是否属于专用的读与确认通道。追加确认会释放领导者的提交索引，ReadIndex 请求/应答
// 决定线性一致读能否返回；三者都很小且延迟敏感，不能排在普通入站通道上饱和的复制
// 积压之后。
func isPriorityMessage(t MessageType) bool {
	switch t {
	case MsgAppResp, MsgReadIndex, MsgReadIndexResp, MsgReadIndexBatch,
		MsgReadIndexBatchResp:
		return true
	default:
		return false
	}
}

// isTransportControl reports whether a message takes the transport's
// high-priority lane. Unlike isControlMessage, whole snapshots and snapshot
// chunks are data here: they are large and must not delay elections,
// heartbeats, append acknowledgements, linearizable reads or snapshot
// acknowledgements. The two lanes preserve order within each class but may
// reorder a data message past a later control message, which Raft tolerates. |
// isTransportControl 报告消息是否进入传输层高优先级通道。与 isControlMessage 不同，
// 完整快照与快照分块在这里属于数据：它们体积大，不能阻塞选举、心跳、追加确认、
// 线性一致读或快照确认。两个通道各自保序，但数据消息可能被之后到达的控制消息超越，
// Raft 能容忍这种重排。
func isTransportControl(t MessageType) bool {
	switch t {
	case MsgPreVote, MsgPreVoteResp, MsgVote, MsgVoteResp,
		MsgHeartbeat, MsgHeartbeatResp, MsgAppResp,
		MsgTransferLeader, MsgTimeoutNow,
		MsgReadIndex, MsgReadIndexResp, MsgReadIndexBatch, MsgReadIndexBatchResp,
		MsgSnapResp, MsgSnapChunkResp:
		return true
	default:
		return false
	}
}

// splitTransportMessages separates one destination batch into control and data
// lanes while preserving order within each lane. | splitTransportMessages 将一个
// 目的地批次拆分为控制与数据通道，并保持各通道内顺序。
func splitTransportMessages(msgs []Message) (control, data []Message) {
	for i := range msgs {
		if isTransportControl(msgs[i].Type) {
			control = append(control, msgs[i])
		} else {
			data = append(data, msgs[i])
		}
	}
	return control, data
}

// isResponse reports whether the message answers a request. | isResponse 报告消息
// 是否应答请求。
func (m Message) isResponse() bool {
	switch m.Type {
	case MsgPreVoteResp, MsgVoteResp, MsgAppResp, MsgHeartbeatResp, MsgSnapResp,
		MsgReadIndexResp, MsgSnapChunkResp:
		return true
	default:
		return false
	}
}
