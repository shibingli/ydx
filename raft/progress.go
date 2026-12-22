package raft

import "time"

// progressState is the replication mode of one follower. | progressState 是单个
// 跟随者的复制模式。
type progressState uint8

const (
	// probe sends one AppendEntries at a time to find the match index. | probe
	// 每次只发送一条 AppendEntries 以探测匹配索引。
	probe progressState = iota
	// replicate streams pipelined AppendEntries. | replicate 流式发送流水线
	// AppendEntries。
	replicate
	// snapshot transfers a full state image. | snapshot 传输完整状态镜像。
	snapshot
)

// Progress mode names are part of the status JSON contract. | 进度模式名属于状态
// JSON 契约。
const (
	progressNameProbe     = "probe"
	progressNameReplicate = "replicate"
	progressNameSnapshot  = "snapshot"
	progressNameUnknown   = "unknown"
)

// String renders a stable mode name. | String 输出稳定的模式名。
func (s progressState) String() string {
	switch s {
	case probe:
		return progressNameProbe
	case replicate:
		return progressNameReplicate
	case snapshot:
		return progressNameSnapshot
	default:
		return progressNameUnknown
	}
}

// inflight records one pipelined AppendEntries range. | inflight 记录一段流水线
// AppendEntries。
type inflight struct {
	index uint64
	bytes int
}

// inflights is a bounded FIFO of outstanding append ranges. | inflights 是有界的
// 未确认追加区间 FIFO。
type inflights struct {
	buf      []inflight
	start    int
	count    int
	bytes    int
	maxMsgs  int
	maxBytes int
}

// newInflights allocates a small ring that grows on demand. | newInflights 分配
// 一个小环形缓冲，按需增长。
func newInflights(maxMsgs, maxBytes int) *inflights {
	if maxMsgs <= 0 {
		maxMsgs = 512
	}
	if maxBytes <= 0 {
		maxBytes = 16 << 20
	}
	return &inflights{
		buf:      make([]inflight, 8),
		maxMsgs:  maxMsgs,
		maxBytes: maxBytes,
	}
}

// canAdd reports whether one more range of bytes fits. | canAdd 报告是否还能容纳
// 一段 bytes 字节的区间。
func (in *inflights) canAdd(bytes int) bool {
	if in.count >= in.maxMsgs {
		return false
	}
	if in.count > 0 && in.bytes+bytes > in.maxBytes {
		return false
	}
	return true
}

// add pushes a range. The caller must have checked canAdd. | add 压入区间；调用方
// 必须已检查 canAdd。
func (in *inflights) add(index uint64, bytes int) {
	if in.count == len(in.buf) {
		in.grow()
	}
	pos := (in.start + in.count) % len(in.buf)
	in.buf[pos] = inflight{index: index, bytes: bytes}
	in.count++
	in.bytes += bytes
}

// freeTo acknowledges every range ending at or before index. | freeTo 确认所有结束
// 索引不大于 index 的区间。
func (in *inflights) freeTo(index uint64) {
	for in.count > 0 {
		front := in.buf[in.start]
		if front.index > index {
			return
		}
		in.start = (in.start + 1) % len(in.buf)
		in.count--
		in.bytes -= front.bytes
	}
	in.start = 0
	in.bytes = 0
}

// end returns the highest log index covered by an in-flight append, or zero
// when nothing is in flight. | end 返回在途追加覆盖的最高日志索引；无在途请求时为
// 零。
func (in *inflights) end() uint64 {
	if in.count == 0 {
		return 0
	}
	return in.buf[(in.start+in.count-1)%len(in.buf)].index
}

// reset forgets all outstanding ranges. | reset 忘记所有未确认区间。
func (in *inflights) reset() {
	in.start = 0
	in.count = 0
	in.bytes = 0
}

// grow doubles the ring and restores FIFO order. | grow 将环形缓冲翻倍并恢复 FIFO
// 顺序。
func (in *inflights) grow() {
	next := make([]inflight, len(in.buf)*2)
	for i := 0; i < in.count; i++ {
		next[i] = in.buf[(in.start+i)%len(in.buf)]
	}
	in.buf = next
	in.start = 0
}

// progress tracks replication state for one peer. | progress 跟踪一个对端的复制状态。
type progress struct {
	inflights          *inflights
	snapshotErr        error
	snapshotSentAt     time.Time
	snapshotRejectedAt time.Time
	match              uint64
	next               uint64
	// sentHigh is the highest index ever sent in an AppendEntries batch. It is
	// monotonic until a rejection/reset lowers the probe window, and unlike
	// inflights.end it remains valid after a heartbeat frees the inflight ledger.
	// Append acknowledgements are validated against this bound so a delayed
	// acknowledgement is not dropped merely because a heartbeat already freed the
	// range. | sentHigh 是曾通过 AppendEntries 发送的最高索引。它在拒绝/重置降低
	// 探测窗口前单调递增，且不像 inflights.end 那样在心跳释放账本后归零。追加确认
	// 用该上界校验，避免因心跳已释放区间而丢弃迟到的确认。
	sentHigh         uint64
	pendingSnapshot  uint64
	snapshotOffset   uint64
	snapshotSize     uint64
	snapshotErrIndex uint64
	lastSnapshotTick uint64
	state            progressState
	recentActive     bool
	snapshotChunked  bool
	snapshotInFlight bool
	// probeBelowMatch marks a re-probe below an already acknowledged match after
	// a heartbeat reported a shorter log. match is never lowered; this flag lets
	// next move below match+1 until AppendEntries acknowledgements prove the
	// prefix again. | probeBelowMatch 表示心跳报告更短日志后，在既有 match 之下
	// 重新探测。match 绝不降低；该标志允许 next 低于 match+1，直到 AppendEntries
	// 确认重新证明该前缀。
	probeBelowMatch bool
	// staleHeartbeats counts consecutive heartbeats that reported a tail behind
	// the send cursor while an AppendEntries batch was still in flight. One such
	// report is expected on a healthy deep pipeline; rewinding immediately
	// retransmits the whole window. A second consecutive report without any
	// progress is treated as a real reset. | staleHeartbeats 统计发送游标之前、
	// 且仍有 AppendEntries 在途时连续报告较短尾部的次数。健康深流水线出现一次属正常；
	// 立即回退会重传整个窗口。连续第二次且无进展才视为真实重置。
	staleHeartbeats uint8
}

// newProgress builds a follower starting at next. | newProgress 构建从 next 开始的
// 跟随者进度。
func newProgress(next uint64, maxMsgs, maxBytes int) *progress {
	p := &progress{
		next:      next,
		state:     probe,
		inflights: newInflights(maxMsgs, maxBytes),
	}
	if next > 0 {
		p.sentHigh = next - 1
	}
	return p
}

// update records a successful append through match. It also ends any
// below-match re-probe: an acknowledgement at or beyond match proves the prefix
// again. | update 记录一次成功追加到 match 的进度，并结束任何 match 之下的重新
// 探测：match 及以上的确认重新证明了该前缀。
func (p *progress) update(match uint64) {
	if match > p.match {
		p.match = match
	}
	// Next is the send cursor, advanced when a batch is sent. An acknowledgement
	// must not rewind it to match+1: later batches may already be in flight, and
	// rewinding would retransmit them. Rejections and snapshot installation move
	// Next backwards explicitly. | next 是发送游标，发送批次时推进。确认不得把它
	// 回退到 match+1：后续批次可能已在途，回退会重传它们。只有拒绝与快照安装会显式
	// 向后移动 next。
	if p.next <= p.match {
		p.next = p.match + 1
	}
	if p.sentHigh < p.match {
		p.sentHigh = p.match
	}
	p.state = replicate
	p.probeBelowMatch = false
	p.staleHeartbeats = 0
	p.inflights.freeTo(p.match)
}

// maybeDecrTo moves next back after a rejected append. hint is the leader's
// computed restart index; in normal mode the result never moves below match+1
// and always makes progress when next was beyond match. During a below-match
// re-probe the hint may legitimately stay below match, and the floor is not
// applied; a hint that reaches match+1 ends the re-probe. | maybeDecrTo 在追加被拒
// 后回退 next。hint 是领导者计算出的重启索引；普通模式下结果不低于 match+1，且当
// next 超过 match 时必定前进。match 之下的重新探测期间，提示可以合法地低于 match，
// 此时不应用下限；提示达到 match+1 时结束重新探测。
func (p *progress) maybeDecrTo(hint uint64) {
	if p.state == replicate {
		p.state = probe
	}
	p.staleHeartbeats = 0
	if p.probeBelowMatch && hint <= p.match {
		if hint < 1 {
			hint = 1
		}
		p.next = hint
		p.inflights.reset()
		if hint > 0 {
			p.sentHigh = hint - 1
		} else {
			p.sentHigh = 0
		}
		return
	}
	p.probeBelowMatch = false
	if hint <= p.match {
		hint = p.match + 1
	}
	if hint >= p.next && p.next > p.match+1 {
		hint = p.next - 1
	}
	if hint < 1 {
		hint = 1
	}
	p.next = hint
	p.inflights.reset()
	if hint > 0 {
		p.sentHigh = hint - 1
	} else {
		p.sentHigh = 0
	}
}

// beginProbeBelow starts a re-probe from the follower-reported last index
// without lowering match. Stale snapshot bookkeeping is cleared so a later
// snapshot attempt is not suppressed by an error from the previous incarnation.
// | beginProbeBelow 从跟随者报告的最后索引开始重新探测，不降低 match。它会清除
// 陈旧的快照记账，避免上一实例的错误压制后续快照尝试。
func (p *progress) beginProbeBelow(reported, lastIndex uint64) {
	next := reported + 1
	if next < 1 {
		next = 1
	}
	if next > lastIndex+1 {
		next = lastIndex + 1
	}
	p.probeBelowMatch = true
	p.staleHeartbeats = 0
	p.next = next
	if next > 0 {
		p.sentHigh = next - 1
	} else {
		p.sentHigh = 0
	}
	p.state = probe
	p.pendingSnapshot = 0
	p.snapshotErr = nil
	p.snapshotErrIndex = 0
	p.snapshotSentAt = time.Time{}
	p.resetSnapshotChunks()
	p.inflights.reset()
}

// advanceProbe records an AppendEntries acknowledgement below match while a
// follower is re-probing a shorter log. It advances next and releases the
// covered pipeline range but leaves match untouched; only an acknowledgement at
// or above match re-establishes normal replication. | advanceProbe 记录跟随者以更短
// 日志重新探测期间、低于 match 的 AppendEntries 确认。它推进 next 并释放对应流水线
// 区间，但不修改 match；只有 match 及以上的确认才恢复正常复制。
func (p *progress) advanceProbe(ack uint64) {
	if ack+1 > p.next {
		p.next = ack + 1
	}
	p.inflights.freeTo(ack)
}

// becomesSnapshot switches to snapshot transfer. | becomesSnapshot 切换到快照传输。
func (p *progress) becomesSnapshot(index uint64) {
	p.state = snapshot
	p.pendingSnapshot = index
	p.snapshotRejectedAt = time.Time{}
	p.staleHeartbeats = 0
	p.inflights.reset()
	if index > p.sentHigh {
		p.sentHigh = index
	}
}

// snapshotDone finishes snapshot transfer. A base below a previously
// acknowledged match proves only [1, index]: it must not rewrite match or clear
// a below-match re-probe, otherwise the leader would jump next to match+1 and
// lose the follower again. Only an acknowledgement at or above match (or an
// installed base >= match) ends the prober. | snapshotDone 结束快照传输。低于既有
// 已确认 match 的基点只证明了 [1, index]：不得改写 match 或清除 match 之下的重新
// 探测，否则领导者会把 next 跳到 match+1 并再次失去该跟随者。只有 match 及以上
// 的确认（或 >= match 的安装基点）才结束探测。
func (p *progress) snapshotDone(index uint64) {
	if p.probeBelowMatch && index < p.match {
		p.pendingSnapshot = 0
		p.next = index + 1
		p.sentHigh = index
		p.state = probe
		p.staleHeartbeats = 0
		p.inflights.reset()
		p.resetSnapshotChunks()
		return
	}
	p.update(index)
	// The installed image covers exactly [1, index]. The send cursor must resume
	// at index+1 even if it was already ahead: entries between index+1 and the
	// old cursor were never sent to this follower. sentHigh must also collapse to
	// index: an AppendEntries ACK above the snapshot base that was emitted before
	// the install could otherwise raise match past records the follower no longer
	// has. | 安装的镜像恰好覆盖 [1,index]。发送游标必须从 index+1 继续，即使它此前
	// 已更靠前：index+1 到旧游标之间的日志项从未发送给该跟随者。sentHigh 也必须压回
	// index：安装前发出、高于快照基点的 AppendEntries ACK 否则可能把 match 抬到该
	// 跟随者已不存在的记录之上。
	p.next = index + 1
	p.sentHigh = index
	p.pendingSnapshot = 0
	p.state = probe
	p.staleHeartbeats = 0
	p.resetSnapshotChunks()
}

// resetSnapshotChunks clears chunk transfer state. | resetSnapshotChunks 清除分块
// 传输状态。
func (p *progress) resetSnapshotChunks() {
	p.snapshotChunked = false
	p.snapshotInFlight = false
	p.snapshotOffset = 0
	p.snapshotSize = 0
}
