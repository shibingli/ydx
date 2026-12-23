package raft

import (
	"time"

	ydlog "github.com/shibingli/ydx/log"
)

// broadcastAppend asks every follower to catch up. | broadcastAppend 请求每个跟随者
// 追赶日志。
func (n *Node) broadcastAppend() {
	if n.state != StateLeader {
		return
	}
	for id := range n.progress {
		if id == n.id {
			continue
		}
		n.maybeSendAppend(id)
	}
}

// maybeSendAppend sends the next pipelined AppendEntries batch to one follower.
// | maybeSendAppend 向一个跟随者发送下一批流水线 AppendEntries。
func (n *Node) maybeSendAppend(to NodeID) {
	if n.state != StateLeader {
		return
	}
	pr := n.progress[to]
	if pr == nil || pr.state == snapshot {
		return
	}
	next := pr.next
	// next == 1 has a known zero predecessor. Any other position at firstIndex
	// whose predecessor is below the snapshot base cannot be verified from
	// memory, so only that position falls back to a snapshot. Positions after
	// firstIndex can be served from retained catch-up entries even when they are
	// at or below snapshotIndex. | next == 1 的前驱为零，已知。其他位于 firstIndex
	// 且前驱低于快照基点的位置无法从内存校验，只有该位置回退到快照；firstIndex 之后
	// 的位置即使不高于 snapshotIndex，也可由保留的追赶日志项提供。
	if next < n.log.firstIndex ||
		(next == n.log.firstIndex && next > 1 && next <= n.log.snapshotIndex) {
		n.sendSnapshot(to)
		return
	}
	if next > n.log.lastIndex {
		// Probe only when no in-flight append already covers the tail. Probing
		// while one is in flight made every probe response trigger another probe:
		// a self-sustaining empty-append loop that multiplied messages by ~6x per
		// proposal and dominated CPU. The in-flight response advances match or
		// rejects, so the lost-ack recovery path still runs when it is needed. |
		// 仅在没有任何在途追加覆盖尾部时才探测。在途时继续探测会让每个探测响应再触发
		// 探测：形成自持空追加循环，使每提案消息放大约 6 倍并主导 CPU。在途响应会推进
		// match 或拒绝，因此丢失 ack 的恢复路径仍会在需要时运行。
		if pr.match < n.log.lastIndex && pr.inflights.end() < n.log.lastIndex {
			// The final AppendEntries response for the suffix was lost, so next
			// already passed the tail while match still lags. An empty append at
			// the acknowledged position re-opens the acknowledgement path without
			// resending entries; without it a sequential client (and a read-only
			// workload waiting for the new leader's no-op) can stall forever. |
			// 后缀的最后一条 AppendEntries 响应已丢失：next 已越过末尾而 match 仍落后。
			// 在已确认位置发送空追加可重新打开确认路径，无需重发日志项；否则顺序客户端
			// （以及等待新领导者 no-op 的纯读负载）可能永久停滞。
			n.probeTail(to, next)
		}
		return
	}
	// Bound the source range before slicing. Otherwise a leader with a long log
	// scans up to MaxBatchBytes worth of entries (thousands) only to discard all
	// but MaxBatchEntries, adding O(log tail) work to every follower ack. | 先限制
	// 源区间。否则长日志领导者会为每次跟随者确认扫描最多 MaxBatchBytes 的日志项
	// （数千条），随后又丢弃到 MaxBatchEntries，给每个确认增加 O(日志尾部) 的工作。
	hi := n.log.lastIndex + 1
	if limit := next + uint64(n.maxBatchEntries); limit < hi {
		hi = limit
	}
	entries, err := n.log.slice(next, hi, n.maxBatchBytes)
	if err != nil {
		n.sendSnapshot(to)
		return
	}
	// Respect the per-follower pipeline window. MaxInflightMsgs counts
	// AppendEntries messages, not entries: one message may carry up to
	// MaxBatchEntries entries. Counting entries here made the documented
	// message window a 128x smaller entry window, which capped cross-host
	// pipelining at 512 entries per RTT. The byte budget still bounds memory.
	// The first entry is always admitted so a large command cannot stall
	// replication forever; once some bytes are already in flight, a follower
	// that has reached the byte cap applies backpressure instead of accepting
	// another unbounded entry. | 遵守每跟随者流水线窗口。MaxInflightMsgs 统计
	// AppendEntries 消息而非日志项：一条消息最多携带 MaxBatchEntries 条。按日志项
	// 计数会把文档中的消息窗口缩小 128 倍，使跨主机流水线每 RTT 只能推进 512 条。
	// 字节预算仍约束内存。第一条始终放行，避免超大命令永久阻塞复制；一旦已有字节
	// 在途，达到字节上限的跟随者施加背压，而不是继续接收无界日志项。
	if pr.inflights.count >= n.maxInflightMsgs ||
		(pr.inflights.count > 0 && pr.inflights.bytes >= n.maxInflightBytes) {
		return
	}
	availBytes := n.maxInflightBytes - pr.inflights.bytes
	count := 0
	bytes := 0
	for count < len(entries) {
		sz := entries[count].size()
		if count > 0 && bytes+sz > availBytes {
			break
		}
		bytes += sz
		count++
	}
	if count == 0 {
		return
	}
	entries = entries[:count]
	// One AppendEntries is one in-flight range; freeTo releases it when the
	// follower acknowledges its last index. Advance the send cursor so the next
	// call pipelines a new range instead of retransmitting this one. Match still
	// advances only on acknowledgement. | 一条 AppendEntries 是一个在途区间；
	// 跟随者确认其最后索引时由 freeTo 释放。推进发送游标，使下一次调用流水线发送
	// 新区间而不是重传本区间。match 仍只在确认时推进。
	last := entries[len(entries)-1].Index
	pr.inflights.add(last, bytes)
	pr.next = last + 1
	if last > pr.sentHigh {
		pr.sentHigh = last
	}
	prev := next - 1
	msg := Message{
		Type:     MsgApp,
		To:       to,
		Term:     n.term,
		LogIndex: prev,
		LogTerm:  n.log.mustTerm(prev),
		Entries:  entries,
		Commit:   n.committed,
	}
	// Keep the probe state visible while re-probing below an old match; the
	// follower has not yet proven the previously acknowledged prefix. | 在既有
	// match 之下重新探测期间保持 probe 状态，跟随者尚未重新证明此前确认的前缀。
	if !pr.probeBelowMatch {
		pr.state = replicate
	}
	n.metrics.appendsOut.Add(1)
	n.send(msg)
}

// handleAppend processes an AppendEntries request. Log mutations and the new
// term are persisted before the success or rejection response is sent. | handleAppend
// 处理 AppendEntries 请求。日志变更与新任期在发送成功或拒绝响应之前持久化。
func (n *Node) handleAppend(m *Message) {
	n.metrics.appendsIn.Add(1)
	if m.Term < n.term {
		n.send(Message{Type: MsgAppResp, To: m.From, Term: n.term, Reject: true,
			RejectHint: n.log.lastIndex + 1})
		return
	}
	// Validate peer-supplied membership entries before adopting the term or
	// touching the log. Invalid input is a protocol violation, not a local
	// storage failure, so it is rejected instead of stopping the node. | 在采用
	// 任期或修改日志前校验对端提供的成员日志项。非法输入属于协议违规而非本地存储
	// 故障，因此拒收而不是让节点停机。
	if err := n.validateAppendConfig(m); err != nil {
		n.metrics.messagesDropped.Add(1)
		n.logf("warn", "raft rejected invalid config entry | raft 拒绝非法配置日志项",
			ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("from", uint64(m.From)),
			ydlog.Uint64("index", n.log.lastIndex+1), ydlog.Err(err))
		n.send(Message{Type: MsgAppResp, To: m.From, Term: n.term, Reject: true,
			RejectHint: n.log.lastIndex + 1})
		return
	}
	termChanged := m.Term > n.term
	var termSeq uint64
	if termChanged {
		termSeq = n.becomeFollower(m.Term, m.From, true)
	} else {
		if n.state != StateFollower {
			n.becomeFollower(n.term, m.From, false)
		}
		n.setLeader(m.From)
		n.resetElection()
	}
	oldLast := n.log.lastIndex
	lastNew, commit, truncatedAt, conflict := n.log.maybeAppendCommitted(m.LogIndex, m.LogTerm, m.Commit, n.committed, m.Entries)
	if conflict != nil {
		if conflict.committed {
			// No legitimate leader overwrites committed history. Rejecting with a
			// hint would let a malicious leader drive an endless probe loop, so drop
			// the request and surface the protocol violation. |
			// 合法领导者不会覆盖已提交历史。带提示拒绝会让恶意领导者驱动无休止的探测
			// 循环，因此丢弃请求并暴露协议违规。
			n.metrics.messagesDropped.Add(1)
			n.logf("error", "raft dropped append that would truncate committed entries | raft 丢弃会截断已提交日志项的追加请求",
				ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("from", uint64(m.From)),
				ydlog.Uint64("index", conflict.index), ydlog.Uint64("term", conflict.term),
				ydlog.Uint64("committed", n.committed))
			return
		}
		resp := Message{
			Type:       MsgAppResp,
			To:         m.From,
			Term:       n.term,
			Reject:     true,
			RejectHint: conflict.index,
			RejectTerm: conflict.term,
		}
		if termSeq > 0 {
			n.deferAction(termSeq, func(err error) {
				if err == nil {
					n.send(resp)
				}
			})
		} else {
			n.send(resp)
		}
		return
	}
	if truncatedAt > 0 {
		n.truncateConfig(truncatedAt)
		// The truncated suffix may have been durable. Do not let its old
		// persistedIndex authorize applying the new suffix before that suffix is
		// itself durable. | 被截断后缀可能已持久化。不得让旧的 persistedIndex 授权
		// 在新后缀自身持久化之前应用它。
		if n.persistedIndex >= truncatedAt {
			n.persistedIndex = truncatedAt - 1
		}
	}
	from := oldLast + 1
	if truncatedAt > 0 {
		from = truncatedAt
	}
	if err := n.appendConfig(m.Entries, from); err != nil {
		// Pre-validation should have rejected this before any mutation. Keep the
		// node running even if a future encoding change slips past it: a peer
		// must never be able to stop the process with malformed input. | 预校验
		// 本应在任何修改前拒绝该输入。即使未来编码变化绕过预校验，也不让对端以畸形
		// 输入停掉进程。
		n.metrics.messagesDropped.Add(1)
		n.logf("error", "raft rejected unapplied config entry | raft 拒绝未能应用的配置日志项",
			ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("from", uint64(m.From)),
			ydlog.Err(err))
		n.send(Message{Type: MsgAppResp, To: m.From, Term: n.term, Reject: true,
			RejectHint: from})
		return
	}
	if commit > n.committed {
		n.setCommitted(commit)
		n.advanceApply()
		n.maybeCompleteConf()
	}
	if !termChanged && len(m.Entries) == 0 && truncatedAt == 0 {
		// An empty probe may only be acknowledged once its position is durable.
		// Acknowledging an in-memory tail let a leader count a follower in a
		// majority for an entry the follower had not fsynced; a crash could then
		// elect a leader without that committed entry. If a persist is already
		// pending it will send the cumulative acknowledgement; otherwise persist
		// the unscheduled range before replying. |
		// 空探测只能在该位置已持久化后确认。确认仅存在于内存的尾部会让领导者把尚未
		// fsync 的跟随者计入多数派；该跟随者崩溃后可能选出不含已提交日志项的领导者。
		// 若已有持久化在途，它会发送累计确认；否则先持久化尚未调度的区间再回复。
		if lastNew <= n.persistedIndex {
			n.send(Message{Type: MsgAppResp, To: m.From, Term: n.term, Index: lastNew})
			return
		}
		if lastNew <= n.persistPendingIndex {
			return
		}
		start := n.persistPendingIndex + 1
		if min := n.persistedIndex + 1; start < min {
			start = min
		}
		if start < 1 {
			start = 1
		}
		var pending []Entry
		if start <= lastNew {
			entries, err := n.log.slice(start, lastNew+1, 0)
			if err != nil {
				// The range is no longer available from this log epoch; do not
				// acknowledge it. A later probe or snapshot will recover. |
				// 该区间已不在当前日志代次中；不得确认。后续探测或快照会恢复。
				return
			}
			pending = entries
		}
		batchHS := n.hardStateDurable(lastNew)
		term, sender, epoch := m.Term, m.From, n.logEpoch
		seq := n.persist(PersistBatch{HardState: &batchHS, Entries: pending}, 0, nil)
		n.persistPendingIndex = lastNew
		n.deferAction(seq, func(err error) {
			n.appendPersisted(err, term, sender, lastNew, epoch)
		})
		return
	}
	// A leader retries AppendEntries when its acknowledgement is delayed. If the
	// follower already queued persistence for the same or a newer log range, a
	// duplicate request would only add a redundant durable write and delay
	// acknowledgements behind a slow snapshot write. The queued request already
	// sends the cumulative acknowledgement, so retries covered by it can be
	// dropped. | leader 在确认延迟时会重试 AppendEntries。若跟随者已为相同或更新的
	// 日志区间排队持久化，重复请求只会增加一次多余的持久写入，并让确认排在慢速快照
	// 写之后。已有请求会发送累计确认，因此被它覆盖的重试可以丢弃。
	if !termChanged && truncatedAt == 0 {
		if lastNew <= n.persistedIndex {
			n.send(Message{Type: MsgAppResp, To: m.From, Term: n.term, Index: lastNew})
			return
		}
		if lastNew <= n.persistPendingIndex {
			return
		}
	}
	batchHS := n.hardStateDurable(lastNew)
	term, sender, epoch := m.Term, m.From, n.logEpoch
	seq := n.persist(PersistBatch{HardState: &batchHS, Truncate: truncatedAt, Entries: m.Entries}, 0, nil)
	if truncatedAt > 0 || lastNew > n.persistPendingIndex {
		n.persistPendingIndex = lastNew
	}
	n.deferAction(seq, func(err error) {
		n.appendPersisted(err, term, sender, lastNew, epoch)
	})
}

// appendPersisted completes one AppendEntries durable write. A callback whose
// log epoch was invalidated by a snapshot must not advance persistedIndex or
// acknowledge the discarded range. | appendPersisted 完成一次 AppendEntries 持久
// 写。日志代次已被快照作废的回调不得推进 persistedIndex，也不得确认被丢弃的区间。
func (n *Node) appendPersisted(err error, term uint64, sender NodeID, lastNew, epoch uint64) {
	if err != nil || n.term != term || n.logEpoch != epoch {
		return
	}
	n.persistedIndex = max64(n.persistedIndex, lastNew)
	n.advanceApply()
	n.maybeCompleteConf()
	n.send(Message{Type: MsgAppResp, To: sender, Term: n.term, Index: lastNew})
}

// handleAppendResp processes a follower's append result, including fast
// backtracking on a rejected consistency check. | handleAppendResp 处理跟随者的追加
// 结果，包括一致性检查失败时的快速回退。
func (n *Node) handleAppendResp(m *Message) {
	if n.state != StateLeader {
		return
	}
	if m.Term > n.term {
		n.becomeFollower(m.Term, 0, true)
		return
	}
	if m.Term < n.term {
		return
	}
	pr := n.progress[m.From]
	if pr == nil {
		return
	}
	pr.recentActive = true
	// Responses to appends sent before a snapshot transfer are stale. Processing
	// them would switch the follower out of snapshot state and restart normal
	// replication from an index the follower cannot serve, starving the only
	// transfer that can recover it. | 快照传输开始前发出的追加响应已经过时。处理它们
	// 会让跟随者退出快照状态，并从一个它无法提供的位置重启普通复制，饿死唯一能恢复
	// 它的传输。
	if pr.state == snapshot {
		pr.inflights.freeTo(m.Index)
		return
	}
	if m.Reject {
		hint := m.RejectHint
		if m.RejectTerm != 0 {
			if last, ok := n.log.lastIndexInTerm(m.RejectTerm); ok {
				hint = last + 1
			}
		}
		if hint == 0 {
			hint = m.Index
		}
		if hint > n.log.lastIndex+1 {
			hint = n.log.lastIndex + 1
		}
		pr.maybeDecrTo(hint)
		n.maybeSendAppend(m.From)
		return
	}
	// A follower can only acknowledge entries this leader actually sent. Bounding
	// the index by the outstanding pipeline window [next, inflightEnd] stops a
	// single forged response from jumping match to the log tail and committing
	// entries that were never replicated. | 跟随者只能确认领导者实际发送过的日志项。
	// 用未确认流水线窗口 [next, inflightEnd] 约束索引，单条伪造响应无法把 match 跳到
	// 日志末尾并提交从未复制的日志项。
	// A heartbeat may already have released the inflight ranges up to the
	// follower's reported tail. A delayed AppendEntries acknowledgement for the
	// same entries is still valid, so validate against the monotonic sentHigh
	// bound rather than the (possibly empty) inflight ring. Using inflights.end
	// here dropped the acknowledgement and delayed commit/match until the next
	// heartbeat, producing multi-millisecond p99 tails at scale. |
	// 心跳可能已按跟随者报告的尾部释放了在途区间；同一批日志项的迟到 AppendEntries
	// 确认仍然有效，因此用单调的 sentHigh 上界校验，而不是（可能已空的）在途环。
	// 使用 inflights.end 会丢弃该确认，把提交/match 推迟到下一次心跳，在规模下造成
	// 数毫秒的 p99 长尾。
	limit := pr.sentHigh
	if end := pr.inflights.end(); end > limit {
		limit = end
	}
	if limit < pr.match {
		limit = pr.match
	}
	// Accept every acknowledgement from the last matched index through the
	// highest range ever sent. Next is a send cursor that can already point past
	// this acknowledgement, so it is not a lower bound; during a below-match
	// re-probe next may legitimately sit below match. | 接受从最后 match 到已发送
	// 最高区间的全部确认。next 是发送游标，可能已越过本次确认，因此不能作为下界；
	// match 之下的重新探测期间 next 也可能合法地低于 match。
	lower := pr.match
	if pr.next < lower {
		lower = pr.next
	}
	if m.Index < lower || m.Index > limit {
		return
	}
	if m.Index > n.log.lastIndex {
		m.Index = n.log.lastIndex
	}
	if m.Index >= pr.match {
		wasProbing := pr.probeBelowMatch
		pr.update(m.Index)
		if wasProbing {
			// An acknowledgement at or above the old match proves the previously
			// acknowledged prefix again; the operator-visible probe state ends. |
			// 达到或超过旧 match 的确认重新证明了此前确认的前缀；面向运维的探测状态
			// 结束。
			n.metrics.probeBelowRecoveries.Add(1)
		}
		n.maybeCommit()
	} else if pr.probeBelowMatch {
		// The follower is re-proving a log shorter than the previously
		// acknowledged match. Advance the probe position but never rewrite match
		// from an acknowledgement below it. | 跟随者正在重新证明比既有 match 更短的
		// 日志。只推进探测位置，绝不用低于 match 的确认改写 match。
		pr.advanceProbe(m.Index)
	} else {
		pr.inflights.freeTo(m.Index)
	}
	if n.leadTransferee == m.From && !n.transferSent && !pr.probeBelowMatch &&
		pr.match >= n.log.lastIndex {
		n.sendTimeoutNow()
	}
	n.maybeSendAppend(m.From)
}

// handleHeartbeat processes a leader heartbeat. | handleHeartbeat 处理领导者心跳。
func (n *Node) handleHeartbeat(m *Message) {
	n.metrics.heartbeatsIn.Add(1)
	if m.Term < n.term {
		n.send(Message{Type: MsgHeartbeatResp, To: m.From, Term: n.term, Reject: true})
		return
	}
	var seq uint64
	if m.Term > n.term {
		seq = n.becomeFollower(m.Term, m.From, true)
	} else {
		if n.state != StateFollower {
			n.becomeFollower(n.term, m.From, false)
		}
		n.setLeader(m.From)
		n.resetElection()
	}
	if m.Commit > n.committed {
		commit := min64(m.Commit, n.log.lastIndex)
		if commit > n.committed {
			n.setCommitted(commit)
			n.advanceApply()
			n.maybeCompleteConf()
		}
	}
	resp := Message{
		Type:     MsgHeartbeatResp,
		To:       m.From,
		Term:     n.term,
		Index:    n.log.lastIndex,
		Commit:   n.committed,
		LogIndex: m.LogIndex,
		Context:  m.Context,
	}
	if seq > 0 {
		term := m.Term
		n.deferAction(seq, func(err error) {
			if err == nil && n.term == term {
				n.advanceApply()
				n.send(resp)
			}
		})
		return
	}
	n.send(resp)
}

// handleHeartbeatResp processes heartbeat acknowledgements, lease rounds and
// follower catch-up. | handleHeartbeatResp 处理心跳确认、租约轮次与跟随者追赶。
func (n *Node) handleHeartbeatResp(m *Message) {
	if n.state != StateLeader {
		return
	}
	if m.Term > n.term {
		n.becomeFollower(m.Term, 0, true)
		return
	}
	if m.Term < n.term {
		return
	}
	pr := n.progress[m.From]
	if pr == nil {
		return
	}
	pr.recentActive = true
	// Ranges were only ever sent from this leader's log, so a response cannot
	// free anything beyond its last index. Clamping also keeps a forged or
	// divergent-but-longer follower report from discarding outstanding ranges the
	// leader has not actually seen acknowledged. | 区间只会从领导者日志中发出，因此
	// 响应不能释放超过本地末尾的范围。裁剪还能避免伪造或分叉但更长的跟随者报告丢弃
	// 领导者尚未真正确认的在途区间。
	pr.inflights.freeTo(min64(m.Index, n.log.lastIndex))
	// While a snapshot is in flight, heartbeat responses must not switch the
	// follower back to probe/replicate; that would start appends from an index the
	// follower cannot serve and starve the snapshot. | 快照传输期间，心跳响应不得
	// 把跟随者切回 probe/replicate；否则会从跟随者无法提供的位置开始追加，饿死快照。
	if pr.state == snapshot {
		n.ackReadRound(m.From, m.Context)
		return
	}
	// A restarted follower can report a log shorter than the suffix this leader
	// previously acknowledged. match is never lowered: under durable fail-stop
	// storage an acknowledged suffix cannot disappear, so a heartbeat is only a
	// hint, never a negative acknowledgement, and must not rewrite the ledger used
	// for commit quorum. Instead probe from the reported tail; only an
	// AppendEntries acknowledgement re-establishes match. The LogIndex echo ties a
	// response to the heartbeat sent with the current match, so a delayed response
	// from before later appends cannot restart the probe needlessly. | 重启后的跟随者
	// 可能报告比领导者此前确认的后缀更短的日志。match 绝不降低：在持久化 fail-stop
	// 存储下已确认的后缀不会消失，因此心跳只是提示而非否定确认，不得改写用于提交多数
	// 的账本。改为从报告尾部重新探测；只有 AppendEntries 确认才重新建立 match。
	// LogIndex 回显把响应绑定到以当前 match 发送的心跳，避免后续追加之前的延迟响应
	// 无谓重启探测。
	if m.Index < pr.match && m.LogIndex == pr.match {
		if next := m.Index + 1; !pr.probeBelowMatch || next < pr.next {
			if !pr.probeBelowMatch {
				n.metrics.probeBelowStarts.Add(1)
			}
			pr.beginProbeBelow(m.Index, n.log.lastIndex)
		}
	}
	// A new or lagging member reports its last index in the heartbeat response.
	// Move next back so the probe can start from a position the follower can
	// verify; without this a freshly added node would never receive its first
	// AppendEntries. | 新成员或落后成员会在心跳响应中报告最后索引。将 next 回退到
	// 跟随者能够校验的位置；否则新加入节点永远收不到第一条 AppendEntries。
	if m.Index < pr.next-1 {
		// A healthy deep pipeline frequently answers a heartbeat with the tail
		// from before the in-flight append. One such report is not a reset;
		// rewinding immediately retransmits the entire window. Require a second
		// consecutive report without progress before probing, except when there
		// is no in-flight batch or the report is below the known match. |
		// 健康的深流水线经常以在途追加之前的尾部回应心跳。一次这样的报告不是重置；
		// 立即回退会重传整个窗口。连续第二次且无进展才重新探测，除非没有在途批次或
		// 报告低于已知 match。
		staleOnly := pr.state == replicate && !pr.probeBelowMatch &&
			pr.inflights.count > 0 && m.Index >= pr.match && pr.staleHeartbeats == 0
		if staleOnly {
			pr.staleHeartbeats++
		} else {
			pr.staleHeartbeats = 0
			next := m.Index + 1
			if next < 1 {
				next = 1
			}
			if next > n.log.lastIndex+1 {
				next = n.log.lastIndex + 1
			}
			if pr.probeBelowMatch {
				if next >= pr.match+1 {
					// The report reached the known match; the re-probe can resume
					// normal replication from it. | 报告已达到既有 match；重新探测可从该
					// 位置恢复正常复制。
					pr.probeBelowMatch = false
				}
			} else if next < pr.match+1 {
				next = pr.match + 1
			}
			pr.next = next
			pr.state = probe
			pr.inflights.reset()
		}
	} else if pr.state == replicate && !pr.probeBelowMatch && pr.inflights.count >= pr.inflights.maxMsgs {
		pr.staleHeartbeats = 0
		// The pipeline is full and the follower answered a heartbeat. Acks for
		// messages sent to a previous incarnation may have been lost (a restart
		// or connection reset), so re-probe from match+1. This can duplicate
		// entries, which Raft handles idempotently. | 流水线已满且跟随者已回应心跳。
		// 发往旧实例的消息确认可能已丢失（重启或连接重置），因此从 match+1 重新探测。
		// 这会重复发送日志项，Raft 可幂等处理。
		pr.state = probe
		pr.next = pr.match + 1
		pr.inflights.reset()
	}
	n.ackReadRound(m.From, m.Context)
	if pr.state != snapshot {
		n.maybeSendAppend(m.From)
	}
	if n.leadTransferee == m.From && !n.transferSent && !pr.probeBelowMatch &&
		pr.match >= n.log.lastIndex {
		n.sendTimeoutNow()
	}
}

// probeTail sends an empty AppendEntries at the last position the leader
// believes it has sent. It is the only way to recover a lost final
// acknowledgement once next has advanced past the log tail: a follower that
// already has the suffix acknowledges it, while a shorter or divergent follower
// rejects with a hint that rewinds next and resends the real entries. Probing at
// match instead would acknowledge only the old prefix and reset the heartbeat
// rewind counter without making progress. | probeTail 在领导者认为已发送的最后
// 位置发送空 AppendEntries。一旦 next 越过日志末尾，这是恢复丢失的最终确认的唯一
// 方式：已拥有该后缀的跟随者会确认它，较短或分叉的跟随者会以提示拒绝并让 next 回退
// 重发真实日志项。改在 match 处探测只会确认旧前缀，并重置心跳回退计数而不产生进展。
func (n *Node) probeTail(to NodeID, next uint64) {
	if next == 0 {
		return
	}
	prev := next - 1
	if prev > n.log.lastIndex {
		prev = n.log.lastIndex
	}
	term, err := n.log.term(prev)
	if err != nil {
		return
	}
	n.send(Message{
		Type:     MsgApp,
		To:       to,
		Term:     n.term,
		LogIndex: prev,
		LogTerm:  term,
		Commit:   n.committed,
	})
}

// heartbeatRound sends periodic heartbeats, starts a lease round when needed,
// and retries pending snapshot transfers. | heartbeatRound 发送周期心跳、在需要时
// 启动租约轮次，并重试未完成的快照传输。
func (n *Node) heartbeatRound() {
	if n.state != StateLeader {
		return
	}
	started := false
	if n.readRound == nil && !n.cfg.DisableCheckQuorum && !n.cfg.DisableLeaseRead {
		n.startReadRound()
		started = true
	}
	if !started {
		var context []byte
		if n.readRound != nil {
			context = encodeRoundContext(n.readRound.id, n.readRound.sentPos)
		}
		// Commit is capped by each follower's match. A follower may have a
		// divergent uncommitted suffix beyond match; sending the leader's full
		// commit index could make it apply entries that the next AppendEntries is
		// about to truncate. | 提交索引按每个跟随者的 match 封顶。跟随者可能拥有
		// 超出 match 的分叉未提交后缀；直接发送领导者完整提交索引会使其应用即将被
		// 下一条 AppendEntries 截断的日志项。
		for id, pr := range n.progress {
			if id == n.id || pr == nil {
				continue
			}
			n.send(Message{Type: MsgHeartbeat, To: id, Term: n.term,
				Commit: min64(n.committed, pr.match), LogIndex: pr.match, Context: context})
		}
	}
	for id, pr := range n.progress {
		if id == n.id {
			continue
		}
		if pr.state == snapshot {
			if n.tickCount-pr.lastSnapshotTick >= 5 {
				n.sendSnapshot(id)
			}
			continue
		}
		if pr.next <= n.log.lastIndex {
			n.maybeSendAppend(id)
		}
	}
}

// maybeCommit advances the leader commit index to the highest entry replicated
// on a majority of every active voter set and stored in the current term.
// | maybeCommit 将领导者提交索引推进到每个生效投票集合多数已复制、且属于当前任期的
// 最高日志项。
func (n *Node) maybeCommit() {
	if n.state != StateLeader {
		return
	}
	selfMatch := min64(n.persistedIndex, n.log.lastIndex)
	quorum := n.conf.quorumMatch(n.progress, n.id, selfMatch, n.scratch)
	if quorum <= n.committed {
		return
	}
	if term, err := n.log.term(quorum); err != nil || term != n.term {
		return
	}
	n.setCommitted(quorum)
	// A current-term entry is now committed, so parked ReadIndex calls can
	// proceed with a commit index that is known to be cluster-wide. | 当前任期
	// 日志项已提交，暂存的 ReadIndex 可以用已知的集群提交索引继续。
	n.releasePendingReads()
	n.advanceApply()
	n.maybeAutoLeave()
	// Drop removed peers before maybeCompleteConf clears leaveIndex; otherwise the
	// removal barrier is lost and the leader keeps replicating to them. | 在
	// maybeCompleteConf 清除 leaveIndex 前丢弃被移除成员；否则移除屏障丢失，领导者会
	// 继续向它们复制。
	n.finishRemovals()
	n.maybeCompleteConf()
	n.commitNotifyPending = true
	if n.state == StateLeader && !n.conf.isVoter(n.id) {
		if n.leaveIndex == 0 || n.committed >= n.leaveIndex {
			n.logf("info", "raft leader removed itself | raft 领导者移除了自身",
				ydlog.Uint64("node", uint64(n.id)), ydlog.Uint64("term", n.term))
			n.becomeFollower(n.term, 0, false)
		}
	}
}

// finishRemovals drops replication progress and transport state for removed
// members once the entry that removed them commits. The barrier is the joint
// leave entry for voter removals and the removal entry for a learner. |
// finishRemovals 在移除成员的日志项提交后丢弃其复制进度与传输状态。投票成员移除的
// 屏障是联合离开日志项，学习者移除的屏障是移除日志项本身。
func (n *Node) finishRemovals() {
	if len(n.pendingRemoval) == 0 {
		return
	}
	barrier := n.leaveIndex
	if barrier == 0 {
		barrier = n.removalIndex
	}
	if barrier == 0 || n.committed < barrier {
		return
	}
	for _, id := range n.pendingRemoval {
		delete(n.progress, id)
		// The configuration is committed, so no further message is owed to the
		// removed member; release its address, queue and goroutine. | 配置已提交，
		// 不再欠被移除成员任何消息；释放其地址、队列与协程。
		n.removeTransportPeer(id)
	}
	n.pendingRemoval = nil
	n.removalIndex = 0
}

// broadcastCommit informs followers that the leader's commit index advanced so
// they can apply entries without waiting for the next heartbeat. | broadcastCommit
// 通知跟随者领导者提交索引已推进，使其无需等待下次心跳即可应用日志。
func (n *Node) flushCommitBroadcast() {
	if !n.commitNotifyPending {
		return
	}
	n.commitNotifyPending = false
	if n.state != StateLeader {
		return
	}
	n.broadcastCommit()
}

func (n *Node) broadcastCommit() {
	for id, pr := range n.progress {
		if id == n.id || pr == nil {
			continue
		}
		// Never advertise a commit index beyond what this follower has matched.
		// | 绝不向跟随者通告超过其 match 的提交索引。
		n.send(Message{Type: MsgHeartbeat, To: id, Term: n.term,
			Commit: min64(n.committed, pr.match), LogIndex: pr.match})
	}
}

// conflictHintFor computes the leader's restart index from a follower hint.
// | conflictHintFor 根据跟随者提示计算领导者重启索引。
func (n *Node) conflictHintFor(m Message) uint64 {
	hint := m.RejectHint
	if hint == 0 {
		hint = m.Index
	}
	if m.RejectTerm != 0 {
		if last, ok := n.log.lastIndexInTerm(m.RejectTerm); ok {
			hint = last + 1
		}
	}
	return hint
}

// now is a test seam for lease calculations. | now 是租约计算的可测试接缝。
func (n *Node) now() time.Time { return time.Now() }
