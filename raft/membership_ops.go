package raft

import (
	"github.com/shibingli/ydx/errs"
	ydlog "github.com/shibingli/ydx/log"
)

// handleProposalIntake drains a bounded number of proposal batches per wakeup so
// a large backlog cannot starve messages, ticks or reads. | handleProposalIntake
// 每次唤醒最多处理有限个提案批次，避免大量积压饿死消息、tick 或读请求。
func (n *Node) handleProposalIntake() {
	// Config.ProposalBatchDelay is retained for API compatibility but is not
	// slept on the event loop: sleeping there also delays ticks, reads and
	// heartbeats, and measurements show it collapses throughput at 50µs.
	// Concurrent proposals already coalesce through the proposal queue. |
	// Config.ProposalBatchDelay 为兼容保留，但绝不在事件循环上睡眠：睡眠同时延迟
	// tick、读与心跳，实测 50µs 就会使吞吐塌陷。并发提案已经通过提案队列合并。
	for i := 0; i < 4; i++ {
		batch := n.proposals.popBatch(1)
		if len(batch) == 0 {
			return
		}
		n.handleProposalBatch(batch[0])
		if !n.proposals.hasItems() {
			return
		}
	}
	// More work remains; keep the event loop responsive and ask it to return.
	// | 仍有工作；让事件循环保持响应并安排下一次处理。
	n.proposals.signal()
}

// handleProposalBatch appends a batch of client proposals. Normal proposals are
// coalesced; a membership change is handled alone because only one may be in
// flight. | handleProposalBatch 追加一批客户端提案。普通提案会合并；成员变更单独
// 处理，因为同一时间只允许一个。
func (n *Node) handleProposalBatch(first *proposal) {
	if n.state != StateLeader {
		n.failProposal(first, n.notLeaderError("propose"))
		return
	}
	if n.leadTransferee != 0 {
		n.failProposal(first, ErrTransferInProgress)
		return
	}
	if first.conf != nil {
		n.handleConfProposal(first)
		return
	}
	batch := []*proposal{first}
	for len(batch) < n.maxBatchEntries {
		more := n.proposals.popBatch(n.maxBatchEntries - len(batch))
		if len(more) == 0 {
			break
		}
		for i, p := range more {
			if p.conf == nil {
				batch = append(batch, p)
				continue
			}
			n.appendNormalBatch(batch)
			n.handleConfProposal(p)
			// The rest of this popped slice must not be dropped. Normal proposals
			// can follow the membership entry; additional membership changes are
			// rejected because only one may be in flight. | 本次取出的其余提案不能
			// 丢弃。普通提案可以排在成员变更项之后；额外的成员变更因同一时间只允许
			// 一个而拒绝。
			var normals []*proposal
			for _, rest := range more[i+1:] {
				if rest.conf != nil {
					n.failProposal(rest, ErrConfChangeInProgress)
					continue
				}
				normals = append(normals, rest)
			}
			n.appendNormalBatch(normals)
			return
		}
	}
	n.appendNormalBatch(batch)
}

// appendNormalBatch appends normal entries in byte-bounded chunks. The proposal
// intake is bounded by entry count, but one encoded WAL batch must also stay
// below the storage record limit; a full intake of large proposals could
// otherwise fatal the node with ErrTooLarge. | appendNormalBatch 按字节上限分块
// 追加普通日志项。提案入口只按条数限制，但单条 WAL 批次还必须低于存储记录上限；
// 否则一整批大提案会以 ErrTooLarge 让节点致命退出。
func (n *Node) appendNormalBatch(batch []*proposal) {
	for len(batch) > 0 {
		nchunk := 1
		bytes := len(batch[0].data)
		for nchunk < len(batch) && nchunk < n.maxBatchEntries &&
			bytes+len(batch[nchunk].data) <= n.maxBatchBytes {
			bytes += len(batch[nchunk].data)
			nchunk++
		}
		n.appendNormalChunk(batch[:nchunk])
		batch = batch[nchunk:]
	}
}

// applyLeaderPersist advances the local durable prefix only when the batch was
// enqueued by the current leader term and log generation. A callback from a
// previous term can complete after a step-down, log truncation and re-election;
// counting it would advance self.match over entries this node never durably
// stored, and a later commit could then be lost after a crash. | 仅当批次由当前
// 领导者任期与日志代次入队时，applyLeaderPersist 才推进本地持久前缀。旧任期回调
// 可能在降级、日志截断并重新当选后完成；计入它会让 self.match 越过本节点从未持久化
// 的日志项，之后的提交可能在崩溃后丢失。
func (n *Node) applyLeaderPersist(term, epoch, index uint64) {
	if n.state != StateLeader || n.term != term || n.logEpoch != epoch {
		return
	}
	n.persistedIndex = max64(n.persistedIndex, index)
	n.advanceApply()
	if self := n.progress[n.id]; self != nil {
		self.match = max64(self.match, index)
		self.next = self.match + 1
	}
}

// appendNormalChunk appends one already byte-bounded chunk and persists it as
// one batch. A chunk rejected by the in-memory log budget is split in half and
// retried so a batch larger than the remaining room does not discard proposals
// that would fit individually; a single proposal that can never fit fails with
// ErrTooLarge and a transient capacity rejection fails with ErrBusy, both
// retryable by the caller. | appendNormalChunk 追加一个已按字节限定的分块并作为
// 一批持久化。被内存日志预算拒绝的分块会二分重试，使大于剩余空间的分批不会丢弃本可
// 单独容纳的提案；永远放不下的单条提案以 ErrTooLarge 失败，临时容量拒绝以 ErrBusy
// 失败，调用方均可重试。
func (n *Node) appendNormalChunk(batch []*proposal) {
	if len(batch) == 0 {
		return
	}
	if n.state != StateLeader || n.leadTransferee != 0 {
		for _, p := range batch {
			if n.leadTransferee != 0 {
				n.failProposal(p, ErrTransferInProgress)
			} else {
				n.failProposal(p, n.notLeaderError("propose"))
			}
		}
		return
	}
	last := n.log.lastIndex
	entries := make([]Entry, len(batch))
	for i, p := range batch {
		entries[i] = Entry{Index: last + 1 + uint64(i), Term: n.term, Type: EntryNormal, Data: p.data}
	}
	if err := n.log.append(entries); err != nil {
		if len(batch) > 1 && isLogBudgetError(err) {
			mid := len(batch) / 2
			n.appendNormalChunk(batch[:mid])
			n.appendNormalChunk(batch[mid:])
			return
		}
		for _, p := range batch {
			n.failProposal(p, errs.Wrap(err, ErrProposalDropped))
		}
		if !isLogBudgetError(err) {
			n.fatal(err)
		}
		return
	}
	for i, p := range batch {
		p.future.index.Store(entries[i].Index)
		p.future.term.Store(n.term)
		n.futures.add(p.future)
	}
	n.metrics.proposals.Add(uint64(len(batch)))
	n.metrics.proposalBatches.Add(1)
	lastNew := entries[len(entries)-1].Index
	// Replicate before the local fsync completes. Followers can persist and
	// acknowledge while the leader is still writing; the leader never counts its
	// own copy before persistedIndex advances, so commit cannot run early. This
	// removes one fsync from the sequential write latency. | 在本地 fsync 完成前
	// 复制。跟随者可在领导者仍写入时持久化并确认；领导者在 persistedIndex 推进前
	// 不会计入自己的副本，因此不会提前提交。顺序写延迟因此少一次 fsync。
	n.broadcastAppend()
	term, epoch := n.term, n.logEpoch
	seq := n.persistEntries(entries, 0)
	n.deferAction(seq, func(err error) {
		if err != nil {
			return
		}
		n.applyLeaderPersist(term, epoch, lastNew)
		if n.state == StateLeader && n.term == term && n.logEpoch == epoch {
			if self := n.progress[n.id]; self != nil {
				self.state = replicate
			}
		}
	})
}

// handleConfProposal appends one membership change. The resulting configuration
// is effective as soon as the entry enters the log, per Raft. | handleConfProposal
// 追加一次成员变更。按 Raft 规则，配置在日志项进入日志时立即生效。
func (n *Node) handleConfProposal(p *proposal) {
	if p.conf == nil {
		n.failProposal(p, ErrInvalidConfig)
		return
	}
	if n.pendingConf != nil || n.conf.joint() || (n.leaveIndex != 0 && n.committed < n.leaveIndex) {
		n.failProposal(p, ErrConfChangeInProgress)
		return
	}
	if p.conf.Type == ConfChangeLeaveJoint {
		n.failProposal(p, ErrInvalidConfig)
		return
	}
	// A two-voter group can never commit a joint removal after the other voter
	// fails: the joint entry requires a majority of both the old and the new
	// sets, and the old set has exactly those two voters. Use the simple removal
	// for that one shape so the surviving leader can recover the group. The
	// removed node alone can never form a majority, so safety is preserved. |
	// 对端故障后，两投票成员组永远无法提交联合移除：联合条目要求旧集合与新集合的多数，
	// 而旧集合恰好只有这两个成员。对该形态改用简单移除，使存活的领导者能够恢复集群。
	// 被移除节点自身永远无法组成多数，因此安全性不受影响。
	if p.conf.Type == ConfChangeRemoveNode && p.conf.NodeID != n.id &&
		!n.conf.joint() && len(n.conf.voters) == 2 && n.conf.isVoter(p.conf.NodeID) {
		p.conf.Type = ConfChangeRemoveNodeSimple
	}
	next, err := n.conf.apply(*p.conf)
	if err != nil {
		n.failProposal(p, err)
		return
	}
	data, err := encodeConfChange(*p.conf)
	if err != nil {
		n.failProposal(p, err)
		return
	}
	entry := Entry{Index: n.log.lastIndex + 1, Term: n.term, Type: EntryConfChange, Data: data}
	if err := n.log.append([]Entry{entry}); err != nil {
		n.failProposal(p, errs.Wrap(err, ErrProposalDropped))
		// A log budget rejection is retryable backpressure, not a storage or
		// protocol failure: the configuration above was computed but never
		// assigned, so it is safe to leave the node running. | 日志预算拒绝是可重试的
		// 背压，而非存储或协议故障：上面的配置只计算未赋值，因此可以安全地让节点继续
		// 运行。
		if !isLogBudgetError(err) {
			n.fatal(err)
		}
		return
	}
	oldJoint := n.conf.joint()
	if !oldJoint && next.joint() {
		n.jointIndex = entry.Index
		// A new transition owns its leave entry; an earlier transition's index
		// is stale and would otherwise block auto-leave. | 新过渡拥有自己的离开
		// 日志项；旧过渡的索引已过期，否则会阻塞自动离开。
		n.leaveIndex = 0
	}
	if !next.joint() {
		n.jointIndex = 0
	}
	n.conf = next
	// A learner removal takes effect without joint consensus. Keep its transport
	// entry until the entry commits so it can still receive the configuration,
	// then finishRemovals releases it. Voter removals use the joint flow and are
	// collected by maybeAutoLeave instead. | 学习者移除不经过联合共识即生效。其
	// 传输条目保留到日志项提交，期间仍可收到配置；随后由 finishRemovals 释放。
	// 投票成员移除走联合流程，由 maybeAutoLeave 收集。
	if (p.conf.Type == ConfChangeRemoveNode ||
		p.conf.Type == ConfChangeRemoveNodeSimple) && !next.joint() && !next.isMember(p.conf.NodeID) {
		n.pendingRemoval = append(n.pendingRemoval, p.conf.NodeID)
		n.removalIndex = entry.Index
	}
	n.confHistory = append(n.confHistory, confVersion{index: entry.Index, conf: next, jointIndex: n.jointIndex})
	n.updateProgressForConfig()
	n.updatePeerAddresses()
	n.pendingConf = &pendingConf{change: *p.conf, initialIndex: entry.Index, future: p.future}
	p.future.index.Store(entry.Index)
	p.future.term.Store(n.term)
	if n.cfg.OnConfChange != nil {
		n.cfg.OnConfChange(next.confState())
	}
	n.metrics.proposals.Add(1)
	// The configuration takes effect as soon as the entry enters the log, so it
	// can be replicated before the leader's local fsync completes. | 配置在日志项
	// 进入日志时立即生效，因此可以在领导者本地 fsync 完成前复制。
	n.broadcastAppend()
	term, epoch := n.term, n.logEpoch
	seq := n.persistEntries([]Entry{entry}, 0)
	n.deferAction(seq, func(err error) {
		if err != nil {
			return
		}
		n.applyLeaderPersist(term, epoch, entry.Index)
	})
}

// maybeAutoLeave proposes the final configuration once the joint entry is
// committed. | maybeAutoLeave 在联合配置日志项提交后提案最终配置。
func (n *Node) maybeAutoLeave() {
	if n.state != StateLeader || !n.conf.joint() || n.leaveIndex != 0 {
		return
	}
	if n.committed < n.jointIndex {
		return
	}
	cc := ConfChange{Type: ConfChangeLeaveJoint}
	data, err := encodeConfChange(cc)
	if err != nil {
		n.fatal(err)
		return
	}
	entry := Entry{Index: n.log.lastIndex + 1, Term: n.term, Type: EntryConfChange, Data: data}
	if err := n.log.append([]Entry{entry}); err != nil {
		if isLogBudgetError(err) {
			// The joint configuration stays in place until a later commit or
			// compaction makes room; the automatic leave retries then. | 联合配置会
			// 保留到后续提交或压缩腾出空间；届时自动离开会重试。
			n.logf("warn", "raft deferred auto-leave: log budget exhausted | raft 自动离开延后：日志预算耗尽",
				ydlog.Uint64("node", uint64(n.id)))
		} else {
			n.fatal(err)
		}
		return
	}
	next, err := n.conf.apply(cc)
	if err != nil {
		n.fatal(errs.Wrap(err, ErrCorrupt))
		return
	}
	// Keep removed members in the replication set until the final configuration
	// commits so they learn that they are no longer voters and stop campaigning.
	// A learner promoted into the new voter set is still a member and must not be
	// mistaken for a removal. | 在最终配置提交前保留被移除成员的复制进度，使其得知
	// 自己不再投票并停止竞选。被提升进新投票集合的学习者仍是成员，不能被误判为移除。
	for id := range n.conf.votersOut {
		if !next.isMember(id) {
			n.pendingRemoval = append(n.pendingRemoval, id)
		}
	}
	for id := range n.conf.learnersOut {
		if !next.isMember(id) {
			n.pendingRemoval = append(n.pendingRemoval, id)
		}
	}
	n.conf = next
	n.jointIndex = 0
	n.confHistory = append(n.confHistory, confVersion{index: entry.Index, conf: next})
	n.updateProgressForConfig()
	n.updatePeerAddresses()
	n.leaveIndex = entry.Index
	if n.pendingConf != nil {
		n.pendingConf.leaveIndex = entry.Index
	}
	if n.cfg.OnConfChange != nil {
		n.cfg.OnConfChange(next.confState())
	}
	n.broadcastAppend()
	term, epoch := n.term, n.logEpoch
	seq := n.persistEntries([]Entry{entry}, 0)
	n.deferAction(seq, func(err error) {
		if err != nil {
			return
		}
		n.applyLeaderPersist(term, epoch, entry.Index)
	})
}

// maybeCompleteConf resolves the public membership call once the final
// configuration is committed. | maybeCompleteConf 在最终配置提交后结束公共成员调用。
func (n *Node) maybeCompleteConf() {
	pc := n.pendingConf
	if pc == nil || pc.resolved || n.conf.joint() {
		return
	}
	target := pc.initialIndex
	if pc.leaveIndex != 0 {
		target = pc.leaveIndex
	}
	if n.committed < target {
		return
	}
	pc.resolved = true
	pc.future.deliver(nil)
	n.pendingConf = nil
	n.leaveIndex = 0
}

// abortPendingConf fails an in-flight membership call. | abortPendingConf 使进行中
// 的成员调用失败。
func (n *Node) abortPendingConf(err error) {
	if n.pendingConf != nil && !n.pendingConf.resolved {
		n.pendingConf.future.fail(err)
		n.metrics.futuresFailed.Add(1)
	}
	n.pendingConf = nil
	n.leaveIndex = 0
}

// failProposal resolves one rejected proposal. | failProposal 结束一个被拒提案。
func (n *Node) failProposal(p *proposal, err error) {
	if p == nil || p.future == nil {
		return
	}
	p.future.fail(err)
	n.metrics.proposalsDropped.Add(1)
}
