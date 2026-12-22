package raft

import (
	"encoding/binary"
	"sort"
	"time"

	"github.com/shibingli/ydx/errs"
)

// readRound is one leadership-confirmation round. Its id is echoed in heartbeat
// responses so late answers cannot satisfy a newer round, and each heartbeat
// also carries a monotonic read position. A read joins the round only with a
// position assigned after its invocation; a quorum must acknowledge at least
// that position before the read is released. This is the etcd v3 read-position
// model: an ACK produced by a heartbeat sent before the read cannot confirm it,
// so a delayed ACK can never make a linearizable read observe an older state. |
// readRound 是一次领导权确认轮次。其 id 会随心跳响应回显，迟到的应答无法满足更新的
// 轮次；每条心跳还携带单调递增的读位置。读请求加入轮次时分配一个晚于其调用的位置，
// 只有法定人数确认到该位置后才会放行。这正是 etcd v3 的读位置模型：读调用之前发出的
// 心跳所产生的 ACK 无法确认该读，迟到 ACK 因此绝不能让线性一致读观察到旧状态。
type readRound struct {
	startedAt time.Time
	acks      map[NodeID]uint64
	reads     []*readRequest
	remote    []remoteReadResponse
	id        uint64
	index     uint64
	// pendingPos is the highest position attached to the round; sentPos is the
	// position carried by the most recent heartbeat. A quorum must acknowledge
	// sentPos before the round can extend the lease. | pendingPos 是轮次上已附着的
	// 最高位置；sentPos 是最近一次心跳携带的位置。只有法定人数确认 sentPos 后轮次
	// 才能延长租约。
	pendingPos uint64
	sentPos    uint64
}

// readRoundContextSize is the encoded heartbeat context size: round id and read
// position. Eight-byte contexts from older peers decode as position zero and
// remain harmless because they can never confirm a positive read position. |
// readRoundContextSize 是编码后的心跳上下文长度：轮次 id 与读位置。来自旧对端的
// 八字节上下文解码为位置零且无害，因为它永远无法确认正数读位置。
const readRoundContextSize = 16

// encodeRoundContext packs a round id and read position into heartbeat context
// bytes. | encodeRoundContext 将轮次 id 与读位置打包为心跳上下文字节。
func encodeRoundContext(id, pos uint64) []byte {
	var buf [readRoundContextSize]byte
	binary.BigEndian.PutUint64(buf[:8], id)
	binary.BigEndian.PutUint64(buf[8:], pos)
	return buf[:]
}

// decodeRoundContext unpacks a heartbeat context. Legacy eight-byte contexts
// carry only a round id and decode with position zero. | decodeRoundContext
// 解包心跳上下文。旧版八字节上下文只携带轮次 id，位置解码为零。
func decodeRoundContext(ctx []byte) (id, pos uint64, ok bool) {
	switch len(ctx) {
	case readRoundContextSize:
		return binary.BigEndian.Uint64(ctx[:8]), binary.BigEndian.Uint64(ctx[8:]), true
	case 8:
		return binary.BigEndian.Uint64(ctx), 0, true
	default:
		return 0, 0, false
	}
}

// startReadRound begins a heartbeat round at the current commit index. |
// startReadRound 以当前提交索引开始一次心跳轮次。
func (n *Node) startReadRound() {
	if n.readPos == 0 {
		n.readPos = 1
	}
	n.readSeq++
	r := &readRound{
		id:         n.readSeq,
		index:      n.committed,
		startedAt:  n.now(),
		acks:       map[NodeID]uint64{n.id: ^uint64(0)},
		pendingPos: n.readPos,
		sentPos:    n.readPos,
	}
	n.readRound = r
	n.heartbeatVoters(r)
	// A single-voter configuration has no peer to answer. Complete it locally;
	// otherwise ReadIndex and Barrier would wait forever. | 单投票成员配置没有对端
	// 应答；在本地完成，否则 ReadIndex 与 Barrier 会永远等待。
	if n.conf.hasQuorum(func(id NodeID) bool { return r.acks[id] >= r.sentPos }) {
		n.confirmReadRound(r, n.quorumAckPos(r.acks))
	}
}

// heartbeatVoters sends the current round id and its latest read position to
// every member. Commit is capped per follower so a heartbeat can never commit a
// divergent suffix. | heartbeatVoters 将当前轮次 id 与其最新读位置发送给每个
// 成员。提交索引按跟随者封顶，保证心跳永远不会提交分叉后缀。
func (n *Node) heartbeatVoters(r *readRound) {
	context := encodeRoundContext(r.id, r.sentPos)
	for peer, pr := range n.progress {
		if peer == n.id || pr == nil {
			continue
		}
		n.send(Message{
			Type:     MsgHeartbeat,
			To:       peer,
			Term:     n.term,
			Commit:   min64(n.committed, pr.match),
			LogIndex: pr.match,
			Context:  context,
		})
	}
}

// advanceReadRound sends one heartbeat carrying the newest pending read position
// when reads joined after the last heartbeat. It is called once per event-loop
// pass so a burst of concurrent reads costs one broadcast instead of one per
// read. | advanceReadRound 在最后一次心跳之后有新读加入时发送一条携带最新待确认
// 位置的心跳。它每个事件循环批次调用一次，使一批并发读只产生一次广播而不是每读一次。
func (n *Node) advanceReadRound() {
	r := n.readRound
	if r == nil || r.pendingPos <= r.sentPos {
		return
	}
	r.sentPos = r.pendingPos
	n.heartbeatVoters(r)
}

// leaseReadFast serves a leader read directly when a published lease is still
// valid. The lease pointer is only installed by a quorum round after the
// current term committed and only while no transfer is active, so no event-loop
// round trip is needed for the common read path. | leaseReadFast 在已发布租约
// 仍有效时直接服务领导者读。租约指针只在当前任期已提交后由法定人数轮次安装，且
// 只在没有进行中的转移时存在，因此常见读路径无需事件循环往返。
func (n *Node) leaseReadFast() (uint64, bool) {
	if n.cfg.DisableLeaseRead || n.cfg.DisableCheckQuorum || n.cfg.DisablePreVote {
		return 0, false
	}
	if n.transferActive.Load() || n.State() != StateLeader {
		return 0, false
	}
	deadline := n.leaseDeadline.Load()
	if deadline == nil || !time.Now().Before(*deadline) {
		return 0, false
	}
	n.metrics.readIndex.Add(1)
	n.metrics.leaseReads.Add(1)
	return n.commitAtomic.Load(), true
}

// publishLease mirrors the event-loop lease to the atomic fast path. | publishLease
// 把事件循环租约镜像到原子快路径。
func (n *Node) publishLease() {
	if n.leaseUntil.IsZero() {
		n.leaseDeadline.Store(nil)
		return
	}
	deadline := n.leaseUntil
	n.leaseDeadline.Store(&deadline)
}

// leaseValid reports whether a leader lease can serve a linearizable read
// without a heartbeat round. | leaseValid 报告领导者租约能否在没有心跳轮次的情况下
// 服务线性一致读。
func (n *Node) leaseValid() bool {
	if n.cfg.DisableLeaseRead || n.cfg.DisableCheckQuorum {
		return false
	}
	// A lease read assumes no new leader can be elected before the lease ends.
	// Pre-vote provides that bound by refusing to campaign while a leader is
	// known; without it a follower may grant a vote within the window. A
	// leadership transfer deliberately bypasses pre-vote for the transferee, so
	// the outgoing leader must stop serving lease reads as soon as it starts. |
	// 租约读假定租约到期前不会选出新领导者。预投票通过在有领导者时拒绝竞选来
	// 提供该边界；关闭预投票后，跟随者可能在窗口内投票。领导权转移会有意为目标绕过
	// 预投票，因此原领导者在转移开始时必须停止服务租约读。
	if n.cfg.DisablePreVote || n.leadTransferee != 0 || n.transferActive.Load() {
		return false
	}
	if n.state != StateLeader || n.termStartIndex == 0 || n.committed < n.termStartIndex {
		return false
	}
	return n.now().Before(n.leaseUntil)
}

// readReady reports whether the leader has committed an entry from its current
// term, which is the Raft ReadIndex prerequisite. | readReady 报告领导者是否已
// 提交当前任期的日志项，这是 Raft ReadIndex 的前提。
func (n *Node) readReady() bool {
	return n.termStartIndex != 0 && n.committed >= n.termStartIndex
}

// handleRead serves a local ReadIndex call. | handleRead 服务本地 ReadIndex 调用。
func (n *Node) handleRead(req *readRequest) {
	if n.state != StateLeader {
		sendIndex(req.done, 0, n.notLeaderError("read"))
		return
	}
	n.metrics.readIndex.Add(1)
	if !n.readReady() {
		if len(n.pendingReads) >= n.pendingReadLimit {
			sendIndex(req.done, 0, errs.Detail(ErrBusy,
				"too many reads waiting for the current-term commit | 等待当前任期提交的读过多"))
			return
		}
		n.pendingReads = append(n.pendingReads, req)
		return
	}
	n.serveRead(req)
}

// serveRead runs the lease or heartbeat confirmation path for a ready leader.
// | serveRead 为已就绪的领导者执行租约或心跳确认路径。
func (n *Node) serveRead(req *readRequest) {
	if n.leaseValid() {
		n.metrics.leaseReads.Add(1)
		sendIndex(req.done, n.committed, nil)
		return
	}
	n.readPos++
	pos := n.readPos
	if n.readRound == nil {
		// startReadRound takes sentPos from readPos, so the heartbeat it emits
		// already carries this read's position. | startReadRound 从 readPos 取
		// sentPos，因此它发出的心跳已经携带本次读的位置。
		n.startReadRound()
	}
	if n.readRound == nil {
		// The round completed synchronously, which happens for a single voter.
		// | 轮次已同步完成，单投票成员配置会出现这种情况。
		sendIndex(req.done, n.committed, nil)
		return
	}
	req.pos = pos
	if n.pendingReadLimit > 0 && len(n.readRound.reads) >= n.pendingReadLimit {
		// A round can stay open while the quorum is unreachable. Without this
		// bound, timed-out callers that keep retrying would grow an unbounded
		// slice and make every acknowledgement walk it. | 法定人数不可达时轮次会
		// 保持打开。若没有该上限，超时后不断重试的调用方会让切片无限增长，并使每次
		// 确认都要遍历它。
		sendIndex(req.done, 0, errs.Detail(ErrBusy,
			"too many reads in the current round | 当前轮次中的读过多"))
		return
	}
	n.readRound.reads = append(n.readRound.reads, req)
	if pos > n.readRound.pendingPos {
		n.readRound.pendingPos = pos
	}
}

// releasePendingReads serves reads parked while the leader was not yet ready.
// | releasePendingReads 服务领导者尚未就绪期间暂存的读。
func (n *Node) releasePendingReads() {
	if n.state != StateLeader || !n.readReady() {
		return
	}
	local := n.pendingReads
	remote := n.pendingRemoteRead
	n.pendingReads = nil
	n.pendingRemoteRead = nil
	for _, req := range local {
		n.serveRead(req)
	}
	for _, rr := range remote {
		n.answerForwardedRead(rr.from, rr.context)
	}
	n.advanceReadRound()
}

// failPendingReads resolves reads parked before the new term committed. |
// failPendingReads 结束新任期提交前暂存的读。
func (n *Node) failPendingReads(err error) {
	for _, req := range n.pendingReads {
		sendIndex(req.done, 0, err)
	}
	for _, rr := range n.pendingRemoteRead {
		n.send(Message{Type: MsgReadIndexResp, To: rr.from, Term: n.term, Reject: true,
			Index: uint64(n.leader), Context: rr.context})
	}
	n.pendingReads = nil
	n.pendingRemoteRead = nil
}

// quorumAckPos returns the highest read position acknowledged by a majority of
// every voter set. Positions missing from the map count as zero. | quorumAckPos
// 返回每个投票集合多数都已确认的最高读位置；映射中缺失的位置按零计。
func (n *Node) quorumAckPos(acks map[NodeID]uint64) uint64 {
	pos := n.quorumSetAckPos(n.conf.voters, acks)
	if len(n.conf.votersOut) == 0 {
		return pos
	}
	out := n.quorumSetAckPos(n.conf.votersOut, acks)
	if out < pos {
		return out
	}
	return pos
}

// quorumSetAckPos returns the majority-confirmed position within one voter set.
// | quorumSetAckPos 返回单个投票集合内被多数确认的位置。
func (n *Node) quorumSetAckPos(voters map[NodeID]struct{}, acks map[NodeID]uint64) uint64 {
	if len(voters) == 0 {
		return 0
	}
	positions := n.readAckScratch[:0]
	for id := range voters {
		positions = append(positions, acks[id])
	}
	n.readAckScratch = positions
	sort.Slice(positions, func(i, j int) bool { return positions[i] > positions[j] })
	need := len(positions)/2 + 1
	if need <= 0 || need > len(positions) {
		return 0
	}
	return positions[need-1]
}

// ackReadRound records a heartbeat acknowledgement position and releases every
// read the quorum has confirmed. | ackReadRound 记录心跳确认位置，并放行法定人数
// 已确认的所有读。
func (n *Node) ackReadRound(from NodeID, context []byte) {
	r := n.readRound
	if r == nil {
		return
	}
	id, pos, ok := decodeRoundContext(context)
	if !ok || id != r.id || !n.conf.isVoter(from) {
		return
	}
	if pos > r.acks[from] {
		r.acks[from] = pos
	}
	n.confirmReadRound(r, n.quorumAckPos(r.acks))
}

// confirmReadRound releases reads whose position the quorum has acknowledged.
// The round stays active while newer reads (or forwarded reads) still wait for
// a heartbeat carrying their position. The lease is extended only when the
// latest heartbeat is fully confirmed and no leadership transfer is in flight. |
// confirmReadRound 放行法定人数已确认位置的读。仍有更新的本地或转发读在等待携带其
// 位置的心跳时，轮次保持活动。只有最近一次心跳被完全确认且没有进行中的领导权转移
// 时才延长租约。
func (n *Node) confirmReadRound(r *readRound, pos uint64) {
	if n.readRound != r {
		return
	}
	index := n.committed
	if r.index > index {
		index = r.index
	}
	if len(r.reads) > 0 {
		kept := r.reads[:0]
		for _, req := range r.reads {
			if req.pos <= pos {
				sendIndex(req.done, index, nil)
			} else {
				kept = append(kept, req)
			}
		}
		r.reads = kept
	}
	if len(r.remote) > 0 {
		kept := r.remote[:0]
		for _, rr := range r.remote {
			if rr.pos <= pos {
				n.send(Message{Type: MsgReadIndexResp, To: rr.from, Term: n.term,
					Index: index, Context: rr.context})
			} else {
				kept = append(kept, rr)
			}
		}
		r.remote = kept
	}
	if len(r.reads) == 0 && len(r.remote) == 0 {
		// Every read is released and the newest heartbeat is acknowledged, so
		// this quorum round proves leadership for the whole lease window. |
		// 所有读均已放行且最新心跳已被确认，因此本轮法定人数证明覆盖整个租约窗口。
		n.extendLease(r)
		n.readRound = nil
		return
	}
	n.advanceReadRound()
}

// extendLease extends the leader lease from the round's send time. A transfer
// in flight bypasses pre-vote for its target, so its quorum round must not
// recreate the lease that the transfer start deliberately cleared. |
// extendLease 从轮次发送时刻延长领导租约。进行中的转移会为其目标绕过预投票，因此
// 转移期间的法定人数轮次绝不能重建转移开始时特意清除的租约。
func (n *Node) extendLease(r *readRound) {
	if n.cfg.DisableCheckQuorum || n.leadTransferee != 0 || n.transferActive.Load() {
		return
	}
	// A lease read must observe a state that already includes an entry from the
	// leader's current term. Publishing earlier would let the fast path return a
	// commit index below termStartIndex. | 租约读必须观察到已包含领导者当前任期
	// 日志项的状态。过早发布会让快路径返回低于 termStartIndex 的提交索引。
	if !n.readReady() {
		return
	}
	started := r.startedAt
	if started.IsZero() {
		started = n.now()
	}
	// A lease must end before any follower can legally start an election.
	// Followers randomize their timeout in [ElectionTicks, 2*ElectionTicks)
	// ticks, but the first ticker tick after they reset can arrive almost
	// immediately, so only ElectionTicks-1 full intervals are guaranteed.
	// Measure from the round's send time, not the acknowledgement time: the
	// acknowledgement adds an RTT during which another node could already
	// have begun campaigning. | 租约必须在任何跟随者能够合法发起选举之前结束。
	// 跟随者超时在 [ElectionTicks, 2*ElectionTicks) 个 tick 内随机，但其重置后
	// 的第一个 ticker tick 可能几乎立即到达，因此只有 ElectionTicks-1 个完整
	// 间隔有保证。从轮次发送时刻起算而非确认时刻：确认间隔的 RTT 期间另一节点
	// 可能已经开始竞选。
	ticks := n.electionTicks - 1
	if ticks > 0 {
		n.leaseUntil = started.Add(time.Duration(ticks) * n.tickInterval)
		n.publishLease()
	}
}

// resolveReads fails every reader attached to the active round. | resolveReads 使
// 活动轮次上的每个读请求失败。
func (n *Node) resolveReads(err error) {
	r := n.readRound
	if r == nil {
		return
	}
	n.readRound = nil
	for _, req := range r.reads {
		sendIndex(req.done, 0, err)
	}
	for _, rr := range r.remote {
		n.send(Message{Type: MsgReadIndexResp, To: rr.from, Term: n.term, Reject: true,
			Index: uint64(n.leader), Context: rr.context})
	}
}

// notLeaderError adds the known leader to ErrNotLeader. With no known leader it
// reports ErrNoLeader so callers can distinguish "no leader" from "leader known
// but not this node" and choose the right retry/backoff. | notLeaderError 将已知
// 领导者附加到 ErrNotLeader。没有已知领导者时返回 ErrNoLeader，使调用方能区分
// “无领导者”与“领导者已知但不是本节点”，从而选择正确的重试/退避策略。
func (n *Node) notLeaderError(op string) error {
	leader := n.Leader()
	if leader == 0 {
		return errs.Detail(ErrNoLeader, "%s: no leader", op)
	}
	return errs.Detail(ErrNotLeader, "%s: leader=%d", op, leader)
}
