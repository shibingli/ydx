package raft

import (
	"context"
	"errors"
	"time"

	"github.com/shibingli/ydx/errs"
)

// ProposeAsync appends data to the log and returns a Future. It copies data, so
// the caller may reuse its buffer immediately. The Future's Index and Term are
// assigned atomically when the proposal enters the leader's log, so they may
// read as zero until then; Wait returns the final values on success. | ProposeAsync
// 将 data 追加到日志并返回 Future。它会复制 data，调用方可立即复用原缓冲。提案进入
// 领导者日志时以原子方式分配 Future 的 Index 与 Term，因此在此之前可能读到零；
// Wait 成功时返回最终值。
func (n *Node) ProposeAsync(ctx context.Context, data []byte) (*Future, error) {
	return n.propose(ctx, data, false)
}

// ProposeOwned is ProposeAsync without the defensive copy. The caller transfers
// ownership of data and must not modify it afterwards, including while the
// returned Future is still pending. Index/Term validity matches ProposeAsync.
// | ProposeOwned 是免防御性复制的 ProposeAsync。调用方转移 data 所有权，之后不得
// 修改，包括返回的 Future 仍在等待期间。Index/Term 的有效性与 ProposeAsync 相同。
func (n *Node) ProposeOwned(ctx context.Context, data []byte) (*Future, error) {
	return n.propose(ctx, data, true)
}

// propose performs the fast leader check and enqueues the proposal. | propose 执行
// 快速领导者检查并让提案入队。
func (n *Node) propose(ctx context.Context, data []byte, owned bool) (*Future, error) {
	f := newFuture(0, 0)
	if _, err := n.proposeWithFuture(ctx, data, owned, f, false); err != nil {
		return nil, err
	}
	return f, nil
}

// proposeWithFuture performs the fast leader check and enqueues one proposal.
// | proposeWithFuture 执行快速领导者检查并入队一个提案。
func (n *Node) proposeWithFuture(ctx context.Context, data []byte, owned bool, f *Future, reuse bool) (*proposal, error) {
	if n.stopped.Load() {
		return nil, ErrStopped
	}
	if n.State() != StateLeader {
		return nil, n.notLeaderError("propose")
	}
	if n.transferActive.Load() {
		return nil, ErrTransferInProgress
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if n.maxProposalBytes > 0 && len(data) > n.maxProposalBytes {
		return nil, errs.Detail(ErrTooLarge, "proposal %d bytes exceeds %d", len(data), n.maxProposalBytes)
	}
	p := n.allocProposal(data, owned, f, reuse)
	if err := n.proposals.push(p); err != nil {
		return nil, err
	}
	return p, nil
}

// Propose appends data and waits until it is committed and applied. Synchronous
// proposals reuse their Future object after a completed wait, removing one
// channel allocation per proposal from the hot path. On ErrLeadershipLost the
// command may or may not have committed; retrying is safe for idempotent
// commands. A successful Result carries the committed Index and Term. | Propose
// 追加 data，并等待其被提交与应用。同步提案在等待完成后复用 Future 对象，从热路径
// 移除每个提案一次的通道分配。返回 ErrLeadershipLost 时命令可能已提交也可能没有；
// 对幂等命令可安全重试。成功的 Result 携带已提交的 Index 与 Term。
func (n *Node) Propose(ctx context.Context, data []byte) (Result, error) {
	f := n.getFuture()
	p, err := n.proposeWithFuture(ctx, data, false, f, true)
	if err != nil {
		n.putFuture(f)
		return Result{}, err
	}
	res, err := f.Wait(ctx)
	if err == nil || (!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)) {
		n.putFuture(f)
		n.releaseProposal(p)
	}
	return res, err
}

// ReadIndex returns a read index that is linearizable with respect to the
// caller's invocation. Callers must wait for Applied >= index (use WaitApplied)
// before reading the state machine. On a leader the call joins the active
// heartbeat round or is served from the lease; on a follower it forwards one
// MsgReadIndex carrying only a 16-byte epoch/sequence context and waits for the
// leader's answer. The caller's context bounds the wait and is never retained
// beyond the call; parked forwarded contexts are bounded by MaxPendingReads.
// | ReadIndex 返回与调用时刻线性一致的读索引。调用方必须等待 Applied >= index
// （可用 WaitApplied）后再读取状态机。在领导者上，该调用加入活动心跳轮次或由租约
// 直接服务；在跟随者上，它转发一条仅携带 16 字节纪元/序号上下文的 MsgReadIndex，
// 并等待领导者应答。调用方上下文只约束等待时长，绝不会在调用结束后被保留；暂存的
// 转发上下文受 MaxPendingReads 限制。
func (n *Node) ReadIndex(ctx context.Context) (uint64, error) {
	if n.stopped.Load() {
		return 0, ErrStopped
	}
	if n.State() != StateLeader {
		return n.forwardReadIndex(ctx)
	}
	// A valid leader lease proves that no other leader can be elected before it
	// expires, so the committed index at this instant is already linearizable
	// with the call. Serving it directly keeps the hot read path off the event
	// loop; the lease is published only after a quorum round and is cleared on
	// step-down or transfer start. | 有效领导租约证明到期前不会选出其它领导者，
	// 因此此刻的已提交索引与调用线性一致。直接返回使热读路径离开事件循环；租约只在
	// 法定人数轮次后发布，并在降级或转移开始时清除。
	if index, ok := n.leaseReadFast(); ok {
		return index, nil
	}
	req := &readRequest{done: make(chan readResult, 1)}
	select {
	case n.readCh <- req:
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-n.stopCh:
		return 0, ErrStopped
	}
	select {
	case r := <-req.done:
		return r.index, r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-n.stopCh:
		return 0, ErrStopped
	}
}

// forwardReadIndex asks the known leader to confirm a linearizable read index.
// The follower's apply loop may lag; callers still use WaitApplied. | forwardReadIndex
// 请求已知领导者确认线性一致读索引。跟随者的应用循环可能落后；调用方仍需
// WaitApplied。
func (n *Node) forwardReadIndex(ctx context.Context) (uint64, error) {
	leader := n.Leader()
	if leader == 0 || leader == n.id {
		return 0, ErrNoLeader
	}
	// Bound the follower's forwarded-read state. Without this, an unreachable
	// leader plus a caller that never cancels grows the map and channels without
	// limit. | 限制跟随者转发读状态。否则领导者不可达且调用方从不取消时，map 与通道
	// 会无界增长。
	if n.remoteReads.len() >= n.pendingReadLimit {
		return 0, ErrBusy
	}
	id := n.remoteReadSeq.Add(1)
	ch := n.remoteReads.add(id)
	if n.readBatchCh != nil {
		// Queue the call for the batcher. It forwards immediately when it is
		// alone, so a sequential read keeps the legacy round trip; concurrent
		// calls share one MsgReadIndexBatch and one confirmation round. |
		// 把调用交给合批器。只有一条时立即转发，因此顺序读保持原有往返；并发调用共享
		// 一条 MsgReadIndexBatch 与一次确认轮次。
		select {
		case n.readBatchCh <- forwardedRead{ctx: ctx, ch: ch, id: id}:
			return n.awaitForwardedRead(ctx, id, ch)
		default:
			// The batcher queue is full; fail fast instead of blocking the caller
			// while its state is already registered. | 合批队列已满；快速失败，而不是
			// 在状态已注册时阻塞调用方。
			n.remoteReads.take(id)
			return 0, ErrBusy
		case <-ctx.Done():
			n.remoteReads.take(id)
			return 0, ctx.Err()
		case <-n.stopCh:
			n.remoteReads.take(id)
			return 0, ErrStopped
		}
	}
	msg := Message{
		Type: MsgReadIndex, From: n.id, To: leader, Group: n.group, Term: n.Term(),
		Context: encodeRemoteReadContext(n.remoteEpoch, id),
	}
	select {
	case n.outCh <- outboundBatch{msgs: []Message{msg}}:
		n.metrics.messagesOut.Add(1)
	case <-ctx.Done():
		n.remoteReads.take(id)
		return 0, ctx.Err()
	case <-n.stopCh:
		n.remoteReads.take(id)
		return 0, ErrStopped
	}
	return n.awaitForwardedRead(ctx, id, ch)
}

// WaitApplied blocks until the local state machine has applied index. | WaitApplied
// 阻塞到本地状态机已应用 index。
func (n *Node) WaitApplied(ctx context.Context, index uint64) error {
	for {
		if n.applied.Load() >= index {
			return nil
		}
		if n.stopped.Load() {
			return ErrStopped
		}
		if err := n.appliedNotify.wait(ctx, n.stopCh, func() bool { return n.applied.Load() >= index }); err != nil {
			return err
		}
	}
}

// Barrier performs a linearizable read barrier: it confirms leadership with the
// same rules as ReadIndex (lease, heartbeat round, or forwarding on a follower)
// and waits until every entry committed before the call is applied locally. It
// returns only the error; use ReadIndex when the index itself is needed. |
// Barrier 执行线性一致读屏障：按与 ReadIndex 相同的规则确认领导权（租约、心跳轮次，
// 或在跟随者上转发），并等待调用前提交的所有日志项在本地应用。它只返回错误；需要
// 索引本身时使用 ReadIndex。
func (n *Node) Barrier(ctx context.Context) error {
	index, err := n.ReadIndex(ctx)
	if err != nil {
		return err
	}
	return n.WaitApplied(ctx, index)
}

// AddNode adds a voter. addr may be empty when the transport resolves by ID.
// | AddNode 增加投票成员。传输按 ID 解析地址时 addr 可为空。
func (n *Node) AddNode(ctx context.Context, id NodeID, addr string) error {
	return n.changeConf(ctx, ConfChange{Type: ConfChangeAddNode, NodeID: id, Addr: addr})
}

// RemoveNode removes a voter or learner. | RemoveNode 移除投票成员或不投票成员。
func (n *Node) RemoveNode(ctx context.Context, id NodeID) error {
	return n.changeConf(ctx, ConfChange{Type: ConfChangeRemoveNode, NodeID: id})
}

// AddLearner adds a non-voting member. | AddLearner 增加不投票成员。
func (n *Node) AddLearner(ctx context.Context, id NodeID, addr string) error {
	return n.changeConf(ctx, ConfChange{Type: ConfChangeAddLearner, NodeID: id, Addr: addr})
}

// Promote turns a learner into a voter. | Promote 将学习者提升为投票成员。
func (n *Node) Promote(ctx context.Context, id NodeID) error {
	return n.changeConf(ctx, ConfChange{Type: ConfChangePromote, NodeID: id})
}

// UpdateNodeAddress changes a member's transport address without altering the
// voter or learner sets. The new address takes effect on every replica when the
// entry enters the log, and the transport reconnects on the next send. addr
// must be non-empty. Every replica must understand ConfChangeUpdateNode before
// this is called; finish upgrading a mixed-version cluster first. |
// UpdateNodeAddress 修改成员的传输地址，不改变投票或学习者集合。日志项进入日志时
// 新地址在所有副本生效，传输层在下一次发送时重连。addr 不得为空。调用前所有副本都
// 必须理解 ConfChangeUpdateNode；混合版本集群应先完成升级。
func (n *Node) UpdateNodeAddress(ctx context.Context, id NodeID, addr string) error {
	if addr == "" {
		return errs.Detail(ErrInvalidConfig, "node %d address is empty", id)
	}
	return n.changeConf(ctx, ConfChange{Type: ConfChangeUpdateNode, NodeID: id, Addr: addr})
}

// changeConf submits a membership change and waits for its final configuration
// to commit. | changeConf 提交成员变更，并等待最终配置提交。
func (n *Node) changeConf(ctx context.Context, cc ConfChange) error {
	if n.stopped.Load() {
		return ErrStopped
	}
	if cc.NodeID == 0 {
		return ErrInvalidConfig
	}
	if n.State() != StateLeader {
		return n.notLeaderError("membership change")
	}
	if n.transferActive.Load() {
		return ErrTransferInProgress
	}
	p := &proposal{conf: &cc, future: newFuture(0, 0)}
	if err := n.proposals.push(p); err != nil {
		return err
	}
	_, err := p.future.Wait(ctx)
	return err
}

// TransferLeader hands leadership to target. New proposals are rejected while
// the transfer is in progress. | TransferLeader 将领导权交给 target。转移期间新提案
// 会被拒绝。
func (n *Node) TransferLeader(ctx context.Context, target NodeID) error {
	if n.stopped.Load() {
		return ErrStopped
	}
	req := &transferRequest{target: target, done: make(chan error, 1)}
	select {
	case n.transferCh <- req:
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stopCh:
		return ErrStopped
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stopCh:
		return ErrStopped
	}
}

// Campaign forces the node to start an election and waits until it becomes
// leader or the context expires. | Campaign 强制节点发起选举，并等待其成为领导者或
// 上下文到期。
func (n *Node) Campaign(ctx context.Context) error {
	if n.stopped.Load() {
		return ErrStopped
	}
	req := &campaignRequest{done: make(chan error, 1)}
	select {
	case n.campaignCh <- req:
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stopCh:
		return ErrStopped
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stopCh:
		return ErrStopped
	}
}

// Snapshot captures the local state machine and persists the image. It works on
// any replica. | Snapshot 捕获本地状态机并持久化镜像，可在任意副本上调用。
func (n *Node) Snapshot(ctx context.Context) error {
	if n.stopped.Load() {
		return ErrStopped
	}
	req := &snapshotRequest{done: make(chan error, 1)}
	select {
	case n.snapshotCh <- req:
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stopCh:
		return ErrStopped
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-n.stopCh:
		return ErrStopped
	}
}

// Status returns a consistent view assembled by the Raft event loop. It waits
// at most one second; a stopped or wedged node yields a best-effort snapshot.
// | Status 返回由 Raft 事件循环组装的一致视图。最多等待一秒；停止或卡住的节点返回
// 尽力而为的快照。
func (n *Node) Status() Status {
	reply := make(chan Status, 1)
	select {
	case n.statusCh <- reply:
	case <-n.stopCh:
		return n.basicStatus()
	case <-time.After(time.Second):
		return n.basicStatus()
	}
	select {
	case st := <-reply:
		return st
	case <-n.stopCh:
		return n.basicStatus()
	case <-time.After(time.Second):
		return n.basicStatus()
	}
}

// basicStatus uses only atomic mirrors. | basicStatus 仅使用原子镜像。
func (n *Node) basicStatus() Status {
	return Status{
		ID:      n.id,
		Group:   n.group,
		State:   n.State(),
		Term:    n.Term(),
		Leader:  n.Leader(),
		Commit:  n.Commit(),
		Applied: n.Applied(),
	}
}

// BatchReadIndex returns one linearizable index that can serve any number of
// reads applied at or after it. It is equivalent to ReadIndex and names the
// batching contract: callers should obtain one index for a batch of keys,
// WaitApplied once, then read them from the same applied view instead of
// confirming leadership per key. | BatchReadIndex 返回一个线性一致索引，可服务
// 任意多个在该索引及之后应用的读。它等价于 ReadIndex，并明确批量契约：调用方应为
// 一批 key 取得一个索引，WaitApplied 一次，然后在同一个已应用视图上读取，而不是为
// 每个 key 单独确认领导权。
func (n *Node) BatchReadIndex(ctx context.Context) (uint64, error) {
	return n.ReadIndex(ctx)
}
