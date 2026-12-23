package raft

import (
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
)

// remoteTransferLimit retains the last accepted remote transfer request per
// node. Entries are removed by their cooldown timer, so the map never
// outlives the corresponding cooldown and a long-lived process does not
// accumulate one entry per node forever. | remoteTransferLimit 保存每个节点最近
// 一次被接受的远端转移请求。条目由冷却定时器删除，因此 map 不会比对应冷却期更长，
// 长期运行的进程也不会永久累积每节点一个条目。
var remoteTransferLimit sync.Map // *Node -> *transferRequestStamp

// transferRequestStamp records when a remote transfer request was accepted. |
// transferRequestStamp 记录一次远端转移请求被接受的时间。
type transferRequestStamp struct {
	at time.Time
}

// remoteTransferCooldown returns the minimum interval between accepted remote
// leadership transfer requests. It is one election timeout, clamped so a tiny
// test tick still gives a usable window and a coarse tick cannot block
// legitimate retries for minutes. | remoteTransferCooldown 返回两次被接受的远端
// 领导权转移请求之间的最小间隔。取一个选举超时并做上下钳制，使极小的测试 tick 仍有
// 可用窗口，粗粒度 tick 也不会让合法重试被阻塞数分钟。
func (n *Node) remoteTransferCooldown() time.Duration {
	d := time.Duration(n.electionTimeout) * n.tickInterval
	if d < time.Second {
		d = time.Second
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

// allowRemoteTransfer rate-limits peer-initiated leadership transfer requests.
// Only voters can reach this path, but without a bound one voter could ask for
// a transfer back-to-back and repeatedly abort proposals on the leader. |
// allowRemoteTransfer 限制对端发起的领导权转移请求频率。只有投票成员能到达该路径，
// 但若没有上限，单个投票成员可以连续请求转移并反复中断领导者的提案。
func (n *Node) allowRemoteTransfer() bool {
	now := n.now()
	cooldown := n.remoteTransferCooldown()
	entry := &transferRequestStamp{at: now}
	if prev, loaded := remoteTransferLimit.Swap(n, entry); loaded {
		if last, ok := prev.(*transferRequestStamp); ok && now.Sub(last.at) < cooldown {
			// Another request was accepted inside the cooldown; put the previous
			// stamp back so its timer still removes the right entry. | 冷却期内已有
			// 请求被接受；放回原时间戳，使其定时器仍删除正确条目。
			remoteTransferLimit.CompareAndSwap(n, entry, prev)
			return false
		}
	}
	time.AfterFunc(cooldown, func() {
		remoteTransferLimit.CompareAndDelete(n, entry)
	})
	return true
}

// handleTransferRequest starts a leadership transfer. New proposals are
// rejected until the transfer finishes or times out. | handleTransferRequest 启动
// 领导权转移。在转移完成或超时前，新提案会被拒绝。
func (n *Node) handleTransferRequest(req *transferRequest) {
	if n.state != StateLeader {
		sendErr(req.done, n.notLeaderError("transfer"))
		return
	}
	if req.target == n.id {
		sendErr(req.done, nil)
		return
	}
	if !n.conf.isVoter(req.target) {
		sendErr(req.done, errs.Detail(ErrUnknownNode, "node %d is not a voter", req.target))
		return
	}
	if n.leadTransferee != 0 {
		sendErr(req.done, ErrTransferInProgress)
		return
	}
	n.leadTransferee = req.target
	// The transferee campaigns without pre-vote, so the old leader's lease can
	// no longer prove linearizability. | 转移目标会跳过预投票直接竞选，因此原领导者
	// 的租约不再能证明线性一致性。
	n.leaseUntil = time.Time{}
	n.publishLease()
	n.transferElapsed = 0
	n.transferSent = false
	n.transferActive.Store(true)
	n.transferWaiters = append(n.transferWaiters, req.done)
	pr := n.progress[req.target]
	// A follower that is re-probing a shorter log still carries the old match
	// value; it has not proven the current log tail and must catch up before it
	// may campaign. | 正在以更短日志重新探测的跟随者仍携带旧 match 值；它尚未证明
	// 当前日志尾部，必须先追上才能竞选。
	if pr != nil && !pr.probeBelowMatch && pr.match >= n.log.lastIndex {
		n.sendTimeoutNow()
		return
	}
	n.maybeSendAppend(req.target)
}

// sendTimeoutNow tells the transferee to campaign immediately. | sendTimeoutNow
// 通知转移目标立即竞选。
func (n *Node) sendTimeoutNow() {
	if n.leadTransferee == 0 || n.transferSent {
		return
	}
	n.transferSent = true
	n.transferLeaseBlocked = true
	n.leaseUntil = time.Time{}
	n.publishLease()
	n.send(Message{Type: MsgTimeoutNow, To: n.leadTransferee, Term: n.term})
}

// abortTransfer cancels an in-flight transfer. Any lease that a round completed
// during the transfer may have created is cleared: its target can still campaign
// without pre-vote after the abort. | abortTransfer 取消进行中的转移。轮次可能在
// 转移期间建立租约，而目标在 abort 之后仍可能绕过预投票竞选，因此必须一并清除。
func (n *Node) abortTransfer(err error) {
	if n.leadTransferee == 0 && len(n.transferWaiters) == 0 {
		return
	}
	n.leadTransferee = 0
	n.transferSent = false
	n.transferElapsed = 0
	n.transferActive.Store(false)
	n.leaseUntil = time.Time{}
	n.publishLease()
	for _, ch := range n.transferWaiters {
		sendErr(ch, err)
	}
	n.transferWaiters = nil
}

// resolveTransfer finishes every waiting transfer call. The lease is cleared for
// the same reason as abortTransfer: a transfer-time round must never leave a
// lease that outlives the transfer attempt. | resolveTransfer 结束所有等待中的
// 转移调用。租约清除的理由与 abortTransfer 相同：转移期间的轮次绝不能留下比转移
// 尝试更长寿的租约。
func (n *Node) resolveTransfer(err error) {
	n.leadTransferee = 0
	n.transferSent = false
	n.transferElapsed = 0
	n.transferActive.Store(false)
	n.leaseUntil = time.Time{}
	n.publishLease()
	for _, ch := range n.transferWaiters {
		sendErr(ch, err)
	}
	n.transferWaiters = nil
}

// handleTransferMessage accepts a transfer request from a peer. Local callers
// use TransferLeader; this path keeps the protocol usable by custom clients.
// Only the leader of the message's term honors a request, the sender must be a
// current voter addressing this node, and requests are rate limited so a single
// voter cannot repeatedly abort proposals. The explicit TransferLeader API is
// unchanged. | handleTransferMessage 接受来自对端的转移请求。本地调用方使用
// TransferLeader；该路径让自定义客户端也能使用协议。只有消息任期内的领导者会处理
// 请求，发送方必须是当前投票成员且消息发往本节点，请求还受频率限制，使单个投票成员
// 无法反复中断提案。显式 TransferLeader API 不受影响。
func (n *Node) handleTransferMessage(m *Message) {
	if n.state != StateLeader || m.Term != n.term || !n.conf.isVoter(m.From) {
		return
	}
	if m.To != n.id || m.From == n.id {
		return
	}
	// One transfer attempt at a time: a queued or in-flight transfer already
	// blocks proposals, and a second request must not extend that window. |
	// 同时只允许一次转移尝试：已排队或在途的转移已经阻塞提案，第二个请求不得延长该窗口。
	if n.leadTransferee != 0 || n.transferActive.Load() {
		return
	}
	if !n.allowRemoteTransfer() {
		return
	}
	req := &transferRequest{target: m.From, done: make(chan error, 1)}
	n.handleTransferRequest(req)
}
