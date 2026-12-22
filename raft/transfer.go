package raft

import (
	"time"

	"github.com/shibingli/ydx/errs"
)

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
// | handleTransferMessage 接受来自对端的转移请求。本地调用方使用 TransferLeader；
// 该路径让自定义客户端也能使用协议。
func (n *Node) handleTransferMessage(m *Message) {
	if n.state != StateLeader || m.Term != n.term || !n.conf.isVoter(m.From) {
		return
	}
	req := &transferRequest{target: m.From, done: make(chan error, 1)}
	n.handleTransferRequest(req)
}
