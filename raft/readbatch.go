package raft

import (
	"context"
	"encoding/binary"
	"runtime"
)

// Read-batch wire format. A batch carries a short header and one 16-byte
// epoch/request context per forwarded read. The magic and version make a
// future format unambiguous; the leader rejects any other length. |
// 读合批线格式。批次由短头部与每个转发读 16 字节的纪元/请求上下文组成。magic 与
// 版本使未来格式无歧义；领导者拒绝其它长度。
const (
	readBatchMagic      = "YDRB"
	readBatchVersion    = byte(1)
	readBatchHeaderSize = 8
	readBatchContextLen = 16
	maxReadBatchWire    = readBatchHeaderSize + 255*readBatchContextLen
)

// makeReadBatchChannel returns the batching queue, or nil when batching is
// disabled or the node has no peer transport to forward through. |
// makeReadBatchChannel 返回合批队列；合批关闭或节点没有可转发的对端传输时返回 nil。
func makeReadBatchChannel(cfg *Config) chan forwardedRead {
	if cfg == nil || cfg.DisableReadBatch || cfg.MaxReadBatch <= 1 || cfg.Transport == nil {
		return nil
	}
	size := cfg.pendingReadLimit()
	if size < 64 {
		size = 64
	}
	return make(chan forwardedRead, size)
}

// forwardedRead is one caller waiting for a leader-confirmed read index. |
// forwardedRead 是一个等待领导者确认读索引的调用方。
type forwardedRead struct {
	ctx context.Context
	ch  chan readResult
	id  uint64
}

// encodeReadBatch packs requests into one MsgReadIndexBatch context. |
// encodeReadBatch 把请求打包为一条 MsgReadIndexBatch 上下文。
func encodeReadBatch(reqs []forwardedRead, epoch uint64) []byte {
	buf := make([]byte, readBatchHeaderSize+len(reqs)*readBatchContextLen)
	copy(buf[:4], readBatchMagic)
	buf[4] = readBatchVersion
	buf[5] = byte(len(reqs))
	for i := range reqs {
		off := readBatchHeaderSize + i*readBatchContextLen
		binary.BigEndian.PutUint64(buf[off:], epoch)
		binary.BigEndian.PutUint64(buf[off+8:], reqs[i].id)
	}
	return buf
}

// decodeReadBatch validates a batch context and returns its body and count. |
// decodeReadBatch 校验合批上下文并返回正文与数量。
func decodeReadBatch(data []byte, max int) ([]byte, int, bool) {
	body, count, ok := decodeReadBatchLenient(data)
	if !ok || count > max {
		return nil, 0, false
	}
	return body, count, true
}

// decodeReadBatchLenient validates the batch structure without applying the
// receiver's MaxReadBatch. It lets a leader reject an oversized batch instead of
// dropping it: a silent drop leaves every forwarded reader waiting for its
// context timeout when cluster settings differ across a mixed-version upgrade.
// | decodeReadBatchLenient 校验合批结构但不应用接收方 MaxReadBatch。它让领导者拒绝
// 超大合批而不是静默丢弃：混合版本升级期间各节点设置不一致时，静默丢弃会让每个转发
// 读都等到上下文超时。
func decodeReadBatchLenient(data []byte) ([]byte, int, bool) {
	if len(data) < readBatchHeaderSize || string(data[:4]) != readBatchMagic ||
		data[4] != readBatchVersion {
		return nil, 0, false
	}
	count := int(data[5])
	if count == 0 || len(data) != readBatchHeaderSize+count*readBatchContextLen {
		return nil, 0, false
	}
	return data[readBatchHeaderSize:], count, true
}

// handleReadIndexBatch answers every context in one batch. Each context keeps
// its own 16-byte reply context, so a delayed answer still matches exactly one
// caller. All reads join the same read round and therefore share one leadership
// confirmation. | handleReadIndexBatch 应答一批中的每个上下文。每个上下文保留
// 自己的 16 字节应答上下文，因此迟到的应答仍只匹配一个调用方。所有读加入同一读轮次，
// 因而共享一次领导权确认。
func (n *Node) handleReadIndexBatch(m *Message) {
	body, count, ok := decodeReadBatch(m.Context, n.cfg.MaxReadBatch)
	if !ok {
		// A well-formed batch that exceeds this leader's MaxReadBatch is
		// answered with a rejection so callers retry instead of timing out. |
		// 结构合法但超过本领导者 MaxReadBatch 的合批以拒绝应答，调用方可重试而不是
		// 等待超时。
		if ctxs, _, valid := decodeReadBatchLenient(m.Context); valid {
			n.replyRemoteRead(&remoteReadResponse{contexts: append([]byte(nil), ctxs...), from: m.From},
				uint64(n.Leader()), true)
		}
		return
	}
	readContexts := append([]byte(nil), body...)
	if m.Term < n.term {
		n.replyRemoteRead(&remoteReadResponse{contexts: readContexts, from: m.From},
			uint64(n.Leader()), true)
		return
	}
	if n.state != StateLeader {
		n.replyRemoteRead(&remoteReadResponse{contexts: readContexts, from: m.From},
			uint64(n.Leader()), true)
		return
	}
	if !n.conf.isMember(m.From) {
		return
	}
	n.metrics.readIndex.Add(uint64(count))
	if !n.readReady() {
		if !n.reserveRemoteReads(count) {
			n.replyRemoteRead(&remoteReadResponse{contexts: readContexts, from: m.From},
				uint64(n.leader), true)
			return
		}
		n.pendingRemoteRead = append(n.pendingRemoteRead,
			remoteReadResponse{from: m.From, contexts: readContexts})
		return
	}
	n.answerForwardedReadBatch(m.From, readContexts)
}

// reserveRemoteReads reports whether count more parked contexts fit under the
// configured limit. | reserveRemoteReads 报告再暂存 count 个上下文是否仍在配置
// 上限内。
func (n *Node) reserveRemoteReads(count int) bool {
	if n.pendingReadLimit <= 0 {
		return true
	}
	used := 0
	for i := range n.pendingRemoteRead {
		used += n.pendingRemoteRead[i].count()
	}
	if n.readRound != nil {
		for i := range n.readRound.remote {
			used += n.readRound.remote[i].count()
		}
	}
	return used+count <= n.pendingReadLimit
}

// answerForwardedReadBatch serves one batch under a single lease check or read
// round. | answerForwardedReadBatch 在一次租约检查或读轮次下服务整批请求。
func (n *Node) answerForwardedReadBatch(from NodeID, contexts []byte) {
	count := len(contexts) / readBatchContextLen
	rr := &remoteReadResponse{from: from, contexts: contexts}
	if n.leaseValid() {
		n.metrics.leaseReads.Add(uint64(count))
		n.replyRemoteRead(rr, n.committed, false)
		return
	}
	n.readPos++
	pos := n.readPos
	if n.readRound == nil {
		n.startReadRound()
	}
	if n.readRound == nil {
		n.replyRemoteRead(rr, n.committed, false)
		return
	}
	if !n.reserveRemoteReads(count) {
		n.replyRemoteRead(rr, uint64(n.leader), true)
		return
	}
	rr.pos = pos
	n.readRound.remote = append(n.readRound.remote, *rr)
	if pos > n.readRound.pendingPos {
		n.readRound.pendingPos = pos
	}
}

// handleReadIndexBatchResp completes every caller in one batch response. Late
// or conflicting responses are ignored per context, exactly like the single
// response path. | handleReadIndexBatchResp 用一条合批应答完成所有调用方。迟到
// 或冲突的应答按上下文逐个忽略，与单条应答路径一致。
func (n *Node) handleReadIndexBatchResp(m *Message) {
	if len(m.Context) == 0 || len(m.Context)%readBatchContextLen != 0 {
		return
	}
	// A rejection must always end its callers, even when the leader or term
	// changed while the reply was in flight. The reader that produced this
	// batch was selected with a leader/term snapshot; requiring both to match
	// again drops the rejection and leaves the caller to its context timeout.
	// Successful indexes still require the sender to be the current leader of
	// the current term. | 拒绝必须总是结束其调用方，即使应答在途期间领导者或任期已
	// 变化。产生该批的读取用领导者/任期快照选择目标；再次要求两者匹配会丢弃拒绝，
	// 让调用方等到上下文超时。成功索引仍要求发送方是当前任期的当前领导者。
	if !m.Reject && (m.Term != n.term || m.From != n.leader) {
		return
	}
	for off := 0; off < len(m.Context); off += readBatchContextLen {
		epoch, id, ok := decodeRemoteReadContext(m.Context[off : off+readBatchContextLen])
		if !ok || epoch != n.remoteEpoch {
			continue
		}
		ch := n.remoteReads.take(id)
		if ch == nil {
			continue
		}
		if m.Reject {
			leader := NodeID(m.Index)
			if leader == 0 {
				sendIndex(ch, 0, ErrNoLeader)
			} else {
				sendIndex(ch, 0, notLeaderDetail("read", leader))
			}
			continue
		}
		sendIndex(ch, m.Index, nil)
	}
}

// readBatchLoop coalesces concurrent forwarded reads into one wire request. It
// never waits for a batching timer: when only one call is queued it forwards a
// single context immediately, so sequential latency is unchanged. Under
// concurrency it drains the ready queue up to MaxReadBatch. |
// readBatchLoop 将并发转发读合并为一条线请求。它从不等待合批定时器：队列只有一个
// 调用时立即转发单个上下文，因此顺序延迟不变；并发时最多排空 MaxReadBatch 个就绪项。
func (n *Node) readBatchLoop() {
	defer n.wg.Done()
	batch := make([]forwardedRead, 0, n.cfg.MaxReadBatch)
	for {
		var first forwardedRead
		select {
		case first = <-n.readBatchCh:
		case <-n.stopCh:
			return
		}
		batch = batch[:0]
		if first.ctx.Err() == nil {
			batch = append(batch, first)
		}
		for len(batch) < n.cfg.MaxReadBatch {
			select {
			case req := <-n.readBatchCh:
				if req.ctx.Err() == nil {
					batch = append(batch, req)
				}
			default:
				// Give producers one scheduling point and re-check once so a
				// burst arriving just after the first receive joins this batch
				// instead of paying another round trip. | 给生产者一个调度点并再检查
				// 一次，使紧随首个接收之后到达的突发加入本批，而不是再付一次往返。
				runtime.Gosched()
				select {
				case req := <-n.readBatchCh:
					if req.ctx.Err() == nil {
						batch = append(batch, req)
					}
					continue
				default:
				}
				goto dispatch
			}
		}
	dispatch:
		if len(batch) == 0 {
			continue
		}
		n.sendReadBatch(batch)
	}
}

// sendReadBatch sends one request with the current leader and term. If the
// leader changed or disappeared while requests were queued, every caller gets
// the same not-leader outcome instead of waiting forever. |
// sendReadBatch 用当前领导者与任期发送一条请求。若请求排队期间领导者变化或消失，
// 所有调用方得到相同的 not-leader 结果，而不是永久等待。
func (n *Node) sendReadBatch(batch []forwardedRead) {
	leader := n.Leader()
	term := n.Term()
	if leader == 0 || leader == n.id {
		for i := range batch {
			n.remoteReads.take(batch[i].id)
			sendIndex(batch[i].ch, 0, ErrNoLeader)
		}
		return
	}
	msg := Message{
		Type: MsgReadIndexBatch, From: n.id, To: leader, Group: n.group,
		Term: term, Context: encodeReadBatch(batch, n.remoteEpoch),
	}
	select {
	case n.outCh <- outboundBatch{msgs: []Message{msg}}:
		n.metrics.messagesOut.Add(1)
	case <-n.stopCh:
		for i := range batch {
			n.remoteReads.take(batch[i].id)
			sendIndex(batch[i].ch, 0, ErrStopped)
		}
	}
}

// awaitForwardedRead waits for a leader answer, caller cancellation or node
// shutdown. The caller owns removing its entry on the non-answer paths. |
// awaitForwardedRead 等待领导者应答、调用方取消或节点停机。非应答路径由调用方负责
// 移除自己的表项。
func (n *Node) awaitForwardedRead(ctx context.Context, id uint64,
	ch chan readResult) (uint64, error) {
	select {
	case r := <-ch:
		return r.index, r.err
	case <-ctx.Done():
		n.remoteReads.take(id)
		return 0, ctx.Err()
	case <-n.stopCh:
		n.remoteReads.take(id)
		return 0, ErrStopped
	}
}
