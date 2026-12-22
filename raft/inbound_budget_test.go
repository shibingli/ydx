package raft

import "testing"

// TestApplyQueueByteBudget verifies the apply handoff refuses another entry
// batch when the decoded-byte budget is full and admits it after a pop. |
// TestApplyQueueByteBudget 验证 apply 交接在已解码字节预算满时拒绝下一批日志项，
// 并在弹出任务后接受。
func TestApplyQueueByteBudget(t *testing.T) {
	q := newApplyQueue(100)
	first := applyTask{entries: []Entry{{Index: 1, Term: 1, Data: make([]byte, 60)}}}
	if !q.push(first) {
		t.Fatal("first task rejected on an empty queue")
	}
	second := applyTask{entries: []Entry{{Index: 2, Term: 1, Data: make([]byte, 60)}}}
	if q.push(second) {
		t.Fatal("second task admitted over the byte budget")
	}
	if _, ok := q.pop(); !ok {
		t.Fatal("pop failed")
	}
	if !q.push(second) {
		t.Fatal("second task still rejected after the queue drained")
	}
}

// TestInboundReceiveBudgetChargesAndReleases verifies decoded messages are
// charged while queued and release the charge when the event loop steps them. |
// TestInboundReceiveBudgetChargesAndReleases 验证已解码消息排队时记账，并在事件
// 循环处理后释放。
func TestInboundReceiveBudgetChargesAndReleases(t *testing.T) {
	n := &Node{
		id:         1,
		cfg:        Config{MaxInboundBytes: 4096},
		metrics:    newMetrics(),
		recvCh:     make(chan *Message, 1),
		priorityCh: make(chan *Message, 1),
		controlCh:  make(chan *Message, 1),
	}
	msg := Message{
		Type: MsgApp, From: 2, To: 1, Term: 1, LogIndex: 0, LogTerm: 1,
		Entries: []Entry{{Index: 1, Term: 1, Data: make([]byte, 128)}},
	}
	n.Step(msg)
	if got := n.recvBytes.Load(); got <= 0 {
		t.Fatalf("recvBytes after Step = %d, want positive", got)
	}
	queued := <-n.recvCh
	if queued.recvCharge <= 0 {
		t.Fatalf("queued recvCharge = %d, want positive", queued.recvCharge)
	}
	n.releaseInboundMessage(queued)
	if got := n.recvBytes.Load(); got != 0 {
		t.Fatalf("recvBytes after release = %d, want 0", got)
	}

	n.recvBytes.Store(4094)
	n.Step(msg)
	if got := n.recvBytes.Load(); got != 4094 {
		t.Fatalf("recvBytes after rejected Step = %d, want 4094", got)
	}
	select {
	case <-n.recvCh:
		t.Fatal("over-budget message was queued")
	default:
	}
	if n.metrics.snapshot().MessagesDropped == 0 {
		t.Fatal("over-budget message was not counted as dropped")
	}

	// Control traffic must still flow when data has consumed the budget; a
	// heartbeat/ReadIndex context resolves the reads blocked behind the flood. |
	// 数据占满预算时控制流量仍必须通过；心跳/ReadIndex 上下文用于放行被洪泛阻塞的读。
	n.Step(Message{Type: MsgHeartbeat, From: 2, To: 1, Term: 1, Context: make([]byte, 16)})
	select {
	case m := <-n.controlCh:
		n.releaseInboundMessage(m)
	default:
		t.Fatal("heartbeat dropped while the data budget was full")
	}
}

// TestInboundMessageBytesCountsConfState verifies a large decoded configuration
// is charged, not just the 64-byte snapshot header. |
// TestInboundMessageBytesCountsConfState 验证大型解码配置被计费，而不只是 64 字节
// 快照头。
// TestInboundLimitsBoundContextAndRejectStrayEntries verifies control messages
// cannot bypass the data byte budget with a huge Context or carry unused log
// entries into a control lane. | TestInboundLimitsBoundContextAndRejectStrayEntries
// 验证控制消息不能用超大 Context 绕过数据字节预算，也不能把无用日志项带进控制通道。
func TestInboundLimitsBoundContextAndRejectStrayEntries(t *testing.T) {
	if validInboundLimits(&Message{
		Type: MsgHeartbeat, Context: make([]byte, maxInboundContextBytes+1),
	}, 0, 0, 1<<20) {
		t.Fatal("oversized Context accepted")
	}
	if validInboundLimits(&Message{
		Type:    MsgHeartbeat,
		Entries: []Entry{{Index: 1, Term: 1}},
	}, 0, 0, 1<<20) {
		t.Fatal("heartbeat carrying log entries accepted")
	}
}

func TestInboundMessageBytesCountsConfState(t *testing.T) {
	addrs := make([]Peer, 1000)
	for i := range addrs {
		addrs[i] = Peer{ID: NodeID(i + 1), Addr: "peer-address.example:9000"}
	}
	m := &Message{
		Type: MsgSnap, Term: 2,
		Snapshot: &Snapshot{
			Index: 10, Term: 2, Data: make([]byte, 64),
			ConfState: ConfState{Voters: []NodeID{1, 2, 3}, Addresses: addrs},
		},
	}
	if got := inboundMessageBytes(m); got < 64+int64(len(addrs)*20) {
		t.Fatalf("inboundMessageBytes = %d, want ConfState address bytes included", got)
	}
	if !validInboundLimits(m, 0, 0, 1<<20) {
		t.Fatal("valid snapshot rejected")
	}
	m.Snapshot.ConfState.Addresses = make([]Peer, 200)
	for i := range m.Snapshot.ConfState.Addresses {
		m.Snapshot.ConfState.Addresses[i] = Peer{
			ID: NodeID(i + 1), Addr: string(make([]byte, 32<<10)),
		}
	}
	if validInboundLimits(m, 0, 0, 1<<20) {
		t.Fatal("oversized ConfState accepted")
	}
}
