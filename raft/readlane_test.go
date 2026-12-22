package raft

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"
)

// newLaneNode builds an unstarted node with only the queues used by the
// inbound-routing tests. | newLaneNode 构建仅包含入站分流测试所需队列的未启动节点。
func newLaneNode(t *testing.T, messageQueue int) *Node {
	t.Helper()
	log, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		id:            1,
		cfg:           Config{MessageQueue: messageQueue},
		log:           log,
		metrics:       newMetrics(),
		futures:       newFutureStore(),
		remoteReads:   newRemoteReadStore(),
		appliedNotify: newAppliedNotifier(),
		applyQueue:    newApplyQueue(),
		conf:          newMembership(nil, nil, nil),
		progress:      make(map[NodeID]*progress),
		priorityCh:    make(chan *Message, priorityQueueSize(messageQueue)),
		controlCh:     make(chan *Message, controlQueueSize(messageQueue)),
		recvCh:        make(chan *Message, messageQueue),
		stopCh:        make(chan struct{}),
	}
	return n
}

// TestPriorityLaneRouting verifies append acknowledgements and read traffic use
// the dedicated lane while bulk replication stays on the data lane. |
// TestPriorityLaneRouting 验证追加确认与读流量进入专用通道，而批量复制仍走数据
// 通道。
func TestPriorityLaneRouting(t *testing.T) {
	n := newLaneNode(t, 64)
	n.progress[2] = newProgress(1, 8, 1<<20)
	routed := []Message{
		{Type: MsgAppResp, From: 2, To: 1, Term: 5, Index: 1},
		{Type: MsgReadIndex, From: 2, To: 1, Term: 5, Context: make([]byte, 16)},
		{Type: MsgReadIndexResp, From: 2, To: 1, Term: 5, Context: make([]byte, 16)},
	}
	for i := range routed {
		n.Step(routed[i])
	}
	for i := range routed {
		select {
		case m := <-n.priorityCh:
			if m.Type != routed[i].Type {
				t.Fatalf("priority message %d type = %s, want %s", i, m.Type, routed[i].Type)
			}
			releaseMessage(m)
		default:
			t.Fatalf("message %s did not enter the priority lane", routed[i].Type)
		}
	}
	select {
	case m := <-n.recvCh:
		t.Fatalf("priority message leaked onto the data lane: %+v", m)
	default:
	}
	n.Step(Message{Type: MsgApp, From: 2, To: 1, Term: 5, LogIndex: 0,
		Entries: []Entry{{Index: 1, Term: 5, Type: EntryNormal}}})
	select {
	case m := <-n.recvCh:
		if m.Type != MsgApp {
			t.Fatalf("data lane got %s, want append", m.Type)
		}
		releaseMessage(m)
	default:
		t.Fatal("append did not enter the data lane")
	}
	select {
	case m := <-n.priorityCh:
		t.Fatalf("append leaked onto the priority lane: %+v", m)
	default:
	}
}

// TestPriorityLaneOverflowDrops verifies a full read/ack lane drops without
// blocking and is accounted for, leaving the data lane untouched. |
// TestPriorityLaneOverflowDrops 验证读/确认通道满时丢弃而不阻塞、会计数，且不影响
// 数据通道。
func TestPriorityLaneOverflowDrops(t *testing.T) {
	n := newLaneNode(t, 64)
	n.priorityCh = make(chan *Message, 1)
	n.Step(Message{Type: MsgAppResp, From: 2, To: 1, Term: 5, Index: 1})
	done := make(chan struct{})
	go func() {
		n.Step(Message{Type: MsgAppResp, From: 2, To: 1, Term: 5, Index: 2})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Step blocked on a full priority lane")
	}
	if got := n.metrics.messagesDropped.Load(); got != 1 {
		t.Fatalf("messagesDropped = %d, want 1", got)
	}
	select {
	case m := <-n.recvCh:
		t.Fatalf("dropped priority message fell through to the data lane: %+v", m)
	default:
	}
}

// TestPriorityDrainIndependentOfDataBacklog verifies a forwarded read is served
// while the data lane is completely full; the read lane drain never touches the
// data queue. | TestPriorityDrainIndependentOfDataBacklog 验证数据通道完全填满时
// 转发读仍被服务；读通道排空不会触碰数据队列。
func TestPriorityDrainIndependentOfDataBacklog(t *testing.T) {
	n := newLaneNode(t, 64)
	n.state = StateLeader
	n.stateAtomic.Store(uint32(StateLeader))
	n.term = 5
	n.termAtomic.Store(5)
	n.committed = 10
	n.termStartIndex = 1
	n.cfg.DisableLeaseRead = true
	n.conf = newMembership([]NodeID{1}, []NodeID{2}, nil)
	n.priorityCh = make(chan *Message, 4)
	n.recvCh = make(chan *Message, 4)
	// Fill the data lane with bulk traffic whose handler is a cheap no-op. |
	// 用处理器为廉价空操作的大量流量填满数据通道。
	for i := 0; i < cap(n.recvCh); i++ {
		m := acquireMessage()
		*m = Message{Type: MsgApp, From: 2, To: 1, Term: 5, LogIndex: 0,
			Entries: []Entry{{Index: 1, Term: 5, Type: EntryNormal}}}
		n.recvCh <- m
	}
	read := acquireMessage()
	*read = Message{Type: MsgReadIndex, From: 2, To: 1, Term: 5, Context: make([]byte, 16)}
	n.priorityCh <- read

	if !n.drainPriority() {
		t.Fatal("priority drain reported no work")
	}
	found := false
	for _, m := range n.outBuf {
		if m.Type == MsgReadIndexResp && !m.Reject {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("forwarded read was not answered: out=%+v", n.outBuf)
	}
	for {
		select {
		case m := <-n.recvCh:
			releaseMessage(m)
		default:
			return
		}
	}
}

// TestFollowerReadNotBlockedByDataBacklog verifies a forwarded read reply
// overtakes a continuously refilled data lane. The reader would otherwise wait
// behind an unbounded queue of bulk messages. | TestFollowerReadNotBlockedByDataBacklog
// 验证转发读应答会超越持续被填满的数据通道；否则读请求会排在与队列长度相当的
// 批量消息之后。
func TestFollowerReadNotBlockedByDataBacklog(t *testing.T) {
	c := newTestCluster(t, 3, func(cfg *Config) { cfg.MessageQueue = 32 })
	leader := c.waitLeader(5 * time.Second)
	var follower *Node
	for id, node := range c.nodes {
		if id != leader.ID() {
			follower = node
			break
		}
	}
	if follower == nil {
		t.Fatal("no follower")
	}
	stop := make(chan struct{})
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			m := acquireMessage()
			*m = Message{Type: MsgApp, From: leader.ID(), To: follower.ID(), Group: follower.group}
			select {
			case follower.recvCh <- m:
			default:
				releaseMessage(m)
			}
		}
	}()
	time.Sleep(20 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	start := time.Now()
	index, err := follower.ReadIndex(ctx)
	elapsed := time.Since(start)
	// Stop the synthetic backlog before waiting for local apply so real appends
	// are no longer competing with it. | 在等待本地应用前停止合成积压，使真实追加
	// 不再与之竞争。
	close(stop)
	<-pumpDone
	if err == nil {
		err = follower.WaitApplied(ctx, index)
	}
	cancel()
	if err != nil {
		t.Fatalf("read behind a saturated data lane: %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("forwarded read took %s behind a saturated data lane", elapsed)
	}
}

// TestFollowerReadUnderWriteFlood exercises forwarded reads from a follower
// while the leader is saturated with proposals. The priority lane bounds read
// latency independently of the replication backlog. | TestFollowerReadUnderWriteFlood
// 在领导者被提案洪峰淹没时验证跟随者转发读。优先通道使读延迟不受复制积压影响。
func TestFollowerReadUnderWriteFlood(t *testing.T) {
	for _, size := range []int{3, 5} {
		t.Run(fmt.Sprintf("%d-nodes", size), func(t *testing.T) {
			c := newTestCluster(t, size, nil)
			leader := c.waitLeader(5 * time.Second)
			var follower *Node
			for id, node := range c.nodes {
				if id != leader.ID() {
					follower = node
					break
				}
			}
			if follower == nil {
				t.Fatal("no follower")
			}
			stop := make(chan struct{})
			var wg sync.WaitGroup
			for w := 0; w < 8; w++ {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					payload := []byte(fmt.Sprintf("flood-%d=%d", w, w))
					for {
						select {
						case <-stop:
							return
						default:
						}
						ctx, cancel := context.WithTimeout(context.Background(), time.Second)
						_, _ = leader.Propose(ctx, payload)
						cancel()
					}
				}(w)
			}
			time.Sleep(50 * time.Millisecond)
			const reads = 100
			latencies := make([]time.Duration, 0, reads)
			for i := 0; i < reads; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				start := time.Now()
				index, err := follower.ReadIndex(ctx)
				if err == nil {
					err = follower.WaitApplied(ctx, index)
				}
				cancel()
				if err != nil {
					close(stop)
					wg.Wait()
					t.Fatalf("read %d: %v", i, err)
				}
				latencies = append(latencies, time.Since(start))
			}
			close(stop)
			wg.Wait()
			sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
			p99 := latencies[len(latencies)*99/100]
			t.Logf("%d nodes: read p50=%s p99=%s max=%s", size,
				latencies[len(latencies)/2], p99, latencies[len(latencies)-1])
			if p99 > 1500*time.Millisecond {
				t.Fatalf("read p99 = %s under write flood", p99)
			}
		})
	}
}
