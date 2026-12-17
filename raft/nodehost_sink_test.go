package raft

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sinkTestTransport is an in-process Transport that also implements
// messageSink, recording which entry point a NodeHost uses and how often it is
// closed. | sinkTestTransport 是同时实现 messageSink 的进程内 Transport，记录
// NodeHost 使用哪个入口以及关闭次数。
type sinkTestTransport struct {
	mu         sync.Mutex
	value      func(Message)
	sink       func(*Message)
	startCalls int
	sinkCalls  int
	closeCalls int
	startErr   error
}

// Start implements Transport. | Start 实现 Transport。
func (t *sinkTestTransport) Start(handler func(Message)) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.startCalls++
	if t.startErr != nil {
		return t.startErr
	}
	t.value = handler
	return nil
}

// StartSink implements messageSink. | StartSink 实现 messageSink。
func (t *sinkTestTransport) StartSink(handler func(*Message)) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sinkCalls++
	if t.startErr != nil {
		return t.startErr
	}
	t.sink = handler
	return nil
}

// Send implements Transport. | Send 实现 Transport。
func (t *sinkTestTransport) Send(context.Context, []Message) error { return nil }

// UpdatePeer implements Transport. | UpdatePeer 实现 Transport。
func (t *sinkTestTransport) UpdatePeer(NodeID, string) {}

// Close implements Transport. | Close 实现 Transport。
func (t *sinkTestTransport) Close() error {
	t.mu.Lock()
	t.closeCalls++
	t.mu.Unlock()
	return nil
}

// deliver hands one pooled message to the installed sink. | deliver 将一条池化
// 消息交给已安装的 sink。
func (t *sinkTestTransport) deliver(pm *Message) {
	t.mu.Lock()
	handler := t.sink
	t.mu.Unlock()
	if handler != nil {
		handler(pm)
	}
}

// counts returns the recorded entry-point and close counts. | counts 返回记录的入口
// 与关闭次数。
func (t *sinkTestTransport) counts() (start, sink, closes int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.startCalls, t.sinkCalls, t.closeCalls
}

// valueOnlyTransport implements only the value handler path. | valueOnlyTransport
// 只实现值处理器路径。
type valueOnlyTransport struct {
	mu         sync.Mutex
	value      func(Message)
	startCalls int
	closeCalls int
}

// Start implements Transport. | Start 实现 Transport。
func (t *valueOnlyTransport) Start(handler func(Message)) error {
	t.mu.Lock()
	t.value = handler
	t.startCalls++
	t.mu.Unlock()
	return nil
}

// Send implements Transport. | Send 实现 Transport。
func (t *valueOnlyTransport) Send(context.Context, []Message) error { return nil }

// UpdatePeer implements Transport. | UpdatePeer 实现 Transport。
func (t *valueOnlyTransport) UpdatePeer(NodeID, string) {}

// Close implements Transport. | Close 实现 Transport。
func (t *valueOnlyTransport) Close() error {
	t.mu.Lock()
	t.closeCalls++
	t.mu.Unlock()
	return nil
}

// deliverValue hands one value message to the installed handler. | deliverValue
// 将一条值消息交给已安装的处理器。
func (t *valueOnlyTransport) deliverValue(m Message) {
	t.mu.Lock()
	handler := t.value
	t.mu.Unlock()
	if handler != nil {
		handler(m)
	}
}

// TestGroupMuxSinkFastPath verifies pooled messages reach a group's sink
// handler without a copy, value handlers still work, and unknown groups are
// released and counted. | TestGroupMuxSinkFastPath 验证池化消息无复制地到达组的
// sink 处理器、value 处理器仍然可用，未知组会被释放并计数。
func TestGroupMuxSinkFastPath(t *testing.T) {
	mux := newGroupMux(&sinkTestTransport{})
	g1 := &GroupTransport{mux: mux, group: 1}
	g2 := &GroupTransport{mux: mux, group: 2}
	sunk := make(chan *Message, 2)
	if err := g1.StartSink(func(pm *Message) {
		// The handler takes ownership; this test releases after observing. |
		// 处理器取得所有权；本测试在观察后释放。
		sunk <- pm
	}); err != nil {
		t.Fatal(err)
	}
	valued := make(chan Message, 2)
	if err := g2.Start(func(m Message) { valued <- m }); err != nil {
		t.Fatal(err)
	}
	pm := acquireMessage()
	*pm = Message{Type: MsgHeartbeat, From: 2, To: 1, Group: 1, Term: 5}
	mux.dispatchSink(pm)
	select {
	case got := <-sunk:
		if got != pm {
			t.Fatal("sink dispatch copied the pooled message")
		}
		releaseMessage(got)
	case <-time.After(time.Second):
		t.Fatal("sink handler did not run")
	}
	// A value handler registered on a group still receives a copy through the
	// sink dispatcher. | 注册为 value 处理器的组仍通过 sink 分发器收到副本。
	pm2 := acquireMessage()
	*pm2 = Message{Type: MsgHeartbeat, From: 2, To: 1, Group: 2, Term: 6}
	mux.dispatchSink(pm2)
	select {
	case m := <-valued:
		if m.Term != 6 || m.Group != 2 {
			t.Fatalf("value message = %+v", m)
		}
	case <-time.After(time.Second):
		t.Fatal("value handler did not run")
	}
	// Unknown groups are counted and their message released. | 未知组会被计数并释放
	// 其消息。
	before := mux.drops()
	pm3 := acquireMessage()
	*pm3 = Message{Type: MsgHeartbeat, From: 2, To: 1, Group: 9, Term: 1}
	mux.dispatchSink(pm3)
	if got := mux.drops(); got != before+1 {
		t.Fatalf("mux drops = %d, want %d", got, before+1)
	}
	// The value dispatcher allocates a pooled copy for a sink group. |
	// 值分发器为 sink 组分配池化副本。
	mux.dispatch(Message{Type: MsgHeartbeat, From: 2, To: 1, Group: 1, Term: 8})
	select {
	case got := <-sunk:
		if got.Term != 8 {
			t.Fatalf("value-dispatched term = %d", got.Term)
		}
		releaseMessage(got)
	case <-time.After(time.Second):
		t.Fatal("value dispatcher did not reach the sink handler")
	}
	if g1.Drops() < 1 {
		t.Fatalf("GroupTransport.Drops = %d, want at least the unknown-group drop", g1.Drops())
	}
	// Group Close is idempotent and never closes the shared base transport. |
	// 组 Close 幂等，且绝不关闭共享基础传输。
	if err := g1.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g1.Close(); err != nil {
		t.Fatalf("second group Close: %v", err)
	}
}

// TestNodeHostSinkStartup verifies NodeHost starts a sink-capable base transport
// through StartSink and routes pooled messages to the owning group. |
// TestNodeHostSinkStartup 验证 NodeHost 通过 StartSink 启动支持 sink 的基础传输，
// 并把池化消息路由到所属组。
func TestNodeHostSinkStartup(t *testing.T) {
	base := &sinkTestTransport{}
	host, err := NewNodeHost(NodeHostConfig{
		ID: 1, Transport: base,
		Storage: func(GroupID) (Storage, error) { return NewMemStorage(), nil },
		FSM:     func(GroupID) (FSM, error) { return newKVFSM(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	start, sink, _ := base.counts()
	if sink != 1 || start != 0 {
		t.Fatalf("start=%d sink=%d, want only StartSink", start, sink)
	}
	startGroup(t, host, 1, nil)
	pm := acquireMessage()
	*pm = Message{Type: MsgHeartbeat, From: 2, To: 1, Group: 1, Term: 1}
	base.deliver(pm)
	deadline := time.Now().Add(3 * time.Second)
	for {
		stats, err := host.Stats(1)
		if err != nil {
			t.Fatal(err)
		}
		if stats.MessagesIn >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pooled message did not reach the group node")
		}
		time.Sleep(time.Millisecond)
	}
	before := host.Drops()
	unknown := acquireMessage()
	*unknown = Message{Type: MsgHeartbeat, From: 2, To: 1, Group: 7, Term: 1}
	base.deliver(unknown)
	if got := host.Drops(); got != before+1 {
		t.Fatalf("host drops = %d, want %d", got, before+1)
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, closes := base.counts(); closes != 1 {
		t.Fatalf("transport closes = %d, want 1", closes)
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, closes := base.counts(); closes != 1 {
		t.Fatalf("second Close closed the transport %d times", closes)
	}
}

// TestNodeHostValueFallback verifies a base transport without messageSink is
// started through Start and still reaches group nodes. | TestNodeHostValueFallback
// 验证不支持 messageSink 的基础传输通过 Start 启动，并且仍能到达组节点。
func TestNodeHostValueFallback(t *testing.T) {
	base := &valueOnlyTransport{}
	host, err := NewNodeHost(NodeHostConfig{
		ID: 1, Transport: base,
		Storage: func(GroupID) (Storage, error) { return NewMemStorage(), nil },
		FSM:     func(GroupID) (FSM, error) { return newKVFSM(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	base.mu.Lock()
	starts := base.startCalls
	base.mu.Unlock()
	if starts != 1 {
		t.Fatalf("Start calls = %d, want 1", starts)
	}
	startGroup(t, host, 1, nil)
	base.deliverValue(Message{Type: MsgHeartbeat, From: 2, To: 1, Group: 1, Term: 1})
	deadline := time.Now().Add(3 * time.Second)
	for {
		stats, err := host.Stats(1)
		if err != nil {
			t.Fatal(err)
		}
		if stats.MessagesIn >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("value message did not reach the group node")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestNodeHostStartFailureClosesTransportOnce verifies a failed host start
// closes the transport exactly once. | TestNodeHostStartFailureClosesTransportOnce
// 验证主机启动失败时传输只被关闭一次。
func TestNodeHostStartFailureClosesTransportOnce(t *testing.T) {
	base := &sinkTestTransport{startErr: errors.New("start failed")}
	if _, err := NewNodeHost(NodeHostConfig{
		ID: 1, Transport: base,
		Storage: func(GroupID) (Storage, error) { return NewMemStorage(), nil },
		FSM:     func(GroupID) (FSM, error) { return newKVFSM(), nil },
	}); err == nil {
		t.Fatal("NewNodeHost accepted a failing transport")
	}
	if _, _, closes := base.counts(); closes != 1 {
		t.Fatalf("transport closes = %d, want 1", closes)
	}
}

// countingStorage is a plain Storage (no optional interfaces) that counts
// Close calls on the underlying store. | countingStorage 是不实现可选接口的普通
// Storage，统计底层 Close 次数。
type countingStorage struct {
	inner Storage
	fail  error
	load  func() (Recovery, error)
	close atomic.Int32
}

// Load implements Storage. | Load 实现 Storage。
func (s *countingStorage) Load() (Recovery, error) {
	if s.load != nil {
		return s.load()
	}
	return s.inner.Load()
}

// Persist implements Storage. | Persist 实现 Storage。
func (s *countingStorage) Persist(batch PersistBatch) error { return s.inner.Persist(batch) }

// Compact implements Storage. | Compact 实现 Storage。
func (s *countingStorage) Compact(index uint64) error { return s.inner.Compact(index) }

// Close implements Storage. | Close 实现 Storage。
func (s *countingStorage) Close() error {
	s.close.Add(1)
	return s.inner.Close()
}

// restoreFailFSM fails restore so New aborts after Load succeeded. |
// restoreFailFSM 让 Restore 失败，使 New 在 Load 成功后中止。
type restoreFailFSM struct {
	*kvFSM
}

// Restore implements FSM. | Restore 实现 FSM。
func (restoreFailFSM) Restore([]byte) error { return errors.New("restore failed") }

// TestGroupStorageExactOnceClose verifies every StartGroup success and failure
// path delivers exactly one Close to a factory-created plain Storage. |
// TestGroupStorageExactOnceClose 验证 StartGroup 的每个成功与失败路径对工厂创建的
// 普通 Storage 恰好触发一次 Close。
func TestGroupStorageExactOnceClose(t *testing.T) {
	newHost := func(t *testing.T, factory func(GroupID) (Storage, error), fsm func(GroupID) (FSM, error)) *NodeHost {
		t.Helper()
		base := &sinkTestTransport{}
		host, err := NewNodeHost(NodeHostConfig{
			ID: 1, Transport: base, Storage: factory, FSM: fsm,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = host.Close() })
		return host
	}
	t.Run("fsm factory failure", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		host := newHost(t,
			func(GroupID) (Storage, error) { return storage, nil },
			func(GroupID) (FSM, error) { return nil, errors.New("fsm failed") })
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a failing FSM factory")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
	})
	t.Run("config validation failure", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		host := newHost(t,
			func(GroupID) (Storage, error) { return storage, nil },
			func(GroupID) (FSM, error) { return newKVFSM(), nil })
		if _, err := host.StartGroup(GroupConfig{ID: 1, MaxBatchEntries: 1 << 21}); err == nil {
			t.Fatal("StartGroup accepted an invalid config")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
	})
	t.Run("recover failure", func(t *testing.T) {
		storage := &countingStorage{
			inner: NewMemStorage(),
			load: func() (Recovery, error) {
				return Recovery{Snapshot: &Snapshot{Index: 1, Term: 1}}, nil
			},
		}
		host := newHost(t,
			func(GroupID) (Storage, error) { return storage, nil },
			func(GroupID) (FSM, error) { return restoreFailFSM{newKVFSM()}, nil })
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a failing restore")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
	})
	t.Run("handler registration failure", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		base := &sinkTestTransport{}
		host, err := NewNodeHost(NodeHostConfig{
			ID: 1, Transport: base,
			Storage: func(GroupID) (Storage, error) { return storage, nil },
			FSM:     func(GroupID) (FSM, error) { return newKVFSM(), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer host.Close()
		// Pre-register the group so New's StartSink fails after Load succeeded. |
		// 预注册该组，使 New 在 Load 成功后 StartSink 失败。
		if err := host.mux.register(1, groupHandler{value: func(Message) {}}); err != nil {
			t.Fatal(err)
		}
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a duplicate handler")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
		_, _, closes := base.counts()
		if closes != 0 {
			t.Fatalf("base transport closed %d times during a failed group start", closes)
		}
	})
	t.Run("success", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		base := &sinkTestTransport{}
		host, err := NewNodeHost(NodeHostConfig{
			ID: 1, Transport: base,
			Storage: func(GroupID) (Storage, error) { return storage, nil },
			FSM:     func(GroupID) (FSM, error) { return newKVFSM(), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.StartGroup(GroupConfig{
			ID: 1, Peers: []Peer{{ID: 1}},
			TickInterval: 5 * time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		}); err != nil {
			t.Fatal(err)
		}
		if err := host.Close(); err != nil {
			t.Fatal(err)
		}
		if err := host.Close(); err != nil {
			t.Fatal(err)
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
		if _, _, closes := base.counts(); closes != 1 {
			t.Fatalf("base transport closes = %d, want 1", closes)
		}
	})
	t.Run("rich storage is passed through", func(t *testing.T) {
		mem := NewMemStorage()
		host := newHost(t,
			func(GroupID) (Storage, error) { return mem, nil },
			func(GroupID) (FSM, error) { return newKVFSM(), nil })
		g, err := host.StartGroup(GroupConfig{
			ID: 1, Peers: []Peer{{ID: 1}},
			TickInterval: 5 * time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := g.Node().storage; got != Storage(mem) {
			t.Fatal("factory storage was wrapped, hiding its optional interfaces")
		}
		if !g.Node().immediateStore {
			t.Fatal("ImmediateStorage fast path was hidden")
		}
		if err := host.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
