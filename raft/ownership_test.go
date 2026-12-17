package raft

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// Compile-time assertions that the storage layer keeps exposing the optional
// interfaces Node and NodeHost type-assert. Wrapping or narrowing a factory
// store would silently disable these fast paths. | 编译期断言：存储层持续暴露 Node
// 与 NodeHost 会做类型断言的可选接口。包装或收窄工厂存储会静默禁用这些快路径。
var (
	_ Storage                  = (*FileStorage)(nil)
	_ HardStateStorage         = (*FileStorage)(nil)
	_ SnapshotStager           = (*FileStorage)(nil)
	_ SnapshotImageStager      = (*FileStorage)(nil)
	_ localSnapshotFileStorage = (*FileStorage)(nil)
	_ streamingSnapshotStorage = (*FileStorage)(nil)
	_ ImmediateStorage         = (*MemStorage)(nil)
	_ ImmediateStorage         = (*richCountingStorage)(nil)
	_ StreamingRestoreFSM      = (*streamingKVFSM)(nil)
	_ Transport                = (*sinkTestTransport)(nil)
	_ messageSink              = (*sinkTestTransport)(nil)
	_ SnapshotImageStage       = (*imageSnapshotStage)(nil)
	_ snapshotImage            = (*fileSnapshotImage)(nil)
)

// richCountingStorage is a Storage exposing an optional fast-path interface
// (ImmediateStorage) and counting Close calls. | richCountingStorage 是暴露可选
// 快路径接口（ImmediateStorage）并统计 Close 次数的 Storage。
type richCountingStorage struct {
	Storage
	load  func() (Recovery, error)
	close atomic.Int32
}

// Load implements Storage. | Load 实现 Storage。
func (s *richCountingStorage) Load() (Recovery, error) {
	if s.load != nil {
		return s.load()
	}
	return s.Storage.Load()
}

// PersistImmediate implements ImmediateStorage. | PersistImmediate 实现
// ImmediateStorage。
func (s *richCountingStorage) PersistImmediate() bool { return true }

// Close implements Storage. | Close 实现 Storage。
func (s *richCountingStorage) Close() error {
	s.close.Add(1)
	return s.Storage.Close()
}

// newNodeForOwnershipTest builds a single-voter Config for New failure tests. |
// newNodeForOwnershipTest 为 New 失败测试构建单投票配置。
func newNodeForOwnershipTest(storage Storage, fsm FSM, transport Transport) Config {
	return Config{
		ID: 1, Peers: []Peer{{ID: 1}}, Storage: storage, FSM: fsm, Transport: transport,
		TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
	}
}

// TestNodeNewDoesNotCloseCallerOwnershipOnFailure verifies every New failure
// leaves a caller-supplied Storage and Transport untouched; the caller must
// Close them itself. | TestNodeNewDoesNotCloseCallerOwnershipOnFailure 验证 New 的
// 每条失败路径都不触碰调用方提供的 Storage 与 Transport；调用方必须自行 Close。
func TestNodeNewDoesNotCloseCallerOwnershipOnFailure(t *testing.T) {
	startFailure := &sinkTestTransport{startErr: errors.New("start failed")}
	cases := []struct {
		name      string
		cfg       func(storage Storage, transport Transport) Config
		transport Transport
	}{
		{
			name: "validation failure",
			cfg: func(storage Storage, transport Transport) Config {
				cfg := newNodeForOwnershipTest(storage, newKVFSM(), transport)
				cfg.ElectionTicks = cfg.HeartbeatTicks
				return cfg
			},
		},
		{
			name: "transport check failure",
			cfg: func(storage Storage, _ Transport) Config {
				cfg := newNodeForOwnershipTest(storage, newKVFSM(), nil)
				cfg.Peers = []Peer{{ID: 1}, {ID: 2}}
				return cfg
			},
		},
		{
			name: "load failure",
			cfg: func(storage Storage, transport Transport) Config {
				return newNodeForOwnershipTest(storage, newKVFSM(), transport)
			},
			transport: &sinkTestTransport{},
		},
		{
			name: "recover failure",
			cfg: func(storage Storage, transport Transport) Config {
				return newNodeForOwnershipTest(storage, restoreFailFSM{newKVFSM()}, transport)
			},
			transport: &sinkTestTransport{},
		},
		{
			name: "transport start failure",
			cfg: func(storage Storage, transport Transport) Config {
				return newNodeForOwnershipTest(storage, newKVFSM(), transport)
			},
			transport: startFailure,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			transport := tc.transport
			if transport == nil {
				transport = &sinkTestTransport{}
			}
			storage := &countingStorage{inner: NewMemStorage()}
			if tc.name == "load failure" {
				storage.load = func() (Recovery, error) { return Recovery{}, errors.New("load failed") }
			}
			if tc.name == "recover failure" {
				storage.load = func() (Recovery, error) {
					return Recovery{Snapshot: &Snapshot{Index: 1, Term: 1, Data: []byte("x")}}, nil
				}
			}
			cfg := tc.cfg(storage, transport)
			if tc.name == "transport check failure" {
				transport = cfg.Transport
				if transport != nil {
					t.Fatal("transport check failure config unexpectedly has a transport")
				}
				if _, err := New(cfg); err == nil {
					t.Fatal("New accepted a multi-node config without a transport")
				}
				if got := storage.close.Load(); got != 0 {
					t.Fatalf("storage closes = %d after failure, want 0", got)
				}
				return
			}
			if _, err := New(cfg); err == nil {
				t.Fatal("New accepted a failing configuration")
			}
			if got := storage.close.Load(); got != 0 {
				t.Fatalf("storage closes = %d after failure, want 0", got)
			}
			if counter, ok := transport.(*sinkTestTransport); ok {
				if _, _, closes := counter.counts(); closes != 0 {
					t.Fatalf("transport closes = %d after failure, want 0", closes)
				}
			}
			// The caller retains ownership and must be able to Close exactly once
			// after the failed New. | 调用方保留所有权，必须能在 New 失败后恰好关闭一次。
			if err := storage.Close(); err != nil {
				t.Fatal(err)
			}
			if err := transport.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestNodeNewThenCloseClosesOwnershipOnce verifies a successful New takes
// ownership and Node.Close closes the storage and transport exactly once. |
// TestNodeNewThenCloseClosesOwnershipOnce 验证成功的 New 取得所有权，Node.Close
// 恰好关闭一次存储与传输。
func TestNodeNewThenCloseClosesOwnershipOnce(t *testing.T) {
	t.Run("plain storage", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		transport := &sinkTestTransport{}
		node, err := New(newNodeForOwnershipTest(storage, newKVFSM(), transport))
		if err != nil {
			t.Fatal(err)
		}
		if err := node.Close(); err != nil {
			t.Fatal(err)
		}
		if err := node.Close(); err != nil {
			t.Fatal(err)
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
		if _, _, closes := transport.counts(); closes != 1 {
			t.Fatalf("transport closes = %d, want 1", closes)
		}
	})
	t.Run("rich storage keeps fast path", func(t *testing.T) {
		storage := &richCountingStorage{Storage: NewMemStorage()}
		transport := &sinkTestTransport{}
		node, err := New(newNodeForOwnershipTest(storage, newKVFSM(), transport))
		if err != nil {
			t.Fatal(err)
		}
		if node.storage != Storage(storage) {
			t.Fatal("New wrapped the caller storage and hid optional interfaces")
		}
		if !node.immediateStore {
			t.Fatal("ImmediateStorage fast path was hidden")
		}
		if err := node.Close(); err != nil {
			t.Fatal(err)
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("rich storage closes = %d, want 1", got)
		}
	})
	t.Run("rich storage is caller-owned on failure", func(t *testing.T) {
		storage := &richCountingStorage{Storage: NewMemStorage(),
			load: func() (Recovery, error) { return Recovery{}, errors.New("load failed") }}
		if _, err := New(newNodeForOwnershipTest(storage, newKVFSM(), &sinkTestTransport{})); err == nil {
			t.Fatal("New accepted a failing load")
		}
		if got := storage.close.Load(); got != 0 {
			t.Fatalf("rich storage closes = %d after failure, want 0", got)
		}
		_ = storage.Close()
	})
}

// blockingCloseTransport blocks Close until released and records one close. |
// blockingCloseTransport 在释放前阻塞 Close，并记录一次关闭。
type blockingCloseTransport struct {
	started  chan struct{}
	release  chan struct{}
	closeErr error
	closes   atomic.Int32
}

func (t *blockingCloseTransport) Start(func(Message)) error { return nil }

func (t *blockingCloseTransport) Send(context.Context, []Message) error { return nil }

func (t *blockingCloseTransport) UpdatePeer(NodeID, string) {}

func (t *blockingCloseTransport) Close() error {
	if t.closes.Add(1) == 1 {
		close(t.started)
	}
	<-t.release
	return t.closeErr
}

// TestNodeHostConcurrentCloseWaitsForShutdown verifies a second concurrent
// Close blocks until the first shutdown finishes, then returns the same error,
// without closing the base transport twice. | TestNodeHostConcurrentCloseWaitsForShutdown
// 验证并发的第二次 Close 会等待第一次关闭完成，随后返回同一错误，且不会重复关闭
// 基础传输。
func TestNodeHostConcurrentCloseWaitsForShutdown(t *testing.T) {
	closeErr := errors.New("base close failed")
	base := &blockingCloseTransport{
		started: make(chan struct{}), release: make(chan struct{}), closeErr: closeErr,
	}
	host, err := NewNodeHost(NodeHostConfig{
		ID: 1, Transport: base,
		Storage: func(GroupID) (Storage, error) { return NewMemStorage(), nil },
		FSM:     func(GroupID) (FSM, error) { return newKVFSM(), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() { first <- host.Close() }()
	select {
	case <-base.started:
	case <-time.After(5 * time.Second):
		t.Fatal("first Close did not reach the base transport")
	}
	second := make(chan error, 1)
	go func() { second <- host.Close() }()
	select {
	case err := <-second:
		t.Fatalf("second Close returned before shutdown completed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(base.release)
	if err := <-first; !errors.Is(err, closeErr) {
		t.Fatalf("first Close error = %v, want %v", err, closeErr)
	}
	if err := <-second; !errors.Is(err, closeErr) {
		t.Fatalf("second Close error = %v, want %v", err, closeErr)
	}
	if got := base.closes.Load(); got != 1 {
		t.Fatalf("base transport closes = %d, want 1", got)
	}
}

// TestNodeHostStartGroupClosesFactoryStorageOnce verifies every NodeHost
// StartGroup failure and success path delivers exactly one Close to the
// factory-created Storage and never closes the shared base transport. |
// TestNodeHostStartGroupClosesFactoryStorageOnce 验证 NodeHost 的每条 StartGroup
// 失败与成功路径对工厂创建的 Storage 恰好触发一次 Close，且绝不关闭共享基础传输。
func TestNodeHostStartGroupClosesFactoryStorageOnce(t *testing.T) {
	newHost := func(t *testing.T, storage Storage, fsm func(GroupID) (FSM, error)) (*NodeHost, *sinkTestTransport) {
		t.Helper()
		base := &sinkTestTransport{}
		host, err := NewNodeHost(NodeHostConfig{
			ID: 1, Transport: base,
			Storage: func(GroupID) (Storage, error) { return storage, nil },
			FSM:     fsm,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = host.Close() })
		return host, base
	}
	t.Run("fsm factory failure", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		host, base := newHost(t, storage, func(GroupID) (FSM, error) {
			return nil, errors.New("fsm failed")
		})
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a failing FSM factory")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
		if _, _, closes := base.counts(); closes != 0 {
			t.Fatalf("base transport closes = %d during a failed group start, want 0", closes)
		}
	})
	t.Run("nil storage", func(t *testing.T) {
		base := &sinkTestTransport{}
		host, err := NewNodeHost(NodeHostConfig{
			ID: 1, Transport: base,
			Storage: func(GroupID) (Storage, error) { return nil, nil },
			FSM:     func(GroupID) (FSM, error) { return newKVFSM(), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a nil storage")
		}
		if err := host.Close(); err != nil {
			t.Fatal(err)
		}
		if _, _, closes := base.counts(); closes != 1 {
			t.Fatalf("base transport closes = %d, want 1", closes)
		}
	})
	t.Run("config validation failure", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		host, _ := newHost(t, storage, func(GroupID) (FSM, error) { return newKVFSM(), nil })
		if _, err := host.StartGroup(GroupConfig{ID: 1, MaxBatchEntries: 1 << 21}); err == nil {
			t.Fatal("StartGroup accepted an invalid config")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
	})
	t.Run("load failure", func(t *testing.T) {
		storage := &countingStorage{
			inner: NewMemStorage(),
			load:  func() (Recovery, error) { return Recovery{}, errors.New("load failed") },
		}
		host, _ := newHost(t, storage, func(GroupID) (FSM, error) { return newKVFSM(), nil })
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a failing load")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
	})
	t.Run("recover failure", func(t *testing.T) {
		storage := &countingStorage{
			inner: NewMemStorage(),
			load: func() (Recovery, error) {
				return Recovery{Snapshot: &Snapshot{Index: 1, Term: 1, Data: []byte("x")}}, nil
			},
		}
		host, _ := newHost(t, storage, func(GroupID) (FSM, error) {
			return restoreFailFSM{newKVFSM()}, nil
		})
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a failing restore")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
	})
	t.Run("transport start failure", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		host, base := newHost(t, storage, func(GroupID) (FSM, error) { return newKVFSM(), nil })
		if err := host.mux.register(1, groupHandler{value: func(Message) {}}); err != nil {
			t.Fatal(err)
		}
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a duplicate handler")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
		if _, _, closes := base.counts(); closes != 0 {
			t.Fatalf("base transport closes = %d, want 0", closes)
		}
	})
	t.Run("closed host insertion race", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		base := &sinkTestTransport{}
		var host *NodeHost
		var err error
		host, err = NewNodeHost(NodeHostConfig{
			ID: 1, Transport: base,
			Storage: func(GroupID) (Storage, error) {
				// Close the host after construction but before the group is
				// inserted, reproducing the closed-host insertion race. | 在构造完成
				// 后、组插入前关闭主机，复现主机已关闭的插入竞争。
				_ = host.Close()
				return storage, nil
			},
			FSM: func(GroupID) (FSM, error) { return newKVFSM(), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.StartGroup(GroupConfig{
			ID: 1, Peers: []Peer{{ID: 1}},
			TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		}); !errors.Is(err, ErrStopped) {
			t.Fatalf("StartGroup error = %v, want ErrStopped", err)
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
		if _, _, closes := base.counts(); closes != 1 {
			t.Fatalf("base transport closes = %d, want 1", closes)
		}
	})
	t.Run("storage factory error with storage", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		base := &sinkTestTransport{}
		host, err := NewNodeHost(NodeHostConfig{
			ID: 1, Transport: base,
			Storage: func(GroupID) (Storage, error) {
				// The common `return store, err` shape: the returned store already
				// holds its WAL lock and must be closed by the host. | 常见的
				// `return store, err` 形式：返回的存储已持有 WAL 锁，必须由主机关闭。
				return storage, errors.New("factory failed")
			},
			FSM: func(GroupID) (FSM, error) { return newKVFSM(), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := host.StartGroup(GroupConfig{ID: 1, Peers: []Peer{{ID: 1}}}); err == nil {
			t.Fatal("StartGroup accepted a failing storage factory")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("storage closes = %d, want 1", got)
		}
		if _, _, closes := base.counts(); closes != 0 {
			t.Fatalf("base transport closes = %d, want 0", closes)
		}
		if err := host.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("success", func(t *testing.T) {
		storage := &countingStorage{inner: NewMemStorage()}
		host, base := newHost(t, storage, func(GroupID) (FSM, error) { return newKVFSM(), nil })
		if _, err := host.StartGroup(GroupConfig{
			ID: 1, Peers: []Peer{{ID: 1}},
			TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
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
	t.Run("rich storage keeps fast path", func(t *testing.T) {
		storage := &richCountingStorage{Storage: NewMemStorage()}
		host, _ := newHost(t, storage, func(GroupID) (FSM, error) { return newKVFSM(), nil })
		g, err := host.StartGroup(GroupConfig{
			ID: 1, Peers: []Peer{{ID: 1}},
			TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := g.Node().storage; got != Storage(storage) {
			t.Fatal("StartGroup wrapped the rich storage, hiding optional interfaces")
		}
		if !g.Node().immediateStore {
			t.Fatal("ImmediateStorage fast path was hidden")
		}
		if err := host.Close(); err != nil {
			t.Fatal(err)
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("rich storage closes = %d, want 1", got)
		}
	})
	t.Run("rich storage failure", func(t *testing.T) {
		storage := &richCountingStorage{Storage: NewMemStorage()}
		host, _ := newHost(t, storage, func(GroupID) (FSM, error) { return newKVFSM(), nil })
		if _, err := host.StartGroup(GroupConfig{ID: 1, MaxBatchEntries: 1 << 21}); err == nil {
			t.Fatal("StartGroup accepted an invalid config")
		}
		if got := storage.close.Load(); got != 1 {
			t.Fatalf("rich storage closes = %d, want 1", got)
		}
	})
}
