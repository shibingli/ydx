package raft

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	ydx "github.com/shibingli/ydx/raft"
)

// pipelineDepth is the per-worker outstanding proposal window used by the
// pipelined benchmark. | pipelineDepth 是流水线基准中每个 worker 的在途提案窗口。
const pipelineDepth = 16

// noopFSM is a zero-cost state machine. | noopFSM 是零成本状态机。
type noopFSM struct{}

// Apply implements ydx.FSM. | Apply 实现 ydx.FSM。
func (*noopFSM) Apply(uint64, uint64, []byte) any { return nil }

// Snapshot implements ydx.FSM. | Snapshot 实现 ydx.FSM。
func (*noopFSM) Snapshot() ([]byte, error) { return nil, nil }

// Restore implements ydx.FSM. | Restore 实现 ydx.FSM。
func (*noopFSM) Restore([]byte) error { return nil }

// ydxCluster is an in-process ydx/raft cluster. | ydxCluster 是进程内 ydx/raft 集群。
type ydxCluster struct {
	nodes []*ydx.Node
	net   *ydx.MemNetwork
}

// newYdxCluster starts size in-memory nodes. | newYdxCluster 启动 size 个内存节点。
func newYdxCluster(b *testing.B, size int) (*ydxCluster, *ydx.Node) {
	return newYdxClusterTweaked(b, size, nil)
}

// newYdxClusterTweaked starts size nodes and applies an optional config tweak.
// | newYdxClusterTweaked 启动 size 个节点并应用可选配置调整。
func newYdxClusterTweaked(b *testing.B, size int, tweak func(*ydx.Config)) (*ydxCluster, *ydx.Node) {
	b.Helper()
	net := ydx.NewMemNetwork()
	peers := make([]ydx.Peer, size)
	for i := 0; i < size; i++ {
		peers[i] = ydx.Peer{ID: ydx.NodeID(i + 1)}
	}
	c := &ydxCluster{net: net, nodes: make([]*ydx.Node, size)}
	for i := 0; i < size; i++ {
		var transport ydx.Transport
		if size > 1 {
			tr, err := net.NewTransport(ydx.NodeID(i + 1))
			if err != nil {
				b.Fatal(err)
			}
			transport = tr
		}
		cfg := ydx.Config{
			ID:               ydx.NodeID(i + 1),
			Peers:            peers,
			Storage:          ydx.NewMemStorage(),
			FSM:              &noopFSM{},
			Transport:        transport,
			TickInterval:     5 * time.Millisecond,
			HeartbeatTicks:   2,
			ElectionTicks:    20,
			MaxBatchEntries:  128,
			MaxInflightMsgs:  128,
			MaxInflightBytes: 16 << 20,
			SnapshotEntries:  1 << 30,
			ProposalQueue:    65536,
			MessageQueue:     65536,
			OutboundQueue:    65536,
		}
		if tweak != nil {
			tweak(&cfg)
		}
		node, err := ydx.New(cfg)
		if err != nil {
			b.Fatal(err)
		}
		c.nodes[i] = node
	}
	waitUntil(b, "ydx leader", 5*time.Second, func() bool {
		leaders := 0
		for _, node := range c.nodes {
			if node.State() == ydx.StateLeader {
				leaders++
			}
		}
		return leaders == 1
	})
	var leader *ydx.Node
	for _, node := range c.nodes {
		if node.State() == ydx.StateLeader {
			leader = node
		}
	}
	return c, leader
}

// close stops every node. | close 停止所有节点。
func (c *ydxCluster) close() {
	for _, node := range c.nodes {
		_ = node.Close()
	}
	c.net.Close()
}

// ydxProposer implements proposer. | ydxProposer 实现 proposer。
type ydxProposer struct {
	node *ydx.Node
	seq  atomic.Uint64
}

// propose implements proposer. | propose 实现 proposer。
func (p *ydxProposer) propose(ctx context.Context, size int) error {
	_, err := p.node.Propose(ctx, payload(p.seq.Add(1), size))
	return err
}

// BenchmarkYdxSingleNodePropose measures the single-node commit/apply path.
// | BenchmarkYdxSingleNodePropose 测量单节点提交/应用路径。
func BenchmarkYdxSingleNodePropose(b *testing.B) {
	b.StopTimer()
	c, leader := newYdxCluster(b, 1)
	defer c.close()
	b.StartTimer()
	runSequential(b, &ydxProposer{node: leader})
	b.StopTimer()
}

// BenchmarkYdxSingleNodeParallel measures single-node parallel proposals.
// | BenchmarkYdxSingleNodeParallel 测量单节点并行提案。
func BenchmarkYdxSingleNodeParallel(b *testing.B) {
	b.StopTimer()
	c, leader := newYdxCluster(b, 1)
	defer c.close()
	b.StartTimer()
	runParallel(b, &ydxProposer{node: leader})
	b.StopTimer()
}

// BenchmarkYdxThreeNodePropose measures three-node replication. | BenchmarkYdxThreeNodePropose
// 测量三节点复制。
func BenchmarkYdxThreeNodePropose(b *testing.B) {
	b.StopTimer()
	c, leader := newYdxCluster(b, 3)
	defer c.close()
	b.StartTimer()
	runSequential(b, &ydxProposer{node: leader})
	b.StopTimer()
}

// BenchmarkYdxThreeNodeParallel measures three-node parallel replication.
// | BenchmarkYdxThreeNodeParallel 测量三节点并行复制。
func BenchmarkYdxThreeNodeParallel(b *testing.B) {
	b.StopTimer()
	c, leader := newYdxCluster(b, 3)
	defer c.close()
	b.StartTimer()
	runParallel(b, &ydxProposer{node: leader})
	b.StopTimer()
	st := leader.Stats()
	b.Logf("proposals=%d proposal_batches=%d applies=%d apply_batches=%d persist_batches=%d msgs_in=%d msgs_out=%d",
		st.Proposals, st.ProposalBatches, st.Applies, st.ApplyBatches, st.PersistBatches, st.MessagesIn, st.MessagesOut)
}

// BenchmarkYdxThreeNodeMixed measures concurrent leader reads and writes at a
// fixed read percentage on one three-node group. It is the mixed-workload gate
// for changes to replication, apply batching and the future store. |
// BenchmarkYdxThreeNodeMixed 在单个三节点组上按固定读比例测量领导者并发读写，
// 作为复制、apply 合批与 future 存储改动的混合负载门禁。
func BenchmarkYdxThreeNodeMixed(b *testing.B) {
	for _, readPct := range []int{0, 50, 90, 100} {
		b.Run(fmt.Sprintf("r%d", readPct), func(b *testing.B) {
			b.StopTimer()
			c, leader := newYdxCluster(b, 3)
			defer c.close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			var seq atomic.Uint64
			b.ReportAllocs()
			b.ResetTimer()
			b.StartTimer()
			b.RunParallel(func(pb *testing.PB) {
				for i := 0; pb.Next(); i++ {
					if i%100 < readPct {
						idx, err := leader.ReadIndex(ctx)
						if err != nil {
							b.Errorf("read: %v", err)
							return
						}
						if err := leader.WaitApplied(ctx, idx); err != nil {
							b.Errorf("wait applied: %v", err)
							return
						}
						continue
					}
					if _, err := leader.Propose(ctx, payload(seq.Add(1), benchmarkSize)); err != nil {
						b.Errorf("propose: %v", err)
						return
					}
				}
			})
			b.StopTimer()
			st := leader.Stats()
			b.Logf("proposals=%d batches=%d applies=%d apply_batches=%d reads=%d lease=%d",
				st.Proposals, st.ProposalBatches, st.Applies, st.ApplyBatches,
				st.ReadIndex, st.LeaseReads)
		})
	}
}

// runYdxRead measures linearizable reads (ReadIndex plus WaitApplied) on the
// leader or through follower forwarding. | runYdxRead 在领导者上或通过跟随者
// 转发测量线性一致读（ReadIndex + WaitApplied）。
func runYdxRead(b *testing.B, nodes int, follower bool) {
	runYdxReadConfig(b, nodes, follower, nil)
}

// runYdxReadConfig is runYdxRead with a configuration tweak, used to compare
// batched and unbatched follower forwarding under the same harness. |
// runYdxReadConfig 是带配置调整的 runYdxRead，用于在同一 harness 下比较合批与
// 非合批跟随者转发。
func runYdxReadConfig(b *testing.B, nodes int, follower bool, tweak func(*ydx.Config)) {
	b.StopTimer()
	c, leader := newYdxClusterTweaked(b, nodes, tweak)
	defer c.close()
	reader := leader
	if follower {
		for _, node := range c.nodes {
			if node != leader {
				reader = node
				break
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// Warm up one read to establish the lease/leader mapping before timing. |
	// 预热一次读，在计时前建立租约与领导者映射。
	if idx, err := reader.ReadIndex(ctx); err != nil {
		b.Fatalf("warm read: %v", err)
	} else if err := reader.WaitApplied(ctx, idx); err != nil {
		b.Fatalf("warm wait: %v", err)
	}
	b.ReportAllocs()
	b.StartTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			idx, err := reader.ReadIndex(ctx)
			if err != nil {
				b.Errorf("read: %v", err)
				return
			}
			if err := reader.WaitApplied(ctx, idx); err != nil {
				b.Errorf("wait applied: %v", err)
				return
			}
		}
	})
}

// BenchmarkYdxSingleNodeLeaseRead measures the lock-free leader lease path. |
// BenchmarkYdxSingleNodeLeaseRead 测量无锁领导租约路径。
func BenchmarkYdxSingleNodeLeaseRead(b *testing.B) {
	runYdxRead(b, 1, false)
}

// BenchmarkYdxThreeNodeLeaseRead measures leader reads on a three-node group. |
// BenchmarkYdxThreeNodeLeaseRead 测量三节点组上的领导者读。
func BenchmarkYdxThreeNodeLeaseRead(b *testing.B) {
	runYdxRead(b, 3, false)
}

// BenchmarkYdxThreeNodeFollowerRead measures linearizable reads forwarded to
// the leader, which pay one extra network round trip. |
// BenchmarkYdxThreeNodeFollowerRead 测量转发给领导者的线性一致读，需额外一次网络往返。
func BenchmarkYdxThreeNodeFollowerRead(b *testing.B) {
	runYdxRead(b, 3, true)
}

// BenchmarkYdxThreeNodeFollowerReadUnbatched measures the legacy one-request
// per read forwarding path for comparison with the default batch lane. |
// BenchmarkYdxThreeNodeFollowerReadUnbatched 测量旧版每次读一条请求的转发路径，
// 用于与默认合批通道对比。
func BenchmarkYdxThreeNodeFollowerReadUnbatched(b *testing.B) {
	runYdxReadConfig(b, 3, true, func(cfg *ydx.Config) {
		cfg.DisableReadBatch = true
	})
}

// BenchmarkYdxFiveNodeParallel measures proposal throughput on a five-node
// group. | BenchmarkYdxFiveNodeParallel 测量五节点组的提案吞吐。
func BenchmarkYdxFiveNodeParallel(b *testing.B) {
	b.StopTimer()
	c, leader := newYdxCluster(b, 5)
	defer c.close()
	b.StartTimer()
	runParallel(b, &ydxProposer{node: leader})
	b.StopTimer()
	st := leader.Stats()
	b.Logf("proposals=%d proposal_batches=%d applies=%d msgs_in=%d msgs_out=%d",
		st.Proposals, st.ProposalBatches, st.Applies, st.MessagesIn, st.MessagesOut)
}

// BenchmarkYdxThreeNodePipelined measures a high-throughput client that keeps
// pipelineDepth proposals in flight per worker. | BenchmarkYdxThreeNodePipelined
// 测量每个 worker 保持 pipelineDepth 个在途提案的高吞吐客户端。
func BenchmarkYdxThreeNodePipelined(b *testing.B) {
	b.StopTimer()
	c, leader := newYdxClusterTweaked(b, 3, func(cfg *ydx.Config) {
		// Keep the long-running pipelined test bounded in memory. | 让长时间
		// 流水线测试的内存占用有界。
		cfg.SnapshotEntries = 100_000
		cfg.SnapshotCatchUpEntries = 256
	})
	defer c.close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.StartTimer()
	start := time.Now()
	b.RunParallel(func(pb *testing.PB) {
		pending := make([]*ydx.Future, 0, pipelineDepth)
		for pb.Next() {
			f, err := leader.ProposeAsync(ctx, payload(seq.Add(1), benchmarkSize))
			if err != nil {
				b.Errorf("propose: %v", err)
				return
			}
			pending = append(pending, f)
			if len(pending) == pipelineDepth {
				if _, err := pending[0].Wait(ctx); err != nil {
					b.Errorf("wait: %v", err)
					return
				}
				pending = pending[1:]
			}
		}
		for _, f := range pending {
			if _, err := f.Wait(ctx); err != nil {
				b.Errorf("wait: %v", err)
				return
			}
		}
	})
	b.StopTimer()
	elapsed := time.Since(start)
	b.ReportMetric(float64(b.N)/elapsed.Seconds(), "ops/s")
	st := leader.Stats()
	b.Logf("proposals=%d proposal_batches=%d avg=%.2f applies=%d apply_batches=%d",
		st.Proposals, st.ProposalBatches, float64(st.Proposals)/float64(st.ProposalBatches),
		st.Applies, st.ApplyBatches)
}
