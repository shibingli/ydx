package raft

import (
	"context"
	"testing"
	"time"
)

// TestTwoVoterRemovalOfFailedPeer verifies a two-voter group can remove the
// failed voter with a simple change. Joint consensus would need both old voters
// and could never commit. | TestTwoVoterRemovalOfFailedPeer 验证两投票成员组可用
// 简单变更移除故障成员。联合共识需要旧集合两票，永远无法提交。
func TestTwoVoterRemovalOfFailedPeer(t *testing.T) {
	net := NewMemNetwork()
	defer net.Close()
	peers := []Peer{{ID: 1}, {ID: 2}}
	nodes := make(map[NodeID]*Node, 2)
	for i := 1; i <= 2; i++ {
		tr, err := net.NewTransport(NodeID(i))
		if err != nil {
			t.Fatal(err)
		}
		node, err := New(Config{
			ID: NodeID(i), Peers: peers, Storage: NewMemStorage(), FSM: newKVFSM(),
			Transport: tr, TickInterval: 5 * time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		})
		if err != nil {
			t.Fatal(err)
		}
		nodes[NodeID(i)] = node
	}
	defer func() {
		for _, node := range nodes {
			_ = node.Close()
		}
	}()
	leader := waitOneLeader(t, nodes, 5*time.Second)
	var failed NodeID
	for id, node := range nodes {
		if node != leader {
			failed = id
		}
	}
	// Simulate the peer failure before asking the leader to remove it. |
	// 在请求领导者移除对端前先模拟其故障。
	if err := nodes[failed].Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := leader.RemoveNode(ctx, failed); err != nil {
		t.Fatalf("remove failed peer: %v", err)
	}
	status := leader.Status()
	if status.Joint {
		t.Fatalf("status still joint: %+v", status)
	}
	if len(status.Voters) != 1 || status.Voters[0] != leader.ID() {
		t.Fatalf("voters = %v, want [%d]", status.Voters, leader.ID())
	}
	if _, err := leader.Propose(ctx, []byte("after-removal")); err != nil {
		t.Fatalf("proposal after removal: %v", err)
	}
}

// TestRemoveNodeSimpleRejectsWiderConfig verifies the simple type cannot be used
// to bypass joint consensus outside the two-voter case. | TestRemoveNodeSimpleRejectsWiderConfig
// 验证简单类型不能在两投票成员场景之外绕过联合共识。
func TestRemoveNodeSimpleRejectsWiderConfig(t *testing.T) {
	conf := newMembership([]NodeID{1, 2, 3}, nil, nil)
	if _, err := conf.apply(ConfChange{Type: ConfChangeRemoveNodeSimple, NodeID: 2}); err == nil {
		t.Fatal("simple removal accepted for a three-voter configuration")
	}
	two := newMembership([]NodeID{1, 2}, nil, nil)
	next, err := two.apply(ConfChange{Type: ConfChangeRemoveNodeSimple, NodeID: 2})
	if err != nil {
		t.Fatal(err)
	}
	if next.joint() || len(next.voters) != 1 || !next.isVoter(1) || next.isMember(2) {
		t.Fatalf("unexpected configuration: %+v", next.confState())
	}
}

// TestForceNewClusterRecoversTwoVoterGroup verifies the startup escape hatch
// rewrites a permanently wedged two-voter group into a single-voter cluster and
// that the new configuration survives a normal restart. | TestForceNewClusterRecoversTwoVoterGroup
// 验证启动逃生通道把永久失去法定人数的两投票成员组改写为单投票成员集群，且新配置在
// 普通重启后仍然有效。
func TestForceNewClusterRecoversTwoVoterGroup(t *testing.T) {
	dirs := map[NodeID]string{
		1: t.TempDir(),
		2: t.TempDir(),
	}
	peers := []Peer{{ID: 1}, {ID: 2}}
	start := func(id NodeID, force bool, network *MemNetwork) (*Node, error) {
		store, err := NewFileStorage(FileStorageOptions{Dir: dirs[id], NoSync: true})
		if err != nil {
			return nil, err
		}
		tr, err := network.NewTransport(id)
		if err != nil {
			_ = store.Close()
			return nil, err
		}
		return New(Config{
			ID: id, Peers: peers, Storage: store, FSM: newKVFSM(), Transport: tr,
			TickInterval: 5 * time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
			ForceNewCluster: force,
		})
	}

	net := NewMemNetwork()
	nodes := make(map[NodeID]*Node, 2)
	for i := 1; i <= 2; i++ {
		node, err := start(NodeID(i), false, net)
		if err != nil {
			t.Fatal(err)
		}
		nodes[NodeID(i)] = node
	}
	leader := waitOneLeader(t, nodes, 5*time.Second)
	leaderID := leader.ID()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := leader.Propose(ctx, []byte("before")); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	for _, node := range nodes {
		if err := node.Close(); err != nil {
			t.Fatal(err)
		}
	}
	net.Close()

	// Recover the former leader as a new single-node cluster. | 把原领导者恢复为
	// 新的单节点集群。
	net = NewMemNetwork()
	defer net.Close()
	recovered, err := start(leaderID, true, net)
	if err != nil {
		t.Fatalf("force new cluster: %v", err)
	}
	waitOneLeader(t, map[NodeID]*Node{leaderID: recovered}, 5*time.Second)
	status := recovered.Status()
	if status.Joint || len(status.Voters) != 1 || status.Voters[0] != leaderID {
		t.Fatalf("recovered voters = %v joint=%v", status.Voters, status.Joint)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := recovered.Propose(ctx, []byte("after-force")); err != nil {
		cancel()
		t.Fatalf("proposal after force: %v", err)
	}
	cancel()
	if err := recovered.Close(); err != nil {
		t.Fatal(err)
	}

	// A normal restart must preserve the rewritten configuration. | 普通重启必须
	// 保留改写后的配置。
	net2 := NewMemNetwork()
	defer net2.Close()
	restarted, err := start(leaderID, false, net2)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	defer restarted.Close()
	waitOneLeader(t, map[NodeID]*Node{leaderID: restarted}, 5*time.Second)
	status = restarted.Status()
	if status.Joint || len(status.Voters) != 1 || status.Voters[0] != leaderID {
		t.Fatalf("restarted voters = %v joint=%v", status.Voters, status.Joint)
	}
}
