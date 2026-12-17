package raft

import (
	"context"
	"testing"
	"time"
)

// TestPreVoteSubsetCoversQuorum verifies the bounded first wave contains a
// quorum of the voter set and leaves every remaining voter for expansion.
// | TestPreVoteSubsetCoversQuorum 验证有界首轮包含投票集合的多数，并保留所有
// 其余投票成员供扩展。
func TestPreVoteSubsetCoversQuorum(t *testing.T) {
	voters := make([]NodeID, 101)
	for i := range voters {
		voters[i] = NodeID(i + 1)
	}
	n := &Node{
		id:   1,
		conf: newMembership(voters, nil, nil),
		cfg: Config{
			PreVoteSubsetThreshold: 16,
			PreVoteSubsetExtra:     4,
		},
	}
	initial, remaining := n.preVoteTargets()
	if len(initial) >= len(voters)-1 {
		t.Fatalf("initial targets = %d, want a bounded subset", len(initial))
	}
	seen := make(map[NodeID]struct{}, len(initial)+len(remaining)+1)
	seen[n.id] = struct{}{}
	quorum := len(voters)/2 + 1
	if 1+len(initial) < quorum {
		t.Fatalf("initial wave %d + self < quorum %d", len(initial), quorum)
	}
	for _, id := range initial {
		if _, ok := seen[id]; ok {
			t.Fatalf("duplicate target %d", id)
		}
		seen[id] = struct{}{}
	}
	for _, id := range remaining {
		if _, ok := seen[id]; ok {
			t.Fatalf("target %d both initial and remaining", id)
		}
		seen[id] = struct{}{}
	}
	if len(seen) != len(voters) {
		t.Fatalf("covered %d voters, want %d", len(seen), len(voters))
	}
}

// TestPendingReadLimit derives from queue capacity and honors an explicit
// override. | TestPendingReadLimit 验证按队列容量推导及显式覆盖。
func TestPendingReadLimit(t *testing.T) {
	cfg := Config{MessageQueue: 8192}
	if got := cfg.pendingReadLimit(); got != 1024 {
		t.Fatalf("auto pending limit = %d, want 1024", got)
	}
	cfg.MessageQueue = 128
	if got := cfg.pendingReadLimit(); got != 256 {
		t.Fatalf("small queue pending limit = %d, want 256", got)
	}
	cfg.MessageQueue = 1 << 20
	if got := cfg.pendingReadLimit(); got != 4096 {
		t.Fatalf("large queue pending limit = %d, want 4096", got)
	}
	cfg.MaxPendingReads = 77
	if got := cfg.pendingReadLimit(); got != 77 {
		t.Fatalf("explicit pending limit = %d, want 77", got)
	}
}

// TestElectionStaggerRank verifies the deterministic voter-ID priority order.
// | TestElectionStaggerRank 验证确定性的 voter ID 优先级顺序。
func TestElectionStaggerRank(t *testing.T) {
	voters := []NodeID{5, 2, 4, 1, 3}
	for i, id := range []NodeID{1, 2, 3, 4, 5} {
		n := &Node{
			id:   id,
			conf: newMembership(voters, nil, nil),
			cfg:  Config{ElectionStagger: time.Millisecond},
		}
		n.refreshElectionRank()
		if n.electionRank != i {
			t.Fatalf("node %d rank = %d, want %d", id, n.electionRank, i)
		}
	}
}

// TestPreVoteExpandsWhenFirstWaveExhausted verifies the remaining voters are
// contacted after the first wave cannot reach a quorum. | TestPreVoteExpandsWhenFirstWaveExhausted
// 验证首轮无法达到多数后会联系其余投票成员。
func TestPreVoteExpandsWhenFirstWaveExhausted(t *testing.T) {
	voters := make([]NodeID, 17)
	for i := range voters {
		voters[i] = NodeID(i + 1)
	}
	n := &Node{
		id:               1,
		state:            StatePreCandidate,
		term:             3,
		conf:             newMembership(voters, nil, nil),
		cfg:              Config{PreVoteSubsetThreshold: 8, PreVoteSubsetExtra: 2},
		metrics:          newMetrics(),
		preVotes:         map[NodeID]bool{1: true},
		preVoteSent:      map[NodeID]struct{}{},
		preVotePending:   map[NodeID]struct{}{},
		preVoteRemaining: []NodeID{10, 11, 12},
		preVoteReq:       Message{Type: MsgPreVote, Term: 4, LogIndex: 1, LogTerm: 1},
	}
	n.handlePreVoteResp(&Message{Type: MsgPreVoteResp, From: 2, To: 1, Term: 3, Reject: true})
	if len(n.outBuf) != 3 {
		t.Fatalf("expanded messages = %d, want 3", len(n.outBuf))
	}
	if len(n.preVoteRemaining) != 0 {
		t.Fatalf("remaining targets = %d", len(n.preVoteRemaining))
	}
}

// TestLargeClusterPreVoteSubsetElectsLeader exercises the bounded pre-vote path
// end to end. | TestLargeClusterPreVoteSubsetElectsLeader 端到端覆盖有界
// pre-vote 路径。
func TestLargeClusterPreVoteSubsetElectsLeader(t *testing.T) {
	c := newTestCluster(t, 17, func(cfg *Config) {
		cfg.PreVoteSubsetThreshold = 8
		cfg.PreVoteSubsetExtra = 2
		cfg.ElectionStagger = time.Millisecond
		// 17 nodes under CI/race scheduling need a realistic check-quorum
		// interval; a 1ms tick makes a healthy leader step down while heartbeats
		// are merely delayed. This test targets bounded pre-vote, not minimum
		// timing. | 17 节点在 CI/race 调度下需要现实的法定人数检查间隔；1ms tick
		// 会让健康领导者仅因心跳延迟而降级。本测试针对有界 pre-vote，而非极限时序。
		cfg.TickInterval = 5 * time.Millisecond
		cfg.ElectionTicks = 10
	})
	leader := c.waitLeader(5 * time.Second)
	if leader == nil {
		t.Fatal("no leader")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := leader.Propose(ctx, []byte("subset=ok"))
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	for id := range c.nodes {
		c.waitApplied(id, res.Index, 5*time.Second)
		if got := c.fsms[id].value("subset"); got != "ok" {
			t.Fatalf("node %d subset = %q", id, got)
		}
	}
}

// TestLeaderPreVoteStickyWithoutCheckQuorum verifies a leader that disables
// check-quorum still resets its election interval and refuses pre-votes, so a
// healthy leader is not deposed by a partitioned pre-candidate after one
// interval. | TestLeaderPreVoteStickyWithoutCheckQuorum 验证关闭法定人数检查的
// 领导者仍会重置选举区间并拒绝预投票，健康领导者不会在一个区间后被分区中的预候选者
// 罢免。
func TestLeaderPreVoteStickyWithoutCheckQuorum(t *testing.T) {
	log, err := newLog(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	conf := newMembership([]NodeID{1, 2, 3}, nil, nil)
	n := &Node{
		id:              1,
		state:           StateLeader,
		term:            5,
		leader:          1,
		conf:            conf,
		confBase:        conf,
		log:             log,
		metrics:         newMetrics(),
		progress:        map[NodeID]*progress{},
		cfg:             Config{DisableCheckQuorum: true},
		electionTicks:   8,
		electionTimeout: 16,
		heartbeatTicks:  1000,
		tickInterval:    time.Millisecond,
	}
	for id := range conf.voters {
		n.progress[id] = newProgress(1, 8, 1<<20)
	}
	n.electionElapsed = n.electionTimeout - 1
	n.tickLeader()
	if n.electionElapsed != 0 {
		t.Fatalf("leader election interval = %d, want reset to 0", n.electionElapsed)
	}
	n.electionElapsed = 0
	n.handlePreVote(&Message{Type: MsgPreVote, From: 2, To: 1, Term: 6, LogIndex: 0, LogTerm: 0})
	if len(n.outBuf) != 1 || n.outBuf[0].Type != MsgPreVoteResp || !n.outBuf[0].Reject {
		t.Fatalf("pre-vote response = %+v, want one rejection", n.outBuf)
	}
}

// TestElectionRankRotatesByGroup verifies NodeHost groups derive different
// preferred leaders from the same voter set. | TestElectionRankRotatesByGroup
// 验证 NodeHost 组从相同投票集合推导出不同的首选领导者。
func TestElectionRankRotatesByGroup(t *testing.T) {
	conf := newMembership([]NodeID{1, 2, 3}, nil, nil)
	for _, tc := range []struct {
		group GroupID
		node  NodeID
		rank  int
	}{
		{group: 0, node: 1, rank: 0},
		{group: 1, node: 1, rank: 2},
		{group: 1, node: 2, rank: 0},
		{group: 1, node: 3, rank: 1},
		{group: 2, node: 1, rank: 1},
		{group: 2, node: 2, rank: 2},
		{group: 2, node: 3, rank: 0},
	} {
		n := &Node{id: tc.node, group: tc.group, conf: conf}
		n.refreshElectionRank()
		if n.electionRank != tc.rank {
			t.Fatalf("group %d node %d rank = %d, want %d", tc.group, tc.node, n.electionRank, tc.rank)
		}
	}
}
