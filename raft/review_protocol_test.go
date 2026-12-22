package raft

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	ydxjson "github.com/shibingli/ydx/json"
)

// TestHeartbeatCommitCappedPerPeer verifies every heartbeat advertises at most
// the follower's matched index. | TestHeartbeatCommitCappedPerPeer 验证每条心跳
// 最多通告跟随者已匹配的索引。
func TestHeartbeatCommitCappedPerPeer(t *testing.T) {
	n := &Node{
		id:        1,
		state:     StateLeader,
		term:      5,
		committed: 10,
		metrics:   newMetrics(),
		progress:  map[NodeID]*progress{},
	}
	n.progress[1] = newProgress(1, 1, 1)
	n.progress[2] = newProgress(4, 1, 1)
	n.progress[2].match = 3
	n.progress[3] = newProgress(9, 1, 1)
	n.progress[3].match = 8

	n.broadcastCommit()
	if len(n.outBuf) != 2 {
		t.Fatalf("heartbeats = %d, want 2", len(n.outBuf))
	}
	got := map[NodeID]uint64{}
	for _, m := range n.outBuf {
		if m.Type != MsgHeartbeat {
			t.Fatalf("message type %s", m.Type)
		}
		got[m.To] = m.Commit
	}
	if got[2] != 3 || got[3] != 8 {
		t.Fatalf("commit caps = %v, want 2:3 3:8", got)
	}

	n.outBuf = n.outBuf[:0]
	n.heartbeatVoters(&readRound{id: 42})
	if len(n.outBuf) != 2 {
		t.Fatalf("round heartbeats = %d, want 2", len(n.outBuf))
	}
	for _, m := range n.outBuf {
		want := uint64(3)
		if m.To == 3 {
			want = 8
		}
		if m.Commit != want {
			t.Fatalf("peer %d commit = %d, want %d", m.To, m.Commit, want)
		}
		if id, _, ok := decodeRoundContext(m.Context); !ok || id != 42 {
			t.Fatalf("peer %d round context = %v", m.To, m.Context)
		}
	}
}

// TestSendSnapshotDoesNotRecurseOnStaleImage verifies a stale leader snapshot
// cannot loop between snapshot and append for a follower that already matched
// beyond it. | TestSendSnapshotDoesNotRecurseOnStaleImage 验证当跟随者已匹配到
// 更靠后的位置时，过期领导者快照不会在快照与追加之间循环。
func TestSendSnapshotDoesNotRecurseOnStaleImage(t *testing.T) {
	n := &Node{
		id:             1,
		state:          StateLeader,
		term:           3,
		metrics:        newMetrics(),
		latestSnapshot: &Snapshot{Index: 100, Term: 2},
		log:            &raftLog{snapshotIndex: 150, snapshotTerm: 3, firstIndex: 151, lastIndex: 150},
		progress:       map[NodeID]*progress{},
	}
	pr := newProgress(101, 8, 1<<20)
	pr.match = 100
	n.progress[2] = pr

	n.sendSnapshot(2)
	if pr.state != snapshot {
		t.Fatalf("progress state = %s, want snapshot", pr.state)
	}
	if len(n.outBuf) != 0 {
		t.Fatalf("sent %d messages for an unusable snapshot", len(n.outBuf))
	}
}

// TestDivergentHeartbeatCannotCommit verifies a follower's conflicting suffix
// is never committed by a heartbeat before AppendEntries truncates it.
// | TestDivergentHeartbeatCannotCommit 验证跟随者的冲突后缀不会被心跳先提交，而
// 是等待 AppendEntries 截断它。
func TestDivergentHeartbeatCannotCommit(t *testing.T) {
	c := newTestCluster(t, 3, func(cfg *Config) {
		cfg.DisableCheckQuorum = true
		cfg.DisableLeaseRead = true
	})
	old := c.waitLeader(5 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	base, err := old.Propose(ctx, []byte("base=1"))
	if err != nil {
		t.Fatalf("base propose: %v", err)
	}
	for id := range c.nodes {
		c.waitApplied(id, base.Index, 5*time.Second)
	}

	var others []NodeID
	for id := range c.nodes {
		if id != old.ID() {
			others = append(others, id)
		}
	}
	c.net.Partition([]NodeID{old.ID()}, others)

	// The isolated old leader appends an entry it can never commit.
	if _, err := old.ProposeAsync(ctx, []byte("stale=1")); err != nil {
		t.Fatalf("propose stale: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if old.Status().LastIndex > base.Index {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if last := old.Status().LastIndex; last <= base.Index {
		t.Fatalf("stale entry not appended: last=%d base=%d", last, base.Index)
	}

	var fresh *Node
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for id, node := range c.nodes {
			if id != old.ID() && node.State() == StateLeader {
				fresh = node
				break
			}
		}
		if fresh != nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if fresh == nil {
		t.Fatal("majority did not elect a new leader")
	}
	res, err := fresh.Propose(ctx, []byte("fresh=1"))
	if err != nil {
		t.Fatalf("fresh propose: %v", err)
	}
	for _, id := range others {
		c.waitApplied(id, res.Index, 10*time.Second)
	}

	c.net.Heal()
	c.waitApplied(old.ID(), res.Index, 10*time.Second)
	if got := c.fsms[old.ID()].value("stale"); got != "" {
		t.Fatalf("old follower applied divergent entry: stale=%q", got)
	}
	if got := c.fsms[old.ID()].value("fresh"); got != "1" {
		t.Fatalf("old follower fresh=%q", got)
	}
}

// TestVoteFromNonMemberRejected verifies an unknown node cannot collect votes
// from a member with a current configuration. | TestVoteFromNonMemberRejected 验证
// 拥有当前配置的成员不会给未知节点投票。
func TestVoteFromNonMemberRejected(t *testing.T) {
	n := &Node{
		id:       1,
		state:    StateFollower,
		term:     5,
		log:      &raftLog{firstIndex: 1},
		conf:     newMembership([]NodeID{1, 2}, nil, nil),
		metrics:  newMetrics(),
		progress: map[NodeID]*progress{},
	}
	n.handleVote(&Message{Type: MsgVote, From: 3, To: 1, Term: 5, LogIndex: 1, LogTerm: 5})
	if len(n.outBuf) != 1 || !n.outBuf[0].Reject {
		t.Fatalf("outbound = %+v, want one rejection", n.outBuf)
	}
	if n.vote != 0 {
		t.Fatalf("vote = %d, want none", n.vote)
	}
}

// TestTimeoutNowRequiresCurrentLeader verifies a stale or spoofed TimeoutNow
// does not start an election. | TestTimeoutNowRequiresCurrentLeader 验证过期或
// 伪造的 TimeoutNow 不会发起选举。
func TestTimeoutNowRequiresCurrentLeader(t *testing.T) {
	n := &Node{id: 1, state: StateFollower, term: 5, leader: 2}
	n.handleTimeoutNow(&Message{Type: MsgTimeoutNow, From: 3, To: 1, Term: 5})
	n.handleTimeoutNow(&Message{Type: MsgTimeoutNow, From: 2, To: 1, Term: 4})
	if n.term != 5 || n.state != StateFollower {
		t.Fatalf("stale timeout changed state: term=%d state=%s", n.term, n.state)
	}
}

// TestHeartbeatResetsProgressForRestartedFollower verifies a heartbeat that
// reports a shorter log starts a below-match probe without lowering match, and
// that only AppendEntries acknowledgements re-establish the progress. |
// TestHeartbeatResetsProgressForRestartedFollower 验证报告更短日志的心跳会在 match
// 之下开始探测而不降低 match，且只有 AppendEntries 确认才重新建立进度。
func TestHeartbeatResetsProgressForRestartedFollower(t *testing.T) {
	log, err := newLog(nil, entriesRange(1, 60, 2))
	if err != nil {
		t.Fatal(err)
	}
	conf := newMembership([]NodeID{1, 2, 3}, nil, nil)
	n := &Node{
		id:             1,
		state:          StateLeader,
		term:           2,
		leader:         1,
		committed:      52,
		persistedIndex: 60,
		sentApplied:    52,
		cfg:            Config{ElectionTicks: 8, HeartbeatTicks: 1, TickInterval: time.Millisecond, MaxBatchEntries: 8},
		log:            log,
		conf:           conf,
		confBase:       conf,
		metrics:        newMetrics(),
		futures:        newFutureStore(),
		remoteReads:    newRemoteReadStore(),
		appliedNotify:  newAppliedNotifier(),
		applyQueue:     newApplyQueue(),
		progress:       map[NodeID]*progress{},
	}
	n.termAtomic.Store(2)
	n.leaderAtomic.Store(1)
	n.progress[1] = newProgress(61, 8, 1<<20)
	n.progress[1].match = 60
	n.progress[2] = newProgress(61, 8, 1<<20)
	n.progress[2].match = 60
	pr := newProgress(53, 8, 1<<20)
	pr.match = 52
	pr.state = replicate
	n.progress[3] = pr
	// A delayed reply that echoes an older match must not start a probe. | 回显旧
	// match 的延迟响应不得启动探测。
	n.handleHeartbeatResp(&Message{Type: MsgHeartbeatResp, From: 3, To: 1, Term: 2, Index: 4, LogIndex: 51})
	if pr.match != 52 || pr.next != 53 || pr.probeBelowMatch {
		t.Fatalf("stale heartbeat changed progress: match=%d next=%d probe=%t",
			pr.match, pr.next, pr.probeBelowMatch)
	}
	// A heartbeat sent with match=52 that reports 4 starts a probe at 5 while
	// match stays at 52. | 以 match=52 发送的心跳报告 4 时从 5 开始探测，match 仍为 52。
	n.handleHeartbeatResp(&Message{Type: MsgHeartbeatResp, From: 3, To: 1, Term: 2, Index: 4, LogIndex: 52})
	if pr.match != 52 || pr.next != 5 || pr.state != probe || !pr.probeBelowMatch {
		t.Fatalf("probe: match=%d next=%d state=%s probe=%t, want 52/5/probe/true",
			pr.match, pr.next, pr.state, pr.probeBelowMatch)
	}
	// An acknowledgement below match advances the probe but leaves match alone.
	// | 低于 match 的确认只推进探测位置，不修改 match。
	pr.inflights.add(20, 1)
	n.handleAppendResp(&Message{Type: MsgAppResp, From: 3, To: 1, Term: 2, Index: 20})
	if pr.match != 52 || pr.next != 21 || !pr.probeBelowMatch {
		t.Fatalf("below-match ack: match=%d next=%d probe=%t, want 52/21/true",
			pr.match, pr.next, pr.probeBelowMatch)
	}
	// An acknowledgement at match re-establishes normal replication. | match 处的
	// 确认恢复正常复制。
	pr.inflights.add(52, 1)
	n.handleAppendResp(&Message{Type: MsgAppResp, From: 3, To: 1, Term: 2, Index: 52})
	if pr.match != 52 || pr.next != 53 || pr.state != replicate || pr.probeBelowMatch {
		t.Fatalf("restored: match=%d next=%d state=%s probe=%t, want 52/53/replicate/false",
			pr.match, pr.next, pr.state, pr.probeBelowMatch)
	}
}

// TestProbeBelowMatchObservability verifies Status, its JSON view and Stats
// expose a below-match re-probe and clear it once AppendEntries re-establishes
// the prefix. | TestProbeBelowMatchObservability 验证 Status、其 JSON 视图与 Stats
// 暴露 match 之下的重新探测，并在 AppendEntries 重新建立前缀后清除该状态。
func TestProbeBelowMatchObservability(t *testing.T) {
	log, err := newLog(nil, entriesRange(1, 60, 2))
	if err != nil {
		t.Fatal(err)
	}
	conf := newMembership([]NodeID{1, 2, 3}, nil, nil)
	n := &Node{
		id:             1,
		state:          StateLeader,
		term:           2,
		leader:         1,
		committed:      52,
		persistedIndex: 60,
		sentApplied:    52,
		cfg:            Config{ElectionTicks: 8, HeartbeatTicks: 1, TickInterval: time.Millisecond, MaxBatchEntries: 8},
		log:            log,
		conf:           conf,
		confBase:       conf,
		metrics:        newMetrics(),
		futures:        newFutureStore(),
		remoteReads:    newRemoteReadStore(),
		appliedNotify:  newAppliedNotifier(),
		applyQueue:     newApplyQueue(),
		progress:       map[NodeID]*progress{},
	}
	n.termAtomic.Store(2)
	n.leaderAtomic.Store(1)
	n.progress[1] = newProgress(61, 8, 1<<20)
	n.progress[1].match = 60
	n.progress[2] = newProgress(61, 8, 1<<20)
	n.progress[2].match = 60
	pr := newProgress(53, 8, 1<<20)
	pr.match = 52
	pr.state = replicate
	n.progress[3] = pr

	peerStatus := func() PeerStatus {
		t.Helper()
		for _, p := range n.buildStatus().Peers {
			if p.ID == 3 {
				return p
			}
		}
		t.Fatal("peer 3 missing from status")
		return PeerStatus{}
	}

	n.handleHeartbeatResp(&Message{Type: MsgHeartbeatResp, From: 3, To: 1, Term: 2, Index: 4, LogIndex: 52})
	ps := peerStatus()
	if !ps.ProbeBelowMatch || ps.Match != 52 || ps.Next != 5 {
		t.Fatalf("probe status = %+v, want match=52 next=5 probe=true", ps)
	}
	stats := n.metrics.snapshot()
	if stats.ProbeBelowStarts != 1 || stats.ProbeBelowRecoveries != 0 {
		t.Fatalf("probe stats = starts %d recoveries %d, want 1/0",
			stats.ProbeBelowStarts, stats.ProbeBelowRecoveries)
	}
	raw, err := ydxjson.Marshal(n.buildStatus())
	if err != nil {
		t.Fatal(err)
	}
	var statusJSON map[string]any
	if err := ydxjson.Unmarshal(raw, &statusJSON); err != nil {
		t.Fatal(err)
	}
	peers, ok := statusJSON["peers"].([]any)
	if !ok || len(peers) != 3 {
		t.Fatalf("peers json = %#v", statusJSON["peers"])
	}
	checked := false
	for _, entry := range peers {
		peer, ok := entry.(map[string]any)
		if !ok || peer["id"] != float64(3) {
			continue
		}
		checked = true
		if peer["probe_below_match"] != true || peer["match"] != float64(52) {
			t.Fatalf("probe peer json = %v", peer)
		}
	}
	if !checked {
		t.Fatal("peer 3 missing from status JSON")
	}

	// An AppendEntries acknowledgement at the old match proves the prefix again
	// and clears the operator-visible state. | 达到旧 match 的 AppendEntries 确认
	// 重新证明前缀，并清除面向运维的状态。
	pr.inflights.add(52, 1)
	n.handleAppendResp(&Message{Type: MsgAppResp, From: 3, To: 1, Term: 2, Index: 52})
	ps = peerStatus()
	if ps.ProbeBelowMatch || ps.Match != 52 || ps.State != progressNameReplicate {
		t.Fatalf("recovered status = %+v, want replicate match=52 probe=false", ps)
	}
	stats = n.metrics.snapshot()
	if stats.ProbeBelowStarts != 1 || stats.ProbeBelowRecoveries != 1 {
		t.Fatalf("recovered stats = starts %d recoveries %d, want 1/1",
			stats.ProbeBelowStarts, stats.ProbeBelowRecoveries)
	}
	raw, err = ydxjson.Marshal(n.buildStatus())
	if err != nil {
		t.Fatal(err)
	}
	statusJSON = nil
	if err := ydxjson.Unmarshal(raw, &statusJSON); err != nil {
		t.Fatal(err)
	}
	peers, _ = statusJSON["peers"].([]any)
	for _, entry := range peers {
		peer, ok := entry.(map[string]any)
		if !ok || peer["id"] != float64(3) {
			continue
		}
		if peer["probe_below_match"] != false || peer["match"] != float64(52) {
			t.Fatalf("recovered peer json = %v", peer)
		}
	}
	statsRaw, err := ydxjson.Marshal(stats)
	if err != nil {
		t.Fatal(err)
	}
	var statsJSON map[string]any
	if err := ydxjson.Unmarshal(statsRaw, &statsJSON); err != nil {
		t.Fatal(err)
	}
	if statsJSON["probe_below_starts"] != float64(1) ||
		statsJSON["probe_below_recoveries"] != float64(1) {
		t.Fatalf("probe stats json = %v", statsJSON)
	}
}

// TestTransferWaitsForProbeBelowFollower verifies a follower that is re-probing
// a shorter log is not treated as caught up: the leader must not send
// TimeoutNow until an AppendEntries acknowledgement re-establishes match. |
// TestTransferWaitsForProbeBelowFollower 验证以更短日志重新探测的跟随者不会被当作
// 已追平：在 AppendEntries 确认重新建立 match 前，领导者不得发送 TimeoutNow。
func TestTransferWaitsForProbeBelowFollower(t *testing.T) {
	log, err := newLog(nil, entriesRange(1, 10, 1))
	if err != nil {
		t.Fatal(err)
	}
	conf := newMembership([]NodeID{1, 2, 3}, nil, nil)
	n := &Node{
		id:       1,
		state:    StateLeader,
		term:     2,
		leader:   1,
		conf:     conf,
		confBase: conf,
		log:      log,
		metrics:  newMetrics(),
		progress: map[NodeID]*progress{},
	}
	pr := newProgress(3, 8, 1<<20)
	pr.match = 10
	pr.state = probe
	pr.probeBelowMatch = true
	n.progress[2] = pr
	n.handleTransferRequest(&transferRequest{target: 2, done: make(chan error, 1)})
	if n.transferSent {
		t.Fatal("leader sent TimeoutNow to a follower that has not proven the log tail")
	}
	if n.leadTransferee != 2 {
		t.Fatalf("leadTransferee = %d, want 2", n.leadTransferee)
	}
}

// TestProbeBelowMatchRecoversThroughSnapshot reproduces a restarted follower
// whose previously acknowledged match is above the leader's newest snapshot.
// The leader must send the snapshot instead of short-circuiting to match+1, and
// the follower must catch up without a send/reject loop. |
// TestProbeBelowMatchRecoversThroughSnapshot 复现重启跟随者此前确认的 match 高于
// 领导者最新快照的场景。领导者必须发送快照，而不是短路到 match+1；跟随者必须完成
// 追赶，且不出现发送/拒绝循环。
func TestProbeBelowMatchRecoversThroughSnapshot(t *testing.T) {
	c := newTestCluster(t, 2, func(cfg *Config) {
		cfg.TickInterval = 5 * time.Millisecond
		cfg.HeartbeatTicks = 1
		// Keep the leader alive across the follower restart window. | 跟随者重启
		// 窗口内保持领导者存活。
		cfg.ElectionTicks = 100
		cfg.SnapshotEntries = 1 << 30
		cfg.SnapshotCatchUpEntries = 1
	})
	leader := c.waitLeader(5 * time.Second)
	var followerID NodeID
	for id := range c.nodes {
		if id != leader.ID() {
			followerID = id
		}
	}
	if followerID == 0 {
		t.Fatal("no follower in the two-node cluster")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var last Result
	for i := 0; i < 10; i++ {
		res, err := leader.Propose(ctx, []byte("a=1"))
		if err != nil {
			t.Fatalf("propose before snapshot: %v", err)
		}
		last = res
	}
	if err := leader.Snapshot(ctx); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	st := leader.Status()
	if st.SnapshotIndex == 0 {
		t.Fatal("leader has no local snapshot")
	}
	snapshotIndex := st.SnapshotIndex
	// Entries after the snapshot make the follower's acknowledged match exceed
	// the newest snapshot index once its acks reach the leader. | 快照后的日志项会
	// 让跟随者已确认的 match 在确认到达领导者后超过最新快照索引。
	for i := 0; i < 10; i++ {
		res, err := leader.Propose(ctx, []byte("b=2"))
		if err != nil {
			t.Fatalf("propose after snapshot: %v", err)
		}
		last = res
	}
	c.waitApplied(followerID, last.Index, 10*time.Second)
	deadline := time.Now().Add(10 * time.Second)
	for {
		st = leader.Status()
		var match uint64
		for _, p := range st.Peers {
			if p.ID == followerID {
				match = p.Match
			}
		}
		if match > snapshotIndex {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("leader match %d never exceeded snapshot %d", match, snapshotIndex)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Restart the follower on empty storage: its log is shorter than the
	// compacted base, so only a snapshot can re-seed it. | 用空存储重启跟随者：其日志
	// 短于已压缩基点，只有快照能重新播种。
	if err := c.nodes[followerID].Close(); err != nil {
		t.Fatalf("close follower: %v", err)
	}
	c.addNode(followerID, true)
	if err := c.nodes[followerID].WaitApplied(ctx, last.Index); err != nil {
		t.Logf("leader status: %+v", leader.Status())
		t.Logf("leader stats: %+v", leader.Stats())
		t.Logf("follower status: %+v", c.nodes[followerID].Status())
		t.Fatalf("restarted follower did not catch up through snapshot: %v", err)
	}
	// The follower applies before its final acknowledgement necessarily reaches
	// the leader; poll the counters so the check is not racy. | 跟随者先应用，最终确认
	// 不一定已到达领导者；轮询计数以避免竞态。
	deadline = time.Now().Add(5 * time.Second)
	for {
		stats := leader.Stats()
		if stats.ProbeBelowStarts > 0 && stats.ProbeBelowRecoveries > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("probe counters did not complete: starts=%d recoveries=%d",
				stats.ProbeBelowStarts, stats.ProbeBelowRecoveries)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestChunkProbeResendsInstallResp verifies a retry probe after a lost final
// MsgSnapResp receives a fresh MsgSnapResp, and that response completes the
// leader's chunked transfer instead of leaving progress in snapshot state. |
// TestChunkProbeResendsInstallResp 验证最终 MsgSnapResp 丢失后的重试探测会收到新的
// MsgSnapResp，且该响应会完成领导者的分块传输，而不是让进度停在 snapshot 状态。
func TestChunkProbeResendsInstallResp(t *testing.T) {
	conf := ConfState{Voters: []NodeID{1, 2}}
	total := uint64(64)
	probe := func() *Message {
		return &Message{Type: MsgSnapChunk, From: 2, To: 1, Term: 4,
			LogIndex: total, LogTerm: total,
			Snapshot: &Snapshot{Index: 10, Term: 3, ConfState: conf}}
	}
	// The follower completed and made the install durable, then lost the final
	// response on the wire. | 跟随者已完成并使安装持久化，随后最终响应在网络上丢失。
	follower := &Node{
		id:                   1,
		state:                StateFollower,
		term:                 4,
		leader:               2,
		committed:            10,
		durableSnapshotIndex: 10,
		cfg:                  Config{ElectionTicks: 8, HeartbeatTicks: 1, TickInterval: time.Millisecond},
		maxSnapshotReceive:   1 << 20,
		metrics:              newMetrics(),
	}
	follower.lastSnapshot.Store(10)
	defer follower.stopElectionTimer()
	follower.handleSnapshotChunk(probe())
	if len(follower.outBuf) != 1 {
		t.Fatalf("retry responses = %d, want 1", len(follower.outBuf))
	}
	resp := follower.outBuf[0]
	if resp.Type != MsgSnapResp || resp.Reject || resp.Index != 10 || resp.LogIndex != 10 {
		t.Fatalf("retry response = %+v, want MsgSnapResp success for index 10", resp)
	}
	// While the install is genuinely in flight the follower still asks the
	// leader to wait for the durable response. | 安装确实在途时，跟随者仍让领导者
	// 等待持久化响应。
	follower.outBuf = follower.outBuf[:0]
	follower.installingSnapshotIndex = 10
	follower.durableSnapshotIndex = 0
	follower.handleSnapshotChunk(probe())
	if len(follower.outBuf) != 1 || follower.outBuf[0].Type != MsgSnapChunkResp ||
		follower.outBuf[0].Index != total {
		t.Fatalf("in-flight response = %+v, want chunk ack for %d bytes", follower.outBuf, total)
	}
	// Feeding that re-sent MsgSnapResp into the leader completes the transfer.
	// | 把重发的 MsgSnapResp 交给领导者即可完成传输。
	log, err := newLog(nil, entriesRange(1, 30, 1))
	if err != nil {
		t.Fatal(err)
	}
	membership := newMembership([]NodeID{1, 2}, nil, nil)
	pr := newProgress(11, 8, 1<<20)
	pr.match = 5
	pr.state = snapshot
	pr.pendingSnapshot = 10
	pr.snapshotChunked = true
	pr.snapshotOffset = total
	pr.snapshotSize = total
	pr.snapshotSentAt = time.Now()
	leader := &Node{
		id:             2,
		state:          StateLeader,
		term:           4,
		leader:         2,
		committed:      30,
		persistedIndex: 30,
		log:            log,
		conf:           membership,
		confBase:       membership,
		metrics:        newMetrics(),
		progress:       map[NodeID]*progress{1: pr},
	}
	leader.handleSnapshotResp(&Message{Type: resp.Type, From: 1, To: 2, Term: 4,
		Index: resp.Index, LogIndex: resp.LogIndex})
	if pr.state == snapshot || pr.pendingSnapshot != 0 || pr.snapshotChunked {
		t.Fatalf("leader still in snapshot state: state=%s pending=%d chunked=%t",
			pr.state, pr.pendingSnapshot, pr.snapshotChunked)
	}
	if pr.match < 10 || pr.next < 11 {
		t.Fatalf("leader progress match=%d next=%d, want match>=10 next>=11", pr.match, pr.next)
	}
}

// slowEncryptedSnapshotStage blocks Commit to model a slow encrypted finalize. |
// slowEncryptedSnapshotStage 阻塞 Commit 以模拟缓慢的加密定稿。
type slowEncryptedSnapshotStage struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	snap    *Snapshot
}

// Write accepts any payload without storing it. | Write 接受任意负载但不存储。
func (s *slowEncryptedSnapshotStage) Write(p []byte) (int, error) { return len(p), nil }

// Name returns an empty temporary path. | Name 返回空临时路径。
func (s *slowEncryptedSnapshotStage) Name() string { return "" }

// Close releases the stage. | Close 释放暂存。
func (s *slowEncryptedSnapshotStage) Close() error { return nil }

// Abort discards the stage. | Abort 丢弃暂存。
func (s *slowEncryptedSnapshotStage) Abort() {}

// Commit announces that finalize started, then blocks until released. |
// Commit 宣告定稿开始，然后阻塞到释放。
func (s *slowEncryptedSnapshotStage) Commit() (*Snapshot, error) {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return nil, errors.New("blocked encrypted finalize")
}

// slowEncryptedSnapshotStorage forces the encrypted stage path and blocks finalize.
// | slowEncryptedSnapshotStorage 强制走加密暂存路径并阻塞定稿。
type slowEncryptedSnapshotStorage struct {
	Storage
	started chan struct{}
	release chan struct{}
}

// SnapshotImagesEncrypted selects the encrypted staging path. | SnapshotImagesEncrypted
// 选择加密暂存路径。
func (s *slowEncryptedSnapshotStorage) SnapshotImagesEncrypted() bool { return true }

// StageSnapshotImage returns the blocking stage. | StageSnapshotImage 返回阻塞暂存。
func (s *slowEncryptedSnapshotStorage) StageSnapshotImage(snap *Snapshot) (SnapshotImageStage, error) {
	return &slowEncryptedSnapshotStage{started: s.started, release: s.release, snap: snap}, nil
}

// TestEncryptedSnapshotFinalizeOffEventLoop verifies an encrypted chunk install
// finalizes outside the Raft event loop: a blocked Commit must not delay Status.
// | TestEncryptedSnapshotFinalizeOffEventLoop 验证加密分块安装在 Raft 事件循环之外
// 定稿：阻塞的 Commit 不得延迟 Status。
func TestEncryptedSnapshotFinalizeOffEventLoop(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFinalize := func() { releaseOnce.Do(func() { close(release) }) }
	storage := &slowEncryptedSnapshotStorage{Storage: NewMemStorage(), started: started, release: release}
	node, err := New(Config{
		ID: 1, Storage: storage, FSM: newKVFSM(),
		TickInterval: time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		MaxSnapshotReceiveBytes: 1 << 20,
		senderFilter:            func(NodeID) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	defer releaseFinalize()
	deadline := time.Now().Add(5 * time.Second)
	for node.State() != StateLeader {
		if time.Now().After(deadline) {
			t.Fatal("node did not become leader")
		}
		time.Sleep(time.Millisecond)
	}
	term := node.Term() + 1
	node.Step(Message{Type: MsgSnapChunk, From: 2, To: 1, Term: term,
		LogIndex: 0, LogTerm: 8,
		Snapshot: &Snapshot{Index: 10, Term: 1, ConfState: ConfState{Voters: []NodeID{1}},
			Data: []byte("12345678")}})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("encrypted finalize did not start")
	}
	// Finalize is blocked in Commit. Status must still be served by the event
	// loop; a blocked loop would time out into basicStatus with no voter list.
	// | 定稿阻塞在 Commit。Status 仍必须由事件循环服务；事件循环被阻塞时会超时并
	// 退化为不含 voter 列表的 basicStatus。
	begin := time.Now()
	st := node.Status()
	if elapsed := time.Since(begin); elapsed > 1500*time.Millisecond {
		t.Fatalf("Status blocked for %s during encrypted finalize", elapsed)
	}
	if len(st.Voters) == 0 {
		t.Fatalf("event loop did not serve status during encrypted finalize: %+v", st)
	}
	releaseFinalize()
}

// TestLeaseBoundUsesMinimumElectionTimeout verifies a lease never outlives the
// shortest follower election timeout and is measured from round start.
// | TestLeaseBoundUsesMinimumElectionTimeout 验证租约不超过跟随者最短选举超时，
// 并从轮次开始时刻起算。
func TestLeaseBoundUsesMinimumElectionTimeout(t *testing.T) {
	n := &Node{
		state:          StateLeader,
		term:           2,
		committed:      10,
		termStartIndex: 1,
		electionTicks:  10,
		tickInterval:   time.Millisecond,
		metrics:        newMetrics(),
	}
	started := time.Now().Add(-time.Second)
	r := &readRound{id: 1, index: 10, startedAt: started, acks: map[NodeID]uint64{1: ^uint64(0)}}
	n.readRound = r
	n.confirmReadRound(r, ^uint64(0))
	want := started.Add(9 * time.Millisecond)
	if !n.leaseUntil.Equal(want) {
		t.Fatalf("leaseUntil = %v, want %v", n.leaseUntil, want)
	}
	if n.leaseValid() {
		t.Fatal("expired lease reported valid")
	}
}

// TestStepDownFailsActiveReadRound verifies blocked readers are released when a
// leader steps down instead of waiting for their context. | TestStepDownFailsActiveReadRound
// 验证领导者降级时阻塞读会被释放，而不是等待上下文超时。
func TestStepDownFailsActiveReadRound(t *testing.T) {
	n := &Node{
		id:            1,
		state:         StateLeader,
		term:          5,
		leader:        1,
		cfg:           Config{ElectionTicks: 8, HeartbeatTicks: 1, TickInterval: time.Millisecond},
		conf:          newMembership([]NodeID{1, 2, 3}, nil, nil),
		metrics:       newMetrics(),
		futures:       newFutureStore(),
		remoteReads:   newRemoteReadStore(),
		votes:         map[NodeID]bool{},
		preVotes:      map[NodeID]bool{},
		progress:      map[NodeID]*progress{},
		appliedNotify: newAppliedNotifier(),
		log:           &raftLog{firstIndex: 1},
	}
	done := make(chan readResult, 1)
	r := &readRound{id: 7, index: 3, startedAt: time.Now(), acks: map[NodeID]uint64{1: ^uint64(0)},
		reads: []*readRequest{{done: done}}}
	n.readRound = r
	n.becomeFollower(6, 0, false)
	select {
	case res := <-done:
		if !errors.Is(res.err, ErrLeadershipLost) {
			t.Fatalf("read error = %v, want ErrLeadershipLost", res.err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked read was not released on step-down")
	}
	if n.readRound != nil {
		t.Fatal("read round still active after step-down")
	}
}
