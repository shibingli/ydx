package raft

import (
	"testing"
)

// frameLimitRecordingTransport records sends and reports a frame limit. |
// frameLimitRecordingTransport 记录发送并报告帧上限。
type frameLimitRecordingTransport struct {
	*chunkRecordingTransport
	limit int64
}

func (t *frameLimitRecordingTransport) FrameLimit() int64 { return t.limit }

// TestSnapshotChunkLimitCachesConfStateEncoding verifies the fixed
// configuration overhead is encoded once per transfer, not once per chunk. |
// TestSnapshotChunkLimitCachesConfStateEncoding 验证固定配置开销按每次传输编码一次，
// 而不是每个分块一次。
func TestSnapshotChunkLimitCachesConfStateEncoding(t *testing.T) {
	conf := ConfState{
		Voters:    make([]NodeID, 4000),
		Addresses: make([]Peer, 4000),
	}
	for i := range conf.Voters {
		conf.Voters[i] = NodeID(i + 1)
	}
	for i := range conf.Addresses {
		conf.Addresses[i] = Peer{ID: NodeID(i + 1), Addr: "192.0.2.1:7000"}
	}
	encodes := 0
	recorder := &chunkRecordingTransport{}
	transport := &frameLimitRecordingTransport{chunkRecordingTransport: recorder, limit: 1 << 20}
	n := &Node{
		id: 1, state: StateLeader, term: 1, metrics: newMetrics(),
		transport: transport, immediateTransport: true,
		snapshotChunkBytes: 256,
		progress:           map[NodeID]*progress{2: newProgress(1, 64, 1<<20)},
	}
	n.snapshotChunkOverhead = func(cs ConfState) int {
		encodes++
		overhead := 512 + len(appendConfState(nil, cs))
		for _, p := range cs.Addresses {
			overhead += len(p.Addr)
		}
		return overhead
	}
	payload := make([]byte, 4096)
	snap := &Snapshot{Index: 5, Term: 2, ConfState: conf, Data: payload}
	n.latestSnapshot = snap
	n.startChunkedSnapshot(2, snap, int64(len(payload)))
	if encodes != 1 {
		t.Fatalf("configuration encoded %d times at transfer start, want 1", encodes)
	}
	acks := 0
	for {
		if len(recorder.msgs) == 0 {
			t.Fatal("no chunk sent")
		}
		msg := recorder.msgs[len(recorder.msgs)-1]
		next := msg.LogIndex + uint64(len(msg.Snapshot.Data))
		if next >= uint64(len(payload)) {
			break
		}
		n.handleSnapshotChunkResp(&Message{
			Type: MsgSnapChunkResp, From: 2, Term: 1, Index: next,
			LogIndex: msg.LogIndex, Commit: 5,
		})
		acks++
		if acks > len(payload) {
			t.Fatal("chunk transfer did not progress")
		}
	}
	if encodes != 1 {
		t.Fatalf("configuration encoded %d times across %d chunks, want 1", encodes, acks+1)
	}
	if got := n.snapshotChunkLimitFor(snap); got != 256 {
		t.Fatalf("cached limit = %d, want 256", got)
	}
}
