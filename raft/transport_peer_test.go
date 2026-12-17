package raft

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// TestTransportRemovePeer drops a peer and allows a later re-add. |
// TestTransportRemovePeer 移除对端并允许之后重新加入。
func TestTransportRemovePeer(t *testing.T) {
	t1, err := NewTCPTransport(TCPTransportOptions{ListenAddr: "127.0.0.1:0", AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer t1.Close()
	t2, err := NewTCPTransport(TCPTransportOptions{ListenAddr: "127.0.0.1:0", AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer t2.Close()
	in := make(chan Message, 4)
	if err := t2.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	if err := t1.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	if !t1.RequiresPeerAddresses() {
		t.Fatal("TCP transport does not require peer addresses")
	}
	t1.UpdatePeer(2, t2.Addr())
	if got, ok := t1.PeerAddress(2); !ok || got != t2.Addr() {
		t.Fatalf("peer address = %q, %v", got, ok)
	}
	if err := t1.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 3}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-in:
	case <-time.After(3 * time.Second):
		t.Fatal("message not delivered before removal")
	}

	t1.RemovePeer(2)
	if _, ok := t1.PeerAddress(2); ok {
		t.Fatal("peer address survived removal")
	}
	if err := t1.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 4}}); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("send after removal error = %v, want ErrUnknownNode", err)
	}
	// A later UpdatePeer recreates the peer and its goroutine. | 之后的 UpdatePeer
	// 会重建对端及其协程。
	t1.UpdatePeer(2, t2.Addr())
	if err := t1.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 5}}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-in:
		if m.Term != 5 {
			t.Fatalf("term = %d, want 5", m.Term)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("message not delivered after re-add")
	}
}

// TestTransportAddressChangeReconnects verifies an address update reconnects
// before the next write instead of waiting for the old connection to fail. |
// TestTransportAddressChangeReconnects 验证地址更新在下一次写入前重连，而不是等待
// 旧连接失败。
func TestTransportAddressChangeReconnects(t *testing.T) {
	sender, err := NewTCPTransport(TCPTransportOptions{ListenAddr: "127.0.0.1:0", AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	oldPeer, err := NewTCPTransport(TCPTransportOptions{ListenAddr: "127.0.0.1:0", AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer oldPeer.Close()
	newPeer, err := NewTCPTransport(TCPTransportOptions{ListenAddr: "127.0.0.1:0", AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer newPeer.Close()
	oldIn := make(chan Message, 4)
	newIn := make(chan Message, 4)
	if err := oldPeer.Start(func(m Message) { oldIn <- m }); err != nil {
		t.Fatal(err)
	}
	if err := newPeer.Start(func(m Message) { newIn <- m }); err != nil {
		t.Fatal(err)
	}
	if err := sender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	sender.UpdatePeer(2, oldPeer.Addr())
	if err := sender.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-oldIn:
	case <-time.After(3 * time.Second):
		t.Fatal("first message not delivered to the old address")
	}

	sender.UpdatePeer(2, newPeer.Addr())
	if err := sender.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 2}}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-newIn:
		if m.Term != 2 {
			t.Fatalf("term = %d, want 2", m.Term)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("address update did not reconnect to the new address")
	}
	select {
	case m := <-oldIn:
		t.Fatalf("old address received a message after the update: %+v", m)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestHTTPTransportRemovePeer verifies the HTTP transport implements the peer
// directory and removal extensions. | TestHTTPTransportRemovePeer 验证 HTTP 传输
// 实现对端目录与移除扩展。
func TestHTTPTransportRemovePeer(t *testing.T) {
	tr, err := NewHTTPTransport(HTTPTransportOptions{ID: 1, AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := tr.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	tr.UpdatePeer(2, "http://127.0.0.1:1")
	if got, ok := tr.PeerAddress(2); !ok || got != "http://127.0.0.1:1" {
		t.Fatalf("peer address = %q, %v", got, ok)
	}
	tr.RemovePeer(2)
	if _, ok := tr.PeerAddress(2); ok {
		t.Fatal("HTTP peer address survived removal")
	}
	if err := tr.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2}}); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("send after removal error = %v, want ErrUnknownNode", err)
	}
}

// TestSeedDoesNotOverwriteKnownPeer verifies Config.Peers is a fallback for
// transports that expose a peer directory. | TestSeedDoesNotOverwriteKnownPeer
// 验证 Config.Peers 对暴露对端目录的传输只是回填，不覆盖已有地址。
func TestSeedDoesNotOverwriteKnownPeer(t *testing.T) {
	tr := &directoryRecordingTransport{recordingTransport: recordingTransport{peers: make(map[NodeID]string)}}
	tr.peers[2] = "explicit:2"
	node, err := New(Config{
		ID: 4, Join: true, Storage: NewMemStorage(), FSM: newKVFSM(),
		Transport: tr, TickInterval: 5 * time.Millisecond, HeartbeatTicks: 1, ElectionTicks: 8,
		Peers: []Peer{
			{ID: 2, Addr: "seed:2"},
			{ID: 3, Addr: "seed:3"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	if got := tr.addr(2); got != "explicit:2" {
		t.Fatalf("existing peer 2 overwritten with %q", got)
	}
	if got := tr.addr(3); got != "seed:3" {
		t.Fatalf("missing peer 3 not seeded: %q", got)
	}
}

// directoryRecordingTransport exposes the recorded map as a peer directory. |
// directoryRecordingTransport 把记录表暴露为对端目录。
type directoryRecordingTransport struct {
	recordingTransport
}

// PeerAddress implements PeerDirectory. | PeerAddress 实现 PeerDirectory。
func (t *directoryRecordingTransport) PeerAddress(id NodeID) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	addr, ok := t.peers[id]
	return addr, ok
}

// nopConn is a tracked connection used by the max-conns test. | nopConn 是连接上限
// 测试使用的空连接。
type nopConn struct{ id int }

// Read implements io.Reader. | Read 实现 io.Reader。
func (nopConn) Read([]byte) (int, error) { return 0, io.EOF }

// Write implements io.Writer. | Write 实现 io.Writer。
func (nopConn) Write(p []byte) (int, error) { return len(p), nil }

// Close implements io.Closer. | Close 实现 io.Closer。
func (nopConn) Close() error { return nil }

// TestStreamTransportMaxConns verifies the configurable connection cap. |
// TestStreamTransportMaxConns 验证可配置的连接上限。
func TestStreamTransportMaxConns(t *testing.T) {
	t1 := &streamTransport{maxConns: 2, conns: make(map[io.ReadWriteCloser]bool)}
	inbound := &nopConn{id: 1}
	outbound := &nopConn{id: 2}
	if !t1.track(inbound, true) || !t1.track(outbound, false) {
		t.Fatal("track rejected one connection in each direction")
	}
	// Each direction has its own half of the cap, so an inbound-flooding peer
	// cannot starve outbound reconnects. | 每个方向各占一半名额，入站洪泛无法饿死
	// 出站重连。
	if t1.track(&nopConn{id: 3}, true) {
		t.Fatal("track accepted an inbound connection past its half")
	}
	if t1.track(&nopConn{id: 3}, false) {
		t.Fatal("track accepted an outbound connection past its half")
	}
	t1.untrack(inbound)
	if !t1.track(&nopConn{id: 4}, true) {
		t.Fatal("track did not release the inbound slot")
	}
	unlimited := &streamTransport{maxConns: 0, conns: make(map[io.ReadWriteCloser]bool)}
	for i := 0; i < 64; i++ {
		if !unlimited.track(&nopConn{id: i}, i%2 == 0) {
			t.Fatalf("unlimited transport rejected connection %d", i)
		}
	}
}

// TestGroupMuxPeerRefcount verifies a shared base peer survives until every
// group releases it. | TestGroupMuxPeerRefcount 验证共享基础对端在所有组释放前
// 保持存在。
func TestGroupMuxPeerRefcount(t *testing.T) {
	base := &recordingTransport{peers: make(map[NodeID]string)}
	mux := newGroupMux(base)
	g1 := &GroupTransport{mux: mux, group: 1}
	g2 := &GroupTransport{mux: mux, group: 2}
	g1.UpdatePeer(2, "addr:2")
	g2.UpdatePeer(2, "addr:2")
	g1.RemovePeer(2)
	if got := base.addr(2); got != "addr:2" {
		t.Fatalf("peer removed while group 2 still uses it: %q", got)
	}
	g2.RemovePeer(2)
	if got := base.addr(2); got != "" {
		t.Fatalf("peer survived the last release: %q", got)
	}
	// Closing one group releases its references; the other group's survive. |
	// 关闭一个组会释放其引用；其它组的引用保留。
	g1.UpdatePeer(3, "addr:3")
	g2.UpdatePeer(3, "addr:3")
	mux.unregister(1)
	if got := base.addr(3); got != "addr:3" {
		t.Fatalf("group 1 unregister removed a shared peer: %q", got)
	}
	mux.unregister(2)
	if got := base.addr(3); got != "" {
		t.Fatalf("peer survived the last group unregister: %q", got)
	}
}

// TestSplitTransportMessages checks the control/data classification. |
// TestSplitTransportMessages 检查控制/数据分类。
func TestSplitTransportMessages(t *testing.T) {
	control, data := splitTransportMessages([]Message{
		{Type: MsgHeartbeat}, {Type: MsgApp}, {Type: MsgSnapChunkResp},
		{Type: MsgSnap}, {Type: MsgAppResp}, {Type: MsgVote},
	})
	if len(control) != 4 || len(data) != 2 {
		t.Fatalf("control=%d data=%d", len(control), len(data))
	}
	for _, m := range control {
		if !isTransportControl(m.Type) {
			t.Fatalf("data message %v in control lane", m.Type)
		}
	}
	for _, m := range data {
		if isTransportControl(m.Type) {
			t.Fatalf("control message %v in data lane", m.Type)
		}
	}
}

// blockingConn blocks each write until released, letting the test order queued
// lanes deterministically. | blockingConn 阻塞每次写入直到被释放，使测试可以确定
// 通道顺序。
type blockingConn struct {
	writes    chan []byte
	release   chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// Write implements io.Writer. | Write 实现 io.Writer。
func (c *blockingConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case c.writes <- cp:
	case <-c.done:
		return 0, io.ErrClosedPipe
	}
	select {
	case <-c.release:
		return len(p), nil
	case <-c.done:
		return 0, io.ErrClosedPipe
	}
}

// Read implements io.Reader. | Read 实现 io.Reader。
func (c *blockingConn) Read([]byte) (int, error) {
	<-c.done
	return 0, io.EOF
}

// Close implements io.Closer. | Close 实现 io.Closer。
func (c *blockingConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return nil
}

// blockingBackend returns one blocking connection for every dial. |
// blockingBackend 每次拨号都返回同一个阻塞连接。
type blockingBackend struct {
	conn *blockingConn
}

// listen implements streamBackend. | listen 实现 streamBackend。
func (b *blockingBackend) listen(string) (streamListener, error) {
	return nil, errors.New("listen not used")
}

// dial implements streamBackend. | dial 实现 streamBackend。
func (b *blockingBackend) dial(context.Context, string) (io.ReadWriteCloser, error) {
	return b.conn, nil
}

// TestStreamControlLanePriority verifies a queued heartbeat overtakes a later
// data batch once the in-flight write completes. | TestStreamControlLanePriority
// 验证已排队的控制帧在当前写入完成后越过后续数据批次。
func TestStreamControlLanePriority(t *testing.T) {
	conn := &blockingConn{
		writes: make(chan []byte, 8), release: make(chan struct{}), done: make(chan struct{}),
	}
	tr, err := newStreamTransport(&blockingBackend{conn: conn}, "", nil, 16, 1<<20, 0, time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := tr.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	tr.UpdatePeer(2, "blocking:2")
	send := func(typ MessageType) {
		t.Helper()
		if err := tr.Send(context.Background(), []Message{{Type: typ, From: 1, To: 2, Term: 1}}); err != nil {
			t.Fatal(err)
		}
	}
	send(MsgApp)
	select {
	case <-conn.writes:
	case <-time.After(3 * time.Second):
		t.Fatal("first data frame was not written")
	}
	send(MsgApp)
	send(MsgHeartbeat)
	conn.release <- struct{}{}
	var second []byte
	select {
	case second = <-conn.writes:
	case <-time.After(3 * time.Second):
		t.Fatal("control frame was not written")
	}
	msgs, _, err := decodeStreamFrame(second, nil, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].Type != MsgHeartbeat {
		t.Fatalf("second frame = %+v, want heartbeat", msgs)
	}
	conn.release <- struct{}{}
	select {
	case third := <-conn.writes:
		msgs, _, err := decodeStreamFrame(third, nil, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) != 1 || msgs[0].Type != MsgApp {
			t.Fatalf("third frame = %+v, want append", msgs)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("queued data frame was not written")
	}
}

// TestStreamBatchCoalescing merges queued same-lane batches into one frame. |
// TestStreamBatchCoalescing 将同通道的排队批次合并为一个帧。
func TestStreamBatchCoalescing(t *testing.T) {
	conn := &blockingConn{
		writes: make(chan []byte, 8), release: make(chan struct{}), done: make(chan struct{}),
	}
	tr, err := newStreamTransport(&blockingBackend{conn: conn}, "", nil, 16, 1<<20, 0, time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := tr.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	tr.UpdatePeer(2, "blocking:2")
	send := func(term uint64) {
		t.Helper()
		if err := tr.Send(context.Background(), []Message{{Type: MsgApp, From: 1, To: 2, Term: term}}); err != nil {
			t.Fatal(err)
		}
	}
	send(1)
	select {
	case <-conn.writes:
	case <-time.After(3 * time.Second):
		t.Fatal("first frame not written")
	}
	send(2)
	send(3)
	conn.release <- struct{}{}
	var merged []byte
	select {
	case merged = <-conn.writes:
	case <-time.After(3 * time.Second):
		t.Fatal("merged frame not written")
	}
	msgs, _, err := decodeStreamFrame(merged, nil, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 || msgs[0].Term != 2 || msgs[1].Term != 3 {
		t.Fatalf("merged messages = %+v", msgs)
	}
	conn.release <- struct{}{}
}
