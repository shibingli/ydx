package raft

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// TestStreamFrameAuthentication checks framing and HMAC failure. | TestStreamFrameAuthentication
// 检查帧结构与 HMAC 失败。
func TestStreamFrameAuthentication(t *testing.T) {
	secret := []byte("0123456789abcdef")
	msgs := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 4, Commit: 3}}
	frame, err := encodeStreamFrame(msgs, secret, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := readStreamFrame(bytes.NewReader(frame), secret, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].From != 1 || got[0].To != 2 {
		t.Fatalf("messages = %+v", got)
	}
	if _, _, err := readStreamFrame(bytes.NewReader(frame), []byte("abcdefghijklmnop"), 1<<20); err == nil {
		t.Fatal("accepted a frame with the wrong secret")
	}
	corrupt := append([]byte(nil), frame...)
	corrupt[len(corrupt)-1] ^= 0xff
	if _, _, err := readStreamFrame(bytes.NewReader(corrupt), secret, 1<<20); err == nil {
		t.Fatal("accepted a corrupt frame")
	}
}

// TestTCPTransportDelivery sends a message between two TCP transports. | TestTCPTransportDelivery
// 在两个 TCP 传输之间发送消息。
func TestTCPTransportDelivery(t *testing.T) {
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
	in := make(chan Message, 1)
	if err := t2.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	if err := t1.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	t1.UpdatePeer(2, t2.Addr())
	if err := t1.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 3, Commit: 2}}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-in:
		if m.From != 1 || m.To != 2 || m.Term != 3 || m.Commit != 2 {
			t.Fatalf("message = %+v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("message not delivered")
	}
}

// TestHTTPTransportDelivery sends a message through an httptest server. | TestHTTPTransportDelivery
// 通过 httptest 服务器发送消息。
func TestHTTPTransportDelivery(t *testing.T) {
	secret := []byte("0123456789abcdef")
	t1, err := NewHTTPTransport(HTTPTransportOptions{ID: 1, SharedSecret: secret})
	if err != nil {
		t.Fatal(err)
	}
	defer t1.Close()
	t2, err := NewHTTPTransport(HTTPTransportOptions{ID: 2, SharedSecret: secret})
	if err != nil {
		t.Fatal(err)
	}
	defer t2.Close()
	in := make(chan Message, 1)
	if err := t2.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(t2.Handler())
	defer server.Close()
	if err := t1.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	t1.UpdatePeer(2, server.URL)
	if err := t1.Send(context.Background(), []Message{{Type: MsgApp, From: 1, To: 2, Term: 5,
		Entries: []Entry{{Index: 1, Term: 5, Type: EntryNormal, Data: []byte("x")}}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-in:
		if m.From != 1 || len(m.Entries) != 1 || string(m.Entries[0].Data) != "x" {
			t.Fatalf("message = %+v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("message not delivered")
	}
}

// captureRoundTripper records outbound HTTP body sizes. | captureRoundTripper
// 记录出站 HTTP 请求体大小。
type captureRoundTripper struct {
	mu    sync.Mutex
	sizes []int
}

// RoundTrip implements http.RoundTripper. | RoundTrip 实现 http.RoundTripper。
func (c *captureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.sizes = append(c.sizes, len(body))
	c.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusNoContent,
		Body:       io.NopCloser(bytes.NewReader(nil)),
		Header:     make(http.Header),
	}, nil
}

// TestHTTPMergedFrameSplitsAtBodyLimit verifies coalescing never posts a frame
// larger than the receiver's body cap. | TestHTTPMergedFrameSplitsAtBodyLimit
// 验证合并不会投递超过接收方请求体上限的帧。
func TestHTTPMergedFrameSplitsAtBodyLimit(t *testing.T) {
	capture := &captureRoundTripper{}
	tr, err := NewHTTPTransport(HTTPTransportOptions{
		ID: 1, AllowInsecure: true, MaxBodyBytes: 600,
		Client: &http.Client{Transport: capture},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := &httpPeer{
		ctrl: make(chan []Message, 16), data: make(chan []Message, 16),
		stop: make(chan struct{}), addr: "http://example.invalid",
	}
	for i := 0; i < 8; i++ {
		p.ctrl <- []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1,
			Context: bytes.Repeat([]byte("c"), 100)}}
	}
	done := make(chan struct{})
	tr.wg.Add(1)
	go func() {
		tr.peerLoop(p)
		close(done)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		capture.mu.Lock()
		n := len(capture.sizes)
		capture.mu.Unlock()
		if n >= 8 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("posted %d frames, want 8 split batches", n)
		}
		time.Sleep(time.Millisecond)
	}
	close(p.stop)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("peer loop did not stop")
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	for i, size := range capture.sizes {
		if size > 600 {
			t.Fatalf("frame %d posted %d bytes, body limit 600", i, size)
		}
	}
	if len(capture.sizes) != 8 {
		t.Fatalf("posted %d frames, want 8", len(capture.sizes))
	}
}

// blockedRoundTripper blocks until the request context is cancelled. |
// blockedRoundTripper 阻塞到请求上下文被取消。
type blockedRoundTripper struct {
	entered chan struct{}
	done    chan struct{}
	once    sync.Once
}

// RoundTrip implements http.RoundTripper. | RoundTrip 实现 http.RoundTripper。
func (b *blockedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	b.once.Do(func() { close(b.entered) })
	<-req.Context().Done()
	close(b.done)
	return nil, req.Context().Err()
}

// TestHTTPTransportCloseCancelsPosts verifies Close cancels an in-flight POST
// and waits for its peer loop. | TestHTTPTransportCloseCancelsPosts 验证 Close
// 取消在途 POST 并等待对端协程退出。
func TestHTTPTransportCloseCancelsPosts(t *testing.T) {
	block := &blockedRoundTripper{entered: make(chan struct{}), done: make(chan struct{})}
	tr, err := NewHTTPTransport(HTTPTransportOptions{
		ID: 1, AllowInsecure: true, Client: &http.Client{Transport: block},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr.UpdatePeer(2, "http://example.invalid")
	if err := tr.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-block.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("POST did not start")
	}
	closed := make(chan struct{})
	go func() {
		_ = tr.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not wait for the in-flight POST")
	}
	select {
	case <-block.done:
	default:
		t.Fatal("POST context was not cancelled")
	}
}

// TestRDMATransportUnsupported checks the default build's explicit failure.
// | TestRDMATransportUnsupported 检查默认构建的显式失败。
func TestRDMATransportUnsupported(t *testing.T) {
	if RDMAAvailable() {
		t.Skip("RDMA is available in this build")
	}
	_, err := NewRDMATransport(RDMATransportOptions{ListenAddr: "127.0.0.1:1", AllowInsecure: true})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("error = %v, want ErrUnsupported", err)
	}
}

// TestClusterOverTCP runs consensus over real loopback TCP sockets. | TestClusterOverTCP
// 在真实回环 TCP 套接字上运行共识。
func TestClusterOverTCP(t *testing.T) {
	const size = 3
	transports := make([]*TCPTransport, size)
	peers := make([]Peer, size)
	for i := 0; i < size; i++ {
		tr, err := NewTCPTransport(TCPTransportOptions{ListenAddr: "127.0.0.1:0", Queue: 256, AllowInsecure: true})
		if err != nil {
			t.Fatal(err)
		}
		transports[i] = tr
		peers[i] = Peer{ID: NodeID(i + 1), Addr: tr.Addr()}
	}
	nodes := make([]*Node, size)
	fsms := make([]*kvFSM, size)
	for i := 0; i < size; i++ {
		fsm := newKVFSM()
		node, err := New(Config{
			ID: NodeID(i + 1), Peers: peers, Storage: NewMemStorage(), FSM: fsm,
			Transport: transports[i], TickInterval: 5 * time.Millisecond,
			HeartbeatTicks: 1, ElectionTicks: 8, MaxBatchEntries: 64,
		})
		if err != nil {
			t.Fatalf("node %d: %v", i+1, err)
		}
		nodes[i] = node
		fsms[i] = fsm
	}
	defer func() {
		for _, node := range nodes {
			_ = node.Close()
		}
	}()
	var leader *Node
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		leaders := 0
		for _, node := range nodes {
			if node.State() == StateLeader {
				leader = node
				leaders++
			}
		}
		if leaders == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if leader == nil {
		t.Fatal("no leader over TCP")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	res, err := leader.Propose(ctx, []byte("tcp=ok"))
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	for i, node := range nodes {
		if err := node.WaitApplied(ctx, res.Index); err != nil {
			t.Fatalf("node %d applied: %v", i+1, err)
		}
		if got := fsms[i].value("tcp"); got != "ok" {
			t.Fatalf("node %d value = %q", i+1, got)
		}
	}
}

// TestStreamFrameLengthCap rejects an implausible frame length before
// allocating memory. | TestStreamFrameLengthCap 在分配内存前拒绝不合理的帧长度。
func TestStreamFrameLengthCap(t *testing.T) {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], ^uint32(0))
	if _, _, err := readStreamFrame(bytes.NewReader(header[:]), nil, 0); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("huge frame error = %v, want ErrTooLarge", err)
	}
}

// deadlineConn records write deadlines and buffers writes. | deadlineConn 记录写
// 截止时间并缓冲写入。
type deadlineConn struct {
	buf      bytes.Buffer
	deadline time.Time
	sets     int
}

// Read implements io.Reader. | Read 实现 io.Reader。
func (c *deadlineConn) Read([]byte) (int, error) { return 0, io.EOF }

// Write implements io.Writer. | Write 实现 io.Writer。
func (c *deadlineConn) Write(p []byte) (int, error) { return c.buf.Write(p) }

// Close implements io.Closer. | Close 实现 io.Closer。
func (c *deadlineConn) Close() error { return nil }

// SetWriteDeadline records the deadline. | SetWriteDeadline 记录截止时间。
func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	c.deadline = t
	c.sets++
	return nil
}

// TestWriteFrameSetsDeadline verifies a stalled peer cannot pin the writer
// goroutine without a deadline. | TestWriteFrameSetsDeadline 验证停滞对端无法在
// 没有截止时间的情况下占住写协程。
func TestWriteFrameSetsDeadline(t *testing.T) {
	c := &deadlineConn{}
	before := time.Now()
	if err := writeFrame(c, []byte("frame"), time.Second); err != nil {
		t.Fatal(err)
	}
	if c.sets != 1 {
		t.Fatalf("deadline set %d times, want 1", c.sets)
	}
	if c.deadline.Before(before.Add(900 * time.Millisecond)) {
		t.Fatalf("deadline %v is too early", c.deadline)
	}
	if c.buf.String() != "frame" {
		t.Fatalf("written %q", c.buf.String())
	}
	noDeadline := &deadlineConn{}
	if err := writeFrame(noDeadline, []byte("x"), 0); err != nil {
		t.Fatal(err)
	}
	if noDeadline.sets != 0 {
		t.Fatalf("zero timeout set %d deadlines", noDeadline.sets)
	}
}
