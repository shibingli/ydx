package raft

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// TestPerGroupFrameKeyBinding verifies the version 2 header binds the group
// into the checksum and the stream HMAC, and that mixed configurations fail
// explicitly instead of being reinterpreted. | TestPerGroupFrameKeyBinding
// 验证版本 2 帧头把组绑定到校验和与流 HMAC 中，并验证混合配置会显式失败而不是被
// 重新解释。
func TestPerGroupFrameKeyBinding(t *testing.T) {
	secret := []byte("0123456789abcdef")
	ring := newFrameKeyring(secret, true)
	msgs := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Group: 10, Term: 3}}

	frame, err := encodeHTTPFrameKeys(nil, msgs, ring, nil)
	if err != nil {
		t.Fatal(err)
	}
	if frame[4] != httpFrameVersionGroupKey || frame[5]&httpFlagGroupKey == 0 {
		t.Fatalf("version=%d flags=%d, want group-key header", frame[4], frame[5])
	}
	got, _, group, err := decodeFrameAuthMode(frame, true)
	if err != nil || group != 10 || len(got) != 1 || got[0].Group != 10 {
		t.Fatalf("decode group=%d msgs=%+v err=%v", group, got, err)
	}
	// A legacy decoder must reject the new format, and a per-group decoder must
	// reject the old format. | 旧解码器必须拒绝新格式，按组解码器必须拒绝旧格式。
	if _, err := decodeHTTPFrame(frame); err == nil {
		t.Fatal("legacy decoder accepted a per-group frame")
	}
	legacy, err := encodeHTTPFrame(msgs)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := decodeFrameAuthMode(legacy, true); err == nil {
		t.Fatal("per-group decoder accepted a legacy frame")
	}
	// Smuggling a different group inside the authenticated header is rejected. |
	// 在被认证的帧头内夹带其它组的消息会被拒绝。
	smuggled, err := encodeFrameInto(nil, []Message{{Type: MsgApp, From: 1, To: 2, Group: 20, Term: 3}}, nil, &group)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := decodeFrameAuthMode(smuggled, true); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("smuggled group error = %v, want ErrCorrupt", err)
	}

	// The stream HMAC selects the subkey from the header group. Relabelling the
	// group and fixing the CRC still fails the MAC. | 流 HMAC 按帧头组选择子密钥。
	// 改标组并修正 CRC 仍然无法通过 MAC。
	signed, err := encodeStreamFrameKeys(msgs, ring, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeStreamFrameKeys(signed, ring, 1<<20); err != nil {
		t.Fatalf("original signed frame: %v", err)
	}
	inner := append([]byte(nil), signed[4:len(signed)-32]...)
	binary.LittleEndian.PutUint64(inner[6:14], 20)
	recomputeGroupFrameCRC(inner)
	tampered := append([]byte(nil), signed[:4]...)
	tampered = append(tampered, inner...)
	tampered = append(tampered, signed[len(signed)-32:]...)
	if _, _, err := decodeStreamFrameKeys(tampered, ring, 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("relabelled group error = %v, want ErrCorrupt", err)
	}
	// A different master secret cannot verify either. | 不同的主密钥同样无法验证。
	if _, _, err := decodeStreamFrameKeys(signed, newFrameKeyring([]byte("abcdefghijklmnop"), true), 1<<20); err == nil {
		t.Fatal("frame verified under a different master secret")
	}
	// Without a secret per-group keys are rejected at construction time. |
	// 没有密钥时按组密钥在构造阶段被拒绝。
	if _, err := encodeStreamFrameKeys(msgs, newFrameKeyring(nil, true), 1<<20, nil); err == nil {
		t.Fatal("per-group frame encoded without a secret")
	}
	if _, _, err := decodeStreamFrameKeys(signed, newFrameKeyring(nil, true), 1<<20); err == nil {
		t.Fatal("per-group frame decoded without a secret")
	}
}

// TestPerGroupKeysRequireSecret verifies per-group frame keys fail closed when
// no shared secret is configured on any transport. | TestPerGroupKeysRequireSecret
// 验证任何传输在未配置共享密钥时按组帧密钥都会直接拒绝。
func TestPerGroupKeysRequireSecret(t *testing.T) {
	if _, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", AllowInsecure: true, DerivePerGroupKeys: true,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("TCP error = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewHTTPTransport(HTTPTransportOptions{
		ID: 1, AllowInsecure: true, DerivePerGroupKeys: true,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("HTTP error = %v, want ErrInvalidConfig", err)
	}
	if _, err := NewRDMATransport(RDMATransportOptions{
		ListenAddr: "127.0.0.1:0", AllowInsecure: true, DerivePerGroupKeys: true,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("RDMA error = %v, want ErrInvalidConfig", err)
	}
}

// recomputeGroupFrameCRC fixes the version 2 checksum after a test tampers with
// a frame. | recomputeGroupFrameCRC 在测试篡改帧后修正版本 2 校验和。
func recomputeGroupFrameCRC(frame []byte) {
	checksum := crc32.New(castagnoli)
	_, _ = checksum.Write(frame[6:14])
	_, _ = checksum.Write(frame[18:])
	binary.LittleEndian.PutUint32(frame[14:18], checksum.Sum32())
}

// TestTCPPerGroupKeysDelivery sends two groups over one per-group TCP
// transport and verifies the sender splits mixed batches and the receiver
// authenticates each frame with that group's subkey. | TestTCPPerGroupKeysDelivery
// 在一条按组 TCP 传输上发送两个组，验证发送方拆分混合批次且接收方用各组子密钥认证
// 每个帧。
func TestTCPPerGroupKeysDelivery(t *testing.T) {
	secret := []byte("0123456789abcdef")
	opts := TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", SharedSecret: secret, DerivePerGroupKeys: true,
		FrameMaxAge: time.Minute,
	}
	t1, err := NewTCPTransport(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer t1.Close()
	opts.ListenAddr = "127.0.0.1:0"
	t2, err := NewTCPTransport(opts)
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
	t1.UpdatePeer(2, t2.Addr())
	if err := t1.Send(context.Background(), []Message{
		{Type: MsgApp, From: 1, To: 2, Group: 10, Term: 1},
		{Type: MsgApp, From: 1, To: 2, Group: 20, Term: 2},
	}); err != nil {
		t.Fatal(err)
	}
	groups := make(map[GroupID]uint64, 2)
	deadline := time.After(3 * time.Second)
	for len(groups) < 2 {
		select {
		case m := <-in:
			groups[m.Group] = m.Term
		case <-deadline:
			t.Fatalf("delivered groups = %v, want 10 and 20", groups)
		}
	}
	if groups[10] != 1 || groups[20] != 2 {
		t.Fatalf("group terms = %v", groups)
	}
}

// TestTCPPerGroupMixedConfigRejected verifies a legacy peer and a per-group
// peer cannot silently exchange frames. | TestTCPPerGroupMixedConfigRejected
// 验证旧对端与按组对端不能静默交换帧。
func TestTCPPerGroupMixedConfigRejected(t *testing.T) {
	secret := []byte("0123456789abcdef")
	receiver, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", SharedSecret: secret, DerivePerGroupKeys: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", SharedSecret: secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	in := make(chan Message, 1)
	if err := receiver.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	if err := sender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	sender.UpdatePeer(2, receiver.Addr())
	if err := sender.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Group: 10, Term: 1},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-in:
		t.Fatalf("legacy frame accepted by per-group receiver: %+v", m)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestHTTPPerGroupKeysSignature verifies the HTTP handler selects the
// signature key from the authenticated group header and rejects legacy or
// mis-signed frames. | TestHTTPPerGroupKeysSignature 验证 HTTP 处理器按被认证的
// 组头选择签名密钥，并拒绝旧格式或签名错误的帧。
func TestHTTPPerGroupKeysSignature(t *testing.T) {
	secret := []byte("0123456789abcdef")
	ring := newFrameKeyring(secret, true)
	tr, err := NewHTTPTransport(HTTPTransportOptions{
		ID: 2, SharedSecret: secret, DerivePerGroupKeys: true,
		// The test exercises signature selection, not frame freshness. |
		// 本测试只验证签名密钥选择，不验证帧新鲜度。
		FrameMaxAge: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	got := make(chan Message, 1)
	if err := tr.Start(func(m Message) { got <- m }); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(tr.Handler())
	defer srv.Close()
	post := func(frame []byte, signature string) int {
		req, err := http.NewRequest(http.MethodPost, srv.URL+defaultHTTPPath, bytes.NewReader(frame))
		if err != nil {
			t.Fatal(err)
		}
		if signature != "" {
			req.Header.Set(httpSignatureHead, signature)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	msgs := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Group: 10, Term: 3}}
	frame, err := encodeHTTPFrameKeys(nil, msgs, ring, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ring.key(10)
	if err != nil {
		t.Fatal(err)
	}
	if code := post(frame, signFrame(key, frame)); code != http.StatusNoContent {
		t.Fatalf("per-group status = %d, want 204", code)
	}
	select {
	case m := <-got:
		if m.Group != 10 {
			t.Fatalf("delivered group = %d", m.Group)
		}
	case <-time.After(time.Second):
		t.Fatal("per-group frame not delivered")
	}
	// Signed with the master secret instead of the group subkey. |
	// 使用主密钥而非组子密钥签名。
	if code := post(frame, signFrame(secret, frame)); code != http.StatusUnauthorized {
		t.Fatalf("wrong-key status = %d, want 401", code)
	}
	// Legacy version 1 frame on a per-group transport. | 按组传输上的旧版本 1 帧。
	legacy, err := encodeHTTPFrame(msgs)
	if err != nil {
		t.Fatal(err)
	}
	if code := post(legacy, signFrame(secret, legacy)); code != http.StatusBadRequest {
		t.Fatalf("legacy status = %d, want 400", code)
	}
	// A relabelled group with a recomputed CRC and the new group's signature is
	// structurally valid but carries messages for another group. | 改标组、重算 CRC
	// 并用新组签名后结构合法，但携带了其它组的消息。
	relabelled := append([]byte(nil), frame...)
	binary.LittleEndian.PutUint64(relabelled[6:14], 20)
	recomputeGroupFrameCRC(relabelled)
	key20, err := ring.key(20)
	if err != nil {
		t.Fatal(err)
	}
	if code := post(relabelled, signFrame(key20, relabelled)); code != http.StatusBadRequest {
		t.Fatalf("relabelled status = %d, want 400", code)
	}
	select {
	case m := <-got:
		t.Fatalf("unexpected delivery: %+v", m)
	default:
	}
}

// chunkRecordingReader returns a fixed prefix then blocks or errors, recording
// the largest buffer any Read requested. | chunkRecordingReader 返回固定前缀后
// 阻塞或报错，并记录任意 Read 请求过的最大缓冲区。
type chunkRecordingReader struct {
	remaining []byte
	max       int
}

// Read implements io.Reader. | Read 实现 io.Reader。
func (r *chunkRecordingReader) Read(p []byte) (int, error) {
	if len(p) > r.max {
		r.max = len(p)
	}
	if len(r.remaining) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.remaining)
	r.remaining = r.remaining[n:]
	return n, nil
}

// TestReadFrameBodyBoundedReads verifies a header claiming a maximum-size frame
// does not make the receiver allocate or request the whole body before the
// peer sends it. | TestReadFrameBodyBoundedReads 验证声明最大帧的帧头不会让接收方
// 在对端发送数据前分配或请求整个帧体。
func TestReadFrameBodyBoundedReads(t *testing.T) {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], 64<<20)
	reader := &chunkRecordingReader{remaining: append(header[:], bytes.Repeat([]byte("x"), 100)...)}
	if _, _, err := readStreamFrameKeys(reader, nil, 0); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v, want ErrUnexpectedEOF", err)
	}
	if reader.max > frameReadChunk {
		t.Fatalf("largest read request = %d, want <= %d", reader.max, frameReadChunk)
	}
	if reader.max == 0 {
		t.Fatal("reader was never called")
	}
	// A complete valid frame still decodes through the chunked path. |
	// 完整合法帧仍能通过分块路径解码。
	msgs := []Message{{Type: MsgApp, From: 1, To: 2, Term: 4,
		Context: bytes.Repeat([]byte("c"), 3*frameReadChunk)}}
	frame, err := encodeStreamFrameKeys(msgs, newFrameKeyring(nil, false), 4<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	reader = &chunkRecordingReader{remaining: frame}
	got, _, err := readStreamFrameKeys(reader, nil, 4<<20)
	if err != nil || len(got) != 1 || len(got[0].Context) != 3*frameReadChunk {
		t.Fatalf("chunked decode len=%d err=%v", len(got), err)
	}
}

// oneConnListener accepts one connection and then blocks until closed. |
// oneConnListener 接受一条连接，随后阻塞到关闭。
type oneConnListener struct {
	conn      net.Conn
	closed    chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	taken     bool
}

// accept implements streamListener. | accept 实现 streamListener。
func (l *oneConnListener) accept() (io.ReadWriteCloser, error) {
	l.mu.Lock()
	if !l.taken {
		l.taken = true
		conn := l.conn
		l.mu.Unlock()
		return conn, nil
	}
	l.mu.Unlock()
	<-l.closed
	return nil, io.EOF
}

// close implements streamListener. | close 实现 streamListener。
func (l *oneConnListener) close() error {
	l.closeOnce.Do(func() {
		close(l.closed)
		_ = l.conn.Close()
	})
	return nil
}

// addr implements streamListener. | addr 实现 streamListener。
func (l *oneConnListener) addr() string { return "pipe" }

// fixedBackend serves one pre-built listener. | fixedBackend 提供一个预构建监听器。
type fixedBackend struct {
	ln streamListener
}

// listen implements streamBackend. | listen 实现 streamBackend。
func (b *fixedBackend) listen(string) (streamListener, error) { return b.ln, nil }

// dial implements streamBackend. | dial 实现 streamBackend。
func (b *fixedBackend) dial(context.Context, string) (io.ReadWriteCloser, error) {
	return nil, errors.New("dial not used")
}

// pipeListener accepts pre-built connections from a channel until closed. |
// pipeListener 从通道接受预构建连接，直到关闭。
type pipeListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

// accept implements streamListener. | accept 实现 streamListener。
func (l *pipeListener) accept() (io.ReadWriteCloser, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, io.EOF
	}
}

// close implements streamListener. | close 实现 streamListener。
func (l *pipeListener) close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

// addr implements streamListener. | addr 实现 streamListener。
func (l *pipeListener) addr() string { return "pipe" }

// TestStreamPreAuthHeaderOnlyDoesNotStarve verifies many header-only
// connections claiming large frames neither consume the pre-authentication
// byte budget nor delay a small control frame, and Close still releases every
// waiter. The old design held one of four global slots before reading any byte,
// so four silent connections stalled all inbound frames. |
// TestStreamPreAuthHeaderOnlyDoesNotStarve 验证大量声明大帧但只发帧头的连接既不
// 耗尽认证前字节预算，也不延迟小型控制帧，且 Close 仍会释放所有等待者。旧设计在读取
// 任何字节前就占用四个全局名额之一，因此四个静默连接即可阻塞全部入站帧。
func TestStreamPreAuthHeaderOnlyDoesNotStarve(t *testing.T) {
	const silent = 8
	ln := &pipeListener{conns: make(chan net.Conn, silent+1), closed: make(chan struct{})}
	tr, err := newStreamTransport(&fixedBackend{ln: ln}, "pipe", nil, 8, 1<<20, 0, time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	in := make(chan Message, 1)
	if err := tr.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	clients := make([]net.Conn, 0, silent+1)
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
	}()
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], 512<<10)
	written := make(chan struct{}, silent)
	for i := 0; i < silent; i++ {
		server, client := net.Pipe()
		clients = append(clients, client)
		ln.conns <- server
		go func(c net.Conn) {
			_, _ = c.Write(header[:])
			written <- struct{}{}
		}(client)
	}
	for i := 0; i < silent; i++ {
		select {
		case <-written:
		case <-time.After(2 * time.Second):
			t.Fatal("header was not consumed")
		}
	}
	// Every header-only reader may hold at most one budget unit while waiting
	// for body bytes. | 每个只发帧头的读取者等待帧体时最多占用一个预算单位。
	deadline := time.Now().Add(2 * time.Second)
	for tr.budget.used() < silent {
		if time.Now().After(deadline) {
			t.Fatalf("budget units = %d, want %d blocked readers", tr.budget.used(), silent)
		}
		time.Sleep(time.Millisecond)
	}
	if used := tr.budget.used(); used > silent {
		t.Fatalf("header-only connections hold %d budget units, want <= %d", used, silent)
	}
	// A heartbeat is below smallFrameBytes and bypasses the budget entirely. |
	// 心跳帧小于 smallFrameBytes，完全绕过预算。
	heartbeat, err := encodeStreamFrame([]Message{{
		Type: MsgHeartbeat, From: 1, To: 2, Group: 1, Term: 9,
	}}, nil, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(heartbeat)+4 > smallFrameBytes {
		t.Fatalf("heartbeat frame %d bytes exceeds the small-frame threshold", len(heartbeat)+4)
	}
	server, client := net.Pipe()
	clients = append(clients, client)
	ln.conns <- server
	go func() {
		_, _ = client.Write(heartbeat)
	}()
	select {
	case m := <-in:
		if m.Term != 9 {
			t.Fatalf("delivered term = %d, want the heartbeat", m.Term)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeat was delayed by header-only connections")
	}
	// Close wakes the blocked body readers and any budget waiter. |
	// Close 唤醒阻塞的帧体读取者与任何预算等待者。
	done := make(chan struct{})
	go func() {
		_ = tr.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not release header-only readers")
	}
}

// TestStreamCloseUpdatePeerRace races Start, UpdatePeer and Close; UpdatePeer
// after Close must never create a peer or add WaitGroup work. |
// TestStreamCloseUpdatePeerRace 并发执行 Start、UpdatePeer 与 Close；Close 之后的
// UpdatePeer 绝不能创建对端或增加 WaitGroup 工作。
func TestStreamCloseUpdatePeerRace(t *testing.T) {
	for i := 0; i < 25; i++ {
		tr, err := newStreamTransport(&fixedBackend{}, "", nil, 8, 1<<20, 0, time.Second, 0)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			_ = tr.Start(func(Message) {})
		}()
		go func() {
			defer wg.Done()
			<-start
			for id := NodeID(10); id < 60; id++ {
				tr.UpdatePeer(id, "addr")
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = tr.Close()
		}()
		close(start)
		wg.Wait()
		_ = tr.Close()
		tr.UpdatePeer(99, "addr")
		if _, ok := tr.PeerAddress(99); ok {
			t.Fatalf("iteration %d: UpdatePeer after Close created a peer", i)
		}
	}
}

// budgetFrameConn is a frameConn that feeds a prepared frame through the
// chunk callback, so the shared pre-authentication budget can be tested
// without RDMA hardware. | budgetFrameConn 通过分块回调提供一个预构建帧，使共享
// 认证前预算无需 RDMA 硬件即可测试。
type budgetFrameConn struct {
	frame []byte
	chunk int
	stall bool
}

// Read implements io.Reader. | Read 实现 io.Reader。
func (c *budgetFrameConn) Read([]byte) (int, error) { return 0, io.EOF }

// Write implements io.Writer. | Write 实现 io.Writer。
func (c *budgetFrameConn) Write(p []byte) (int, error) { return len(p), nil }

// Close implements io.Closer. | Close 实现 io.Closer。
func (c *budgetFrameConn) Close() error { return nil }

// sendFrame implements frameConn. | sendFrame 实现 frameConn。
func (c *budgetFrameConn) sendFrame([]byte) error { return nil }

// recvFrame implements frameConn. | recvFrame 实现 frameConn。
func (c *budgetFrameConn) recvFrame(max int, chunk func(total, payload int) bool) ([]byte, error) {
	for offset := 0; offset < len(c.frame); offset += c.chunk {
		end := offset + c.chunk
		if end > len(c.frame) {
			end = len(c.frame)
		}
		if chunk != nil && !chunk(len(c.frame), end-offset) {
			return nil, errPreAuthBudget
		}
		if c.stall {
			return nil, errors.New("stalled frame body")
		}
	}
	return c.frame, nil
}

// TestFrameConnPreAuthBudget verifies the message-oriented path bounds buffered
// large frames with the shared budget, releases it on errors, and bypasses it
// for small frames. | TestFrameConnPreAuthBudget 验证面向消息路径用共享预算限制
// 大帧缓冲、在错误时释放预算，并对小帧绕过预算。
func TestFrameConnPreAuthBudget(t *testing.T) {
	msgs := []Message{{Type: MsgApp, From: 1, To: 2, Group: 1, Term: 1,
		Context: bytes.Repeat([]byte("c"), 3*frameReadChunk)}}
	frame, err := encodeStreamFrameKeys(msgs, newFrameKeyring(nil, false), 4<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	budget := newPreAuthBudget(1)
	conn := &budgetFrameConn{frame: frame, chunk: frameReadChunk}
	// The deadline is already expired, so the second chunk cannot reserve a slot
	// and the read aborts. | 截止时间已过，第二个分块无法预留名额，读取中止。
	if _, _, err := readFrame(conn, newFrameKeyring(nil, false), 4<<20, budget,
		nil, time.Now().Add(-time.Second)); err == nil {
		t.Fatal("large frame exceeded a one-unit budget without error")
	}
	if used := budget.used(); used != 0 {
		t.Fatalf("budget units leaked = %d", used)
	}
	// A stalled body releases the unit it acquired. | 停滞的帧体释放已获取的单位。
	conn = &budgetFrameConn{frame: frame, chunk: frameReadChunk, stall: true}
	if _, _, err := readFrame(conn, newFrameKeyring(nil, false), 4<<20, budget,
		nil, time.Time{}); err == nil {
		t.Fatal("stalled frame conn returned no error")
	}
	if used := budget.used(); used != 0 {
		t.Fatalf("stalled frame leaked %d budget units", used)
	}
	// A small frame bypasses a fully consumed budget. | 小帧绕过已耗尽的预算。
	budget.tokens <- struct{}{}
	small, err := encodeStreamFrameKeys([]Message{{Type: MsgHeartbeat, From: 1, To: 2, Group: 1, Term: 2}},
		newFrameKeyring(nil, false), 4<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn = &budgetFrameConn{frame: small, chunk: 128}
	if _, _, err := readFrame(conn, newFrameKeyring(nil, false), 4<<20, budget,
		nil, time.Time{}); err != nil {
		t.Fatalf("small frame blocked on a full budget: %v", err)
	}
	budget.release(1)
}

// TestStreamUnknownGroupDropsFrameOnly verifies a frame for a group without a
// key is dropped without closing the shared connection, so healthy groups keep
// working. | TestStreamUnknownGroupDropsFrameOnly 验证没有密钥的组帧被丢弃而不关闭
// 共享连接，因此健康组继续工作。
func TestStreamUnknownGroupDropsFrameOnly(t *testing.T) {
	secretA := []byte("group-a-secret-0123456789")
	secretB := []byte("group-b-secret-0123456789")
	receiver, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", GroupSecrets: map[GroupID][]byte{10: secretA},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr:   "127.0.0.1:0",
		GroupSecrets: map[GroupID][]byte{10: secretA, 20: secretB},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	in := make(chan Message, 4)
	if err := receiver.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	if err := sender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	sender.UpdatePeer(2, receiver.Addr())
	send := func(group GroupID, term uint64) {
		t.Helper()
		if err := sender.Send(context.Background(), []Message{{
			Type: MsgHeartbeat, From: 1, To: 2, Group: group, Term: term,
		}}); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(term uint64) {
		t.Helper()
		select {
		case m := <-in:
			if m.Term != term || m.Group != 10 {
				t.Fatalf("delivered = %+v, want group 10 term %d", m, term)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("group 10 term %d was not delivered", term)
		}
	}
	send(10, 1)
	expect(1)
	send(20, 2)
	// The connection must survive the unlisted group. | 连接必须在该未列出组帧后存活。
	send(10, 3)
	expect(3)
	select {
	case m := <-in:
		t.Fatalf("unexpected delivery: %+v", m)
	default:
	}
	deadline := time.Now().Add(2 * time.Second)
	for receiver.Drops() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("unlisted group frame was not counted as a drop")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestHTTPPreAuthWaitCancellation verifies a canceled request waiting for a
// full pre-authentication byte budget returns instead of parking the handler.
// | TestHTTPPreAuthWaitCancellation 验证等待已满认证前字节预算的已取消请求会返回，
// 而不是滞留处理器。
func TestHTTPPreAuthWaitCancellation(t *testing.T) {
	tr, err := NewHTTPTransport(HTTPTransportOptions{ID: 1, AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := tr.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	held := context.Background()
	if err := tr.preAuth.acquire(held, tr.preAuth.limit); err != nil {
		t.Fatal(err)
	}
	defer tr.preAuth.release(tr.preAuth.limit)
	frame, err := encodeHTTPFrame([]Message{{Type: MsgHeartbeat, From: 1, To: 1, Term: 1}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, defaultHTTPPath, bytes.NewReader(frame)).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		tr.Handler().ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler ignored request cancellation while waiting for the pre-auth budget")
	}
}

// TestStreamCloseWakesBlockedReader verifies Close interrupts a reader blocked
// on a header-only frame body instead of waiting for the read timeout. |
// TestStreamCloseWakesBlockedReader 验证 Close 会打断阻塞在只有帧头的帧体上的读取，
// 而不是等待读超时。
func TestStreamCloseWakesBlockedReader(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	ln := &oneConnListener{conn: server, closed: make(chan struct{})}
	tr, err := newStreamTransport(&fixedBackend{ln: ln}, "pipe", nil, 8, 1<<20, 0, time.Second, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], 1<<19)
	written := make(chan struct{})
	go func() {
		_, _ = client.Write(header[:])
		close(written)
	}()
	select {
	case <-written:
	case <-time.After(time.Second):
		t.Fatal("header was not consumed")
	}
	// Give readLoop time to enter the body read. | 给 readLoop 时间进入帧体读取。
	time.Sleep(50 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		_ = tr.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not wake the blocked reader")
	}
}

// TestStreamConnectionSenderBinding verifies a connection cannot change its
// claimed sender between frames, and replay protection stays keyed to the bound
// sender. | TestStreamConnectionSenderBinding 验证连接不能在帧之间切换声明的
// 发送方，且重放保护始终以绑定发送方为键。
func TestStreamConnectionSenderBinding(t *testing.T) {
	secret := []byte("0123456789abcdef")
	receiver, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", SharedSecret: secret, FrameMaxAge: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	in := make(chan Message, 4)
	if err := receiver.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", receiver.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	incarnation := newIncarnation()
	frame := func(from NodeID, term, counter uint64) []byte {
		auth := &frameAuth{timestamp: time.Now().UnixNano(), counter: counter, incarnation: incarnation}
		data, err := encodeStreamFrame([]Message{{
			Type: MsgHeartbeat, From: from, To: 2, Group: 1, Term: term,
		}}, secret, 1<<20, auth)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(data []byte) error {
		_, err := conn.Write(data)
		return err
	}
	expect := func(term uint64) {
		t.Helper()
		select {
		case m := <-in:
			if m.Term != term {
				t.Fatalf("term = %d, want %d", m.Term, term)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("frame %d was not delivered", term)
		}
	}
	expectNone := func(what string) {
		t.Helper()
		select {
		case m := <-in:
			t.Fatalf("%s: unexpected delivery %+v", what, m)
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err := write(frame(1, 1, 100)); err != nil {
		t.Fatal(err)
	}
	expect(1)
	// A replayed counter is dropped but keeps the connection usable. |
	// 重放的计数器会被丢弃，但连接仍可继续使用。
	if err := write(frame(1, 2, 100)); err != nil {
		t.Fatal(err)
	}
	expectNone("replay")
	if err := write(frame(1, 3, 101)); err != nil {
		t.Fatal(err)
	}
	expect(3)
	// Switching the sender on the live connection is rejected and closes it. |
	// 在活动连接上切换发送方会被拒绝并关闭连接。
	if err := write(frame(2, 4, 102)); err != nil {
		t.Fatal(err)
	}
	expectNone("sender switch")
	// A fresh connection may bind a different sender. | 新连接可以绑定不同的发送方。
	other, err := net.Dial("tcp", receiver.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	auth := &frameAuth{timestamp: time.Now().UnixNano(), counter: 200, incarnation: newIncarnation()}
	data, err := encodeStreamFrame([]Message{{
		Type: MsgHeartbeat, From: 2, To: 2, Group: 1, Term: 7,
	}}, secret, 1<<20, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Write(data); err != nil {
		t.Fatal(err)
	}
	expect(7)
}

// FuzzFrameDecode checks that arbitrary frame bytes never panic in either wire
// mode and that the per-group decoder rejects frames without a valid subkey
// instead of misparsing them. | FuzzFrameDecode 检查任意帧字节在两种线格式下都
// 不会 panic，且按组解码器会拒绝没有有效子密钥的帧而不是错误解析。
func FuzzFrameDecode(f *testing.F) {
	secret := []byte("0123456789abcdef")
	legacy, err := encodeHTTPFrame([]Message{{Type: MsgHeartbeat, From: 1, To: 2, Group: 3, Term: 1}})
	if err != nil {
		f.Fatal(err)
	}
	grouped, err := encodeHTTPFrameKeys(nil, []Message{{Type: MsgHeartbeat, From: 1, To: 2, Group: 3, Term: 1}},
		newFrameKeyring(secret, true), nil)
	if err != nil {
		f.Fatal(err)
	}
	stream, err := encodeStreamFrameKeys([]Message{{Type: MsgApp, From: 1, To: 2, Group: 3, Term: 1}},
		newFrameKeyring(secret, true), 1<<20, nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(legacy)
	f.Add(grouped)
	f.Add(stream)
	f.Add([]byte{})
	f.Add([]byte(httpFrameMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeHTTPFrame(data)
		_, _, _, _ = decodeFrameAuthMode(data, true)
		_, _, _ = decodeStreamFrameKeys(data, newFrameKeyring(secret, true), 1<<20)
		_, _, _ = decodeStreamFrameKeys(data, newFrameKeyring(nil, false), 1<<20)
	})
}

// TestGroupSecretsFrameIsolation verifies explicit per-group secrets isolate
// groups: a secret for one group cannot sign or verify another group's frames,
// unlisted groups fail closed, explicit secrets override derivation, and the
// caller's map and slices are copied. | TestGroupSecretsFrameIsolation 验证显式
// 按组密钥实现组隔离：某个组的密钥无法签发或验证另一个组的帧，未列出的组直接拒绝，
// 显式密钥覆盖派生，且调用方的 map 与切片会被复制。
func TestGroupSecretsFrameIsolation(t *testing.T) {
	master := []byte("master-secret-0123456789")
	secretA := []byte("group-a-secret-0123456789")
	secretB := []byte("group-b-secret-0123456789")
	secrets := map[GroupID][]byte{10: secretA, 20: secretB}
	ring, err := newFrameKeyringSecrets(nil, false, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if !ring.groupBound() || !ring.secured() {
		t.Fatal("GroupSecrets did not enable the group-bound secured mode")
	}
	key, err := ring.key(10)
	if err != nil || !bytes.Equal(key, secretA) {
		t.Fatalf("group 10 key = %x err=%v, want its explicit secret", key, err)
	}
	key, err = ring.key(20)
	if err != nil || !bytes.Equal(key, secretB) {
		t.Fatalf("group 20 key = %x err=%v, want its explicit secret", key, err)
	}
	if _, err := ring.key(30); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("unlisted group key error = %v, want ErrKeyNotFound", err)
	}
	// Mutating the caller's map and secret bytes cannot change frame keys. |
	// 修改调用方的 map 与密钥字节不会改变帧密钥。
	originalA := append([]byte(nil), secretA...)
	secrets[10][0] ^= 0xff
	delete(secrets, 20)
	if key, _ := ring.key(10); !bytes.Equal(key, originalA) {
		t.Fatal("caller mutation changed the group 10 key")
	}
	secrets[10][0] ^= 0xff
	if key, _ := ring.key(20); !bytes.Equal(key, secretB) {
		t.Fatal("caller map deletion removed the group 20 key")
	}

	msgs := []Message{{Type: MsgApp, From: 1, To: 2, Group: 10, Term: 1}}
	frame, err := encodeStreamFrameKeys(msgs, ring, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeStreamFrameKeys(frame, ring, 1<<20); err != nil {
		t.Fatalf("same-secret decode: %v", err)
	}
	// Another group's secret cannot verify this frame. | 另一个组的密钥无法验证该帧。
	swapped, err := newFrameKeyringSecrets(nil, false, map[GroupID][]byte{10: secretB, 20: secretA})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeStreamFrameKeys(frame, swapped, 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong group secret error = %v, want ErrCorrupt", err)
	}
	missing, err := newFrameKeyringSecrets(nil, false, map[GroupID][]byte{20: secretB})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeStreamFrameKeys(frame, missing, 1<<20); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("missing group error = %v, want ErrKeyNotFound", err)
	}
	// The sender cannot encode a group without a key. | 发送方无法编码没有密钥的组。
	if _, err := encodeStreamFrameKeys([]Message{{Type: MsgApp, From: 1, To: 2, Group: 30, Term: 1}},
		ring, 1<<20, nil); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("unlisted group encode error = %v, want ErrKeyNotFound", err)
	}
	// GroupSecrets implies the version 2 header even without DerivePerGroupKeys. |
	// 即使未启用 DerivePerGroupKeys，GroupSecrets 也隐含版本 2 帧头。
	httpFrame, err := encodeHTTPFrameKeys(nil, msgs, ring, nil)
	if err != nil {
		t.Fatal(err)
	}
	if httpFrame[4] != httpFrameVersionGroupKey {
		t.Fatalf("frame version = %d, want %d", httpFrame[4], httpFrameVersionGroupKey)
	}

	// A master plus explicit secrets: explicit wins, unlisted groups derive. |
	// 主密钥加显式组密钥：显式密钥优先，未列出的组使用派生密钥。
	hybrid, err := newFrameKeyringSecrets(master, false, map[GroupID][]byte{10: secretA})
	if err != nil {
		t.Fatal(err)
	}
	if key, _ := hybrid.key(10); !bytes.Equal(key, secretA) {
		t.Fatal("explicit group secret did not override derivation")
	}
	derived, err := hybrid.key(30)
	if err != nil || len(derived) != 32 || bytes.Equal(derived, master) {
		t.Fatalf("unlisted group key = %x err=%v, want an HKDF subkey", derived, err)
	}
	again, err := hybrid.key(30)
	if err != nil || !bytes.Equal(derived, again) {
		t.Fatal("derived key is not stable")
	}
	hybridFrame, err := encodeStreamFrameKeys([]Message{{Type: MsgApp, From: 1, To: 2, Group: 30, Term: 1}},
		hybrid, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeStreamFrameKeys(hybridFrame, hybrid, 1<<20); err != nil {
		t.Fatalf("derived-group decode: %v", err)
	}
	// Legacy mode is unchanged: a master-only keyring still writes version 1 and
	// uses the master directly for every group. | 旧模式不变：仅主密钥的密钥环仍写
	// 版本 1，并对所有组直接使用主密钥。
	legacy := newFrameKeyring(master, false)
	legacyFrame, err := encodeHTTPFrameKeys(nil, msgs, legacy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if legacyFrame[4] != httpFrameVersion {
		t.Fatalf("legacy frame version = %d, want %d", legacyFrame[4], httpFrameVersion)
	}
	if key, err := legacy.key(10); err != nil || !bytes.Equal(key, master) {
		t.Fatalf("legacy key = %x err=%v, want the master", key, err)
	}
}

// TestHTTPGroupSecretsSignature verifies the HTTP handler accepts only frames
// signed with the receiver's explicit secret for that group and rejects groups
// without a configured key. | TestHTTPGroupSecretsSignature 验证 HTTP 处理器只
// 接受用接收方该组显式密钥签名的帧，并拒绝没有配置密钥的组。
func TestHTTPGroupSecretsSignature(t *testing.T) {
	secretA := []byte("group-a-secret-0123456789")
	secretB := []byte("group-b-secret-0123456789")
	senderRing, err := newFrameKeyringSecrets(nil, false, map[GroupID][]byte{10: secretA, 20: secretB})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := NewHTTPTransport(HTTPTransportOptions{
		ID: 2, GroupSecrets: map[GroupID][]byte{10: secretA},
		// Signature selection only; freshness is covered separately. |
		// 仅验证签名选择；新鲜度由单独用例覆盖。
		FrameMaxAge: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	got := make(chan Message, 1)
	if err := tr.Start(func(m Message) { got <- m }); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(tr.Handler())
	defer srv.Close()
	post := func(frame []byte, key []byte) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+defaultHTTPPath, bytes.NewReader(frame))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(httpSignatureHead, signFrame(key, frame))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	frame := func(group GroupID) []byte {
		t.Helper()
		data, err := encodeHTTPFrameKeys(nil, []Message{{
			Type: MsgHeartbeat, From: 1, To: 2, Group: group, Term: 1,
		}}, senderRing, nil)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if code := post(frame(10), secretA); code != http.StatusNoContent {
		t.Fatalf("matching secret status = %d, want 204", code)
	}
	select {
	case m := <-got:
		if m.Group != 10 {
			t.Fatalf("delivered group = %d", m.Group)
		}
	case <-time.After(time.Second):
		t.Fatal("group 10 frame not delivered")
	}
	// The receiver has no key for group 20. | 接收方没有 20 组密钥。
	if code := post(frame(20), secretB); code != http.StatusBadRequest {
		t.Fatalf("missing group status = %d, want 400", code)
	}
	// Group 10 signed with the other group's secret. | 用另一个组的密钥为 10 组签名。
	if code := post(frame(10), secretB); code != http.StatusUnauthorized {
		t.Fatalf("wrong group secret status = %d, want 401", code)
	}
}

// TestGroupSecretsValidation verifies constructor validation for explicit group
// secrets on every transport. | TestGroupSecretsValidation 验证所有传输对显式组
// 密钥的构造校验。
func TestGroupSecretsValidation(t *testing.T) {
	for name, secrets := range map[string]map[GroupID][]byte{
		"empty": {1: nil},
		"short": {1: []byte("short")},
	} {
		if _, err := NewTCPTransport(TCPTransportOptions{
			ListenAddr: "127.0.0.1:0", GroupSecrets: secrets,
		}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s TCP error = %v, want ErrInvalidConfig", name, err)
		}
		if _, err := NewHTTPTransport(HTTPTransportOptions{
			ID: 1, GroupSecrets: secrets,
		}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s HTTP error = %v, want ErrInvalidConfig", name, err)
		}
		if _, err := NewRDMATransport(RDMATransportOptions{
			ListenAddr: "127.0.0.1:0", GroupSecrets: secrets,
		}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s RDMA error = %v, want ErrInvalidConfig", name, err)
		}
	}
	good := map[GroupID][]byte{1: []byte("group-1-secret-0123456789")}
	tcp, err := NewTCPTransport(TCPTransportOptions{ListenAddr: "127.0.0.1:0", GroupSecrets: good})
	if err != nil {
		t.Fatalf("GroupSecrets-only TCP transport: %v", err)
	}
	_ = tcp.Close()
	httpTr, err := NewHTTPTransport(HTTPTransportOptions{ID: 1, GroupSecrets: good})
	if err != nil {
		t.Fatalf("GroupSecrets-only HTTP transport: %v", err)
	}
	_ = httpTr.Close()
	tcpAge, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", GroupSecrets: good, FrameMaxAge: time.Minute,
	})
	if err != nil {
		t.Fatalf("GroupSecrets-only FrameMaxAge transport: %v", err)
	}
	_ = tcpAge.Close()
	// DerivePerGroupKeys still requires a master secret to derive from. |
	// DerivePerGroupKeys 仍需要可派生的主密钥。
	if _, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", GroupSecrets: good, DerivePerGroupKeys: true,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("derive without master error = %v, want ErrInvalidConfig", err)
	}
	if rdmaTr, err := NewRDMATransport(RDMATransportOptions{
		ListenAddr: "127.0.0.1:0", GroupSecrets: good,
	}); err != nil && !errors.Is(err, ErrUnsupported) {
		t.Fatalf("GroupSecrets-only RDMA error = %v", err)
	} else if rdmaTr != nil {
		_ = rdmaTr.Close()
	}
}

// TestTCPGroupSecretsIsolation verifies end-to-end TCP isolation between two
// groups with different explicit secrets and that a missing group key fails
// closed. | TestTCPGroupSecretsIsolation 验证两个使用不同显式密钥的组在 TCP 上
// 端到端隔离，以及缺失组密钥时直接失败。
func TestTCPGroupSecretsIsolation(t *testing.T) {
	secretA := []byte("group-a-secret-0123456789")
	secretB := []byte("group-b-secret-0123456789")
	newPair := func(t *testing.T, senderSecrets, receiverSecrets map[GroupID][]byte) (*TCPTransport, *TCPTransport, chan Message) {
		t.Helper()
		receiver, err := NewTCPTransport(TCPTransportOptions{
			ListenAddr: "127.0.0.1:0", GroupSecrets: receiverSecrets,
		})
		if err != nil {
			t.Fatal(err)
		}
		sender, err := NewTCPTransport(TCPTransportOptions{
			ListenAddr: "127.0.0.1:0", GroupSecrets: senderSecrets,
		})
		if err != nil {
			receiver.Close()
			t.Fatal(err)
		}
		in := make(chan Message, 2)
		if err := receiver.Start(func(m Message) { in <- m }); err != nil {
			t.Fatal(err)
		}
		if err := sender.Start(func(Message) {}); err != nil {
			t.Fatal(err)
		}
		sender.UpdatePeer(2, receiver.Addr())
		return sender, receiver, in
	}
	expect := func(t *testing.T, in chan Message, group GroupID) {
		t.Helper()
		select {
		case m := <-in:
			if m.Group != group {
				t.Fatalf("delivered group = %d, want %d", m.Group, group)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("group %d frame not delivered", group)
		}
	}
	expectNone := func(t *testing.T, in chan Message, what string) {
		t.Helper()
		select {
		case m := <-in:
			t.Fatalf("%s: unexpected delivery %+v", what, m)
		case <-time.After(300 * time.Millisecond):
		}
	}

	sender, receiver, in := newPair(t,
		map[GroupID][]byte{10: secretA},
		map[GroupID][]byte{10: secretA})
	defer sender.Close()
	defer receiver.Close()
	if err := sender.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Group: 10, Term: 1},
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, in, 10)

	// A different secret for the same group cannot authenticate. |
	// 同一组使用不同密钥无法通过认证。
	sender2, receiver2, in2 := newPair(t,
		map[GroupID][]byte{10: secretB},
		map[GroupID][]byte{10: secretA})
	defer sender2.Close()
	defer receiver2.Close()
	if err := sender2.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Group: 10, Term: 1},
	}); err != nil {
		t.Fatal(err)
	}
	expectNone(t, in2, "wrong group secret")

	// A receiver without the group's key rejects the frame. | 接收方缺少组密钥时拒绝该帧。
	sender3, receiver3, in3 := newPair(t,
		map[GroupID][]byte{10: secretA, 20: secretB},
		map[GroupID][]byte{10: secretA})
	defer sender3.Close()
	defer receiver3.Close()
	if err := sender3.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Group: 20, Term: 1},
	}); err != nil {
		t.Fatal(err)
	}
	expectNone(t, in3, "missing receiver group key")

	// The sender itself fails closed for a group without a key. | 发送方对没有密钥的组
	// 直接失败。
	sender4, receiver4, _ := newPair(t,
		map[GroupID][]byte{10: secretA},
		map[GroupID][]byte{10: secretA})
	defer sender4.Close()
	defer receiver4.Close()
	if err := sender4.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Group: 20, Term: 1},
	}); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("send without group key error = %v, want ErrKeyNotFound", err)
	}
}

// TestNodeHostTCPGroupsGroupSecrets runs two NodeHost groups over one shared TCP
// transport keyed only by explicit per-group secrets (no master secret). |
// TestNodeHostTCPGroupsGroupSecrets 在仅使用显式按组密钥（无主密钥）的共享 TCP
// 传输上运行两个 NodeHost 组。
func TestNodeHostTCPGroupsGroupSecrets(t *testing.T) {
	const size = 3
	secrets := map[GroupID][]byte{
		300: []byte("group-300-secret-012345678"),
		400: []byte("group-400-secret-012345678"),
	}
	transports := make([]*TCPTransport, size)
	peers := make([]Peer, size)
	for i := 0; i < size; i++ {
		tr, err := NewTCPTransport(TCPTransportOptions{
			ListenAddr: "127.0.0.1:0", Queue: 256, GroupSecrets: secrets,
		})
		if err != nil {
			t.Fatal(err)
		}
		transports[i] = tr
		peers[i] = Peer{ID: NodeID(i + 1), Addr: tr.Addr()}
	}
	states := make([]*hostState, size)
	for i := 0; i < size; i++ {
		states[i] = newHostState(NodeID(i+1), transports[i])
		states[i].startHost(t)
		for _, group := range []GroupID{300, 400} {
			startGroup(t, states[i].host, group, peers)
		}
	}
	defer func() {
		for _, s := range states {
			if s.host != nil {
				_ = s.host.Close()
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res1 := proposeGroup(t, states, 300, []byte("k=300"))
	res2 := proposeGroup(t, states, 400, []byte("k=400"))
	for _, s := range states {
		if err := s.host.WaitApplied(ctx, 300, res1.Index); err != nil {
			t.Fatalf("host %d group 300: %v", s.id, err)
		}
		if err := s.host.WaitApplied(ctx, 400, res2.Index); err != nil {
			t.Fatalf("host %d group 400: %v", s.id, err)
		}
		if got := s.fsms[300].value("k"); got != "300" {
			t.Fatalf("host %d group 300 k = %q", s.id, got)
		}
		if got := s.fsms[400].value("k"); got != "400" {
			t.Fatalf("host %d group 400 k = %q", s.id, got)
		}
	}
}

// TestNodeHostTCPGroupsPerGroupKeys runs two NodeHost groups over TCP with
// per-group frame keys and verifies the group sink path and proposals. |
// TestNodeHostTCPGroupsPerGroupKeys 在启用按组帧密钥的 TCP 上运行两个 NodeHost
// 组，验证组 sink 路径与提案。
func TestNodeHostTCPGroupsPerGroupKeys(t *testing.T) {
	const size = 3
	secret := []byte("0123456789abcdef")
	transports := make([]*TCPTransport, size)
	peers := make([]Peer, size)
	for i := 0; i < size; i++ {
		tr, err := NewTCPTransport(TCPTransportOptions{
			ListenAddr: "127.0.0.1:0", Queue: 256,
			SharedSecret: secret, DerivePerGroupKeys: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		transports[i] = tr
		peers[i] = Peer{ID: NodeID(i + 1), Addr: tr.Addr()}
	}
	states := make([]*hostState, size)
	for i := 0; i < size; i++ {
		states[i] = newHostState(NodeID(i+1), transports[i])
		states[i].startHost(t)
		for _, group := range []GroupID{100, 200} {
			startGroup(t, states[i].host, group, peers)
		}
	}
	defer func() {
		for _, s := range states {
			if s.host != nil {
				_ = s.host.Close()
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res1 := proposeGroup(t, states, 100, []byte("x=group"))
	res2 := proposeGroup(t, states, 200, []byte("y=group"))
	for _, s := range states {
		if err := s.host.WaitApplied(ctx, 100, res1.Index); err != nil {
			t.Fatalf("host %d group 100: %v", s.id, err)
		}
		if err := s.host.WaitApplied(ctx, 200, res2.Index); err != nil {
			t.Fatalf("host %d group 200: %v", s.id, err)
		}
		if got := s.fsms[100].value("x"); got != "group" {
			t.Fatalf("host %d group 100 x = %q", s.id, got)
		}
		if got := s.fsms[200].value("y"); got != "group" {
			t.Fatalf("host %d group 200 y = %q", s.id, got)
		}
	}
}
