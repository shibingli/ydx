package raft

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// endlessReader produces bytes forever and counts them. | endlessReader 无限产生
// 字节并计数。
type endlessReader struct {
	reads atomic.Int64
}

func (r *endlessReader) Read(p []byte) (int, error) {
	r.reads.Add(int64(len(p)))
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

func (r *endlessReader) Close() error { return nil }

// fixedResponseTransport returns one prepared response for every request. |
// fixedResponseTransport 为每个请求返回一份预置响应。
type fixedResponseTransport struct {
	body io.ReadCloser
}

func (t *fixedResponseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusNoContent,
		Header:     make(http.Header),
		Body:       t.body,
	}, nil
}

// TestFrameKeyringWipeFailsClosed verifies wiping zeroes shared, group and
// derived material and that every later key lookup is rejected instead of
// falling back to an unsigned frame. | TestFrameKeyringWipeFailsClosed 验证擦除
// 会清零共享、组与派生材料，且之后每次密钥查询都被拒绝，而不是回退到无签名帧。
func TestFrameKeyringWipeFailsClosed(t *testing.T) {
	ring, err := newFrameKeyringSecrets(
		[]byte("shared-secret-0123456789"), true,
		map[GroupID][]byte{7: []byte("group-seven-secret-0123")})
	if err != nil {
		t.Fatal(err)
	}
	msgs := []Message{{Type: MsgApp, From: 1, To: 2, Group: 8, Term: 3}}
	if _, err := ring.key(8); err != nil {
		t.Fatal(err)
	}
	frame, err := encodeHTTPFrameKeys(nil, msgs, ring, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ring.derived) == 0 {
		t.Fatal("derived group key was not cached")
	}
	ring.wipe()
	if ring.master != nil {
		t.Fatal("shared secret survived wipe")
	}
	if len(ring.groupSecrets) != 0 || ring.groupSecrets != nil {
		t.Fatal("group secrets survived wipe")
	}
	if len(ring.derived) != 0 || ring.derived != nil {
		t.Fatal("derived keys survived wipe")
	}
	if !ring.secured() {
		t.Fatal("wiped keyring reports insecure instead of failing closed")
	}
	if _, err := ring.keyForFrame(frame); err == nil {
		t.Fatal("wiped keyring accepted a frame")
	}
	if err := ring.checkGroup(7); err == nil {
		t.Fatal("wiped keyring accepted a group")
	}
	if _, err := encodeStreamFrameKeys(msgs, ring, 1<<20, nil); err == nil {
		t.Fatal("wiped keyring signed a stream frame")
	}
	if _, err := ring.key(7); err == nil {
		t.Fatal("wiped keyring returned a key")
	}
}

// TestTransportsWipeKeysOnClose verifies both transports zero their key
// material after their loops stop and that a closed transport stays stopped. |
// TestTransportsWipeKeysOnClose 验证两种传输在协程停止后清零密钥材料，且已关闭传输
// 保持停止。
func TestTransportsWipeKeysOnClose(t *testing.T) {
	secret := []byte("shared-secret-0123456789")
	tcp, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr: "127.0.0.1:0", SharedSecret: secret, DerivePerGroupKeys: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	if tcp.keys == nil || !tcp.keys.wiped || tcp.keys.master != nil {
		t.Fatal("TCP transport did not wipe its keyring")
	}
	if err := tcp.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2}}); err == nil {
		t.Fatal("closed TCP transport accepted a send")
	}

	httpTransport, err := NewHTTPTransport(HTTPTransportOptions{
		ID: 1, SharedSecret: secret, DerivePerGroupKeys: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := httpTransport.Close(); err != nil {
		t.Fatal(err)
	}
	if httpTransport.keys == nil || !httpTransport.keys.wiped || httpTransport.keys.master != nil {
		t.Fatal("HTTP transport did not wipe its keyring")
	}
	if err := httpTransport.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2}}); err == nil {
		t.Fatal("closed HTTP transport accepted a send")
	}
}

// TestHTTPTransportRejectsRedirect verifies a compromised peer cannot bounce an
// authenticated frame to a third-party address. | TestHTTPTransportRejectsRedirect
// 验证失陷对端无法把已认证帧引向第三方地址。
func TestHTTPTransportRejectsRedirect(t *testing.T) {
	var targetHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	tr, err := NewHTTPTransport(HTTPTransportOptions{
		ID: 1, SharedSecret: []byte("shared-secret-0123456789"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if tr.client.CheckRedirect == nil {
		t.Fatal("transport client has no redirect policy")
	}
	req, _ := http.NewRequest(http.MethodPost, redirector.URL, nil)
	if err := tr.client.CheckRedirect(req, nil); err != http.ErrUseLastResponse {
		t.Fatalf("CheckRedirect = %v, want ErrUseLastResponse", err)
	}
	if err := tr.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	tr.UpdatePeer(2, redirector.URL)
	if err := tr.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for tr.Drops() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times", targetHits.Load())
	}
	if tr.Drops() == 0 {
		t.Fatal("redirect was not counted as a failed post")
	}
}

// TestHTTPTransportLimitsResponseBody verifies a peer that streams an endless
// response cannot make the sender read or buffer without bound. |
// TestHTTPTransportLimitsResponseBody 验证无限流响应的对端无法让发送方无界读取或
// 缓存。
func TestHTTPTransportLimitsResponseBody(t *testing.T) {
	body := &endlessReader{}
	tr, err := NewHTTPTransport(HTTPTransportOptions{
		ID: 1, SharedSecret: []byte("shared-secret-0123456789"),
		Client: &http.Client{Transport: &fixedResponseTransport{body: body}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := tr.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	tr.UpdatePeer(2, "127.0.0.1:1")
	if err := tr.Send(context.Background(), []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}); err != nil {
		t.Fatal(err)
	}
	// Wait until the bounded drain finishes; the post itself succeeds because the
	// status is 2xx, so the observable signal is the read count, not a drop. |
	// 等待有界读取结束；状态为 2xx 时 post 本身成功，因此可观察信号是读取计数而非丢弃。
	deadline := time.Now().Add(3 * time.Second)
	for body.reads.Load() < maxHTTPResponseBytes && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := body.reads.Load(); got > maxHTTPResponseBytes {
		t.Fatalf("read %d response bytes, want <= %d", got, maxHTTPResponseBytes)
	}
	if got := body.reads.Load(); got == 0 {
		t.Fatal("response body was not drained at all")
	}
}

// newTransferTestNode builds a minimal leader for remote transfer validation. |
// newTransferTestNode 为远端转移校验构建一个最小领导者。
func newTransferTestNode(t *testing.T) *Node {
	t.Helper()
	log, err := newLog(nil, []Entry{{Index: 1, Term: 1, Type: EntryNormal}})
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		id: 1, state: StateLeader, term: 1, log: log,
		conf:    newMembership([]NodeID{1, 2, 3}, nil, nil),
		metrics: newMetrics(),
		progress: map[NodeID]*progress{
			1: newProgress(2, 4, 1<<20),
			2: newProgress(2, 4, 1<<20),
			3: newProgress(2, 4, 1<<20),
		},
		electionTimeout: 10,
		tickInterval:    100 * time.Millisecond,
	}
	for id, pr := range n.progress {
		if id != n.id {
			pr.match = 1
			pr.next = 2
		}
	}
	return n
}

// TestTransferLeaderRemoteRequestValidation verifies forged, misaddressed and
// rate-limited remote transfer requests cannot start or restart a transfer
// while the explicit API path stays unchanged. | TestTransferLeaderRemoteRequestValidation
// 验证伪造、错址与超频的远端转移请求无法启动或重启转移，而显式 API 路径保持不变。
func TestTransferLeaderRemoteRequestValidation(t *testing.T) {
	n := newTransferTestNode(t)
	defer remoteTransferLimit.Delete(n)
	// A learner is not a voter and cannot request a transfer. | 学习者不是投票成员，
	// 不能请求转移。
	n.handleTransferMessage(&Message{Type: MsgTransferLeader, From: 4, To: 1, Term: 1})
	if n.leadTransferee != 0 {
		t.Fatal("learner started a transfer")
	}
	// A frame addressed to another node is ignored. | 发往其它节点的帧被忽略。
	n.handleTransferMessage(&Message{Type: MsgTransferLeader, From: 2, To: 9, Term: 1})
	if n.leadTransferee != 0 {
		t.Fatal("misaddressed request started a transfer")
	}
	// A stale term is ignored. | 过期任期被忽略。
	n.handleTransferMessage(&Message{Type: MsgTransferLeader, From: 2, To: 1, Term: 0})
	if n.leadTransferee != 0 {
		t.Fatal("stale request started a transfer")
	}
	// A legitimate voter starts one transfer. | 合法投票成员启动一次转移。
	n.handleTransferMessage(&Message{Type: MsgTransferLeader, From: 2, To: 1, Term: 1})
	if n.leadTransferee != 2 {
		t.Fatalf("transferee = %d, want 2", n.leadTransferee)
	}
	// A second request while one is in flight is ignored. | 在途转移期间的第二个请求
	// 被忽略。
	n.handleTransferMessage(&Message{Type: MsgTransferLeader, From: 3, To: 1, Term: 1})
	if n.leadTransferee != 2 {
		t.Fatalf("in-flight transfer changed to %d", n.leadTransferee)
	}
	n.abortTransfer(ErrTimeout)
	// A request inside the cooldown is rate limited even after the transfer
	// aborts, so one voter cannot repeatedly stall proposals. | 冷却期内的请求即使
	// 转移已中止也受限，使单个投票成员无法反复阻塞提案。
	n.handleTransferMessage(&Message{Type: MsgTransferLeader, From: 3, To: 1, Term: 1})
	if n.leadTransferee != 0 {
		t.Fatalf("rate-limited request started a transfer to %d", n.leadTransferee)
	}
	// Once the cooldown window has elapsed a legitimate request works again. |
	// 冷却窗口过去后，合法请求可以再次生效。
	if entry, ok := remoteTransferLimit.Load(n); ok {
		entry.(*transferRequestStamp).at = time.Now().Add(-time.Hour)
	}
	n.handleTransferMessage(&Message{Type: MsgTransferLeader, From: 3, To: 1, Term: 1})
	if n.leadTransferee != 3 {
		t.Fatalf("transferee after cooldown = %d, want 3", n.leadTransferee)
	}
}
