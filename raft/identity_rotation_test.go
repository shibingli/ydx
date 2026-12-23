package raft

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// mustIdentityKeyPair returns one fresh X25519 private/public pair. |
// mustIdentityKeyPair 返回一对新的 X25519 私钥/公钥。
func mustIdentityKeyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	return key.Bytes(), key.PublicKey().Bytes()
}

// waitIdentityMessage waits for one delivered message. | waitIdentityMessage
// 等待一条投递消息。
func waitIdentityMessage(t *testing.T, ch <-chan Message, within time.Duration) Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(within):
		t.Fatal("message was not delivered")
		return Message{}
	}
}

// TestPeerIdentityEpochRotationKeepsFramesVerifiable verifies that an
// epoch-only rotation is transparent: the receiver installs the same public
// key with a new epoch and both old in-flight frames and new-epoch frames
// verify because the frame-carried epoch is only the HKDF salt. |
// TestPeerIdentityEpochRotationKeepsFramesVerifiable 验证仅轮换 epoch 是对端透明
// 的：接收方用新 epoch 安装同一公钥后，旧在途帧与新 epoch 帧都能通过校验，因为帧
// 携带的 epoch 只是 HKDF 盐。
func TestPeerIdentityEpochRotationKeepsFramesVerifiable(t *testing.T) {
	privs, pubs, rings := identityFixture(t, 2)
	msg := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 3}}
	oldFrame, err := encodeStreamFrameBatchesKeys([][]Message{msg}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatalf("encode old epoch frame: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(oldFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("baseline frame rejected: %v", err)
	}
	// The receiver records the same public key under a new epoch. |
	// 接收方用新 epoch 记录同一公钥。
	if err := rings[2].updatePeer(1, pubs[1], 8); err != nil {
		t.Fatalf("update peer epoch: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(oldFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("in-flight old-epoch frame rejected after epoch update: %v", err)
	}
	// The sender rotates only its epoch and keeps the key pair. |
	// 发送方仅轮换 epoch，保持密钥对不变。
	if err := rings[1].rotateLocal(privs[1], 8); err != nil {
		t.Fatalf("rotate local epoch: %v", err)
	}
	newFrame, err := encodeStreamFrameBatchesKeys([][]Message{msg}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatalf("encode new epoch frame: %v", err)
	}
	meta, err := parseFrameMeta(newFrame[4:])
	if err != nil {
		t.Fatalf("parse new frame: %v", err)
	}
	if meta.epoch != 8 {
		t.Fatalf("outbound epoch = %d, want 8", meta.epoch)
	}
	if _, _, err := decodeStreamFrameKeys(newFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("new-epoch frame rejected: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(oldFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("old-epoch frame rejected after sender rotation: %v", err)
	}
}

// TestPeerIdentityPeerKeyReplacementFailsClosed verifies that replacing a
// peer's public key invalidates frames signed by the old key until UpdatePeer
// installs the new key, and that malformed inputs fail with ErrInvalidConfig. |
// TestPeerIdentityPeerKeyReplacementFailsClosed 验证替换对端公钥后旧密钥签发的帧
// 在安装新公钥前失败关闭，且畸形输入以 ErrInvalidConfig 失败。
func TestPeerIdentityPeerKeyReplacementFailsClosed(t *testing.T) {
	_, _, rings := identityFixture(t, 2)
	msg := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 4}}
	oldFrame, err := encodeStreamFrameBatchesKeys([][]Message{msg}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatalf("encode old key frame: %v", err)
	}
	newPriv, newPub := mustIdentityKeyPair(t)
	if err := rings[2].updatePeer(1, newPub, 9); err != nil {
		t.Fatalf("install new peer key: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(oldFrame, rings[2], 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("old-key frame error = %v, want ErrCorrupt", err)
	}
	if err := rings[1].rotateLocal(newPriv, 9); err != nil {
		t.Fatalf("rotate local key: %v", err)
	}
	newFrame, err := encodeStreamFrameBatchesKeys([][]Message{msg}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatalf("encode new key frame: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(newFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("new-key frame rejected: %v", err)
	}
	cases := []struct {
		name string
		call func() error
	}{
		{"short-peer", func() error { return rings[2].updatePeer(1, newPub[:31], 9) }},
		{"zero-peer", func() error { return rings[2].updatePeer(0, newPub, 9) }},
		{"local-peer", func() error { return rings[2].updatePeer(2, newPub, 9) }},
		{"short-private", func() error { return rings[1].rotateLocal([]byte("short"), 9) }},
		{"zero-local", func() error { return rings[1].updatePeer(0, newPub, 9) }},
	}
	for _, tc := range cases {
		if err := tc.call(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("%s error = %v, want ErrInvalidConfig", tc.name, err)
		}
	}
	// A keyring without identity rejects every mutation explicitly. |
	// 未配置身份的密钥环显式拒绝所有变更。
	plain := newFrameKeyring(nil, false)
	if err := plain.updatePeer(1, newPub, 1); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("plain updatePeer error = %v", err)
	}
	if err := plain.rotateLocal(newPriv, 1); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("plain rotateLocal error = %v", err)
	}
	if err := plain.revokePeer(1); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("plain revokePeer error = %v", err)
	}
}

// TestPeerIdentityRevokeRejectsInboundAndOutbound verifies revocation removes
// the inbound key (ErrKeyNotFound), refuses outbound signing for the revoked
// destination, and is reported when repeated. |
// TestPeerIdentityRevokeRejectsInboundAndOutbound 验证撤销会删除入站密钥
// （ErrKeyNotFound）、拒绝对该目的方签发帧，并在重复撤销时报告。
func TestPeerIdentityRevokeRejectsInboundAndOutbound(t *testing.T) {
	_, pubs, rings := identityFixture(t, 2)
	inFrame, err := encodeStreamFrameBatchesKeys(
		[][]Message{{{Type: MsgHeartbeat, From: 1, To: 2, Term: 5}}}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatalf("encode inbound frame: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(inFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("baseline frame rejected: %v", err)
	}
	if err := rings[2].revokePeer(1); err != nil {
		t.Fatalf("revoke peer: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(inFrame, rings[2], 1<<20); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("revoked inbound frame error = %v, want ErrKeyNotFound", err)
	}
	if err := rings[2].checkPeer(1); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("checkPeer error = %v, want ErrKeyNotFound", err)
	}
	if _, err := rings[2].frameKey(1, 0, 7); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("frameKey error = %v, want ErrKeyNotFound", err)
	}
	outFrame, err := encodeStreamFrameBatchesKeys(
		[][]Message{{{Type: MsgHeartbeat, From: 2, To: 1, Term: 5}}}, rings[2], 1<<20, nil)
	if outFrame != nil || !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("outbound encode = %d bytes, %v; want ErrKeyNotFound", len(outFrame), err)
	}
	if err := rings[2].revokePeer(1); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("second revoke error = %v, want ErrKeyNotFound", err)
	}
	// Reinstalling the key restores delivery, including for the old frame. |
	// 重新安装公钥后恢复投递，旧帧同样可验证。
	if err := rings[2].updatePeer(1, pubs[1], 7); err != nil {
		t.Fatalf("reinstall peer key: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(inFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("frame rejected after reinstall: %v", err)
	}
}

// TestPeerIdentityRotationConcurrentWithFrames exercises concurrent epoch
// rotation, peer updates and frame encode/decode under the race detector. An
// epoch-only rotation must never break delivery. |
// TestPeerIdentityRotationConcurrentWithFrames 在竞态检测器下并发执行 epoch 轮换、
// 对端更新与帧编解码。仅轮换 epoch 绝不能破坏投递。
func TestPeerIdentityRotationConcurrentWithFrames(t *testing.T) {
	privs, pubs, rings := identityFixture(t, 2)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			frame, err := encodeStreamFrameBatchesKeys(
				[][]Message{{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}}, rings[1], 1<<20, nil)
			if err != nil {
				t.Errorf("concurrent encode: %v", err)
				return
			}
			if _, _, err := decodeStreamFrameKeys(frame, rings[2], 1<<20); err != nil {
				t.Errorf("concurrent decode: %v", err)
				return
			}
		}
	}()
	for i := uint64(1); i <= 500; i++ {
		if err := rings[1].rotateLocal(privs[1], i); err != nil {
			t.Fatalf("concurrent rotate: %v", err)
		}
		if err := rings[2].updatePeer(1, pubs[1], i); err != nil {
			t.Fatalf("concurrent peer update: %v", err)
		}
	}
	close(stop)
	wg.Wait()
}

// TestTCPTransportOnlineIdentityRotation verifies epoch rotation, key
// replacement, revocation and Close behavior through the public TCP
// transport API. | TestTCPTransportOnlineIdentityRotation 通过公共 TCP 传输 API
// 验证 epoch 轮换、密钥替换、撤销与 Close 行为。
func TestTCPTransportOnlineIdentityRotation(t *testing.T) {
	privs, pubs, _ := rdmaIdentityFixture(t, 2, 1)
	newTransport := func(local NodeID) *TCPTransport {
		t.Helper()
		tr, err := NewTCPTransport(TCPTransportOptions{
			ListenAddr:   "127.0.0.1:0",
			PeerIdentity: rdmaIdentityConfig(local, privs, pubs, 1),
			FrameMaxAge:  time.Minute,
		})
		if err != nil {
			t.Fatalf("node %d transport: %v", local, err)
		}
		return tr
	}
	receiver := newTransport(2)
	defer receiver.Close()
	sender := newTransport(1)
	defer sender.Close()
	in := make(chan Message, 8)
	if err := receiver.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	if err := sender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	sender.UpdatePeer(2, receiver.Addr())
	send := func(term uint64) {
		t.Helper()
		if err := sender.Send(context.Background(), []Message{
			{Type: MsgHeartbeat, From: 1, To: 2, Term: term},
		}); err != nil {
			t.Fatalf("Send term %d: %v", term, err)
		}
		m := waitIdentityMessage(t, in, 3*time.Second)
		if m.Term != term {
			t.Fatalf("delivered term %d, want %d", m.Term, term)
		}
	}
	send(1)
	if err := sender.RotateLocalIdentity(privs[1], 2); err != nil {
		t.Fatalf("rotate local epoch: %v", err)
	}
	if err := receiver.UpdatePeerIdentity(1, pubs[1], 2); err != nil {
		t.Fatalf("update peer epoch: %v", err)
	}
	send(2)
	newPriv, newPub := mustIdentityKeyPair(t)
	if err := sender.RotateLocalIdentity(newPriv, 3); err != nil {
		t.Fatalf("rotate local key: %v", err)
	}
	if err := receiver.UpdatePeerIdentity(1, newPub, 3); err != nil {
		t.Fatalf("install new peer key: %v", err)
	}
	send(3)
	if err := sender.UpdatePeerIdentity(2, []byte("short"), 4); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("short public key error = %v, want ErrInvalidConfig", err)
	}
	if err := sender.RotateLocalIdentity([]byte("short"), 4); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("short private key error = %v, want ErrInvalidConfig", err)
	}
	if err := sender.RevokePeer(9); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("revoke unknown error = %v, want ErrKeyNotFound", err)
	}
	if err := sender.RevokePeer(2); err != nil {
		t.Fatalf("revoke destination: %v", err)
	}
	if err := sender.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Term: 4},
	}); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Send to revoked peer error = %v, want ErrKeyNotFound", err)
	}
	if err := sender.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := sender.UpdatePeerIdentity(2, pubs[2], 5); !errors.Is(err, ErrStopped) {
		t.Fatalf("update after Close error = %v, want ErrStopped", err)
	}
	if err := sender.RotateLocalIdentity(privs[1], 5); !errors.Is(err, ErrStopped) {
		t.Fatalf("rotate after Close error = %v, want ErrStopped", err)
	}
	if err := sender.RevokePeer(2); !errors.Is(err, ErrStopped) {
		t.Fatalf("revoke after Close error = %v, want ErrStopped", err)
	}
}

// TestHTTPTransportOnlineIdentityRotation verifies the HTTP transport rotation
// API, inbound revocation through the real Handler, outbound refusal and Close
// behavior. | TestHTTPTransportOnlineIdentityRotation 验证 HTTP 传输轮换 API、
// 经过真实 Handler 的入站撤销、出站拒绝与 Close 行为。
func TestHTTPTransportOnlineIdentityRotation(t *testing.T) {
	privs, pubs, _ := rdmaIdentityFixture(t, 2, 1)
	newTransport := func(local NodeID) *HTTPTransport {
		t.Helper()
		tr, err := NewHTTPTransport(HTTPTransportOptions{
			PeerIdentity: rdmaIdentityConfig(local, privs, pubs, 1),
			FrameMaxAge:  -1,
		})
		if err != nil {
			t.Fatalf("node %d transport: %v", local, err)
		}
		return tr
	}
	receiver := newTransport(2)
	defer receiver.Close()
	sender := newTransport(1)
	defer sender.Close()
	srv := httptest.NewServer(receiver.Handler())
	defer srv.Close()
	in := make(chan Message, 8)
	if err := receiver.Start(func(m Message) { in <- m }); err != nil {
		t.Fatal(err)
	}
	if err := sender.Start(func(Message) {}); err != nil {
		t.Fatal(err)
	}
	sender.UpdatePeer(2, srv.URL)
	send := func(term uint64) {
		t.Helper()
		if err := sender.Send(context.Background(), []Message{
			{Type: MsgHeartbeat, From: 1, To: 2, Term: term},
		}); err != nil {
			t.Fatalf("Send term %d: %v", term, err)
		}
		m := waitIdentityMessage(t, in, 3*time.Second)
		if m.Term != term {
			t.Fatalf("delivered term %d, want %d", m.Term, term)
		}
	}
	send(1)
	if err := sender.RotateLocalIdentity(privs[1], 2); err != nil {
		t.Fatalf("rotate local epoch: %v", err)
	}
	if err := receiver.UpdatePeerIdentity(1, pubs[1], 2); err != nil {
		t.Fatalf("update peer epoch: %v", err)
	}
	send(2)
	// Revocation must reject a genuine frame at the inbound HTTP Handler. |
	// 撤销必须在入站 HTTP Handler 拒绝真实帧。
	rawRing := rdmaIdentityRing(t, 1, privs, pubs, nil, 2)
	postFrame := func() int {
		t.Helper()
		frame, err := encodeHTTPFrameBatchesKeys(nil,
			[][]Message{{{Type: MsgHeartbeat, From: 1, To: 2, Term: 6}}}, rawRing, nil)
		if err != nil {
			t.Fatalf("encode raw frame: %v", err)
		}
		key, err := rawRing.keyForOutboundFrame(frame)
		if err != nil {
			t.Fatalf("select raw frame key: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+defaultHTTPPath, bytes.NewReader(frame))
		if err != nil {
			t.Fatalf("build raw request: %v", err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(httpSignatureHead, signFrame(key, frame))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post raw frame: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := postFrame(); code != http.StatusNoContent {
		t.Fatalf("baseline post status = %d, want 204", code)
	}
	if err := receiver.RevokePeer(1); err != nil {
		t.Fatalf("revoke inbound peer: %v", err)
	}
	if code := postFrame(); code != http.StatusBadRequest {
		t.Fatalf("revoked post status = %d, want 400", code)
	}
	if err := receiver.UpdatePeerIdentity(1, pubs[1], 2); err != nil {
		t.Fatalf("reinstall inbound peer: %v", err)
	}
	if code := postFrame(); code != http.StatusNoContent {
		t.Fatalf("reinstalled post status = %d, want 204", code)
	}
	// Drain the raw posts so the next delivery check observes the new frame. |
	// 清空原始 POST 的投递，使下一次投递检查看到新帧。
	for {
		select {
		case <-in:
			continue
		default:
		}
		break
	}
	// Outbound signing for a revoked destination fails in Send. |
	// 为已撤销目的方签发帧会在 Send 失败。
	if err := sender.RevokePeer(2); err != nil {
		t.Fatalf("revoke destination: %v", err)
	}
	if err := sender.Send(context.Background(), []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Term: 7},
	}); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Send to revoked peer error = %v, want ErrKeyNotFound", err)
	}
	if err := sender.UpdatePeerIdentity(2, pubs[2], 3); err != nil {
		t.Fatalf("reinstall destination: %v", err)
	}
	newPriv, newPub := mustIdentityKeyPair(t)
	if err := sender.RotateLocalIdentity(newPriv, 3); err != nil {
		t.Fatalf("rotate local key: %v", err)
	}
	if err := receiver.UpdatePeerIdentity(1, newPub, 3); err != nil {
		t.Fatalf("install new peer key: %v", err)
	}
	send(3)
	if err := sender.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := sender.UpdatePeerIdentity(2, pubs[2], 4); !errors.Is(err, ErrStopped) {
		t.Fatalf("update after Close error = %v, want ErrStopped", err)
	}
	if err := sender.RotateLocalIdentity(privs[1], 4); !errors.Is(err, ErrStopped) {
		t.Fatalf("rotate after Close error = %v, want ErrStopped", err)
	}
	if err := sender.RevokePeer(2); !errors.Is(err, ErrStopped) {
		t.Fatalf("revoke after Close error = %v, want ErrStopped", err)
	}
}

// TestRDMAChunkedFrameIdentityRotation exercises rotation on the RDMA frame
// layer without hardware: frames are split into chunk messages exactly like
// rdmaFrameConn and reassembled before verification. |
// TestRDMAChunkedFrameIdentityRotation 在无硬件环境下覆盖 RDMA 帧层轮换：帧按
// rdmaFrameConn 的方式拆分为分块消息，重组后再校验。
func TestRDMAChunkedFrameIdentityRotation(t *testing.T) {
	privs, pubs, rings := rdmaIdentityFixture(t, 2, 1)
	msg := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 2}}
	encodeChunked := func(ring *frameKeyring) []byte {
		t.Helper()
		frame, err := encodeStreamFrameBatchesKeys([][]Message{msg}, ring, 1<<20, nil)
		if err != nil {
			t.Fatalf("encode chunked frame: %v", err)
		}
		return rdmaJoinChunks(t, rdmaSplitChunks(frame, 64), 1<<20)
	}
	oldFrame := encodeChunked(rings[1])
	if _, _, err := decodeStreamFrameKeys(oldFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("baseline chunked frame rejected: %v", err)
	}
	if err := rings[1].rotateLocal(privs[1], 2); err != nil {
		t.Fatalf("rotate local epoch: %v", err)
	}
	if err := rings[2].updatePeer(1, pubs[1], 2); err != nil {
		t.Fatalf("update peer epoch: %v", err)
	}
	epochFrame := encodeChunked(rings[1])
	if _, _, err := decodeStreamFrameKeys(epochFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("epoch-rotated chunked frame rejected: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(oldFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("in-flight chunked frame rejected: %v", err)
	}
	newPriv, newPub := mustIdentityKeyPair(t)
	if err := rings[1].rotateLocal(newPriv, 3); err != nil {
		t.Fatalf("rotate local key: %v", err)
	}
	if err := rings[2].updatePeer(1, newPub, 3); err != nil {
		t.Fatalf("install new peer key: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(epochFrame, rings[2], 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("old-key chunked frame error = %v, want ErrCorrupt", err)
	}
	newFrame := encodeChunked(rings[1])
	if _, _, err := decodeStreamFrameKeys(newFrame, rings[2], 1<<20); err != nil {
		t.Fatalf("new-key chunked frame rejected: %v", err)
	}
	if err := rings[2].revokePeer(1); err != nil {
		t.Fatalf("revoke peer: %v", err)
	}
	if _, _, err := decodeStreamFrameKeys(newFrame, rings[2], 1<<20); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("revoked chunked frame error = %v, want ErrKeyNotFound", err)
	}
}

// TestTransportIdentityMutationCloseRace verifies identity mutations racing
// Close are race-free and fail with ErrStopped afterwards. |
// TestTransportIdentityMutationCloseRace 验证身份变更与 Close 竞争无数据竞态，且
// 之后返回 ErrStopped。
func TestTransportIdentityMutationCloseRace(t *testing.T) {
	privs, pubs, _ := rdmaIdentityFixture(t, 2, 1)
	tr, err := NewTCPTransport(TCPTransportOptions{
		ListenAddr:   "127.0.0.1:0",
		PeerIdentity: rdmaIdentityConfig(1, privs, pubs, 1),
	})
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 2000; j++ {
				_ = tr.UpdatePeerIdentity(2, pubs[2], uint64(j))
				_ = tr.RotateLocalIdentity(privs[1], uint64(j))
				_ = tr.RevokePeer(2)
			}
		}()
	}
	close(start)
	if err := tr.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	wg.Wait()
	if err := tr.UpdatePeerIdentity(2, pubs[2], 1); !errors.Is(err, ErrStopped) {
		t.Fatalf("UpdatePeerIdentity after Close error = %v, want ErrStopped", err)
	}
	if err := tr.RotateLocalIdentity(privs[1], 1); !errors.Is(err, ErrStopped) {
		t.Fatalf("RotateLocalIdentity after Close error = %v, want ErrStopped", err)
	}
	if err := tr.RevokePeer(2); !errors.Is(err, ErrStopped) {
		t.Fatalf("RevokePeer after Close error = %v, want ErrStopped", err)
	}
}
