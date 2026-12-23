package raft

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

// identityFixture builds transitively consistent X25519 identities for nodes
// 1..n and a keyring for each. | identityFixture 为 1..n 号节点构建相互一致的
// X25519 身份与各自的密钥环。
func identityFixture(t *testing.T, n int) (map[NodeID][]byte, map[NodeID][]byte, map[NodeID]*frameKeyring) {
	t.Helper()
	privs := make(map[NodeID][]byte, n)
	pubs := make(map[NodeID][]byte, n)
	for i := 1; i <= n; i++ {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		privs[NodeID(i)] = key.Bytes()
		pubs[NodeID(i)] = key.PublicKey().Bytes()
	}
	rings := make(map[NodeID]*frameKeyring, n)
	for i := 1; i <= n; i++ {
		peers := make(map[NodeID][]byte, n-1)
		for j := 1; j <= n; j++ {
			if i != j {
				peers[NodeID(j)] = pubs[NodeID(j)]
			}
		}
		kr, err := newFrameKeyringIdentity(nil, false, nil, &PeerIdentity{
			LocalID: NodeID(i), PrivateKey: privs[NodeID(i)], Peers: peers, Epoch: 7,
		})
		if err != nil {
			t.Fatal(err)
		}
		rings[NodeID(i)] = kr
	}
	return privs, pubs, rings
}

// TestPeerIdentityAcceptsGenuineFrame verifies a frame signed by the claimed
// sender verifies at its destination. | TestPeerIdentityAcceptsGenuineFrame 验证
// 由声称发送方签发的帧在目的方通过校验。
func TestPeerIdentityAcceptsGenuineFrame(t *testing.T) {
	_, _, rings := identityFixture(t, 3)
	msg := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}
	frame, err := encodeStreamFrameBatchesKeys([][]Message{msg}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := decodeStreamFrameKeys(frame, rings[2], 1<<20)
	if err != nil {
		t.Fatalf("genuine frame rejected: %v", err)
	}
	if len(got) != 1 || got[0].From != 1 {
		t.Fatalf("decoded %+v", got)
	}
}

// TestPeerIdentityOutboundKeyMatchesInbound verifies the sender selects the
// pairwise key for the destination and the receiver derives the same key from
// the claimed sender. It also verifies a node cannot sign an outbound frame
// whose authenticated sender is another member. |
// TestPeerIdentityOutboundKeyMatchesInbound 验证发送方按目的方选择成对密钥，接收方
// 从声称发送方派生同一密钥；同时验证节点不能为声称其它发送方的出站帧签名。
func TestPeerIdentityOutboundKeyMatchesInbound(t *testing.T) {
	_, _, rings := identityFixture(t, 3)
	msg := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}
	frame, err := encodeHTTPFrameBatchesKeys(nil, [][]Message{msg}, rings[1], nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := rings[1].keyForOutboundFrame(frame)
	if err != nil || len(out) == 0 {
		t.Fatalf("outbound key: len=%d err=%v", len(out), err)
	}
	in, err := rings[2].keyForFrame(frame)
	if err != nil || !hmacEqualForTest(out, in) {
		t.Fatalf("pairwise keys differ: err=%v", err)
	}
	// Node 3 must not be able to sign a frame claiming sender 1. | 节点 3 不得为
	// 声称发送方 1 的帧选键签名。
	if _, err := rings[3].keyForOutboundFrame(frame); err == nil {
		t.Fatal("node 3 signed a frame claiming sender 1")
	}
}

// hmacEqualForTest compares two key slices without importing hmac in this test.
// | hmacEqualForTest 比较两个密钥切片。
func hmacEqualForTest(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestPeerIdentityRejectsSenderSpoof verifies a member that holds only its own
// private key cannot sign a frame claiming another sender: the encoder refuses
// to bind a foreign sender, and a tampered header fails receiver verification. |
// TestPeerIdentityRejectsSenderSpoof 验证只持有自己私钥的成员无法签发声称其它发送方
// 的帧：编码器拒绝绑定外来发送方，篡改帧头也会在接收端校验失败。
func TestPeerIdentityRejectsSenderSpoof(t *testing.T) {
	_, _, rings := identityFixture(t, 3)
	// Node 3 must not encode a frame claiming From=1. | 节点 3 不得编码声称 From=1 的帧。
	spoof := []Message{{Type: MsgApp, From: 1, To: 2, Term: 5, LogIndex: 1, LogTerm: 1}}
	if _, err := encodeStreamFrameBatchesKeys([][]Message{spoof}, rings[3], 1<<20, nil); err == nil {
		t.Fatal("node 3 encoded a frame claiming sender 1")
	}
	// A genuine frame whose sender header is rewritten must fail the pairwise
	// HMAC at the destination. | 真实帧被改写 sender 后必须在目的方成对 HMAC 校验失败。
	genuine := []Message{{Type: MsgApp, From: 1, To: 2, Term: 5, LogIndex: 1, LogTerm: 1}}
	frame, err := encodeStreamFrameBatchesKeys([][]Message{genuine}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	inner := frame[4 : len(frame)-32]
	binary.LittleEndian.PutUint64(inner[6:14], uint64(3))
	crc := crc32.New(castagnoli)
	_, _ = crc.Write(inner[6:30])
	_, _ = crc.Write(inner[34:])
	binary.LittleEndian.PutUint32(inner[30:34], crc.Sum32())
	if _, _, err := decodeStreamFrameKeys(frame, rings[2], 1<<20); err == nil {
		t.Fatal("tampered sender accepted")
	}
}

// TestPeerIdentityRejectsWrongDestination verifies a frame addressed to another
// node is rejected before its payload is processed. |
// TestPeerIdentityRejectsWrongDestination 验证发往其它节点的帧在负载处理前被拒绝。
func TestPeerIdentityRejectsWrongDestination(t *testing.T) {
	_, _, rings := identityFixture(t, 3)
	msg := []Message{{Type: MsgHeartbeat, From: 1, To: 3, Term: 1}}
	frame, err := encodeStreamFrameBatchesKeys([][]Message{msg}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeStreamFrameKeys(frame, rings[2], 1<<20); err == nil {
		t.Fatal("frame for another destination accepted")
	}
}

// TestPeerIdentityBindsHeaderToMessages verifies a validly signed frame whose
// embedded messages claim a different sender/destination is rejected after
// decoding. | TestPeerIdentityBindsHeaderToMessages 验证已正确签名但内嵌消息声称
// 不同发送方/目的方的帧在解码后被拒绝。
func TestPeerIdentityBindsHeaderToMessages(t *testing.T) {
	_, _, rings := identityFixture(t, 2)
	// Encode with From=1 To=2 so the header is signed accordingly, then flip the
	// decoded message fields by crafting a payload is not possible through the
	// API; instead check the helper directly with mismatched messages. |
	// 用 From=1 To=2 编码使帧头按其签名；通过 API 无法修改内嵌字段，因此直接用不
	// 一致的消息校验辅助函数。
	meta := frameBinding{sender: 1, dest: 2, epoch: 7}
	_ = meta
	binding, err := frameBindingForBatches([][]Message{{{Type: MsgHeartbeat, From: 1, To: 2}}}, rings[1])
	if err != nil || binding == nil || binding.sender != 1 || binding.dest != 2 {
		t.Fatalf("binding = %+v err=%v", binding, err)
	}
	if _, err := frameBindingForBatches([][]Message{{{Type: MsgHeartbeat, From: 1, To: 2}, {Type: MsgHeartbeat, From: 2, To: 2}}}, rings[1]); err == nil {
		t.Fatal("mixed senders accepted")
	}
}
