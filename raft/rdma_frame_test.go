package raft

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"
)

// TestRDMAChunkHeader verifies chunk header round-trip and corruption checks.
// | TestRDMAChunkHeader 验证分块头往返与损坏检查。
func TestRDMAChunkHeader(t *testing.T) {
	var buf [rdmaChunkHeaderLen]byte
	encodeRDMAChunkHeader(buf[:], 1<<20, 64<<10)
	total, offset, err := decodeRDMAChunkHeader(buf[:], 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1<<20 || offset != 64<<10 {
		t.Fatalf("total=%d offset=%d", total, offset)
	}
	if _, _, err := decodeRDMAChunkHeader(buf[:], 1<<20-1); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("max check error = %v", err)
	}
	bad := buf
	bad[0] ^= 0xff
	if _, _, err := decodeRDMAChunkHeader(bad[:], 0); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("magic check error = %v", err)
	}
	bad = buf
	bad[4] = 9
	if _, _, err := decodeRDMAChunkHeader(bad[:], 0); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("version check error = %v", err)
	}
	bad = buf
	encodeRDMAChunkHeader(bad[:], ^uint32(0), 0)
	if _, _, err := decodeRDMAChunkHeader(bad[:], 0); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("huge frame length error = %v", err)
	}
	bad = buf
	encodeRDMAChunkHeader(bad[:], 100, 100)
	if _, _, err := decodeRDMAChunkHeader(bad[:], 0); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("offset check error = %v", err)
	}
	if _, _, err := decodeRDMAChunkHeader(buf[:rdmaChunkHeaderLen-1], 0); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("short header error = %v", err)
	}
}

// rdmaIdentityFixture builds transitively consistent X25519 identities for
// nodes 1..n and one keyring per node at the given epoch. | rdmaIdentityFixture
// 为 1..n 号节点构建相互一致的 X25519 身份与各自的密钥环。
func rdmaIdentityFixture(t *testing.T, n int, epoch uint64) (map[NodeID][]byte, map[NodeID][]byte, map[NodeID]*frameKeyring) {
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
		rings[NodeID(i)] = rdmaIdentityRing(t, NodeID(i), privs, pubs, nil, epoch)
	}
	return privs, pubs, rings
}

// rdmaIdentityRing builds one keyring with optional per-group secrets. |
// rdmaIdentityRing 构建一个带可选按组密钥的密钥环。
func rdmaIdentityRing(t *testing.T, local NodeID, privs, pubs map[NodeID][]byte, groups map[GroupID][]byte, epoch uint64) *frameKeyring {
	t.Helper()
	peers := make(map[NodeID][]byte, len(pubs)-1)
	for id, pub := range pubs {
		if id != local {
			peers[id] = pub
		}
	}
	kr, err := newFrameKeyringIdentity(nil, false, groups, &PeerIdentity{
		LocalID: local, PrivateKey: privs[local], Peers: peers, Epoch: epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

// rdmaSplitChunks splits one encoded frame into RDMA chunk messages exactly like
// rdmaFrameConn.sendFrame does. | rdmaSplitChunks 按 rdmaFrameConn.sendFrame 的
// 方式把编码帧拆分为 RDMA 分块消息。
func rdmaSplitChunks(frame []byte, chunk int) [][]byte {
	var chunks [][]byte
	for offset := 0; offset < len(frame); {
		n := len(frame) - offset
		if n > chunk {
			n = chunk
		}
		b := make([]byte, rdmaChunkHeaderLen+n)
		encodeRDMAChunkHeader(b[:rdmaChunkHeaderLen], uint32(len(frame)), uint32(offset))
		copy(b[rdmaChunkHeaderLen:], frame[offset:offset+n])
		chunks = append(chunks, b)
		offset += n
	}
	return chunks
}

// rdmaJoinChunks reassembles chunks the way rdmaFrameConn.recvFrame does,
// including header and offset validation. | rdmaJoinChunks 按
// rdmaFrameConn.recvFrame 的方式重组分块，并校验帧头与偏移。
func rdmaJoinChunks(t *testing.T, chunks [][]byte, max int) []byte {
	t.Helper()
	var total uint32
	var frame []byte
	for i, b := range chunks {
		chunkTotal, offset, err := decodeRDMAChunkHeader(b, max)
		if err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
		if i == 0 {
			total = chunkTotal
		} else if chunkTotal != total {
			t.Fatalf("chunk %d total=%d want %d", i, chunkTotal, total)
		}
		if int(offset) != len(frame) {
			t.Fatalf("chunk %d offset=%d want %d", i, offset, len(frame))
		}
		frame = append(frame, b[rdmaChunkHeaderLen:]...)
	}
	if uint32(len(frame)) != total {
		t.Fatalf("reassembled %d bytes, header claims %d", len(frame), total)
	}
	return frame
}

// sealRDMAStreamFrame builds the length-prefixed, HMAC-signed stream frame that
// an RDMA chunk stream carries. It mirrors encodeStreamFrameBatchesKeys for
// tests that need a binding which deliberately disagrees with the messages. |
// sealRDMAStreamFrame 构建 RDMA 分块流承载的带长度前缀、HMAC 签名的流帧。它复刻
// encodeStreamFrameBatchesKeys，供需要刻意让绑定与消息不一致的测试使用。
func sealRDMAStreamFrame(t *testing.T, key, body []byte) []byte {
	t.Helper()
	macLen := 0
	if len(key) > 0 {
		macLen = sha256.Size
	}
	out := make([]byte, 4, 4+len(body)+macLen)
	binary.BigEndian.PutUint32(out[:4], uint32(len(body)+macLen))
	out = append(out, body...)
	if macLen > 0 {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(out[:4])
		_, _ = mac.Write(body)
		out = append(out, mac.Sum(nil)...)
	}
	return out
}

// fixRDMAFrameCRC recomputes the checksum of a tampered version 3 stream frame
// (including its four-byte length prefix); the MAC still covers the modified
// header and payload. | fixRDMAFrameCRC 重算被篡改版本 3 流帧（含四字节长度前缀）的
// 校验和；MAC 仍覆盖修改后的帧头与负载。
func fixRDMAFrameCRC(frame []byte) {
	inner := frame[streamFramePrefixLen:]
	headerLen := httpFramePeerHeaderLen
	if inner[5]&httpFlagGroupKey != 0 {
		headerLen = httpFramePeerGroupHeaderLen
	}
	crcOff := headerLen - 4
	checksum := crc32.New(castagnoli)
	_, _ = checksum.Write(inner[6:crcOff])
	_, _ = checksum.Write(inner[headerLen : len(inner)-sha256.Size])
	binary.LittleEndian.PutUint32(inner[crcOff:crcOff+4], checksum.Sum32())
}

// streamFramePrefixLen is the four-byte length prefix preceding the inner
// stream frame header. | streamFramePrefixLen 是内层流帧头前的四字节长度前缀。
const streamFramePrefixLen = 4

// TestRDMAIdentityFrameOverChunks verifies an identity-bound version 3 frame
// survives RDMA chunking and verifies at its destination, and that the
// authenticated header names the real sender and destination. |
// TestRDMAIdentityFrameOverChunks 验证身份绑定的版本 3 帧经 RDMA 分块后仍能在目的方
// 通过校验，且被认证帧头记录真实发送方与目的方。
func TestRDMAIdentityFrameOverChunks(t *testing.T) {
	_, _, rings := rdmaIdentityFixture(t, 3, 7)
	msgs := []Message{
		{Type: MsgApp, From: 1, To: 2, Term: 3, LogIndex: 1, LogTerm: 1},
		{Type: MsgApp, From: 1, To: 2, Term: 3, LogIndex: 2, LogTerm: 1},
		{Type: MsgHeartbeat, From: 1, To: 2, Term: 3},
	}
	frame, err := encodeStreamFrameBatchesKeys([][]Message{msgs}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	inner := frame[streamFramePrefixLen:]
	if inner[4] != httpFrameVersionPeerKey || inner[5]&httpFlagPeerKey == 0 {
		t.Fatalf("frame version=%d flags=%d, want version 3 peer flag", inner[4], inner[5])
	}
	meta, err := parseFrameMeta(inner)
	if err != nil {
		t.Fatal(err)
	}
	if meta.sender != 1 || meta.dest != 2 || meta.epoch != 7 {
		t.Fatalf("binding = %d/%d/%d, want 1/2/7", meta.sender, meta.dest, meta.epoch)
	}
	chunks := rdmaSplitChunks(frame, 64)
	if len(chunks) < 2 {
		t.Fatalf("frame of %d bytes produced %d chunks", len(frame), len(chunks))
	}
	got, _, err := decodeStreamFrameKeys(rdmaJoinChunks(t, chunks, 1<<20), rings[2], 1<<20)
	if err != nil {
		t.Fatalf("genuine identity frame rejected: %v", err)
	}
	if len(got) != len(msgs) {
		t.Fatalf("decoded %d messages, want %d", len(got), len(msgs))
	}
	for i := range got {
		if got[i].From != 1 || got[i].To != 2 {
			t.Fatalf("message %d sender/destination = %d/%d", i, got[i].From, got[i].To)
		}
	}
}

// TestRDMAIdentityRejectsSpoofedSender verifies node 3 cannot sign a frame
// claiming node 1 as sender even though it can compute its own pairwise key,
// including after RDMA chunk reassembly. | TestRDMAIdentityRejectsSpoofedSender
// 验证节点 3 无法签发声称节点 1 为发送方的帧，即便它能计算自己的成对密钥；经 RDMA
// 分块重组后同样拒绝。
func TestRDMAIdentityRejectsSpoofedSender(t *testing.T) {
	_, _, rings := rdmaIdentityFixture(t, 3, 7)
	spoof := []Message{{Type: MsgApp, From: 1, To: 2, Term: 5, LogIndex: 1, LogTerm: 1}}
	// The encoder refuses to bind a foreign sender. | 编码器拒绝绑定外来发送方。
	if _, err := encodeStreamFrameBatchesKeys([][]Message{spoof}, rings[3], 1<<20, nil); err == nil {
		t.Fatal("node 3 encoded a frame claiming sender 1")
	}
	// A genuine frame with a rewritten sender header must fail after chunk
	// reassembly. | 真实帧改写 sender 头后经分块重组仍必须失败。
	frame, err := encodeStreamFrameBatchesKeys([][]Message{spoof}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	inner := frame[streamFramePrefixLen : len(frame)-32]
	binary.LittleEndian.PutUint64(inner[6:14], uint64(3))
	crc := crc32.New(castagnoli)
	_, _ = crc.Write(inner[6:30])
	_, _ = crc.Write(inner[34:])
	binary.LittleEndian.PutUint32(inner[30:34], crc.Sum32())
	joined := rdmaJoinChunks(t, rdmaSplitChunks(frame, 48), 1<<20)
	if _, _, err := decodeStreamFrameKeys(joined, rings[2], 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("spoofed sender error = %v, want ErrCorrupt", err)
	}
}

// TestRDMAIdentityRejectsWrongDestination verifies a frame addressed to another
// node is rejected before its payload is processed. |
// TestRDMAIdentityRejectsWrongDestination 验证发往其它节点的帧在负载处理前被拒绝。
func TestRDMAIdentityRejectsWrongDestination(t *testing.T) {
	_, _, rings := rdmaIdentityFixture(t, 3, 7)
	frame, err := encodeStreamFrameBatchesKeys([][]Message{{
		{Type: MsgHeartbeat, From: 1, To: 3, Term: 1},
	}}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := rdmaJoinChunks(t, rdmaSplitChunks(frame, 48), 1<<20)
	if _, _, err := decodeStreamFrameKeys(joined, rings[2], 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong destination error = %v, want ErrCorrupt", err)
	}
}

// TestRDMAIdentityRejectsLegacyFrames verifies an identity-enabled receiver
// rejects both version 1 and version 2 frames instead of reinterpreting them. |
// TestRDMAIdentityRejectsLegacyFrames 验证启用身份的接收方拒绝版本 1 与版本 2 帧，
// 而不是重新解释它们。
func TestRDMAIdentityRejectsLegacyFrames(t *testing.T) {
	_, _, rings := rdmaIdentityFixture(t, 2, 7)
	msgs := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}
	legacy, err := encodeStreamFrame(msgs, nil, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if legacy[streamFramePrefixLen+4] != httpFrameVersionLegacy {
		t.Fatalf("legacy frame version = %d", legacy[streamFramePrefixLen+4])
	}
	if _, _, err := decodeStreamFrameKeys(legacy, rings[2], 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("legacy frame on identity receiver error = %v, want ErrCorrupt", err)
	}
	grouped, err := encodeStreamFrameKeys(msgs, newFrameKeyring([]byte("0123456789abcdef"), true), 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if grouped[streamFramePrefixLen+4] != httpFrameVersionGroupKey {
		t.Fatalf("group frame version = %d", grouped[streamFramePrefixLen+4])
	}
	if _, _, err := decodeStreamFrameKeys(grouped, rings[2], 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("group frame on identity receiver error = %v, want ErrCorrupt", err)
	}
}

// TestRDMARejectsPeerFrameWithoutIdentity verifies a version 3 frame is refused
// by transports that are not configured with PeerIdentity, even when they hold
// the same shared secret. | TestRDMARejectsPeerFrameWithoutIdentity 验证未配置
// PeerIdentity 的传输拒绝版本 3 帧，即使它们持有相同的共享密钥。
func TestRDMARejectsPeerFrameWithoutIdentity(t *testing.T) {
	secret := []byte("0123456789abcdef")
	_, _, rings := rdmaIdentityFixture(t, 2, 7)
	frame, err := encodeStreamFrameBatchesKeys([][]Message{{
		{Type: MsgHeartbeat, From: 1, To: 2, Term: 1},
	}}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, keys := range map[string]*frameKeyring{
		"empty":  newFrameKeyring(nil, false),
		"secret": newFrameKeyring(secret, false),
	} {
		if _, _, err := decodeStreamFrameKeys(frame, keys, 1<<20); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("%s keyring error = %v, want ErrUnsupported", name, err)
		}
	}
}

// TestRDMAIdentityRejectsTamperedHeader verifies tampering with the bound
// sender, epoch or group changes the derived pairwise key, so the HMAC fails
// even after the CRC is fixed up. | TestRDMAIdentityRejectsTamperedHeader 验证
// 篡改被绑定发送方、epoch 或组会改变派生的成对密钥，因此即使重算 CRC，HMAC 仍然失败。
func TestRDMAIdentityRejectsTamperedHeader(t *testing.T) {
	_, _, rings := rdmaIdentityFixture(t, 3, 7)
	msgs := []Message{{Type: MsgApp, From: 1, To: 2, Term: 4, LogIndex: 1, LogTerm: 2}}
	genuine, err := encodeStreamFrameBatchesKeys([][]Message{msgs}, rings[1], 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(frame []byte){
		"sender": func(frame []byte) {
			binary.LittleEndian.PutUint64(frame[streamFramePrefixLen+6:streamFramePrefixLen+14], uint64(3))
		},
		"epoch": func(frame []byte) {
			binary.LittleEndian.PutUint64(frame[streamFramePrefixLen+22:streamFramePrefixLen+30], 8)
		},
	}
	for name, tamper := range cases {
		frame := append([]byte(nil), genuine...)
		tamper(frame)
		fixRDMAFrameCRC(frame)
		if _, _, err := decodeStreamFrameKeys(frame, rings[2], 1<<20); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%s tamper error = %v, want ErrCorrupt", name, err)
		}
	}
}

// TestRDMAIdentityGroupBinding verifies that with per-group headers the group
// ID is bound into the pairwise key: a genuine frame verifies, while relabelling
// it to another group fails the HMAC. | TestRDMAIdentityGroupBinding 验证按组帧头
// 下组 ID 被绑定进成对密钥：真实帧通过，而改标为其它组会使 HMAC 失败。
func TestRDMAIdentityGroupBinding(t *testing.T) {
	privs, pubs, _ := rdmaIdentityFixture(t, 2, 7)
	groups := map[GroupID][]byte{
		10: []byte("group-10-secret-0123456789"),
		20: []byte("group-20-secret-0123456789"),
	}
	sender := rdmaIdentityRing(t, 1, privs, pubs, groups, 7)
	receiver := rdmaIdentityRing(t, 2, privs, pubs, groups, 7)
	msgs := []Message{{Type: MsgApp, From: 1, To: 2, Group: 10, Term: 4, LogIndex: 3, LogTerm: 2}}
	frame, err := encodeStreamFrameBatchesKeys([][]Message{msgs}, sender, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	inner := frame[streamFramePrefixLen:]
	if inner[4] != httpFrameVersionPeerKey || inner[5]&httpFlagGroupKey == 0 ||
		inner[5]&httpFlagPeerKey == 0 {
		t.Fatalf("frame version=%d flags=%d, want version 3 with peer and group flags", inner[4], inner[5])
	}
	meta, err := parseFrameMeta(inner)
	if err != nil {
		t.Fatal(err)
	}
	if meta.group != 10 {
		t.Fatalf("bound group = %d, want 10", meta.group)
	}
	got, _, err := decodeStreamFrameKeys(rdmaJoinChunks(t, rdmaSplitChunks(frame, 64), 1<<20), receiver, 1<<20)
	if err != nil {
		t.Fatalf("genuine group frame rejected: %v", err)
	}
	if len(got) != 1 || got[0].Group != 10 {
		t.Fatalf("decoded group = %+v", got)
	}
	tampered := append([]byte(nil), frame...)
	binary.LittleEndian.PutUint64(tampered[streamFramePrefixLen+30:streamFramePrefixLen+38], uint64(20))
	fixRDMAFrameCRC(tampered)
	if _, _, err := decodeStreamFrameKeys(tampered, receiver, 1<<20); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("relabelled group error = %v, want ErrCorrupt", err)
	}
}

// TestRDMAIdentityBindsMessagesToHeader verifies a frame whose authenticated
// header names sender 1 while the embedded message claims sender 3 is rejected
// even though its HMAC verifies. | TestRDMAIdentityBindsMessagesToHeader 验证
// 被认证帧头声称发送方 1、而内嵌消息声称发送方 3 的帧即使 HMAC 通过也会被拒绝。
func TestRDMAIdentityBindsMessagesToHeader(t *testing.T) {
	_, _, rings := rdmaIdentityFixture(t, 2, 7)
	binding := &frameBinding{sender: 1, dest: 2, epoch: 7}
	mismatched := []Message{{Type: MsgHeartbeat, From: 3, To: 2, Term: 1}}
	body, err := encodeFrameSegmentsBound(nil, [][]Message{mismatched}, nil, nil, binding)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rings[1].identity.key(2, 0, 7)
	if err != nil {
		t.Fatal(err)
	}
	frame := sealRDMAStreamFrame(t, key, body)
	msgs, _, err := decodeStreamFrameKeys(frame, rings[2], 1<<20)
	if err == nil {
		t.Fatalf("mismatched messages accepted: %+v", msgs)
	}
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("binding mismatch error = %v, want ErrCorrupt", err)
	}
	// The same sealing helper with consistent messages must verify, proving the
	// rejection above comes from the binding check rather than a bad MAC. |
	// 用一致消息调用同一封装辅助必须通过，证明上述拒绝来自绑定检查而非 MAC 错误。
	consistent := []Message{{Type: MsgHeartbeat, From: 1, To: 2, Term: 1}}
	body, err = encodeFrameSegmentsBound(nil, [][]Message{consistent}, nil, nil, binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodeStreamFrameKeys(sealRDMAStreamFrame(t, key, body), rings[2], 1<<20); err != nil {
		t.Fatalf("consistent frame rejected: %v", err)
	}
}
