package raft

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

// referenceMessage reimplements the original marshal-then-append wire encoding
// so the direct encoder can be compared byte for byte. | referenceMessage 重新
// 实现原先“先 Marshal 再 append”的线编码，用于逐字节比较直接编码器。
func referenceMessage(m Message) []byte {
	flags := byte(0)
	if m.Reject {
		flags |= flagReject
	}
	if len(m.Context) > 0 {
		flags |= flagContext
	}
	if len(m.Entries) > 0 {
		flags |= flagEntries
	}
	if m.Snapshot != nil {
		flags |= flagSnapshot
	}
	dst := []byte{protocolVersion, byte(m.Type), flags}
	for _, v := range []uint64{
		uint64(m.From), uint64(m.To), uint64(m.Group), m.Term, m.LogIndex,
		m.LogTerm, m.Index, m.Commit, m.RejectHint, m.RejectTerm,
	} {
		dst = binary.AppendUvarint(dst, v)
	}
	if flags&flagContext != 0 {
		dst = appendBytes(dst, m.Context)
	}
	if flags&flagEntries != 0 {
		dst = appendEntries(dst, m.Entries)
	}
	if flags&flagSnapshot != 0 {
		dst = appendSnapshot(dst, m.Snapshot)
	}
	return dst
}

// referenceHTTPFrame reimplements the original frame assembler with
// referenceMessage and MarshalMessage-equivalent per-message buffers. |
// referenceHTTPFrame 用 referenceMessage 与等价的逐消息缓冲重新实现原帧组装器。
func referenceHTTPFrame(t *testing.T, msgs []Message, auth *frameAuth, group *GroupID) []byte {
	t.Helper()
	headerLen := httpFrameHeaderLen
	if group != nil {
		headerLen = httpFrameGroupHeaderLen
	}
	dst := make([]byte, 0, headerLen+len(msgs)*32)
	start := len(dst)
	dst = append(dst, make([]byte, headerLen)...)
	payloadStart := len(dst)
	flags := byte(0)
	if auth != nil {
		flags |= flagFrameAuth
		dst = binary.LittleEndian.AppendUint64(dst, uint64(auth.timestamp))
		dst = binary.LittleEndian.AppendUint64(dst, auth.counter)
		dst = binary.LittleEndian.AppendUint64(dst, auth.incarnation)
	}
	if group != nil {
		flags |= httpFlagGroupKey
		binary.LittleEndian.PutUint64(dst[start+6:start+14], uint64(*group))
	}
	dst = binary.AppendUvarint(dst, uint64(len(msgs)))
	for i := range msgs {
		data := referenceMessage(msgs[i])
		dst = binary.AppendUvarint(dst, uint64(len(data)))
		dst = append(dst, data...)
	}
	copy(dst[start:start+4], httpFrameMagic)
	dst[start+5] = flags
	if group != nil {
		checksum := crc32.New(castagnoli)
		_, _ = checksum.Write(dst[start+6 : start+14])
		_, _ = checksum.Write(dst[payloadStart:])
		binary.LittleEndian.PutUint32(dst[start+14:start+18], checksum.Sum32())
		dst[start+4] = httpFrameVersionGroupKey
	} else {
		binary.LittleEndian.PutUint32(dst[start+6:start+10], crc32.Checksum(dst[payloadStart:], castagnoli))
		dst[start+4] = httpFrameVersion
	}
	return dst
}

// referenceStreamFrame reimplements the original stream framing around
// referenceHTTPFrame. | referenceStreamFrame 围绕 referenceHTTPFrame 重新实现原
// 流式帧格式。
func referenceStreamFrame(t *testing.T, msgs []Message, key []byte, group *GroupID, auth *frameAuth) []byte {
	t.Helper()
	inner := referenceHTTPFrame(t, msgs, auth, group)
	macLen := 0
	if len(key) > 0 {
		macLen = sha256.Size
	}
	out := make([]byte, 4, 4+len(inner)+macLen)
	binary.BigEndian.PutUint32(out, uint32(len(inner)+macLen))
	out = append(out, inner...)
	if macLen > 0 {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(out)
		out = append(out, mac.Sum(nil)...)
	}
	return out
}

// encodeTestMessages builds count messages with payload bytes each. |
// encodeTestMessages 构建 count 条消息，每条负载 payload 字节。
func encodeTestMessages(count, payload, seed int) []Message {
	msgs := make([]Message, count)
	data := bytes.Repeat([]byte{byte('a' + seed%26)}, payload)
	for i := range msgs {
		msgs[i] = Message{
			Type: MsgApp, From: 1, To: 2, Term: 3, LogIndex: 4, LogTerm: 3, Commit: 4,
			Entries: []Entry{{
				Index: uint64(i + 1), Term: 3, Type: EntryNormal, Data: data,
			}},
		}
	}
	return msgs
}

// TestMessageEncodingMatchesReference verifies the direct encoder produces the
// exact original wire bytes for every message shape. | TestMessageEncodingMatchesReference
// 验证直接编码器对每种消息形态都产生完全相同的原始线字节。
func TestMessageEncodingMatchesReference(t *testing.T) {
	msgs := []Message{
		{Type: MsgHeartbeat, From: 1, To: 2, Term: 9, Commit: 12},
		{Type: MsgAppResp, From: 2, To: 1, Term: 8, Index: 11, Reject: true, RejectHint: 4, RejectTerm: 2},
		{Type: MsgApp, From: 1, To: 2, Term: 9, LogIndex: 10, LogTerm: 9, Commit: 8, Context: []byte("ctx"),
			Entries: []Entry{
				{Index: 11, Term: 9, Type: EntryNormal, Data: []byte("hello")},
				{Index: 12, Term: 9, Type: EntryNoop},
			}},
		{Type: MsgSnap, From: 1, To: 3, Term: 9, Snapshot: &Snapshot{
			Index: 20, Term: 9,
			ConfState: ConfState{
				Voters: []NodeID{1, 2, 3}, Learners: []NodeID{4},
				Addresses: []Peer{{ID: 1, Addr: "a"}, {ID: 4, Addr: "b"}},
			},
			Data: bytes.Repeat([]byte("x"), 1024),
		}},
		{Type: MsgReadIndex, From: 1, To: 2, Term: 3, Context: encodeRoundContext(42, 0)},
	}
	for i := range msgs {
		want := referenceMessage(msgs[i])
		got, err := MarshalMessage(msgs[i])
		if err != nil {
			t.Fatalf("marshal %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("message %d wire mismatch: got %d bytes, want %d", i, len(got), len(want))
		}
		// Encoding behind an existing prefix must preserve it. | 在已有前缀后编码
		// 必须保留前缀。
		prefixed := append([]byte("prefix"), make([]byte, 0, len(want))...)
		prefixed, err = encodeMessage(prefixed, msgs[i])
		if err != nil {
			t.Fatalf("encode %d: %v", i, err)
		}
		if !bytes.Equal(prefixed[:6], []byte("prefix")) || !bytes.Equal(prefixed[6:], want) {
			t.Fatalf("message %d prefixed encoding mismatch", i)
		}
	}
}

// TestFrameEncodingMatchesReference verifies legacy, auth and group-bound
// frames are byte-for-byte compatible with the original assembler. |
// TestFrameEncodingMatchesReference 验证旧格式、带认证与组绑定帧都与原组装器逐字节
// 兼容。
func TestFrameEncodingMatchesReference(t *testing.T) {
	auth := &frameAuth{timestamp: 1700000000000000000, counter: 7, incarnation: 9}
	legacy := encodeTestMessages(8, 64, 1)
	grouped := encodeTestMessages(8, 64, 2)
	for i := range grouped {
		grouped[i].Group = 7
	}
	legacyRing := newFrameKeyring(nil, false)
	groupRing := newFrameKeyring([]byte("0123456789abcdef"), true)

	got, err := encodeHTTPFrameBatchesKeys(nil, [][]Message{legacy[:3], legacy[3:]}, legacyRing, auth)
	if err != nil {
		t.Fatal(err)
	}
	want := referenceHTTPFrame(t, legacy, auth, nil)
	if !bytes.Equal(got, want) {
		t.Fatal("legacy batch frame mismatch")
	}
	gotGroup, err := encodeHTTPFrameBatchesKeys(nil, [][]Message{grouped}, groupRing, nil)
	if err != nil {
		t.Fatal(err)
	}
	group := GroupID(7)
	wantGroup := referenceHTTPFrame(t, grouped, nil, &group)
	if !bytes.Equal(gotGroup, wantGroup) {
		t.Fatal("group-bound frame mismatch")
	}
	// Stream frames add a length prefix and HMAC over the inner frame. | 流式帧
	// 增加长度前缀并覆盖内层帧的 HMAC。
	secret := []byte("0123456789abcdef")
	streamRing := newFrameKeyring(secret, false)
	stream, err := encodeStreamFrameBatchesKeys([][]Message{legacy[:2], legacy[2:]}, streamRing, 1<<20, auth)
	if err != nil {
		t.Fatal(err)
	}
	if want := referenceStreamFrame(t, legacy, secret, nil, auth); !bytes.Equal(stream, want) {
		t.Fatal("stream frame mismatch")
	}
	streamGroup, err := encodeStreamFrameBatchesKeys([][]Message{grouped}, groupRing, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	groupKey, err := groupRing.key(group)
	if err != nil {
		t.Fatal(err)
	}
	if want := referenceStreamFrame(t, grouped, groupKey, &group, nil); !bytes.Equal(streamGroup, want) {
		t.Fatal("group-bound stream frame mismatch")
	}
}

// TestFrameEncodingBatchEqualsFlattened verifies encoding batches in place is
// identical to flattening them first. | TestFrameEncodingBatchEqualsFlattened
// 验证就地编码批次与先展平完全相同。
func TestFrameEncodingBatchEqualsFlattened(t *testing.T) {
	msgs := encodeTestMessages(37, 128, 3)
	batches := [][]Message{msgs[:1], msgs[1:9], msgs[9:10], msgs[10:]}
	ring := newFrameKeyring(nil, false)
	got, err := encodeHTTPFrameBatchesKeys(nil, batches, ring, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := encodeHTTPFrameKeys(nil, mergeBatches(batches), ring, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("batch encoding differs from flattened encoding")
	}
	if cap(got) != len(got) {
		t.Fatalf("frame buffer grew during encoding: cap %d len %d", cap(got), len(got))
	}
}

// TestFrameEncodingAllocations verifies frame encoding allocates a constant
// number of buffers regardless of message count; the previous implementation
// allocated one MarshalMessage buffer per message. | TestFrameEncodingAllocations
// 验证帧编码的分配次数与消息数量无关；原实现每条消息分配一个 MarshalMessage 缓冲。
func TestFrameEncodingAllocations(t *testing.T) {
	ring := newFrameKeyring(nil, false)
	signed := newFrameKeyring([]byte("0123456789abcdef"), false)
	for _, payload := range []int{64, 1 << 10, 64 << 10} {
		one := encodeTestMessages(1, payload, payload)
		many := encodeTestMessages(1024, payload, payload)
		small := testing.AllocsPerRun(3, func() {
			if _, err := encodeHTTPFrameBatchesKeys(nil, [][]Message{one}, ring, nil); err != nil {
				t.Fatalf("small encode: %v", err)
			}
		})
		large := testing.AllocsPerRun(3, func() {
			if _, err := encodeHTTPFrameBatchesKeys(nil, [][]Message{many}, ring, nil); err != nil {
				t.Fatalf("large encode: %v", err)
			}
		})
		exact, err := encodeHTTPFrameBatchesKeys(nil, [][]Message{many}, ring, nil)
		if err != nil {
			t.Fatal(err)
		}
		if cap(exact) != len(exact) {
			t.Fatalf("payload %d: frame buffer grew during encoding: cap %d len %d",
				payload, cap(exact), len(exact))
		}
		if delta := large - small; delta > 4 {
			t.Fatalf("payload %d: %d messages added %.1f allocations (small %.1f, large %.1f)",
				payload, len(many), delta, small, large)
		} else {
			t.Logf("payload %d: plain frame allocations small=%.1f large=%.1f", payload, small, large)
		}
		signedSmall := testing.AllocsPerRun(3, func() {
			if _, err := encodeStreamFrameKeys(one, signed, 1<<30, nil); err != nil {
				t.Fatalf("signed small encode: %v", err)
			}
		})
		signedLarge := testing.AllocsPerRun(3, func() {
			if _, err := encodeStreamFrameKeys(many, signed, 1<<30, nil); err != nil {
				t.Fatalf("signed large encode: %v", err)
			}
		})
		if delta := signedLarge - signedSmall; delta > 8 {
			t.Fatalf("signed payload %d: %d messages added %.1f allocations (small %.1f, large %.1f)",
				payload, len(many), delta, signedSmall, signedLarge)
		}
	}
}

// TestFrameEncodingDetectsCorruption verifies frames produced by the batch
// encoder still fail CRC, HMAC and truncation checks. | TestFrameEncodingDetectsCorruption
// 验证批次编码器产生的帧仍能检出 CRC、HMAC 与截断损坏。
func TestFrameEncodingDetectsCorruption(t *testing.T) {
	msgs := encodeTestMessages(4, 256, 4)
	ring := newFrameKeyring([]byte("0123456789abcdef"), false)
	frame, err := encodeStreamFrameBatchesKeys([][]Message{msgs[:2], msgs[2:]}, ring, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), frame...)
	corrupt[len(corrupt)-1] ^= 0xff
	if _, _, err := decodeStreamFrameKeys(corrupt, ring, 1<<20); err == nil {
		t.Fatal("accepted a frame with a corrupted HMAC")
	}
	inner := append([]byte(nil), frame[4:len(frame)-sha256.Size]...)
	inner[len(inner)-1] ^= 0xff
	if _, _, _, err := decodeFrameAuthMode(inner, false); err == nil {
		t.Fatal("accepted a frame with a corrupted CRC")
	}
	if _, _, err := decodeStreamFrameKeys(frame[:len(frame)-1], ring, 1<<20); err == nil {
		t.Fatal("accepted a truncated frame")
	}
	httpFrame, err := encodeHTTPFrameBatchesKeys(nil, [][]Message{msgs}, newFrameKeyring(nil, false), nil)
	if err != nil {
		t.Fatal(err)
	}
	httpFrame[len(httpFrame)-1] ^= 0xff
	if _, err := decodeHTTPFrame(httpFrame); err == nil {
		t.Fatal("accepted a corrupted HTTP frame")
	}
}
