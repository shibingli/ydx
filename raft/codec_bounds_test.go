package raft

import (
	"encoding/binary"
	"errors"
	"runtime"
	"testing"
)

// TestCodecEntriesIncrementalAllocation verifies a dense entry count whose body
// is malformed is rejected without allocating a maximum-size Entry slice. The
// count passes the wire-byte budget, so only incremental allocation keeps the
// post-authentication memory cost proportional to decoded entries. |
// TestCodecEntriesIncrementalAllocation 验证帧体畸形的高密度日志项计数会被拒绝，
// 且不会分配最大 Entry 切片。计数通过了线字节预算，因此只有增量分配能让已认证后的
// 内存开销与实际解码的日志项成正比。
func TestCodecEntriesIncrementalAllocation(t *testing.T) {
	count := uint64(maxMessageEntries)
	data := make([]byte, 0, 16+int(count)*minEntryWireBytes)
	data = append(data, protocolVersion, byte(MsgApp), flagEntries)
	data = append(data, make([]byte, 10)...) // ten zero varints for the fixed header
	data = binary.AppendUvarint(data, count)
	data = append(data, make([]byte, int(count)*minEntryWireBytes)...)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := UnmarshalMessage(data); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("error = %v, want ErrCorrupt", err)
	}
	runtime.ReadMemStats(&after)
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 8<<20 {
		t.Fatalf("decode allocated %d bytes for a malformed entry list", delta)
	}
}

// TestCodecEntriesLargeValidBatch verifies the incremental allocation path
// still round-trips a valid batch larger than the preallocation hint. |
// TestCodecEntriesLargeValidBatch 验证增量分配路径仍能往返大于预分配提示的合法批次。
func TestCodecEntriesLargeValidBatch(t *testing.T) {
	const total = entryInitialCapacity * 2
	entries := make([]Entry, total)
	for i := range entries {
		entries[i] = Entry{Index: uint64(i + 1), Term: 3, Type: EntryNormal, Data: []byte("x")}
	}
	wire, err := MarshalMessage(Message{
		Type: MsgApp, From: 1, To: 2, Term: 3, Entries: entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := UnmarshalMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Entries) != total || msg.Entries[total-1].Index != total {
		t.Fatalf("entries = %d last index %d", len(msg.Entries), msg.Entries[len(msg.Entries)-1].Index)
	}
}

// TestCodecImpossibleEntryCount verifies counts that cannot fit the remaining
// wire bytes are rejected before any Entry allocation. | TestCodecImpossibleEntryCount
// 验证剩余线字节不可能容纳的计数会在任何 Entry 分配前被拒绝。
func TestCodecImpossibleEntryCount(t *testing.T) {
	data := []byte{protocolVersion, byte(MsgApp), flagEntries}
	data = append(data, make([]byte, 10)...)
	data = binary.AppendUvarint(data, uint64(maxMessageEntries))
	data = append(data, make([]byte, 64)...)
	if _, err := UnmarshalMessage(data); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
}

// FuzzCodecEntryCounts checks that arbitrary entry counts and bodies never
// panic. The seed corpus includes dense counts that previously forced a
// maximum-size allocation before the first malformed entry was detected. |
// FuzzCodecEntryCounts 检查任意日志项计数与帧体不会 panic。种子语料包含此前会在
// 发现首个畸形日志项前迫使最大分配的密集计数。
func FuzzCodecEntryCounts(f *testing.F) {
	f.Add([]byte{0x80, 0x80, 0x40}, []byte{})
	f.Add([]byte{1}, []byte{0, 0, 0, 0})
	f.Add([]byte{0x02}, []byte{1, 1, 0, 0, 1, 1, 0, 1, 'x'})
	f.Fuzz(func(t *testing.T, countVarint, body []byte) {
		data := make([]byte, 0, 13+len(countVarint)+len(body))
		data = append(data, protocolVersion, byte(MsgApp), flagEntries)
		data = append(data, make([]byte, 10)...)
		data = append(data, countVarint...)
		data = append(data, body...)
		_, _ = UnmarshalMessage(data)
	})
}
