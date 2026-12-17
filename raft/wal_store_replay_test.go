package raft

import (
	"bytes"
	"testing"
)

// TestWALReplaySinglePassAsyncMarkerOrdering verifies a marker appended after
// later entries still presets the base, and the recovered entries own their
// payloads after the reader is closed. | TestWALReplaySinglePassAsyncMarkerOrdering
// 验证晚于后续日志项追加的标记仍能预设基点，且读取器关闭后恢复的日志项拥有自己的
// 负载。
func TestWALReplaySinglePassAsyncMarkerOrdering(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true, SegmentSize: 512})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Persist(PersistBatch{
		HardState: &HardState{Term: 1, Commit: 4},
		Entries:   entriesRange(1, 4, 1),
	}); err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{Index: 5, Term: 1, ConfState: ConfState{Voters: []NodeID{1}},
		Data: []byte("five")}
	if err := store.WriteSnapshotFile(snap); err != nil {
		t.Fatal(err)
	}
	hs := HardState{Term: 1, Commit: 12}
	if err := store.Persist(PersistBatch{
		HardState: &hs,
		Entries:   entriesRange(6, 12, 1),
	}); err != nil {
		t.Fatal(err)
	}
	// The marker lands after entries the image covers; recovery must preset the
	// base instead of reporting a gap. | 标记晚于镜像覆盖的日志项落地；恢复必须预设
	// 基点而不是报告缺口。
	if err := store.PersistLocalSnapshotMarker(snap, &hs); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true, SegmentSize: 512})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rec, err := reopened.Load()
	if err != nil {
		t.Fatal(err)
	}
	if rec.Snapshot == nil || rec.Snapshot.Index != 5 {
		t.Fatalf("snapshot = %+v", rec.Snapshot)
	}
	if len(rec.Entries) != 7 || rec.Entries[0].Index != 6 || rec.Entries[6].Index != 12 {
		t.Fatalf("entries = %+v", rec.Entries)
	}
	for i := range rec.Entries {
		want := entriesRange(6, 12, 1)[i].Data
		if !bytes.Equal(rec.Entries[i].Data, want) {
			t.Fatalf("entry %d data = %q, want %q", rec.Entries[i].Index, rec.Entries[i].Data, want)
		}
	}
	if rec.HardState.Term != 1 || rec.HardState.Commit != 12 {
		t.Fatalf("hard state = %+v", rec.HardState)
	}
}

// TestDecodeWALBatchOwnedCopiesEntryData verifies owned decoding no longer
// aliases the WAL reader buffer. | TestDecodeWALBatchOwnedCopiesEntryData 验证自有
// 解码不再别名 WAL 读取器缓冲。
func TestDecodeWALBatchOwnedCopiesEntryData(t *testing.T) {
	batch := PersistBatch{Entries: []Entry{
		{Index: 1, Term: 2, Data: []byte("first-payload")},
		{Index: 2, Term: 2, Data: []byte("second-payload")},
	}}
	encoded := encodeWALBatch(nil, batch)
	decoded, err := decodeWALBatchOwned(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.entries) != 2 {
		t.Fatalf("entries = %d", len(decoded.entries))
	}
	for i := range encoded {
		encoded[i] = 0
	}
	if string(decoded.entries[0].Data) != "first-payload" ||
		string(decoded.entries[1].Data) != "second-payload" {
		t.Fatalf("owned entry data was clobbered: %q %q",
			decoded.entries[0].Data, decoded.entries[1].Data)
	}
}
