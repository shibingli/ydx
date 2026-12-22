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

// TestCompactKeepsNewestHardStateWithEntries verifies compaction retains a
// hard state that shares a record with entries. Dropping it would let recovery
// fall back to an older term or a zero vote. | TestCompactKeepsNewestHardStateWithEntries
// 验证压缩保留与日志项同记录的硬状态；丢弃它会让恢复退回更旧任期或零选票。
func TestCompactKeepsNewestHardStateWithEntries(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true, SegmentSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	hs := HardState{Term: 3, Vote: 2, Commit: 5}
	if err := store.Persist(PersistBatch{HardState: &hs, Entries: entriesRange(1, 5, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Persist(PersistBatch{Entries: entriesRange(6, 10, 1)}); err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{Index: 10, Term: 3, ConfState: ConfState{Voters: []NodeID{1}}}
	if err := store.Persist(PersistBatch{Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	if err := store.Compact(10); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rec, err := reopened.Load()
	if err != nil {
		t.Fatal(err)
	}
	if rec.HardState.Term != 3 || rec.HardState.Vote != 2 {
		t.Fatalf("hard state = %+v, want term 3 vote 2", rec.HardState)
	}
	if rec.Snapshot == nil || rec.Snapshot.Index != 10 {
		t.Fatalf("snapshot = %+v", rec.Snapshot)
	}
	if len(rec.Entries) != 0 {
		t.Fatalf("entries = %d, want 0", len(rec.Entries))
	}
}

// TestCompactAdvancesPastOldStateOnlyRecord verifies an early state-only record
// no longer pins the whole log once a newer hard state exists. Before the fix
// the first state-only record forced cut=0 and Compact was a permanent no-op. |
// TestCompactAdvancesPastOldStateOnlyRecord 验证一旦存在更新的硬状态，早期仅含
// 硬状态的记录不再钉住整段日志。修复前首条此类记录会把 cut 固定为 0，使 Compact
// 永久失效。
func TestCompactAdvancesPastOldStateOnlyRecord(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true, SegmentSize: 4096})
	if err != nil {
		t.Fatal(err)
	}
	first := HardState{Term: 1, Commit: 0}
	if err := store.Persist(PersistBatch{HardState: &first}); err != nil {
		t.Fatal(err)
	}
	if err := store.Persist(PersistBatch{Entries: entriesRange(1, 10, 1)}); err != nil {
		t.Fatal(err)
	}
	latest := HardState{Term: 2, Commit: 10}
	snap := &Snapshot{Index: 10, Term: 2, ConfState: ConfState{Voters: []NodeID{1}}}
	if err := store.Persist(PersistBatch{HardState: &latest, Snapshot: snap}); err != nil {
		t.Fatal(err)
	}
	before := len(store.wlog.recs)
	if err := store.Compact(10); err != nil {
		t.Fatal(err)
	}
	if after := len(store.wlog.recs); after >= before {
		t.Fatalf("compaction did not advance: records %d -> %d", before, after)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileStorage(FileStorageOptions{Dir: dir, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rec, err := reopened.Load()
	if err != nil {
		t.Fatal(err)
	}
	if rec.HardState.Term != 2 || rec.HardState.Commit != 10 {
		t.Fatalf("hard state = %+v, want term 2 commit 10", rec.HardState)
	}
	if rec.Snapshot == nil || rec.Snapshot.Index != 10 {
		t.Fatalf("snapshot = %+v", rec.Snapshot)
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
