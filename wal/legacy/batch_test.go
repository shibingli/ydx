package legacy

import (
	"errors"
	"testing"
)

// TestDecodeLegacyBatchRejectsMalformed verifies every structural rejection of
// the legacy batch decoder. | TestDecodeLegacyBatchRejectsMalformed 验证旧批次
// 解码器的各项结构拒绝。
func TestDecodeLegacyBatchRejectsMalformed(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{name: "empty", data: nil, want: ErrCorrupt},
		{name: "zero flags", data: []byte{0}, want: ErrCorrupt},
		{name: "unknown flags", data: []byte{0x80}, want: ErrCorrupt},
		{name: "trailing bytes", data: []byte{legacyFlagState, 1, 1, 1, 0}, want: ErrCorrupt},
		{name: "short hard state", data: []byte{legacyFlagState, 1}, want: ErrCorrupt},
		{name: "short truncate", data: []byte{legacyFlagTruncate}, want: ErrCorrupt},
		{name: "short snapshot", data: []byte{legacyFlagSnapshot, 5}, want: ErrCorrupt},
		{name: "entry delta two", data: testBatch{entries: []testEntry{
			{index: 1, term: 1, typ: 0, data: []byte("a")},
			{index: 3, term: 1, typ: 0, data: []byte("b")},
		}}.encode(), want: ErrCorrupt},
		{name: "zero entry term", data: testBatch{entries: []testEntry{
			{index: 1, term: 0, typ: 0, data: []byte("a")},
		}}.encode(), want: ErrCorrupt},
		{name: "zero entry index", data: testBatch{entries: []testEntry{
			{index: 0, term: 1, typ: 0, data: []byte("a")},
		}}.encode(), want: ErrCorrupt},
		{name: "unknown entry type", data: testBatch{entries: []testEntry{
			{index: 1, term: 1, typ: 7, data: []byte("a")},
		}}.encode(), want: ErrCorrupt},
		{name: "entry data beyond limit", data: testBatch{entries: []testEntry{
			{index: 1, term: 1, typ: 0, data: nil},
		}}.encodeWithDataLen(legacyMaxEntryData + 1), want: ErrTooLarge},
		{name: "entry count beyond limit", data: testBatch{entries: []testEntry{
			{index: 1, term: 1, typ: 0, data: []byte("a")},
		}}.encodeWithCount(legacyMaxEntries + 1), want: ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeLegacyBatch(tt.data)
			if !errors.Is(err, tt.want) {
				t.Fatalf("decode error = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestDecodeLegacyBatchAcceptsDuplicateIndex verifies the legacy zero-delta
// duplicate index encoding. | TestDecodeLegacyBatchAcceptsDuplicateIndex 验证旧格式
// 零增量重复索引编码。
func TestDecodeLegacyBatchAcceptsDuplicateIndex(t *testing.T) {
	data := testBatch{entries: []testEntry{
		{index: 5, term: 2, typ: 0, data: []byte("first")},
		{index: 5, term: 2, typ: 3, data: []byte("second")},
	}}.encode()
	batch, err := decodeLegacyBatch(data)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(batch.entries) != 2 || batch.entries[0].index != 5 || batch.entries[1].index != 5 {
		t.Fatalf("entries = %+v", batch.entries)
	}
}

// TestReplayLegacyRules covers truncation, snapshot base/reset, duplicate terms
// and gap rejection. | TestReplayLegacyRules 覆盖截断、快照基点/重置、重复任期与
// 缺口拒绝。
func TestReplayLegacyRules(t *testing.T) {
	var st legacyState
	first := testBatch{entries: []testEntry{
		{index: 1, term: 1, typ: 0, data: []byte("a")},
		{index: 2, term: 1, typ: 0, data: []byte("b")},
		{index: 3, term: 1, typ: 0, data: []byte("c")},
	}}
	if err := st.apply(first.mustDecode(t)); err != nil {
		t.Fatalf("apply first: %v", err)
	}
	trunc := testBatch{truncate: 2, entries: []testEntry{
		{index: 2, term: 2, typ: 0, data: []byte("B")},
	}}
	if err := st.apply(trunc.mustDecode(t)); err != nil {
		t.Fatalf("apply truncate: %v", err)
	}
	if len(st.entries) != 2 || st.entries[1].term != 2 {
		t.Fatalf("after truncate entries = %+v", st.entries)
	}
	dup := testBatch{entries: []testEntry{{index: 2, term: 2, typ: 0, data: []byte("B")}}}
	if err := st.apply(dup.mustDecode(t)); err != nil {
		t.Fatalf("apply duplicate: %v", err)
	}
	if len(st.entries) != 2 {
		t.Fatalf("duplicate grew entries to %d", len(st.entries))
	}
	gap := testBatch{entries: []testEntry{{index: 9, term: 3, typ: 0, data: nil}}}
	if err := st.apply(gap.mustDecode(t)); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("gap error = %v, want ErrCorrupt", err)
	}
	reset := testBatch{hasSnapshot: true, snapReset: true, snapIndex: 10, snapTerm: 4}
	if err := st.apply(reset.mustDecode(t)); err != nil {
		t.Fatalf("apply reset: %v", err)
	}
	if len(st.entries) != 0 || st.base != 10 || !st.marker.found ||
		st.marker.index != 10 || st.marker.term != 4 {
		t.Fatalf("after reset state = %+v", st)
	}
	after := testBatch{entries: []testEntry{{index: 11, term: 4, typ: 0, data: []byte("d")}}}
	if err := st.apply(after.mustDecode(t)); err != nil {
		t.Fatalf("apply after reset: %v", err)
	}
	if err := st.finalCheck(); err != nil {
		t.Fatalf("final check: %v", err)
	}
}
