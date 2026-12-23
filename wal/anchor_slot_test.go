package wal

import (
	"os"
	"testing"
)

// TestOpenAnchorStoreReadsGapSlots verifies the prefix-based slot reader
// returns every recorded gap, including a large list that exceeds the probe
// window, and that the surviving generation wins. |
// TestOpenAnchorStoreReadsGapSlots 验证基于前缀的槽读取返回全部记录的缺口（包括
// 超过探测窗口的大列表），且较高代次胜出。
func TestOpenAnchorStoreReadsGapSlots(t *testing.T) {
	dir := t.TempDir()
	path := anchorPath(dir)
	st, err := openAnchorStore(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	gaps := make([]lsnGap, 64)
	for i := range gaps {
		gaps[i] = lsnGap{Start: uint64(10 + i*4), End: uint64(11 + i*4)}
	}
	want := anchorState{
		generation: 3,
		walID:      [16]byte{9, 9, 9},
		nextSeq:    4,
		nextLSN:    1000,
		firstLSN:   1,
		commitSeq:  7,
		gaps:       gaps,
	}
	if err := st.write(want); err != nil {
		t.Fatal(err)
	}
	if err := st.close(); err != nil {
		t.Fatal(err)
	}
	got, err := openAnchorStore(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer got.close()
	if !got.has {
		t.Fatal("anchor store did not decode the written slot")
	}
	if got.state.generation != want.generation || got.state.nextLSN != want.nextLSN ||
		got.state.firstLSN != want.firstLSN || got.state.commitSeq != want.commitSeq ||
		got.state.walID != want.walID {
		t.Fatalf("decoded anchor = %+v, want generation %d nextLSN %d",
			got.state, want.generation, want.nextLSN)
	}
	if len(got.state.gaps) != len(gaps) {
		t.Fatalf("decoded %d gaps, want %d", len(got.state.gaps), len(gaps))
	}
	for i := range gaps {
		if got.state.gaps[i] != gaps[i] {
			t.Fatalf("gap %d = %+v, want %+v", i, got.state.gaps[i], gaps[i])
		}
	}
}

// TestOpenAnchorStoreTruncatedSlotIgnores verifies a slot truncated inside its
// gap body is rejected without failing the Open, exactly like a torn slot. |
// TestOpenAnchorStoreTruncatedSlotIgnores 验证在缺口正文中被截断的槽与撕裂槽一样
// 被拒绝且不使 Open 失败。
func TestOpenAnchorStoreTruncatedSlotIgnores(t *testing.T) {
	dir := t.TempDir()
	path := anchorPath(dir)
	st, err := openAnchorStore(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	gaps := make([]lsnGap, 32)
	for i := range gaps {
		gaps[i] = lsnGap{Start: uint64(100 + i*2), End: uint64(101 + i*2)}
	}
	if err := st.write(anchorState{
		generation: 1, walID: [16]byte{1}, nextSeq: 2, nextLSN: 500, firstLSN: 1,
		gaps: gaps,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.close(); err != nil {
		t.Fatal(err)
	}
	// Cut the file inside slot 0's gap body; the slot cannot be decoded. | 在槽 0
	// 的缺口正文内截断文件；该槽无法解码。
	if err := os.Truncate(path, int64(anchorHeaderSize)+10*ancGapSize); err != nil {
		t.Fatal(err)
	}
	got, err := openAnchorStore(path, 0)
	if err != nil {
		t.Fatalf("truncated slot must not fail open: %v", err)
	}
	defer got.close()
	if got.has {
		t.Fatal("truncated slot decoded as valid")
	}
}
