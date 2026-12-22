package wal

import (
	"os"
	"testing"
)

// TestAnchorSlotTearFallsBack verifies a torn tag on the newest anchor slot
// does not make the older authenticated slot unusable. |
// TestAnchorSlotTearFallsBack 验证最新锚点槽的标签撕裂不会使较旧的已认证槽
// 无法使用。
func TestAnchorSlotTearFallsBack(t *testing.T) {
	dir := t.TempDir()
	mac := testMetadataMAC(t)
	st, err := openAnchorStore(anchorPath(dir), 0o600, mac)
	if err != nil {
		t.Fatal(err)
	}
	walID := [16]byte{1}
	if err := st.write(anchorState{generation: 1, walID: walID, firstLSN: 1, nextLSN: 2, nextSeq: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.write(anchorState{generation: 2, walID: walID, firstLSN: 1, nextLSN: 3, nextSeq: 1}); err != nil {
		t.Fatal(err)
	}
	tornSlot := st.slot
	if err := st.close(); err != nil {
		t.Fatal(err)
	}
	data, err := readFileLimited(anchorPath(dir), int64(anchorFileSize))
	if err != nil {
		t.Fatal(err)
	}
	tag := tornSlot*anchorSlotMaxSize + int(anchorHeaderSize) + anchorTrailerSize
	data[tag] ^= 0x80
	if err := os.WriteFile(anchorPath(dir), data, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := openAnchorStore(anchorPath(dir), 0, mac)
	if err != nil {
		t.Fatalf("open with one torn slot: %v", err)
	}
	defer reopened.close()
	if !reopened.has || reopened.state.generation != 1 {
		t.Fatalf("reopened anchor has=%v generation=%d, want generation 1",
			reopened.has, reopened.state.generation)
	}
}

// TestHWMSlotTearFallsBack verifies a torn tag on the newest TAIL slot falls
// back to the older authenticated generation. | TestHWMSlotTearFallsBack 验证最新
// TAIL 槽的标签撕裂会回退到较旧的已认证代次。
func TestHWMSlotTearFallsBack(t *testing.T) {
	dir := t.TempDir()
	mac := testMetadataMAC(t)
	st, err := openHWMStore(hwmPath(dir), 0o600, mac)
	if err != nil {
		t.Fatal(err)
	}
	walID := [16]byte{1}
	if err := st.write(hwmState{walID: walID, firstLSN: 1, nextLSN: 2}, 1); err != nil {
		t.Fatal(err)
	}
	if err := st.write(hwmState{walID: walID, firstLSN: 1, nextLSN: 3}, 1); err != nil {
		t.Fatal(err)
	}
	tornSlot := st.slot
	if err := st.close(); err != nil {
		t.Fatal(err)
	}
	data, err := readFileLimited(hwmPath(dir), int64(hwmFileSize))
	if err != nil {
		t.Fatal(err)
	}
	data[tornSlot*hwmSlotSize+hwmMACOffset] ^= 0x80
	if err := os.WriteFile(hwmPath(dir), data, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := openHWMStore(hwmPath(dir), 0, mac)
	if err != nil {
		t.Fatalf("open with one torn slot: %v", err)
	}
	defer reopened.close()
	if !reopened.has || reopened.state.nextLSN != 2 {
		t.Fatalf("reopened high water has=%v next=%d, want next=2",
			reopened.has, reopened.state.nextLSN)
	}
}

// testMetadataMAC builds an explicit metadata key set for slot tests. |
// testMetadataMAC 为槽测试构建显式元数据密钥集。
func testMetadataMAC(t *testing.T) *metadataMAC {
	t.Helper()
	key, err := deriveMetadataKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return &metadataMAC{explicit: key, candidates: [][]byte{key}, enabled: true}
}
