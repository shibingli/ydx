package wal

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestUnauthenticatedAnchorIsNotLaundered verifies a forged CRC-only v1 anchor
// cannot have its firstLSN signed into a v2 anchor and then delete live
// segments after MANIFEST is removed. | TestUnauthenticatedAnchorIsNotLaundered
// 验证伪造的仅 CRC v1 锚点的 firstLSN 不会被签入 v2 锚点，从而在删除 MANIFEST
// 后删除存活分段。
func TestUnauthenticatedAnchorIsNotLaundered(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	opts := []Option{
		WithSegmentMaxBytes(240),
		WithCheckpointBytes(1 << 20),
		WithMetadataKey(key),
	}
	w, err := Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	lastLSN, firstLSN := uint64(0), uint64(0)
	for i := 0; i < 16; i++ {
		lsn, err := w.Append(context.Background(), Record{Data: make([]byte, 48)})
		if err != nil {
			t.Fatal(err)
		}
		lastLSN = lsn
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	firstLSN = w.FirstLSN()
	nextLSN := w.nextLSN
	walID := w.walID
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if lastLSN == 0 || firstLSN != 1 {
		t.Fatalf("first=%d last=%d, want first 1", firstLSN, lastLSN)
	}

	// Inject a self-consistent v1 anchor that claims everything below LSN 9 was
	// truncated. It has a valid CRC and no MAC.
	forged := anchorState{
		generation: 100, walID: walID, firstLSN: 9,
		nextLSN: nextLSN, nextSeq: 1,
	}
	enc := encodeAnchor(forged)
	data := make([]byte, anchorFileSize)
	copy(data, enc)
	copy(data[anchorSlotMaxSize:], enc)
	if err := writeFileAtomic(anchorPath(dir), data, 0o600); err != nil {
		t.Fatal(err)
	}

	// A clean writable Open may skip reading the anchor, but Close must rewrite
	// both slots from META/directory truth instead of merging the forged values.
	w, err = Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.FirstLSN(); got != 1 {
		t.Fatalf("first LSN after writable open = %d, want 1", got)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	mk, err := deriveMetadataKey(key)
	if err != nil {
		t.Fatal(err)
	}
	mac := &metadataMAC{explicit: mk, candidates: [][]byte{mk}, enabled: true}
	defer mac.close()
	anchorFile, err := openAnchorStore(anchorPath(dir), 0, mac)
	if err != nil {
		t.Fatal(err)
	}
	defer anchorFile.close()
	if !anchorFile.has || !anchorFile.macSeen {
		t.Fatalf("anchor has=%v macSeen=%v, want authenticated anchor", anchorFile.has, anchorFile.macSeen)
	}
	if anchorFile.state.firstLSN != 1 {
		t.Fatalf("persisted anchor firstLSN = %d, want 1", anchorFile.state.firstLSN)
	}

	// Remove the unauthenticated MANIFEST: the authenticated anchor must keep the
	// original first LSN and the segment files must survive.
	if err := os.RemoveAll(filepath.Join(dir, manifestDirName)); err != nil {
		t.Fatal(err)
	}
	w, err = Open(dir, opts...)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if got := w.FirstLSN(); got != 1 {
		t.Fatalf("first LSN after MANIFEST removal = %d, want 1", got)
	}
	segments, err := filepath.Glob(filepath.Join(dir, "*.wal"))
	if err != nil {
		t.Fatal(err)
	}
	if len(segments) == 0 {
		t.Fatal("all segments were deleted")
	}
	if _, err := w.Read(1); err != nil {
		t.Fatalf("record 1 is not readable after recovery: %v", err)
	}
}
