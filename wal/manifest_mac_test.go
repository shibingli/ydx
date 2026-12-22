package wal

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// TestUnauthenticatedManifestCannotDeleteSegments verifies a forged CRC-only
// MANIFEST cannot raise the truncation watermark and unlink a live segment when
// an authenticated META is the witness. | TestUnauthenticatedManifestCannotDeleteSegments
// 验证已认证 META 作为见证时，伪造的仅 CRC MANIFEST 不能抬高截断水位并删除存活分段。
func TestUnauthenticatedManifestCannotDeleteSegments(t *testing.T) {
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
	for i := 0; i < 16; i++ {
		if _, err := w.Append(context.Background(), Record{Data: make([]byte, 48)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	walID := w.walID
	type segMeta struct {
		seq, base, last uint64
		size            int64
	}
	var metas []segMeta
	for _, seg := range w.segments {
		seg.metaMu.RLock()
		metas = append(metas, segMeta{seq: seg.seq, base: seg.baseLSN, last: seg.lastLSN, size: seg.size})
		seg.metaMu.RUnlock()
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if len(metas) < 2 {
		t.Fatalf("segments = %d, want at least 2", len(metas))
	}
	sort.Slice(metas, func(i, j int) bool { return metas[i].seq < metas[j].seq })
	victim := segmentPath(dir, metas[0].seq)

	// Forge a manifest that claims everything below LSN 1000 was truncated and
	// lists every real segment below that watermark. |
	// 伪造 MANIFEST，声称 LSN 1000 以下均已截断，并列出水位以下的每个真实分段。
	records := []manifestRecord{
		{kind: manifestKindTruncate, baseLSN: 1000, walID: walID},
	}
	for _, m := range metas {
		records = append(records, manifestRecord{
			kind: manifestKindSegment, flags: manifestFlagDataSynced,
			seq: m.seq, baseLSN: m.base, lastLSN: m.last,
			segmentBytes: uint64(m.size), walID: walID,
		})
	}
	raw := make([]byte, 0, len(records)*int(manifestHeaderSize))
	var rec [manifestHeaderSize]byte
	for _, r := range records {
		encodeManifestRecord(rec[:], r)
		raw = append(raw, rec[:]...)
	}
	if err := os.MkdirAll(filepath.Join(dir, manifestDirName), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(dir, manifestDirName, manifestShardName(0)), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	w, err = Open(dir, opts...)
	if err != nil {
		t.Fatalf("Open with forged MANIFEST: %v", err)
	}
	if got := w.FirstLSN(); got != 1 {
		t.Fatalf("FirstLSN = %d, want 1; forged manifest watermark was trusted", got)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("victim segment was removed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}
