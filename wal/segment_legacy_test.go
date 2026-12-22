package wal

import (
	"errors"
	"testing"
)

// TestLegacySegmentMagicReportsUnsupported verifies a pre-YDXWAL01 file is
// classified as an unsupported format instead of data corruption, so upgrades
// and rollbacks do not trigger destructive recovery by mistake. |
// TestLegacySegmentMagicReportsUnsupported 验证 YDXWAL01 之前的文件被归类为不支持的
// 格式而非数据损坏，使升级与回滚不会误触发破坏性恢复。
func TestLegacySegmentMagicReportsUnsupported(t *testing.T) {
	buf := make([]byte, segmentHeaderSize)
	copy(buf, legacySegmentMagic)
	if _, err := decodeSegmentHeader(buf); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("decodeSegmentHeader err = %v, want ErrUnsupported", err)
	}
	if _, err := decodeSegmentHeader(buf); errors.Is(err, ErrCorrupt) {
		t.Fatal("legacy format also matched ErrCorrupt")
	}
}
