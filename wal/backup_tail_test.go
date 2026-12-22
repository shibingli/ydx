package wal

import (
	"errors"
	"testing"
)

// TestBackupSetPreservesTailHighWater verifies that a set whose source high
// water is above the last sealed segment encodes the tail gap and round-trips
// NextLSN/CommitSeq instead of resetting them to LastLSN+1. |
// TestBackupSetPreservesTailHighWater 验证源高水位高于最后封段时，集合会编码尾部
// 缺口并往返保留 NextLSN/CommitSeq，而不是重置为 LastLSN+1。
func TestBackupSetPreservesTailHighWater(t *testing.T) {
	walID := [16]byte{1, 2, 3}
	set := BackupSet{
		WalID: walID, FirstLSN: 1, LastLSN: 10, NextLSN: 15, NextSeq: 3, CommitSeq: 9,
		Segments: []SegmentMeta{{
			Seq: 1, BaseLSN: 1, LastLSN: 10, Records: 10, Bytes: 4096, WalID: walID,
		}},
		Gaps: []BackupGap{{Start: 11, End: 14}},
	}
	data, err := EncodeBackupSet(set)
	if err != nil {
		t.Fatalf("EncodeBackupSet: %v", err)
	}
	got, err := DecodeBackupSet(data)
	if err != nil {
		t.Fatalf("DecodeBackupSet: %v", err)
	}
	if got.NextLSN != 15 || got.CommitSeq != 9 {
		t.Fatalf("tail high water = NextLSN %d CommitSeq %d, want 15/9", got.NextLSN, got.CommitSeq)
	}
	if len(got.Gaps) != 1 || got.Gaps[0] != (BackupGap{Start: 11, End: 14}) {
		t.Fatalf("gaps = %+v, want tail gap [11,14]", got.Gaps)
	}

	set.Gaps = nil
	if _, err := EncodeBackupSet(set); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("missing tail gap err = %v, want ErrCorrupt", err)
	}
}
