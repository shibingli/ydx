package wal

import (
	"errors"
	"testing"
)

// TestValidateSegmentBasesAllowsRotationCrash verifies a contiguous empty tail
// segment is accepted when META still holds a pre-rotation nextLSN, while a
// forged gap, a non-tail empty segment and a lone high empty segment are
// rejected. | TestValidateSegmentBasesAllowsRotationCrash 验证 META 仍保留轮转前
// nextLSN 时，连续的空尾段被接受；伪造的缺口、非尾部空段与孤立的高位空段被拒绝。
func TestValidateSegmentBasesAllowsRotationCrash(t *testing.T) {
	seg := func(base, last uint64, count uint64, size int64) *segment {
		return &segment{baseLSN: base, lastLSN: last, recordCount: count, size: size}
	}
	cases := []struct {
		name    string
		segs    map[uint64]*segment
		nextLSN uint64
		wantErr bool
	}{
		{
			name: "contiguous empty tail",
			segs: map[uint64]*segment{
				1: seg(1, 5, 5, 500),
				2: seg(6, 5, 0, int64(segmentHeaderSize)),
			},
			nextLSN: 1,
		},
		{
			name: "empty tail gap",
			segs: map[uint64]*segment{
				1: seg(1, 5, 5, 500),
				2: seg(100, 99, 0, int64(segmentHeaderSize)),
			},
			nextLSN: 1,
			wantErr: true,
		},
		{
			name: "non-tail empty segment",
			segs: map[uint64]*segment{
				1: seg(1, 5, 5, 500),
				2: seg(6, 5, 0, int64(segmentHeaderSize)),
				3: seg(100, 99, 0, int64(segmentHeaderSize)),
			},
			nextLSN: 1,
			wantErr: true,
		},
		{
			name: "non-empty high segment",
			segs: map[uint64]*segment{
				1: seg(1, 5, 5, 500),
				2: seg(6, 6, 1, 200),
			},
			nextLSN: 1,
		},
		{
			name: "lone high empty segment",
			segs: map[uint64]*segment{
				1: seg(100, 99, 0, int64(segmentHeaderSize)),
			},
			nextLSN: 1,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateSegmentBases(tc.segs, tc.nextLSN)
			if tc.wantErr != (err != nil) {
				t.Fatalf("validateSegmentBases err = %v, wantErr=%v", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, ErrCorrupt) {
				t.Fatalf("error = %v, want ErrCorrupt", err)
			}
		})
	}
}
