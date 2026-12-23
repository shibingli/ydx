package wal

import "testing"

// TestPreallocateBytesCapsAndSwitches verifies the option plumbing and the
// extent cap; the platform call itself is a no-op outside Linux, so this pins
// the decision logic rather than filesystem allocation. |
// 验证选项接线与预留上限；平台调用在 Linux 之外为空实现，因此这里固定决策逻辑而不是
// 文件系统分配。
func TestPreallocateBytesCapsAndSwitches(t *testing.T) {
	cases := []struct {
		name string
		opts []Option
		want int64
	}{
		{name: "default-off", opts: nil, want: 0},
		{name: "segment-threshold", opts: []Option{WithSegmentMaxBytes(8 << 20), WithPreallocate(true)}, want: 8 << 20},
		{name: "capped-at-64mib", opts: []Option{WithSegmentMaxBytes(1 << 30), WithPreallocate(true)}, want: 64 << 20},
		{name: "explicit-off", opts: []Option{WithPreallocate(false)}, want: 0},
		{
			name: "custom-fast-path-preallocate",
			opts: []Option{WithSegmentMaxBytes(1 << 30), WithLinuxFastPath(FastPathOptions{Mode: FastPathCustom, Preallocate: true})},
			want: 64 << 20,
		},
		{
			name: "custom-fast-path-without-preallocate",
			opts: []Option{WithSegmentMaxBytes(1 << 30), WithLinuxFastPath(FastPathOptions{Mode: FastPathCustom})},
			want: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := defaultOptions()
			for _, fn := range tc.opts {
				fn(&o)
			}
			if err := o.normalize(); err != nil {
				t.Fatal(err)
			}
			w := &WAL{opts: o}
			if got := w.preallocateBytes(); got != tc.want {
				t.Fatalf("preallocateBytes = %d, want %d", got, tc.want)
			}
		})
	}
}
