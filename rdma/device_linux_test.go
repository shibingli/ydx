//go:build linux && rdma && (amd64 || arm64)

package rdma

import "testing"

// TestInlineProbeHintsOrder proves the probe starts at 1024 and descends to
// zero, so providers that grant a larger max_inline are used and providers
// without inline support still fall back to zero. The actual granted value
// always comes from the hardware max_inline. |
// TestInlineProbeHintsOrder 证明探测从 1024 开始并递减到零，使授予更大
// max_inline 的提供方被使用，而不支持内联的提供方仍回落到零。实际授予值始终来自
// 硬件 max_inline。
func TestInlineProbeHintsOrder(t *testing.T) {
	if len(inlineProbeHints) < 2 {
		t.Fatal("inline probe table is empty | 内联探测表为空")
	}
	if inlineProbeHints[0] != 1024 {
		t.Fatalf("largest hint = %d, want 1024 | 最大内联提示未提升到 1024", inlineProbeHints[0])
	}
	if inlineProbeHints[len(inlineProbeHints)-1] != 0 {
		t.Fatalf("last hint = %d, want 0 | 最后一个内联提示应为 0", inlineProbeHints[len(inlineProbeHints)-1])
	}
	for i := 1; i < len(inlineProbeHints); i++ {
		if inlineProbeHints[i] >= inlineProbeHints[i-1] {
			t.Fatalf("hints are not strictly descending at %d: %v | 内联提示未严格递减: %v",
				i, inlineProbeHints, inlineProbeHints)
		}
	}
	if cqScratchSlots != 256 {
		t.Fatalf("cq scratch = %d, want 256 | CQ 暂存容量未提升到 256", cqScratchSlots)
	}
}
