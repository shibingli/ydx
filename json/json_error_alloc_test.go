package json_test

import (
	"bytes"
	stdjson "encoding/json"
	"runtime"
	"testing"

	"github.com/shibingli/ydx/json"
)

const (
	// attackKeyBytes is the long member name used by CVE-2026-97050: every legacy error used to
	// embed the full JSON Pointer, so the name was copied once per failing element. |
	// attackKeyBytes 是 CVE-2026-97050 使用的长成员名：每个遗留语义错误都曾内嵌完整 JSON
	// Pointer，因此该名字会按失败元素数量重复复制。
	attackKeyBytes = 32 << 10
	// attackElements is the number of invalid numbers in the payload. | attackElements 是载荷中
	// 非法数字的个数。
	attackElements = 5000
)

// errAllocAttackInput builds the CVE-2026-97050 regression payload: one member name of keyLen
// bytes followed by elements copies of an out-of-range number. The input stays below 64 KiB for
// the canonical 32 KiB key and 5000 elements. |
// errAllocAttackInput 构造 CVE-2026-97050 回归载荷：一个 keyLen 字节的成员名，后跟 elements 个
// 超出范围的数字。使用规范参数（32 KiB 键与 5000 个元素）时输入保持在 64 KiB 以内。
func errAllocAttackInput(keyLen, elements int) []byte {
	in := make([]byte, 0, keyLen+elements*6+8)
	in = append(in, `{"`...)
	in = append(in, bytes.Repeat([]byte("a"), keyLen)...)
	in = append(in, `":[`...)
	for i := range elements {
		if i > 0 {
			in = append(in, ',')
		}
		in = append(in, `1e999`...)
	}
	in = append(in, `]}`...)
	return in
}

// measuredAlloc runs decode over in and returns the heap bytes allocated by that call. |
// measuredAlloc 对 in 执行一次 decode 并返回该次调用分配的堆字节数。
func measuredAlloc(t *testing.T, in []byte, decode func([]byte) error) uint64 {
	t.Helper()
	// Warm the decoder and error paths once so plan construction, pool growth and the standard
	// library error-type probe are not charged to the measured call. | 先预热一次解码器与错误
	// 路径，使计划构建、池增长与标准库错误类型探针不计入被测调用。
	if err := decode(in); err == nil {
		t.Fatal("expected an error for the attack payload, got nil")
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := decode(in)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("expected an error for the attack payload, got nil")
	}
	return after.TotalAlloc - before.TotalAlloc
}

// decodePaths returns every public decode entry point with its v1/v2 semantics variant. |
// decodePaths 返回所有公开解码入口及其 v1/v2 语义变体。
func decodePaths() []struct {
	name   string
	decode func([]byte) error
} {
	return []struct {
		name   string
		decode func([]byte) error
	}{{
		name: "Unmarshal/any",
		decode: func(b []byte) error {
			var v any
			return json.Unmarshal(b, &v)
		},
	}, {
		name: "Decoder.Decode/any",
		decode: func(b []byte) error {
			var v any
			return json.NewDecoder(bytes.NewReader(b)).Decode(&v)
		},
	}, {
		name: "Unmarshal/legacy-v2/any",
		decode: func(b []byte) error {
			var v any
			return json.Unmarshal(b, &v,
				json.JoinOptions(json.DefaultOptionsV2(), json.ReportErrorsWithLegacySemantics(true)))
		},
	}, {
		// The reference backend is the one the CVE was fixed in; the native backend must not be
		// worse than it, and its error-path probe re-runs it. | 参考后端即该 CVE 的修复对象；
		// 原生后端不得比它更差，而其错误路径探针会再次运行它。
		name: "reference/encoding-json/any",
		decode: func(b []byte) error {
			var v any
			return stdjson.Unmarshal(b, &v)
		},
	}}
}

// TestDecodeErrorAllocBounded pins the fix for CVE-2026-97050: a small malicious input must not
// cause allocations disproportionate to its size. The native backend stops at the first error
// instead of continuing under legacy error semantics; the jsonx_std backend inherits the standard
// library fix. The ceiling is deliberately generous so it stays stable under the race detector
// and across Go releases while still catching the pre-fix behavior, which allocated one 32 KiB
// JSON Pointer per failing element (hundreds of MiB for this payload). |
// TestDecodeErrorAllocBounded 固定 CVE-2026-97050 的修复：小的恶意输入不得造成与大小不成比例的
// 分配。原生后端在首个错误处停止，而不是按遗留错误语义继续；jsonx_std 后端继承标准库修复。
// 上限刻意宽松，以便在竞态检测器与不同 Go 版本下保持稳定，同时仍能捕获修复前的行为——它曾为
// 每个失败元素分配一个 32 KiB 的 JSON Pointer（该载荷下可达数百 MiB）。
func TestDecodeErrorAllocBounded(t *testing.T) {
	in := errAllocAttackInput(attackKeyBytes, attackElements)
	if len(in) >= 64<<10 {
		t.Fatalf("attack input is %d bytes, want < 64 KiB", len(in))
	}
	const limit = 8 << 20
	for _, tt := range decodePaths() {
		t.Run(tt.name, func(t *testing.T) {
			got := measuredAlloc(t, in, tt.decode)
			t.Logf("%s: %d bytes allocated for %d-byte input", tt.name, got, len(in))
			if got > limit {
				t.Fatalf("%s allocated %d bytes for %d-byte input; want <= %d",
					tt.name, got, len(in), limit)
			}
		})
	}
}

// TestDecodeErrorAllocNotAmplifiedByKeyLength pins the mechanism of CVE-2026-97050 rather than an
// absolute allocator budget: with the same number of failing elements, a 32 KiB member name must
// not multiply allocations. The legitimate difference is only the constant number of times the
// key is copied (decoder arena, result map, error-path probe). Before the fix, every failing
// element embedded the full key in a fresh JSON Pointer, so the difference grew with the element
// count and reached hundreds of MiB. |
// TestDecodeErrorAllocNotAmplifiedByKeyLength 固定 CVE-2026-97050 的机制而不是绝对分配预算：
// 在失败元素数量相同时，32 KiB 成员名不得放大分配。合法差异仅是键被复制的固定次数（解码器
// arena、结果映射、错误路径探针）。修复前每个失败元素都会在新 JSON Pointer 中内嵌完整键，
// 因此差异随元素数量增长并可达数百 MiB。
func TestDecodeErrorAllocNotAmplifiedByKeyLength(t *testing.T) {
	small := errAllocAttackInput(8, attackElements)
	large := errAllocAttackInput(attackKeyBytes, attackElements)
	// Allow a generous constant for copying the 32 KiB key through the decoder, the result map and
	// the standard-library error probe, plus race-detector per-allocation overhead. | 为解码器、
	// 结果映射与标准库错误探针复制 32 KiB 键的固定次数，以及竞态检测器的逐分配开销，预留宽松常量。
	const maxDelta = 2 << 20
	for _, tt := range decodePaths() {
		t.Run(tt.name, func(t *testing.T) {
			smallAlloc := measuredAlloc(t, small, tt.decode)
			largeAlloc := measuredAlloc(t, large, tt.decode)
			t.Logf("%s: %d bytes with 8-byte key, %d bytes with %d-byte key (delta %d)",
				tt.name, smallAlloc, largeAlloc, attackKeyBytes, int64(largeAlloc)-int64(smallAlloc))
			if largeAlloc > smallAlloc+maxDelta {
				t.Fatalf("%s allocates %d more bytes for a %d-byte longer key; want <= %d",
					tt.name, int64(largeAlloc)-int64(smallAlloc), attackKeyBytes-8, maxDelta)
			}
		})
	}
}
