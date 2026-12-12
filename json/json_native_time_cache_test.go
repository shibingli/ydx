//go:build !jsonx_std

package json

import (
	stdjson "encoding/json"
	"testing"
	"time"
)

// TestTimeCachePathsDoNotCrossContaminate pins the two time caches that share one key slot: the
// fast struct-field path caches full/key, while the generic path caches b/n. A k match from the
// other path must not expose its stale payload. Before invalidation, a fast field lookup could
// return the time cached by a previously encoded struct. |
// TestTimeCachePathsDoNotCrossContaminate 固定共享同一键槽的两套时间缓存：快速结构体字段路径缓存
// full/key，通用路径缓存 b/n。另一条路径写入的 k 匹配不得暴露其过期载荷。未做失效处理时，快速字段
// 查找可能返回先前结构体缓存的时间。
func TestTimeCachePathsDoNotCrossContaminate(t *testing.T) {
	// Equal nanoseconds put both times in the same cache slot (1e9 is a multiple of 4). |
	// 相同纳秒使两个时间落入同一缓存槽（1e9 是 4 的倍数）。
	t1 := time.Date(2026, 10, 22, 8, 9, 10, 123456789, time.UTC)
	t2 := time.Date(2026, 12, 12, 21, 22, 23, 123456789, time.UTC)
	if t1.UnixNano()&3 != t2.UnixNano()&3 {
		t.Fatalf("fixtures hash to different slots | 测试时间未落入同一缓存槽")
	}
	type holder struct {
		When time.Time `json:"when"`
	}
	check := func(label string, v any) {
		t.Helper()
		got, err := Marshal(v)
		if err != nil {
			t.Fatalf("%s: Marshal failed | 失败: %v", label, err)
		}
		want, err := stdjson.Marshal(v)
		if err != nil {
			t.Fatalf("%s: encoding/json failed | 失败: %v", label, err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s: got %s, want %s | 时间缓存串扰", label, got, want)
		}
	}
	check("fast/T2", holder{When: t2}) // fast path caches T2 in full/key
	check("generic/T1", t1)            // generic path caches T1 in b/n, must invalidate full
	check("fast/T1", holder{When: t1}) // fast lookup for T1 must not return stale T2
	check("generic/T2", t2)            // generic path caches T2 in b/n, must invalidate full
	check("fast/T2 again", holder{When: t2})
	check("generic/T1 again", t1)
}
