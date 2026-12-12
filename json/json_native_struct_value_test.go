//go:build !jsonx_std

package json

import (
	"bytes"
	stdjson "encoding/json"
	stdjsonv2 "encoding/json/v2"
	"reflect"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// The fixtures below split the interface representation Go uses for struct values passed to
// Marshal. Word-sized structs can be direct-interface types whose data word holds the value bits
// (or a pointer to a constant table), while any struct larger than one pointer word is boxed and
// the data word is the address of that copy. |
// 下面这些测试载荷区分 Go 为传给 Marshal 的结构体值使用的接口表示：字大小的结构体可能属于
// 直接接口类型，数据字保存值自身（或常量表指针）；而任何大于一个指针字的结构体都会被装箱，
// 数据字是装箱副本的地址。

// structValueTwoInt32 is a pointer-free word-sized struct. | structValueTwoInt32 是无指针的
// 字大小结构体。
type structValueTwoInt32 struct{ A, B int32 }

// structValueOneInt64 is a single-field pointer-free word-sized struct. |
// structValueOneInt64 是单字段无指针字大小结构体。
type structValueOneInt64 struct{ X int64 }

// structValueOneFloat is a word-sized struct with one float field. |
// structValueOneFloat 是含单个浮点字段的字大小结构体。
type structValueOneFloat struct{ F float64 }

// structValuePointer is pointer-shaped: Go stores the pointer itself in the interface data word,
// so reading that word as the address of a boxed struct is invalid. |
// structValuePointer 是指针形状结构体：Go 把指针本身存放在接口数据字中，把它当装箱结构体地址
// 读取是非法的。
type structValuePointer struct{ P *int }

// structValuePointerArray is also pointer-shaped through a single-element pointer array. |
// structValuePointerArray 通过单元素指针数组同样属于指针形状。
type structValuePointerArray struct{ P [1]*int }

// structValueLarge is larger than one pointer word and carries strings, a string slice and a
// time.Time, so every pointer in it lives behind heap references. |
// structValueLarge 大于一个指针字，并包含字符串、字符串切片与 time.Time，其中所有指针都由堆引用
// 承载。
type structValueLarge struct {
	Name string    `json:"name"`
	Note string    `json:"note"`
	Tags []string  `json:"tags"`
	When time.Time `json:"when"`
	I64  int64     `json:"i64"`
	U64  uint64    `json:"u64"`
	F64  float64   `json:"f64"`
	OK   bool      `json:"ok"`
}

// structValueWords is larger than one pointer word and completely pointer-free, so it verifies
// the size gate does not depend on the presence of pointers. |
// structValueWords 大于一个指针字且完全无指针，用于验证尺寸门控不依赖字段中是否存在指针。
type structValueWords struct{ A, B, C, D int64 }

// structValueCustomValue implements Marshaler on the value receiver. |
// structValueCustomValue 在值接收者上实现 Marshaler。
type structValueCustomValue struct {
	Value string `json:"value"`
}

// MarshalJSON returns a fixed marker instead of the struct fields. | MarshalJSON 返回固定标记，
// 而不是结构体字段。
func (structValueCustomValue) MarshalJSON() ([]byte, error) { return []byte(`"custom-value"`), nil }

// structValueCustomPointer implements Marshaler only through a pointer receiver. |
// structValueCustomPointer 仅在指针接收者上实现 Marshaler。
type structValueCustomPointer struct {
	Value string `json:"value"`
}

// MarshalJSON returns a fixed marker when called through a pointer. | MarshalJSON 在经指针调用
// 时返回固定标记。
func (*structValueCustomPointer) MarshalJSON() ([]byte, error) {
	return []byte(`"custom-pointer"`), nil
}

var structValueWord = unsafe.Sizeof(uintptr(0))

// marshalMatchesStdlib asserts that Marshal produces exactly the bytes encoding/json produces. |
// marshalMatchesStdlib 断言 Marshal 的输出与 encoding/json 逐字节一致。
func marshalMatchesStdlib(t *testing.T, value any) []byte {
	t.Helper()
	got, err := Marshal(value)
	if err != nil {
		t.Fatalf("Marshal failed | Marshal 失败: %v", err)
	}
	want, err := stdjson.Marshal(value)
	if err != nil {
		t.Fatalf("encoding/json Marshal failed | encoding/json Marshal 失败: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("output mismatch\n got: %s\nwant: %s", got, want)
	}
	return got
}

// TestMarshalStructValueWordSized verifies that word-sized struct values, including
// pointer-shaped direct-interface types, keep encoding correctly through the safe copy path. |
// TestMarshalStructValueWordSized 验证字大小结构体值（包括指针形状的直接接口类型）经安全复制
// 路径仍能正确编码。
func TestMarshalStructValueWordSized(t *testing.T) {
	marker := 77
	cases := []struct {
		name string
		val  any
		fast bool
	}{
		{name: "two-int32", val: structValueTwoInt32{A: 1, B: -2}, fast: true},
		{name: "one-int64", val: structValueOneInt64{X: 1<<40 + 3}, fast: true},
		{name: "one-float64", val: structValueOneFloat{F: -2.25}, fast: true},
		// Pointer-shaped values are direct-interface values: their data word is the pointer
		// itself, not a boxed copy. | 指针形状值属于直接接口值：数据字就是指针本身，而不是
		// 装箱副本。
		{name: "pointer-shaped", val: structValuePointer{P: &marker}},
		{name: "pointer-array", val: structValuePointerArray{P: [1]*int{&marker}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			typ := reflect.TypeOf(tc.val)
			if typ.Size() > structValueWord {
				t.Fatalf("fixture is not word-sized | 测试载荷不是字大小: size=%d word=%d", typ.Size(), structValueWord)
			}
			// The primitive-only fixtures must still take the fast struct branch, which is the
			// branch the size gate guards; without a plan the test would not cover it. |
			// 仅含基础类型的载荷必须仍走快速结构体分支（即尺寸门控保护的分支）；没有编码计划
			// 时测试就覆盖不到它。
			if tc.fast && fastStructFor(typ) == nil {
				t.Fatalf("word-sized fixture lost its fast struct plan | 字大小载荷丢失快速结构体计划")
			}
			got := marshalMatchesStdlib(t, tc.val)
			if !Valid(got) {
				t.Fatalf("Marshal produced invalid JSON | Marshal 产生非法 JSON: %s", got)
			}
			// Passing the same value through a pointer must not change the bytes. |
			// 通过指针传递同一个值不得改变输出字节。
			ptr := reflect.New(typ)
			ptr.Elem().Set(reflect.ValueOf(tc.val))
			marshalMatchesStdlib(t, ptr.Interface())
		})
	}
}

// TestMarshalStructValueLargeMatchesStdlib verifies that structs larger than one pointer word,
// which are always boxed in an interface, encode byte-for-byte like encoding/json. |
// TestMarshalStructValueLargeMatchesStdlib 验证大于一个指针字、在接口中必然装箱的结构体与
// encoding/json 逐字节一致。
func TestMarshalStructValueLargeMatchesStdlib(t *testing.T) {
	when := time.Date(2026, 12, 12, 21, 22, 23, 123456789, time.UTC)
	cases := []struct {
		name string
		val  any
	}{
		{
			name: "pointer-bearing",
			val: structValueLarge{
				Name: "alpha",
				Note: `quote " and <tag>`,
				Tags: []string{"one", "two", "three"},
				When: when,
				I64:  -1 << 50,
				U64:  1 << 53,
				F64:  -2.25,
				OK:   true,
			},
		},
		{
			name: "pointer-free",
			val:  structValueWords{A: 1, B: -2, C: 1 << 40, D: -1 << 40},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			typ := reflect.TypeOf(tc.val)
			if typ.Size() <= structValueWord {
				t.Fatalf("fixture must exceed one pointer word | 测试载荷必须大于一个指针字: size=%d word=%d", typ.Size(), structValueWord)
			}
			info := fastStructFor(typ)
			if info == nil {
				t.Fatalf("large fixture lost its fast struct plan | 大载荷丢失快速结构体计划")
			}
			if info.encBuf == nil {
				t.Fatalf("large fixture lost its buffered fast encoder | 大载荷丢失缓冲快速编码器")
			}
			got := marshalMatchesStdlib(t, tc.val)
			if !Valid(got) {
				t.Fatalf("Marshal produced invalid JSON | Marshal 产生非法 JSON: %s", got)
			}
			ptr := reflect.New(typ)
			ptr.Elem().Set(reflect.ValueOf(tc.val))
			marshalMatchesStdlib(t, ptr.Interface())
		})
	}
}

// structValueGrowStack recurses with a 1 KiB frame so each call forces stack growth without
// relying on the test binary's stack layout. | structValueGrowStack 以 1 KiB 栈帧递归，使调用强制
// 栈增长，而不依赖测试二进制的栈布局。
//
//go:noinline
func structValueGrowStack(depth int) byte {
	var pad [1024]byte
	pad[depth&1023] = byte(depth)
	if depth <= 0 {
		return pad[0]
	}
	return structValueGrowStack(depth-1) + pad[depth&1023]
}

// TestMarshalStructValueGCStress hammers the boxed-value fast path under GOGC=1 with runtime.GC
// and stack growth between calls, so a use-after-free of the interface box would surface as a
// crash or a byte mismatch. | TestMarshalStructValueGCStress 在 GOGC=1 下反复压测装箱值快速
// 路径，并在调用间穿插 runtime.GC 与栈增长；若接口装箱值被提前回收，会表现为崩溃或字节不一致。
func TestMarshalStructValueGCStress(t *testing.T) {
	when := time.Date(2026, 12, 12, 21, 22, 23, 0, time.UTC)
	oldGC := debug.SetGCPercent(1)
	defer debug.SetGCPercent(oldGC)
	for i := 0; i < 256; i++ {
		value := structValueLarge{
			Name: "stress-" + strconv.Itoa(i),
			Note: strings.Repeat("n", i%29),
			Tags: []string{"alpha", strconv.Itoa(i), strings.Repeat("t", i%7)},
			When: when.Add(time.Duration(i) * time.Second),
			I64:  int64(i) << 33,
			U64:  uint64(i) * 0x9e3779b97f4a7c15,
			F64:  float64(i) / 7,
			OK:   i%2 == 0,
		}
		want, err := stdjson.Marshal(value)
		if err != nil {
			t.Fatalf("encoding/json Marshal failed | encoding/json Marshal 失败: %v", err)
		}
		// Fill fresh allocations before encoding so a box freed by an earlier cycle would be
		// overwritten before this call reads it. | 在编码前填充新分配，使此前周期被回收的装箱值
		// 在本次读取之前被覆盖。
		churn := make([]byte, 32<<10)
		for j := 0; j < len(churn); j += 512 {
			churn[j] = byte(i)
		}
		got, err := Marshal(value)
		if err != nil {
			t.Fatalf("iteration %d: Marshal failed | Marshal 失败: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("iteration %d: output mismatch\n got: %s\nwant: %s", i, got, want)
		}
		runtime.GC()
		runtime.KeepAlive(churn)
		_ = structValueGrowStack(64 + i%64)
	}
}

// TestMarshalStructValueBoundaries covers nil, zero-size, custom marshalers, explicit v1
// options, the v2 option set that disables the fast struct plan, and indented output. |
// TestMarshalStructValueBoundaries 覆盖 nil、零大小、自定义编码器、显式 v1 选项、禁用快速结构体
// 计划的 v2 选项集合以及缩进输出。
func TestMarshalStructValueBoundaries(t *testing.T) {
	when := time.Date(2026, 12, 12, 21, 22, 23, 0, time.UTC)
	value := structValueLarge{
		Name: "boundary",
		Note: "note",
		Tags: []string{"x", "y"},
		When: when,
		I64:  7,
		U64:  8,
		F64:  1.5,
		OK:   true,
	}

	t.Run("nil", func(t *testing.T) {
		marshalMatchesStdlib(t, nil)
	})
	t.Run("zero-size", func(t *testing.T) {
		marshalMatchesStdlib(t, struct{}{})
	})
	t.Run("custom-value-marshaler", func(t *testing.T) {
		got := marshalMatchesStdlib(t, structValueCustomValue{Value: "ignored"})
		if string(got) != `"custom-value"` {
			t.Fatalf("custom value marshaler was not called | 未调用值接收者自定义编码器: %s", got)
		}
	})
	t.Run("custom-pointer-marshaler-by-value", func(t *testing.T) {
		// encoding/json v1 does not call a pointer-receiver MarshalJSON on a non-addressable
		// value, so the struct fields must be encoded. | encoding/json v1 不会对不可寻址值调用
		// 指针接收者 MarshalJSON，因此必须编码结构体字段。
		got := marshalMatchesStdlib(t, structValueCustomPointer{Value: "field"})
		if bytes.Contains(got, []byte("custom-pointer")) {
			t.Fatalf("pointer marshaler was called for a value | 值调用触发了指针编码器: %s", got)
		}
	})
	t.Run("explicit-v1-options", func(t *testing.T) {
		got, err := Marshal(value, DefaultOptionsV1())
		if err != nil {
			t.Fatalf("Marshal with DefaultOptionsV1 failed | 带 DefaultOptionsV1 的 Marshal 失败: %v", err)
		}
		want, err := stdjson.Marshal(value)
		if err != nil {
			t.Fatalf("encoding/json Marshal failed | encoding/json Marshal 失败: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("explicit v1 mismatch\n got: %s\nwant: %s", got, want)
		}
	})
	t.Run("v2-fast-plan-disabled", func(t *testing.T) {
		got, err := Marshal(value, JoinOptions(DefaultOptionsV2(), OmitZeroStructFields(true)))
		if err != nil {
			t.Fatalf("v2 Marshal failed | v2 Marshal 失败: %v", err)
		}
		want, err := stdjsonv2.Marshal(value, stdjsonv2.JoinOptions(stdjsonv2.DefaultOptionsV2(), stdjsonv2.OmitZeroStructFields(true)))
		if err != nil {
			t.Fatalf("encoding/json/v2 Marshal failed | encoding/json/v2 Marshal 失败: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("v2 mismatch\n got: %s\nwant: %s", got, want)
		}
	})
	t.Run("indent", func(t *testing.T) {
		got, err := MarshalIndent(value, ">", "  ")
		if err != nil {
			t.Fatalf("MarshalIndent failed | MarshalIndent 失败: %v", err)
		}
		want, err := stdjson.MarshalIndent(value, ">", "  ")
		if err != nil {
			t.Fatalf("encoding/json MarshalIndent failed | encoding/json MarshalIndent 失败: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("indent mismatch\n got: %s\nwant: %s", got, want)
		}
	})
}
