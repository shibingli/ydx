//go:build !jsonx_std

package json

import (
	"bytes"
	stdjson "encoding/json"
	stdjsonv2 "encoding/json/v2"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// mapReuseValue is a struct map element with fields of every common shape. |
// mapReuseValue 是包含各类常见字段形态的结构体 map 元素。
type mapReuseValue struct {
	A int            `json:"a"`
	B string         `json:"b"`
	C []int          `json:"c"`
	D map[string]int `json:"d"`
}

// mapReuseTextKey is an encoding.TextUnmarshaler map key with a pointer receiver. |
// mapReuseTextKey 是以指针接收者实现 encoding.TextUnmarshaler 的 map 键。
type mapReuseTextKey struct {
	Namespace string
	ID        int
}

// UnmarshalText parses "ns:id" and rejects malformed keys. | UnmarshalText 解析 "ns:id" 并拒绝
// 非法键。
func (k *mapReuseTextKey) UnmarshalText(b []byte) error {
	s := string(b)
	ns, id, ok := strings.Cut(s, ":")
	if !ok || ns == "" {
		return errors.New("key must be ns:id | 键必须为 ns:id")
	}
	n, err := strconv.Atoi(id)
	if err != nil {
		return err
	}
	k.Namespace = ns
	k.ID = n
	return nil
}

// MarshalText emits the same "ns:id" form so standard-library marshal round trips work. |
// MarshalText 输出同样的 "ns:id" 形式，使标准库编码往返可用。
func (k mapReuseTextKey) MarshalText() ([]byte, error) {
	return []byte(k.Namespace + ":" + strconv.Itoa(k.ID)), nil
}

// mapReuseFallbackValue is a map fallback element with pointer, slice and map fields. |
// mapReuseFallbackValue 是包含指针、切片与 map 字段的回退元素。
type mapReuseFallbackValue struct {
	P *int           `json:"p"`
	S []string       `json:"s"`
	M map[string]int `json:"m"`
}

// TestMapDecodeReuseMatchesStandard compares map decoding against encoding/json across the shapes
// that exercise the reused element and key scratch values. | TestMapDecodeReuseMatchesStandard 在
// 覆盖复用元素与键暂存值的各类形态上，把 map 解码与 encoding/json 对比。
func TestMapDecodeReuseMatchesStandard(t *testing.T) {
	type testCase struct {
		name string
		in   string
		new  func() any
	}
	cases := []testCase{
		{
			name: "string_struct_missing_fields",
			in:   `{"a":{"a":1},"b":{"b":"x"},"c":{"a":2,"c":[1,2]}}`,
			new:  func() any { return new(map[string]mapReuseValue) },
		},
		{
			name: "string_pointer_elements",
			in:   `{"a":{"a":1},"b":{"a":2,"b":"x"}}`,
			new:  func() any { return new(map[string]*mapReuseValue) },
		},
		{
			name: "string_slice_elements",
			in:   `{"a":["x","y"],"b":["z"],"c":[]}`,
			new:  func() any { return new(map[string][]string) },
		},
		{
			name: "string_map_elements",
			in:   `{"a":{"x":1},"b":{"y":2,"z":3}}`,
			new:  func() any { return new(map[string]map[string]int) },
		},
		{
			name: "nested_map",
			in:   `{"outer":{"inner":{"x":1},"other":{}}}`,
			new:  func() any { return new(map[string]map[string]map[string]int) },
		},
		{
			name: "int_keys",
			in:   `{"0":"zero","-3":"neg","9223372036854775807":"max"}`,
			new:  func() any { return new(map[int64]string) },
		},
		{
			name: "uint_keys",
			in:   `{"0":"zero","42":"answer"}`,
			new:  func() any { return new(map[uint8]string) },
		},
		{
			name: "text_key",
			in:   `{"ns:1":"one","ns:2":"two"}`,
			new:  func() any { return new(map[mapReuseTextKey]string) },
		},
		{
			name: "interface_elements",
			in:   `{"a":{"x":1},"b":[1,2],"c":null,"d":true}`,
			new:  func() any { return new(map[string]any) },
		},
		{
			name: "escaped_and_empty_keys",
			in:   `{"ab":1,"":2,"é":3}`,
			new:  func() any { return new(map[string]int) },
		},
		{
			name: "duplicate_key_last_wins",
			in:   `{"a":1,"a":2}`,
			new:  func() any { return new(map[string]int) },
		},
		{
			name: "empty_object",
			in:   `{}`,
			new:  func() any { return new(map[string]*mapReuseValue) },
		},
		{
			name: "null_object",
			in:   `null`,
			new:  func() any { return new(map[string]int) },
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.new()
			want := c.new()
			gotErr := Unmarshal([]byte(c.in), got)
			wantErr := stdjson.Unmarshal([]byte(c.in), want)
			if (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("error mismatch | 错误不一致: got %v, want %v", gotErr, wantErr)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("value mismatch | 值不一致:\n got %#v\nwant %#v", got, want)
			}
			// Re-serializing both decoded values must agree as well; encoding/json sorts map keys,
			// so the byte comparison is deterministic. | 对两个解码结果再次序列化也必须一致；
			// encoding/json 会对 map 键排序，因此字节比较是确定性的。
			gotOut, gotMErr := stdjson.Marshal(got)
			wantOut, wantMErr := stdjson.Marshal(want)
			if (gotMErr == nil) != (wantMErr == nil) || !bytes.Equal(gotOut, wantOut) {
				t.Fatalf("round-trip mismatch | 往返编码不一致: got (%s, %v), want (%s, %v)", gotOut, gotMErr, wantOut, wantMErr)
			}
		})
	}
}

// TestMapDecodeReuseOverwritesStaleEntries verifies reused scratch values replace, rather than
// merge into, values already present in the destination map. |
// TestMapDecodeReuseOverwritesStaleEntries 验证复用暂存值会替换而不是合并目标 map 中已有的值。
func TestMapDecodeReuseOverwritesStaleEntries(t *testing.T) {
	got := map[string]mapReuseValue{
		"a": {A: 9, B: "stale", C: []int{9}, D: map[string]int{"stale": 9}},
	}
	want := map[string]mapReuseValue{
		"a": {A: 9, B: "stale", C: []int{9}, D: map[string]int{"stale": 9}},
	}
	gotErr := Unmarshal([]byte(`{"a":{"a":1}}`), &got)
	wantErr := stdjson.Unmarshal([]byte(`{"a":{"a":1}}`), &want)
	if (gotErr == nil) != (wantErr == nil) {
		t.Fatalf("error mismatch | 错误不一致: got %v, want %v", gotErr, wantErr)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("value mismatch | 值不一致:\n got %#v\nwant %#v", got, want)
	}
	if got["a"].B != "" || got["a"].C != nil || got["a"].D != nil {
		t.Fatalf("stale fields survived | 旧字段残留: %#v", got["a"])
	}
}

// TestMapDecodeReuseInterfaceReset verifies a reused interface element is cleared by a later null.
// | TestMapDecodeReuseInterfaceReset 验证复用接口元素会被后续 null 清空。
func TestMapDecodeReuseInterfaceReset(t *testing.T) {
	var m map[string]any
	if err := Unmarshal([]byte(`{"a":{"x":1},"b":[1,2]}`), &m); err != nil {
		t.Fatal(err)
	}
	if err := Unmarshal([]byte(`{"a":null}`), &m); err != nil {
		t.Fatal(err)
	}
	if m["a"] != nil {
		t.Fatalf("interface element was not reset | 接口元素未被清空: %#v", m)
	}
}

// TestMapDecodeReuseNoAliasing verifies reused scratch values never make map elements share
// pointer, slice or map storage. | TestMapDecodeReuseNoAliasing 验证复用暂存值不会让 map 元素共享
// 指针、切片或 map 存储。
func TestMapDecodeReuseNoAliasing(t *testing.T) {
	var ptrs map[string]*mapReuseValue
	if err := Unmarshal([]byte(`{"a":{"a":1},"b":{"a":2}}`), &ptrs); err != nil {
		t.Fatal(err)
	}
	if ptrs["a"] == nil || ptrs["b"] == nil || ptrs["a"] == ptrs["b"] {
		t.Fatalf("pointer elements alias or are nil | 指针元素别名或为 nil: %#v", ptrs)
	}

	var slices map[string][]string
	if err := Unmarshal([]byte(`{"a":["x","y"],"b":["z"]}`), &slices); err != nil {
		t.Fatal(err)
	}
	slices["a"][0] = "changed"
	if slices["b"][0] != "z" {
		t.Fatalf("slice elements share storage | 切片元素共享存储: %#v", slices)
	}

	var maps map[string]map[string]int
	if err := Unmarshal([]byte(`{"a":{"x":1},"b":{"y":2}}`), &maps); err != nil {
		t.Fatal(err)
	}
	maps["a"]["added"] = 3
	if _, ok := maps["b"]["added"]; ok {
		t.Fatalf("map elements share storage | map 元素共享存储: %#v", maps)
	}

	var values map[string]mapReuseValue
	if err := Unmarshal([]byte(`{"a":{"c":[1]},"b":{"c":[2]}}`), &values); err != nil {
		t.Fatal(err)
	}
	values["a"].C[0] = 9
	if values["b"].C[0] != 2 {
		t.Fatalf("struct slice fields share storage | 结构体切片字段共享存储: %#v", values)
	}
}

// TestMapDecodeReuseErrorPath verifies a failed member is not inserted and does not leak its
// partial value into a later member or decode. | TestMapDecodeReuseErrorPath 验证失败成员不会插入，
// 其部分值也不会泄漏到后续成员或解码。
func TestMapDecodeReuseErrorPath(t *testing.T) {
	var dst map[string]mapReuseValue
	if err := Unmarshal([]byte(`{"a":{"a":1},"b":"bad"}`), &dst); err == nil {
		t.Fatal("type error was accepted | 类型错误被接受")
	}
	if _, ok := dst["b"]; ok {
		t.Fatalf("failed member was inserted | 失败成员被插入: %#v", dst)
	}
	if got := dst["a"]; got.A != 1 || got.B != "" || got.C != nil || got.D != nil {
		t.Fatalf("previous member was corrupted | 前一成员被破坏: %#v", got)
	}

	// A second decode into the same map must not inherit state from the failed member. |
	// 第二次解码进同一 map 时不得继承失败成员的状态。
	if err := Unmarshal([]byte(`{"b":{"a":2}}`), &dst); err != nil {
		t.Fatal(err)
	}
	if got := dst["b"]; got.A != 2 || got.B != "" || got.C != nil || got.D != nil {
		t.Fatalf("reused element leaked state | 复用元素泄漏状态: %#v", got)
	}

	var ints map[string]int
	err := Unmarshal([]byte(`{"a":1,"b":"bad"}`), &ints)
	if err == nil {
		t.Fatal("type error was accepted | 类型错误被接受")
	}
	if ints["a"] != 1 {
		t.Fatalf("valid member before the error was lost | 错误前的有效成员丢失: %#v", ints)
	}
	if _, ok := ints["b"]; ok {
		t.Fatalf("failed member was inserted | 失败成员被插入: %#v", ints)
	}
}

// TestMapDecodeReuseKeyErrors verifies key conversion failures leave the map unchanged. |
// TestMapDecodeReuseKeyErrors 验证键转换失败不会修改 map。
func TestMapDecodeReuseKeyErrors(t *testing.T) {
	var ints map[int8]string
	if err := Unmarshal([]byte(`{"1":"one","128":"overflow"}`), &ints); err == nil {
		t.Fatal("integer key overflow was accepted | 整数键溢出被接受")
	}
	if _, ok := ints[int8(1)]; !ok {
		t.Fatalf("valid key before the error was lost | 错误前的有效键丢失: %#v", ints)
	}

	var texts map[mapReuseTextKey]string
	if err := Unmarshal([]byte(`{"ns:1":"one","bad":"x"}`), &texts); err == nil {
		t.Fatal("text key error was accepted | 文本键错误被接受")
	}
	if _, ok := texts[mapReuseTextKey{Namespace: "ns", ID: 1}]; !ok {
		t.Fatalf("valid text key before the error was lost | 错误前的有效文本键丢失: %#v", texts)
	}
}

// TestMapDecodeReuseNilAndEmpty verifies nil, empty and reused destination maps. |
// TestMapDecodeReuseNilAndEmpty 验证 nil、空对象与重复使用目标 map。
func TestMapDecodeReuseNilAndEmpty(t *testing.T) {
	var m map[string]int
	if err := Unmarshal([]byte(`null`), &m); err != nil || m != nil {
		t.Fatalf("null map = (%#v, %v), want (nil, nil)", m, err)
	}
	if err := Unmarshal([]byte(`{}`), &m); err != nil || m == nil || len(m) != 0 {
		t.Fatalf("empty object map = (%#v, %v), want (non-nil empty, nil)", m, err)
	}
	m["stale"] = 1
	if err := Unmarshal([]byte(`{"a":2}`), &m); err != nil {
		t.Fatal(err)
	}
	if m["stale"] != 1 || m["a"] != 2 {
		t.Fatalf("decode into non-empty map = %#v", m)
	}
}

// TestMapDecodeReuseV2Duplicate compares the v2 duplicate-name behavior with encoding/json/v2. |
// TestMapDecodeReuseV2Duplicate 把 v2 重复名行为与 encoding/json/v2 对比。
func TestMapDecodeReuseV2Duplicate(t *testing.T) {
	var got, want map[string]int
	gotErr := Unmarshal([]byte(`{"a":1,"a":2}`), &got, DefaultOptionsV2())
	wantErr := stdjsonv2.Unmarshal([]byte(`{"a":1,"a":2}`), &want, DefaultOptionsV2())
	if (gotErr == nil) != (wantErr == nil) {
		t.Fatalf("error mismatch | 错误不一致: got %v, want %v", gotErr, wantErr)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("value mismatch | 值不一致: got %#v, want %#v", got, want)
	}
}

// mapReuseFallbackInt and mapReuseFallbackValue capture unknown members in an embedded map
// fallback. | mapReuseFallbackInt 与 mapReuseFallbackValue 用嵌入 map 回退捕获未知成员。
type mapReuseFallbackInt struct {
	A     int            `json:"a"`
	Extra map[string]int `json:",embed"`
}

// mapReuseFallbackStruct captures unknown members as struct values. |
// mapReuseFallbackStruct 以结构体值捕获未知成员。
type mapReuseFallbackStruct struct {
	A     int                              `json:"a"`
	Extra map[string]mapReuseFallbackValue `json:",embed"`
}

// TestMapFallbackReuseMatchesStandard compares embedded map fallback decoding with
// encoding/json/v2 across multiple unknown members. | TestMapFallbackReuseMatchesStandard 在多个未知
// 成员上把嵌入 map 回退解码与 encoding/json/v2 对比。
func TestMapFallbackReuseMatchesStandard(t *testing.T) {
	v2 := DefaultOptionsV2()
	cases := []struct {
		name string
		in   string
		new  func() any
	}{
		{
			name: "int_values",
			in:   `{"a":1,"x":2,"y":3,"z":4}`,
			new:  func() any { return new(mapReuseFallbackInt) },
		},
		{
			name: "struct_values",
			in:   `{"a":1,"x":{"p":2,"s":["q"],"m":{"k":3}},"y":{"s":["r"]}}`,
			new:  func() any { return new(mapReuseFallbackStruct) },
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.new()
			want := c.new()
			gotErr := Unmarshal([]byte(c.in), got, v2)
			wantErr := stdjsonv2.Unmarshal([]byte(c.in), want, v2)
			if (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("error mismatch | 错误不一致: got %v, want %v", gotErr, wantErr)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("value mismatch | 值不一致:\n got %#v\nwant %#v", got, want)
			}
		})
	}
}

// TestMapFallbackReuseNoAliasing verifies fallback entries never share pointer, slice or map
// storage across members. | TestMapFallbackReuseNoAliasing 验证回退条目跨成员不共享指针、切片或
// map 存储。
func TestMapFallbackReuseNoAliasing(t *testing.T) {
	var v mapReuseFallbackStruct
	if err := Unmarshal([]byte(`{"a":1,"x":{"p":1,"s":["a"],"m":{"k":1}},"y":{"p":2,"s":["b"],"m":{"k":2}}}`), &v, DefaultOptionsV2()); err != nil {
		t.Fatal(err)
	}
	x, y := v.Extra["x"], v.Extra["y"]
	if x.P == nil || y.P == nil || x.P == y.P {
		t.Fatalf("fallback pointer elements alias or are nil | 回退指针元素别名或为 nil: %#v", v.Extra)
	}
	x.S[0] = "changed"
	if y.S[0] != "b" {
		t.Fatalf("fallback slice elements share storage | 回退切片元素共享存储: %#v", v.Extra)
	}
	x.M["added"] = 9
	if _, ok := y.M["added"]; ok {
		t.Fatalf("fallback map elements share storage | 回退 map 元素共享存储: %#v", v.Extra)
	}
}

// TestMapFallbackReuseErrorAndRepeat verifies a failed unknown member is not inserted and a later
// decode over the same struct keeps earlier fallback entries intact. |
// TestMapFallbackReuseErrorAndRepeat 验证失败的未知成员不会被插入，且对同一结构体的后续解码保持
// 既有回退条目不变。
func TestMapFallbackReuseErrorAndRepeat(t *testing.T) {
	var v mapReuseFallbackInt
	if err := Unmarshal([]byte(`{"a":1,"x":2,"y":"bad"}`), &v, DefaultOptionsV2()); err == nil {
		t.Fatal("type error was accepted | 类型错误被接受")
	}
	if v.Extra["x"] != 2 {
		t.Fatalf("valid fallback member before the error was lost | 错误前的有效回退成员丢失: %#v", v.Extra)
	}
	if _, ok := v.Extra["y"]; ok {
		t.Fatalf("failed fallback member was inserted | 失败回退成员被插入: %#v", v.Extra)
	}
	if err := Unmarshal([]byte(`{"a":2,"z":3}`), &v, DefaultOptionsV2()); err != nil {
		t.Fatal(err)
	}
	if v.Extra["x"] != 2 || v.Extra["z"] != 3 {
		t.Fatalf("repeat decode lost fallback entries | 重复解码丢失回退条目: %#v", v.Extra)
	}
}
