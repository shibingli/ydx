//go:build !jsonx_std

package json

import (
	"encoding/json/jsontext"
	stdjsonv2 "encoding/json/v2"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestSemanticActionFieldLayout pins the unexported action field lookup. The field is located by
// name so a standard-library field reorder cannot silently turn the unsafe write into corruption
// of an unrelated field. | TestSemanticActionFieldLayout 固定未导出 action 字段的定位。按名字查找
// 字段，使标准库调整字段顺序时，不安全写入不会悄悄变成对无关字段的破坏。
func TestSemanticActionFieldLayout(t *testing.T) {
	f := semanticActionField
	if f.Name != "action" {
		t.Fatalf("semantic action field not found | 未找到 semantic action 字段: %+v", f)
	}
	if f.Type.Kind() != reflect.String {
		t.Fatalf("semantic action field type = %v, want string | semantic action 字段类型应为 string", f.Type)
	}
}

// TestSemanticActionDoesNotCorruptFields verifies setting the action leaves every exported field
// intact and keeps Error()/fmt bounded. A mirror with the wrong layout used to overwrite
// JSONPointer's length with a pointer value, producing a panic or an enormous allocation. |
// TestSemanticActionDoesNotCorruptFields 验证设置 action 不会破坏任何导出字段，并保证 Error()/fmt
// 的输出有界。字段布局错误的镜像曾把 JSONPointer 的长度写成指针值，导致 panic 或超大分配。
func TestSemanticActionDoesNotCorruptFields(t *testing.T) {
	se := &stdjsonv2.SemanticError{
		ByteOffset:  42,
		JSONPointer: jsontext.Pointer("/a/b"),
		JSONKind:    '"',
		JSONValue:   jsontext.Value(`"value"`),
		GoType:      reflect.TypeOf(""),
	}
	setSemanticAction(se, "unmarshal")
	if se.ByteOffset != 42 {
		t.Fatalf("ByteOffset = %d, want 42 | ByteOffset 被破坏", se.ByteOffset)
	}
	if se.JSONPointer != "/a/b" {
		t.Fatalf("JSONPointer = %q, want /a/b | JSONPointer 被破坏", se.JSONPointer)
	}
	if se.JSONKind != '"' {
		t.Fatalf("JSONKind = %q, want quote | JSONKind 被破坏", se.JSONKind)
	}
	if string(se.JSONValue) != `"value"` {
		t.Fatalf("JSONValue = %q, want %q | JSONValue 被破坏", se.JSONValue, `"value"`)
	}
	if msg := se.Error(); !strings.Contains(msg, " unmarshal") {
		t.Fatalf("Error() = %q, want unmarshal wording | Error() 未使用 unmarshal 文案", msg)
	}
	if out := fmt.Sprintf("%v", se); len(out) > 1<<10 {
		t.Fatalf("fmt output length = %d, want bounded | fmt 输出过大: %d", len(out), len(out))
	}

	for _, tc := range []struct {
		name string
		make func() error
		want string
	}{
		{
			name: "marshal",
			make: func() error { return newMarshalSemanticError(reflect.TypeOf(0), "bad value") },
			want: " marshal",
		},
		{
			name: "unmarshal",
			make: func() error {
				return newUnmarshalSemanticError(reflect.TypeOf(0), '0', jsontext.Value("1e999"), "bad value")
			},
			want: " unmarshal",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.make()
			se, ok := err.(*stdjsonv2.SemanticError)
			if !ok {
				t.Fatalf("error type = %T, want *json.SemanticError | 错误类型不符", err)
			}
			if msg := se.Error(); !strings.Contains(msg, tc.want) {
				t.Fatalf("Error() = %q, want %q | 错误文案不符", msg, tc.want)
			}
			if len(se.JSONPointer) > 64 {
				t.Fatalf("JSONPointer length = %d, want bounded | JSONPointer 长度异常", len(se.JSONPointer))
			}
			if len(fmt.Sprintf("%v", se)) > 1<<10 {
				t.Fatal("fmt output is not bounded | fmt 输出过大")
			}
		})
	}
}
