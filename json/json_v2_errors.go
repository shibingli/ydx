//go:build !jsonx_std

package json

import (
	stdjsonv2 "encoding/json/v2"
	"errors"
	"reflect"
	"unsafe"

	"encoding/json/jsontext"
)

// semanticActionField is the unexported action field of json.SemanticError, located by name at
// startup so a change in the standard library's field order cannot make an unsafe mirror write
// into an unrelated field (which previously corrupted JSONPointer and could make Error or fmt
// read an enormous string). A future toolchain that renames or retypes the field leaves it zero,
// which only selects the generic "handle" wording instead of corrupting the error value. |
// semanticActionField 是 json.SemanticError 的未导出 action 字段，启动时按名字定位；标准库调整
// 字段顺序时，不安全的镜像写入不会再落到无关字段上（此前会破坏 JSONPointer，使 Error 或 fmt
// 读取超大字符串）。若未来工具链重命名或改变字段类型，该字段保持零值，只会退回通用 "handle"
// 文案，而不会破坏错误值。
var semanticActionField = func() reflect.StructField {
	f, ok := reflect.TypeOf(stdjsonv2.SemanticError{}).FieldByName("action")
	if !ok || f.Type.Kind() != reflect.String {
		return reflect.StructField{}
	}
	return f
}()

// setSemanticAction sets the unexported action field of a SemanticError. It runs only on error
// construction, so the reflective write does not affect the success path. |
// setSemanticAction 设置 SemanticError 的未导出 action 字段。它只在错误构造时执行，因此反射写入
// 不影响成功路径。
func setSemanticAction(se *stdjsonv2.SemanticError, action string) {
	if semanticActionField.Name == "" {
		return
	}
	field := reflect.NewAt(semanticActionField.Type,
		unsafe.Add(unsafe.Pointer(se), semanticActionField.Offset)).Elem()
	field.SetString(action)
}

// newMarshalSemanticError builds a v2 marshal error of the standard library's type. |
// newMarshalSemanticError 构造标准库类型的 v2 编码错误。
func newMarshalSemanticError(t reflect.Type, msg string) error {
	se := &stdjsonv2.SemanticError{GoType: t}
	if msg != "" {
		se.Err = errors.New(msg)
	}
	setSemanticAction(se, "marshal")
	return se
}

// newUnmarshalSemanticError builds a v2 unmarshal error of the standard library's type. |
// newUnmarshalSemanticError 构造标准库类型的 v2 解码错误。
func newUnmarshalSemanticError(t reflect.Type, kind jsontext.Kind, value jsontext.Value, msg string) error {
	se := &stdjsonv2.SemanticError{GoType: t, JSONKind: kind, JSONValue: value}
	if msg != "" {
		se.Err = errors.New(msg)
	}
	setSemanticAction(se, "unmarshal")
	return se
}

// newMarshalInvalidUTF8Error builds the standard v2 error for invalid UTF-8 during encoding. |
// newMarshalInvalidUTF8Error 构造编码期间非法 UTF-8 的标准 v2 错误。
func newMarshalInvalidUTF8Error() error {
	return &jsontext.SyntacticError{Err: errors.New("invalid UTF-8")}
}

// newDuplicateNameError builds the standard library's duplicate member error. |
// newDuplicateNameError 构造标准库的重复成员错误。
func newDuplicateNameError(offset int64, pointer jsontext.Pointer) error {
	return &jsontext.SyntacticError{ByteOffset: offset, JSONPointer: pointer, Err: jsontext.ErrDuplicateName}
}
