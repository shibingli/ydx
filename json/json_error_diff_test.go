package json_test

import (
	stdjson "encoding/json"
	"encoding/json/jsontext"
	stdjsonv2 "encoding/json/v2"
	"errors"
	"reflect"
	"strings"
	"testing"

	jsonx "github.com/shibingli/ydx/json"
)

// diffInner is a nested struct used by the error-path differential corpus. |
// diffInner 是错误路径差分语料使用的嵌套结构体。
type diffInner struct {
	N int    `json:"n"`
	S string `json:"s"`
}

// diffTarget covers nested struct, slice, map, interface, byte slice and ,string targets. |
// diffTarget 覆盖嵌套结构体、切片、映射、接口、字节切片与 ,string 目标。
type diffTarget struct {
	ID    int            `json:"id"`
	Name  string         `json:"name"`
	Inner diffInner      `json:"inner"`
	List  []int          `json:"list"`
	Map   map[string]int `json:"map"`
	Any   any            `json:"any"`
	Bytes []byte         `json:"bytes"`
	Str   string         `json:"str,string"`
	Num   jsonx.Number   `json:"num"`
	When  *diffInner     `json:"when"`
}

// diffTargetFactory returns a fresh destination for one differential case. |
// diffTargetFactory 为一个差分用例返回新的解码目标。
type diffTargetFactory struct {
	name string
	new  func() any
}

// diffV1Targets is the target matrix used by the v1 differential test. |
// diffV1Targets 是 v1 差分测试使用的目标矩阵。
func diffV1Targets() []diffTargetFactory {
	return []diffTargetFactory{
		{"struct", func() any { return new(diffTarget) }},
		{"struct-inner", func() any { return new(diffInner) }},
		{"slice-struct", func() any { return new([]diffTarget) }},
		{"map-struct", func() any { return new(map[string]diffTarget) }},
		{"array-struct", func() any { return new([2]diffTarget) }},
		{"slice-int", func() any { return new([]int) }},
		{"map-int", func() any { return new(map[string]int) }},
		{"map-int-key", func() any { return new(map[int]string) }},
		{"slice-string", func() any { return new([]string) }},
		{"any", func() any { return new(any) }},
		{"ptr-struct", func() any { return new(*diffInner) }},
		{"number", func() any { return new(jsonx.Number) }},
		{"bytes", func() any { return new([]byte) }},
		{"string", func() any { return new(string) }},
		{"bool", func() any { return new(bool) }},
	}
}

// diffV1Inputs is the input corpus: syntax errors at the start, middle and end, type
// mismatches for every container shape, first-error position cases, number/base64/UTF-8
// edge cases, and inputs whose first value fails while a later value is syntactically
// invalid. | diffV1Inputs 是输入语料：首/中/尾部的语法错误、各种容器形态的类型不匹配、
// 首错位置用例、数字/base64/UTF-8 边界，以及首个值失败而后续值语法非法的输入。
func diffV1Inputs() [][]byte {
	deep := []byte(strings.Repeat("[", 10001) + strings.Repeat("]", 10001))
	deepObj := []byte(strings.Repeat(`{"a":`, 10001) + "0" + strings.Repeat("}", 10001))
	truncatedDeep := []byte(strings.Repeat("[", 20000))
	inputs := [][]byte{
		nil, {}, []byte(`{}`), []byte(`[]`), []byte(`null`), []byte(`true`), []byte(`false`),
		[]byte(`0`), []byte(`-1.5e10`), []byte(`"x"`), []byte(`  {}  `), []byte(" \t\n{} \r\n"),
		[]byte(`{`), []byte(`}`), []byte(`[`), []byte(`]`), []byte(`{,}`), []byte(`[1,]`),
		[]byte(`{"a":}`), []byte(`{"a":1,}`), []byte(`{"a" 1}`), []byte(`{"a":1}{"b":2}`),
		[]byte(`{"a":1}x`), []byte(`{} {}`), []byte(`{"a":1} garbage`),
		[]byte(`01`), []byte(`1.`), []byte(`1e`), []byte(`-`), []byte(`+1`), []byte(`.5`),
		[]byte(`tru`), []byte(`nulll`), []byte(`"a`), []byte(`"\q"`), []byte(`"\u12"`),
		[]byte("\"a\x01b\""), []byte("\"a\xffb\""), []byte("\xff"), []byte("\xef\xbb\xbf{}"),
		[]byte(`1e999`), []byte(`[1e999]`), []byte(`{"a":1e999}`), []byte(`-1e99999`),
		[]byte(`{"id":"x"}`), []byte(`{"id":true}`), []byte(`{"id":1.5}`),
		[]byte(`{"id":1e999}`), []byte(`{"id":99999999999999999999}`),
		[]byte(`{"inner":{"n":"x"}}`), []byte(`{"inner":[]}`), []byte(`{"inner":null}`),
		[]byte(`{"inner":{"n":1,"s":2}}`),
		[]byte(`{"list":["x"]}`), []byte(`{"list":"x"}`), []byte(`{"list":[1,"x",3]}`),
		[]byte(`{"list":[]}`), []byte(`{"list":null}`),
		[]byte(`{"map":{"k":"x"}}`), []byte(`{"map":[1]}`), []byte(`{"map":null}`),
		[]byte(`{"bytes":"!!!"}`), []byte(`{"bytes":123}`), []byte(`{"bytes":"AQID"}`),
		[]byte(`{"str":123}`), []byte(`{"str":"123"}`),
		[]byte(`{"num":"abc"}`), []byte(`{"num":1e999}`), []byte(`{"num":1e5}`),
		[]byte(`{"any":1e999}`), []byte(`{"any":[1e999]}`), []byte(`{"any":{"x":1e999}}`),
		[]byte(`{"when":{"n":"x"}}`), []byte(`{"when":[]}`),
		[]byte(`{"id":"x",!}`), []byte(`{"id":"x","name":}`), []byte(`{"id":"x"}x`),
		[]byte(`{"list":["x"],!}`), []byte(`[{"id":"x"}]`), []byte(`[{"id":1},{"id":"x"}]`),
		[]byte(`[{"id":"x"},!]`), []byte(`{"id":"x","name":`), []byte(`{"id":"x"`),
		deep, deepObj, truncatedDeep,
	}
	return inputs
}

// assertV1ErrorMatchesStd compares every observable field of the standard error shapes. |
// assertV1ErrorMatchesStd 比较标准错误形态的每个可观察字段。
func assertV1ErrorMatchesStd(t *testing.T, in []byte, ourErr, stdErr error) {
	t.Helper()
	var ourSE, stdSE *stdjson.SyntaxError
	ourHasSE, stdHasSE := errors.As(ourErr, &ourSE), errors.As(stdErr, &stdSE)
	if ourHasSE != stdHasSE {
		t.Fatalf("input %q: SyntaxError presence = %v want %v | SyntaxError 出现与否不一致", in, ourHasSE, stdHasSE)
	}
	if ourHasSE {
		if ourSE.Error() != stdSE.Error() || ourSE.Offset != stdSE.Offset {
			t.Fatalf("input %q: SyntaxError = (%q, %d) want (%q, %d) | SyntaxError 不一致",
				in, ourSE.Error(), ourSE.Offset, stdSE.Error(), stdSE.Offset)
		}
	}
	var ourTE, stdTE *stdjson.UnmarshalTypeError
	ourHasTE, stdHasTE := errors.As(ourErr, &ourTE), errors.As(stdErr, &stdTE)
	if ourHasTE != stdHasTE {
		t.Fatalf("input %q: UnmarshalTypeError presence = %v want %v | UnmarshalTypeError 出现与否不一致", in, ourHasTE, stdHasTE)
	}
	if ourHasTE {
		if ourTE.Error() != stdTE.Error() || ourTE.Value != stdTE.Value ||
			ourTE.Type != stdTE.Type || ourTE.Offset != stdTE.Offset ||
			ourTE.Struct != stdTE.Struct || ourTE.Field != stdTE.Field {
			t.Fatalf("input %q: UnmarshalTypeError = %+v want %+v | UnmarshalTypeError 不一致", in, ourTE, stdTE)
		}
	}
}

// TestUnmarshalErrorPathMatchesStdlib drives the v1 Unmarshal error path over the full corpus
// and compares error type, text, offset and typed fields with encoding/json. |
// TestUnmarshalErrorPathMatchesStdlib 在完整语料上驱动 v1 Unmarshal 错误路径，并与 encoding/json
// 比较错误类型、文案、偏移与类型字段。
func TestUnmarshalErrorPathMatchesStdlib(t *testing.T) {
	native := jsonx.Backend() == "ydx-native"
	for _, tf := range diffV1Targets() {
		tf := tf
		t.Run(tf.name, func(t *testing.T) {
			for _, in := range diffV1Inputs() {
				ourOut, stdOut := tf.new(), tf.new()
				ourErr := jsonx.Unmarshal(in, ourOut)
				stdErr := stdjson.Unmarshal(in, stdOut)
				if native && tf.name == "bytes" && string(in) == "[]" {
					// Pre-existing divergence, unrelated to the error path: encoding/json accepts
					// an empty JSON array for []byte while the native backend only accepts the
					// base64 string form. Pin the current native behavior so this test still
					// detects an accidental change here. | 既有差异，与错误路径无关：
					// encoding/json 接受空数组作为 []byte，而原生后端只接受 base64 字符串形式。
					// 固定当前原生行为，使本测试仍能发现此处意外变化。
					if ourErr == nil || stdErr != nil {
						t.Fatalf("input %q: err = %v, pre-existing stdlib behavior = %v | 既有差异发生变化", in, ourErr, stdErr)
					}
					continue
				}
				if (ourErr == nil) != (stdErr == nil) {
					t.Fatalf("input %q: err = %v want %v | 错误出现与否不一致", in, ourErr, stdErr)
				}
				if ourErr == nil {
					if !reflect.DeepEqual(ourOut, stdOut) {
						t.Fatalf("input %q: value = %#v want %#v | 值不一致", in, ourOut, stdOut)
					}
					continue
				}
				wantSyntax := !stdjson.Valid(in)
				if got := errors.Is(ourErr, jsonx.ErrSyntax); got != wantSyntax {
					t.Fatalf("input %q: errors.Is(ErrSyntax) = %v want %v | 归类不一致", in, got, wantSyntax)
				}
				if got := errors.Is(ourErr, jsonx.ErrTypeMismatch); got == wantSyntax {
					t.Fatalf("input %q: errors.Is(ErrTypeMismatch) = %v want %v | 归类不一致", in, got, !wantSyntax)
				}
				if got, want := jsonx.Valid(in), stdjson.Valid(in); got != want {
					t.Fatalf("input %q: Valid = %v want %v | Valid 不一致", in, got, want)
				}
				assertV1ErrorMatchesStd(t, in, ourErr, stdErr)
			}
		})
	}
}

// errDiffCustom is the sentinel returned by diffCustom's plain-error mode. |
// errDiffCustom 是 diffCustom 普通错误模式返回的哨兵。
var errDiffCustom = errors.New("diff: custom unmarshal failure")

// diffCustom is a destination type whose UnmarshalJSON returns errors of every shape the error
// path must preserve. | diffCustom 是 UnmarshalJSON 返回错误路径必须保留的各类错误的目标类型。
type diffCustom struct {
	Kind int `json:"kind"`
}

// UnmarshalJSON returns the error selected by Kind. | UnmarshalJSON 返回 Kind 选择的错误。
func (c *diffCustom) UnmarshalJSON(b []byte) error {
	switch c.Kind {
	case 1:
		return &stdjson.UnmarshalTypeError{
			Value: "custom-value", Type: reflect.TypeFor[int](), Offset: 3,
			Struct: "diffCustom", Field: "Kind",
		}
	case 2:
		return &stdjson.SyntaxError{Offset: 5}
	case 3:
		return errDiffCustom
	}
	return nil
}

// diffCustomTarget makes diffCustom the first member of the object. |
// diffCustomTarget 让 diffCustom 成为对象的首个成员。
type diffCustomTarget struct {
	Bad diffCustom `json:"bad"`
}

// diffPanicTarget delays a panicking UnmarshalJSON behind a field that the native decoder fails
// on first, so only the standard-library probe reaches the panic. |
// diffPanicTarget 把会 panic 的 UnmarshalJSON 放在原生解码器先失败的字段之后，使只有标准库探针
// 会触发该 panic。
type diffPanicTarget struct {
	ID    int        `json:"id"`
	Later diffCustom `json:"later"`
}

// TestUnmarshalErrorPathCustomErrors pins the behavior of errors returned by an UnmarshalJSON
// implementation, including the shapes encoding/json itself defines, on valid and invalid input. |
// TestUnmarshalErrorPathCustomErrors 固定 UnmarshalJSON 返回错误在合法与非法输入下的行为，包括
// encoding/json 自己定义的各种错误形态。
func TestUnmarshalErrorPathCustomErrors(t *testing.T) {
	if jsonx.Backend() != "ydx-native" {
		// These cases pin how the native decoder's early stop interacts with custom
		// UnmarshalJSON errors; the jsonx_std backend delegates the whole error path to
		// encoding/json, whose behavior is covered by TestUnmarshalErrorPathMatchesStdlib. |
		// 这些用例固定原生解码器提前停止与自定义 UnmarshalJSON 错误交互的行为；jsonx_std 后端把
		// 整个错误路径交给 encoding/json，其行为已由 TestUnmarshalErrorPathMatchesStdlib 覆盖。
		t.Skip("custom UnmarshalJSON error-path cases are native-backend specific | 自定义 UnmarshalJSON 错误路径用例仅适用于原生后端")
	}
	t.Run("type-error-valid", func(t *testing.T) {
		ours, theirs := &diffCustomTarget{Bad: diffCustom{Kind: 1}}, &diffCustomTarget{Bad: diffCustom{Kind: 1}}
		ourErr := jsonx.Unmarshal([]byte(`{"bad":null}`), ours)
		stdErr := stdjson.Unmarshal([]byte(`{"bad":null}`), theirs)
		if ourErr == nil || stdErr == nil {
			t.Fatalf("errors = %v / %v", ourErr, stdErr)
		}
		if !errors.Is(ourErr, jsonx.ErrTypeMismatch) {
			t.Fatalf("custom UnmarshalTypeError must classify as ErrTypeMismatch: %v", ourErr)
		}
		assertV1ErrorMatchesStd(t, []byte(`{"bad":null}`), ourErr, stdErr)
	})
	t.Run("syntax-error-valid", func(t *testing.T) {
		ours, theirs := &diffCustomTarget{Bad: diffCustom{Kind: 2}}, &diffCustomTarget{Bad: diffCustom{Kind: 2}}
		ourErr := jsonx.Unmarshal([]byte(`{"bad":null}`), ours)
		stdErr := stdjson.Unmarshal([]byte(`{"bad":null}`), theirs)
		if ourErr == nil || stdErr == nil {
			t.Fatalf("errors = %v / %v", ourErr, stdErr)
		}
		if !errors.Is(ourErr, jsonx.ErrTypeMismatch) {
			t.Fatalf("custom SyntaxError on valid input must classify as ErrTypeMismatch: %v", ourErr)
		}
		assertV1ErrorMatchesStd(t, []byte(`{"bad":null}`), ourErr, stdErr)
	})
	t.Run("plain-error-valid", func(t *testing.T) {
		ourErr := jsonx.Unmarshal([]byte(`{"bad":null}`), &diffCustomTarget{Bad: diffCustom{Kind: 3}})
		if !errors.Is(ourErr, errDiffCustom) || !errors.Is(ourErr, jsonx.ErrTypeMismatch) {
			t.Fatalf("plain UnmarshalJSON error not preserved: %v", ourErr)
		}
		stdErr := stdjson.Unmarshal([]byte(`{"bad":null}`), &diffCustomTarget{Bad: diffCustom{Kind: 3}})
		if stdErr != errDiffCustom {
			t.Fatalf("stdlib plain error = %v want sentinel", stdErr)
		}
	})
	t.Run("type-error-invalid", func(t *testing.T) {
		in := []byte(`{"bad":null,!}`)
		ourErr := jsonx.Unmarshal(in, &diffCustomTarget{Bad: diffCustom{Kind: 1}})
		if !errors.Is(ourErr, jsonx.ErrSyntax) {
			t.Fatalf("invalid input must classify as ErrSyntax: %v", ourErr)
		}
		var te *stdjson.UnmarshalTypeError
		if errors.As(ourErr, &te) {
			t.Fatalf("custom UnmarshalTypeError must not survive the syntax classification: %v", ourErr)
		}
		var se *stdjson.SyntaxError
		stdErr := stdjson.Unmarshal(in, new(diffCustomTarget))
		if !errors.As(ourErr, &se) || !errors.As(stdErr, &se) {
			t.Fatalf("missing SyntaxError: ours %v std %v", ourErr, stdErr)
		}
	})
	t.Run("syntax-error-invalid", func(t *testing.T) {
		in := []byte(`{"bad":null,!}`)
		ourErr := jsonx.Unmarshal(in, &diffCustomTarget{Bad: diffCustom{Kind: 2}})
		if !errors.Is(ourErr, jsonx.ErrSyntax) {
			t.Fatalf("invalid input must classify as ErrSyntax: %v", ourErr)
		}
		var se *stdjson.SyntaxError
		if !errors.As(ourErr, &se) || se.Offset != 5 {
			t.Fatalf("custom SyntaxError must be preserved on the syntax path: %v", ourErr)
		}
	})
	t.Run("plain-error-invalid", func(t *testing.T) {
		in := []byte(`{"bad":null,!}`)
		ourErr := jsonx.Unmarshal(in, &diffCustomTarget{Bad: diffCustom{Kind: 3}})
		if !errors.Is(ourErr, jsonx.ErrSyntax) || errors.Is(ourErr, errDiffCustom) {
			t.Fatalf("plain error on invalid input must be replaced by ErrSyntax: %v", ourErr)
		}
		var se *stdjson.SyntaxError
		if !errors.As(ourErr, &se) {
			t.Fatalf("missing SyntaxError: %v", ourErr)
		}
	})
	t.Run("probe-panic-recovered", func(t *testing.T) {
		// The native decoder fails on "id" first; the standard probe then decodes the whole
		// object and reaches the panicking later field. The panic must stay recovered and the
		// native type error must be preserved. | 原生解码器先失败于 "id"；标准库探针随后解码
		// 整个对象并到达会 panic 的字段。panic 必须被恢复，原生类型错误必须保留。
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Unmarshal propagated a probe panic: %v", r)
			}
		}()
		var out diffPanicTarget
		ourErr := jsonx.Unmarshal([]byte(`{"id":"x","later":null}`), &out)
		if !errors.Is(ourErr, jsonx.ErrTypeMismatch) {
			t.Fatalf("probe panic must keep the native type error: %v", ourErr)
		}
		var te *stdjson.UnmarshalTypeError
		if !errors.As(ourErr, &te) || te.Field != "id" {
			t.Fatalf("probe panic must not replace the native error: %v", ourErr)
		}
	})
}

// TestUnmarshalInvalidTargetUnchanged pins the early InvalidUnmarshalError path, which must not
// start validating the input. | TestUnmarshalInvalidTargetUnchanged 固定 InvalidUnmarshalError
// 的提前返回路径，该路径不得开始校验输入。
func TestUnmarshalInvalidTargetUnchanged(t *testing.T) {
	native := jsonx.Backend() == "ydx-native"
	for _, in := range []string{`{"id":1}`, `{`} {
		valid := stdjson.Valid([]byte(in))
		for _, v := range []any{nil, 42, (*diffTarget)(nil)} {
			err := jsonx.Unmarshal([]byte(in), v)
			if err == nil {
				t.Fatalf("Unmarshal(%q, %v) = nil, want an error", in, v)
			}
			if !native && !valid {
				// The standard backend parses first, so an invalid input classifies as ErrSyntax
				// even when the destination is invalid. | 标准后端先解析，因此非法输入即使目标
				// 非法也归类为 ErrSyntax。
				var se *stdjson.SyntaxError
				if !errors.Is(err, jsonx.ErrSyntax) || !errors.As(err, &se) {
					t.Fatalf("Unmarshal(%q, %v) = %v, want ErrSyntax + *SyntaxError", in, v, err)
				}
				stdErr := stdjson.Unmarshal([]byte(in), new(diffTarget))
				var stdSE *stdjson.SyntaxError
				if !errors.As(stdErr, &stdSE) || stdSE.Error() != se.Error() || stdSE.Offset != se.Offset {
					t.Fatalf("Unmarshal(%q, %v) SyntaxError = %v want %v", in, v, se, stdSE)
				}
				continue
			}
			// On valid input, and on the native backend for any input, the destination is
			// rejected before decoding. | 在合法输入上，以及原生后端的任意输入上，目标在解码前
			// 即被拒绝。
			var ie *stdjson.InvalidUnmarshalError
			if !errors.As(err, &ie) || !errors.Is(err, jsonx.ErrTypeMismatch) {
				t.Fatalf("Unmarshal(%q, %v) = %v, want *InvalidUnmarshalError + ErrTypeMismatch", in, v, err)
			}
			stdErr := stdjson.Unmarshal([]byte(in), v)
			var stdIE *stdjson.InvalidUnmarshalError
			if !errors.As(stdErr, &stdIE) || stdIE.Type != ie.Type {
				t.Fatalf("Unmarshal(%q, %v) InvalidUnmarshalError = %v want %v", in, v, ie, stdIE)
			}
		}
	}
}

// TestUnmarshalErrorPathV1Options runs the same strict comparison through the option plumbing
// with DefaultOptionsV1, which must resolve back to the v1 path. |
// TestUnmarshalErrorPathV1Options 通过 DefaultOptionsV1 的选项入口运行同样的严格对比；该选项必须
// 解析回 v1 路径。
func TestUnmarshalErrorPathV1Options(t *testing.T) {
	if jsonx.Backend() != "ydx-native" {
		// The jsonx_std backend forwards every option set, including DefaultOptionsV1, to
		// encoding/json/v2; the v1 option plumbing under test exists only on the native path. |
		// jsonx_std 后端把包括 DefaultOptionsV1 在内的所有选项集合转发给 encoding/json/v2；
		// 这里测试的 v1 选项入口只存在于原生路径。
		t.Skip("v1 option plumbing is native-backend specific | v1 选项入口仅适用于原生后端")
	}
	in := []byte(`{"id":"x","list":[1,"x"],"inner":{"n":"x"},"map":{"k":"x"},"bytes":"!!!"}`)
	ourOut, stdOut := new(diffTarget), new(diffTarget)
	ourErr := jsonx.Unmarshal(in, ourOut, jsonx.DefaultOptionsV1())
	stdErr := stdjson.Unmarshal(in, stdOut)
	if ourErr == nil || stdErr == nil {
		t.Fatalf("errors = %v / %v", ourErr, stdErr)
	}
	assertV1ErrorMatchesStd(t, in, ourErr, stdErr)
	if got, want := errors.Is(ourErr, jsonx.ErrTypeMismatch), stdjson.Valid(in); got != want {
		t.Fatalf("classification = %v want %v", got, want)
	}
}

// TestUnmarshalErrorPathV2Differential compares error kinds and syntactic offsets with
// encoding/json/v2 for inputs where the native v2 path already agrees. SemanticError fields and
// text are not compared: the v2 native path reports package-specific wording by design. |
// TestUnmarshalErrorPathV2Differential 与 encoding/json/v2 比较错误种类与语法偏移，仅覆盖原生
// v2 路径已经一致的输入。SemanticError 的字段与文案不做比较：原生 v2 路径按设计给出本包文案。
func TestUnmarshalErrorPathV2Differential(t *testing.T) {
	inputs := [][]byte{
		[]byte(`{}`), []byte(`null`), []byte(`{"id":1}`),
		[]byte(`{"id":"x"}`), []byte(`{"inner":{"n":"x"}}`),
		[]byte(`{"bytes":"!!!"}`), []byte(`{"str":1}`), []byte(`{"num":"abc"}`),
		[]byte(`{"any":1e999}`), []byte(`{`), []byte(`{}x`),
	}
	opts := []jsonx.Options{jsonx.DefaultOptionsV2()}
	for _, in := range inputs {
		ourOut, stdOut := new(diffTarget), new(diffTarget)
		ourErr := jsonx.Unmarshal(in, ourOut, opts...)
		stdErr := stdjsonv2.Unmarshal(in, stdOut, opts...)
		if (ourErr == nil) != (stdErr == nil) {
			t.Fatalf("input %q: err = %v want %v | 错误出现与否不一致", in, ourErr, stdErr)
		}
		if ourErr == nil {
			continue
		}
		var ourSE, stdSE *jsontext.SyntacticError
		var ourSem, stdSem *stdjsonv2.SemanticError
		ourHasSE := errors.As(ourErr, &ourSE)
		stdHasSE := errors.As(stdErr, &stdSE)
		ourHasSem := errors.As(ourErr, &ourSem)
		stdHasSem := errors.As(stdErr, &stdSem)
		if jsonx.Backend() == "ydx-native" && string(in) == `{"any":1e999}` {
			// Pre-existing divergence, unrelated to the error path: the native v2 path reports
			// the number overflow as a syntactic error, encoding/json/v2 as a semantic error.
			// Pin it so an accidental change is still visible. | 既有差异，与错误路径无关：原生 v2
			// 路径把数字溢出报告为语法错误，encoding/json/v2 报告为语义错误。固定该行为以便发现
			// 意外变化。
			if !ourHasSE || !stdHasSem {
				t.Fatalf("input %q: pre-existing v2 error shape changed: ours SE=%v ours Sem=%v std SE=%v std Sem=%v",
					in, ourHasSE, ourHasSem, stdHasSE, stdHasSem)
			}
			continue
		}
		if ourHasSE != stdHasSE || ourHasSem != stdHasSem {
			t.Fatalf("input %q: syntactic/semantic kinds = (%v,%v) want (%v,%v) | 错误种类不一致",
				in, ourHasSE, ourHasSem, stdHasSE, stdHasSem)
		}
		if ourHasSE && ourSE.ByteOffset != stdSE.ByteOffset {
			t.Fatalf("input %q: SyntacticError.ByteOffset = %d want %d | 语法偏移不一致",
				in, ourSE.ByteOffset, stdSE.ByteOffset)
		}
	}
}
