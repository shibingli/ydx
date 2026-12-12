package json

import (
	"encoding"
	stdjson "encoding/json"
	stdjsonv2 "encoding/json/v2"
	"errors"
	"reflect"
	"sync"

	"github.com/shibingli/ydx/errs"
)

// stdProbeOutcome classifies one standard-library unmarshal probe. |
// stdProbeOutcome 对一次标准库解码探针的结果分类。
type stdProbeOutcome uint8

const (
	// stdProbeValidOther means encoding/json accepted the whole input and the probe reported no
	// standard type error: the input is syntactically valid. It also covers a recovered panic,
	// which encoding/json can only raise after its whole-input validity scan. |
	// stdProbeValidOther 表示 encoding/json 接受了整个输入且探针未报告标准类型错误：输入语法合法。
	// 它同时覆盖被恢复的 panic——encoding/json 只会在全量合法性扫描之后才可能触发 panic。
	stdProbeValidOther stdProbeOutcome = iota
	// stdProbeValidType means the probe reported a standard *UnmarshalTypeError. encoding/json
	// reports that type only after its whole-input validity scan, so the input is syntactically
	// valid. | stdProbeValidType 表示探针报告了标准 *UnmarshalTypeError。encoding/json 只会在
	// 全量合法性扫描之后报告该类型，因此输入语法合法。
	stdProbeValidType
	// stdProbeSyntax means the probe reported a standard *SyntaxError: either the whole-input
	// validity scan rejected the input, or a custom UnmarshalJSON returned that type on valid
	// input. A separate validity scan, or the fact that the destination type cannot call user
	// code, tells the two apart. | stdProbeSyntax 表示探针报告了标准 *SyntaxError：可能是全量
	// 合法性扫描拒绝了输入，也可能是自定义 UnmarshalJSON 在合法输入上返回了该类型。另一次合法性
	// 扫描，或目标类型不可能调用用户代码这一事实，可以区分二者。
	stdProbeSyntax
)

// stdProbe is the result of one stdjson.Unmarshal probe. | stdProbe 是一次 stdjson.Unmarshal
// 探针的结果。
type stdProbe struct {
	err     error
	outcome stdProbeOutcome
}

// probeStdUnmarshal decodes data into a fresh value of type t and classifies the result. A panic
// raised while decoding is recovered and treated as valid input, because encoding/json validates
// the whole input before running any decoding step that can call user code. |
// probeStdUnmarshal 把 data 解码进 t 类型的新值并对结果分类。解码期间的 panic 会被恢复并视为合法
// 输入，因为 encoding/json 在任何可能调用用户代码的解码步骤之前已经校验了整个输入。
func probeStdUnmarshal(data []byte, t reflect.Type) (probe stdProbe) {
	defer func() {
		if r := recover(); r != nil {
			probe = stdProbe{outcome: stdProbeValidOther}
		}
	}()
	if e := stdjson.Unmarshal(data, reflect.New(t).Interface()); e != nil {
		var ute *stdjson.UnmarshalTypeError
		if errors.As(e, &ute) {
			return stdProbe{err: e, outcome: stdProbeValidType}
		}
		var se *stdjson.SyntaxError
		if errors.As(e, &se) {
			return stdProbe{err: e, outcome: stdProbeSyntax}
		}
	}
	return stdProbe{outcome: stdProbeValidOther}
}

// validityProbe is a zero-value destination that accepts any JSON value. encoding/json performs
// its whole-input validity scan before invoking UnmarshalJSON, so one decode into this target both
// answers whether data is a single valid JSON value and yields the standard *SyntaxError when it
// is not, without copying the input. |
// validityProbe 是一个接受任意 JSON 值的零值解码目标。encoding/json 在调用 UnmarshalJSON 之前先
// 执行全量合法性扫描，因此对该目标解码一次即可同时判定 data 是否为单个合法 JSON 值，并在非法时
// 取得标准 *SyntaxError，且不会复制输入。
type validityProbe struct{}

// UnmarshalJSON accepts any value; it is reached only after the whole-input validity scan. |
// UnmarshalJSON 接受任意值；只有全量合法性扫描通过后才会到达这里。
func (*validityProbe) UnmarshalJSON([]byte) error { return nil }

// syntaxErrorIfInvalid returns the standard library's *SyntaxError when data is not a single
// valid JSON value, and nil otherwise. | syntaxErrorIfInvalid 在 data 不是单个合法 JSON 值时返回
// 标准库的 *SyntaxError，否则返回 nil。
func syntaxErrorIfInvalid(data []byte) error {
	var p validityProbe
	return stdjson.Unmarshal(data, &p)
}

var (
	// userCodeTypeCache memoizes typeMayCallUserCode per type. | userCodeTypeCache 按类型缓存
	// typeMayCallUserCode 的结果。
	userCodeTypeCache sync.Map

	// stdUnmarshalerType, stdTextUnmarshalerType and stdV2UnmarshalerFromType are the method
	// sets encoding/json may invoke on a destination. | stdUnmarshalerType、
	// stdTextUnmarshalerType 与 stdV2UnmarshalerFromType 是 encoding/json 可能在解码目标上调用的
	// 方法集合。
	stdUnmarshalerType       = reflect.TypeOf((*stdjson.Unmarshaler)(nil)).Elem()
	stdTextUnmarshalerType   = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
	stdV2UnmarshalerFromType = reflect.TypeOf((*stdjsonv2.UnmarshalerFrom)(nil)).Elem()
)

// typeMayCallUserCode reports whether decoding a fresh value of type t with encoding/json can
// invoke a caller-implemented method (UnmarshalJSON, UnmarshalJSONFrom or UnmarshalText). When it
// returns false, a *SyntaxError from the standard probe cannot come from user code and must be
// the whole-input validity scan rejecting the input. The walk is conservative: interfaces and
// shapes it does not model report true, so a false result never suppresses a needed validity
// scan. | typeMayCallUserCode 报告用 encoding/json 解码 t 类型的新值是否可能调用调用方实现的
// 方法（UnmarshalJSON、UnmarshalJSONFrom 或 UnmarshalText）。返回 false 时，标准探针的
// *SyntaxError 不可能来自用户代码，只能是全量合法性扫描拒绝了输入。该遍历是保守的：接口与未
// 建模的形态一律返回 true，因此 false 结果绝不会省略必要的合法性扫描。
func typeMayCallUserCode(t reflect.Type) bool {
	if v, ok := userCodeTypeCache.Load(t); ok {
		return v.(bool)
	}
	result := walkTypeMayCallUserCode(t, make(map[reflect.Type]bool))
	userCodeTypeCache.Store(t, result)
	return result
}

// walkTypeMayCallUserCode implements typeMayCallUserCode; visiting breaks recursive type cycles.
// | walkTypeMayCallUserCode 实现 typeMayCallUserCode；visiting 用于打断递归类型环。
func walkTypeMayCallUserCode(t reflect.Type, visiting map[reflect.Type]bool) bool {
	if visiting[t] {
		return false
	}
	if t.Implements(stdUnmarshalerType) || reflect.PointerTo(t).Implements(stdUnmarshalerType) ||
		t.Implements(stdTextUnmarshalerType) || reflect.PointerTo(t).Implements(stdTextUnmarshalerType) ||
		t.Implements(stdV2UnmarshalerFromType) || reflect.PointerTo(t).Implements(stdV2UnmarshalerFromType) {
		return true
	}
	switch t.Kind() {
	case reflect.Interface:
		return true
	case reflect.Pointer, reflect.Slice, reflect.Array:
		visiting[t] = true
		defer delete(visiting, t)
		return walkTypeMayCallUserCode(t.Elem(), visiting)
	case reflect.Map:
		visiting[t] = true
		defer delete(visiting, t)
		return walkTypeMayCallUserCode(t.Key(), visiting) || walkTypeMayCallUserCode(t.Elem(), visiting)
	case reflect.Struct:
		visiting[t] = true
		defer delete(visiting, t)
		for i := 0; i < t.NumField(); i++ {
			if walkTypeMayCallUserCode(t.Field(i).Type, visiting) {
				return true
			}
		}
	}
	return false
}

// wrapDecodeError performs a one-time cross-backend classification of the parse error returned by a backend on the error path: | wrapDecodeError 在错误路径上对后端返回的解析错误做一次跨后端归类：
// when the input is not valid JSON it is wrapped as ErrSyntax, otherwise as ErrTypeMismatch. | 输入不是合法 JSON 时包装为 ErrSyntax，否则包装为 ErrTypeMismatch。
//
// The classification still depends only on the whole-input validity of data, never on a
// backend-private error type. The standard validity scan replaces the previous native re-check and
// doubles as the source of the standard *SyntaxError, and the standard type probe that recovers
// the *UnmarshalTypeError form validates the whole input before decoding, so its result also
// proves validity; the error path therefore needs one full scan for a type mismatch and one for a
// syntax error at the failure point instead of three. Both errors are annotated with errs.Wrap,
// leaving the original backend error intact in the error chain when the standard library does not
// replace it. | 归类仍只取决于 data 的全量合法性，绝不依赖后端私有错误类型。标准合法性扫描取代了
// 原先的原生复检，并同时给出标准 *SyntaxError；用于取得 *UnmarshalTypeError 形态的标准类型探针
// 在解码前会校验整个输入，因此其结果同样能证明输入合法；错误路径因此只需为类型不匹配付出一次
// 全量扫描、为语法错误付出一次到首个失败点的扫描，而不是三次。两个错误均以 errs.Wrap 注解；当
// 标准库没有替换原始错误时，后端原始错误保持不变地保留在错误链中。
// It is noinline so the larger error machinery cannot change the inlining and stack frame of the
// successful Unmarshal path; callers invoke it only after checking err != nil. |
// 该函数禁止内联，使更大的错误逻辑不会改变成功 Unmarshal 路径的内联决策与栈帧；调用方只在
// err != nil 后调用它。
//
//go:noinline
func wrapDecodeError(data []byte, v any, err error) error {
	// Small inputs keep the previous validity-scan path exactly. The adaptive error path below
	// saves full scans on large inputs, but its probe has a small fixed cost; avoiding that cost
	// for short payloads keeps their error latency at or below the baseline. |
	// 小输入完全保留此前的合法性扫描路径。下面的自适应错误路径为大输入节省全量扫描，但探针有固定的
	// 小成本；对短载荷避开该成本，使其错误延迟不高于基线。
	if len(data) < 4096 {
		if !Valid(data) {
			return errs.Wrap(standardSyntaxError(data, err), ErrSyntax)
		}
		return errs.Wrap(standardTypeError(data, v, err), ErrTypeMismatch)
	}
	// Native syntax errors and errors already carrying a standard *SyntaxError are normally
	// invalid input; the validity probe both classifies them and supplies the standard error in a
	// single scan. When the input turns out valid (a custom UnmarshalJSON error, or a native
	// float overflow), the regular type path still runs. | 原生语法错误与已携带标准 *SyntaxError
	// 的错误通常是非法输入；合法性探针在一次扫描中同时完成归类并给出标准错误。当输入实际合法时
	// （自定义 UnmarshalJSON 错误或原生浮点溢出），仍走常规类型路径。
	var se *stdjson.SyntaxError
	if errors.Is(err, ErrSyntax) || errors.As(err, &se) {
		if e := syntaxErrorIfInvalid(data); e != nil {
			if se != nil {
				return errs.Wrap(err, ErrSyntax)
			}
			return errs.Wrap(e, ErrSyntax)
		}
		return errs.Wrap(standardTypeError(data, v, err), ErrTypeMismatch)
	}
	// An error that already carries a standard *UnmarshalTypeError must keep that exact error on
	// valid input; validity alone selects the classification, so a standard validity check is
	// enough here. | 已携带标准 *UnmarshalTypeError 的错误在合法输入上必须原样保留；归类只由
	// 合法性决定，因此这里用一次标准合法性校验即可。
	var ute *stdjson.UnmarshalTypeError
	if errors.As(err, &ute) {
		if !stdjson.Valid(data) {
			return errs.Wrap(stdSyntaxError(data), ErrSyntax)
		}
		return errs.Wrap(err, ErrTypeMismatch)
	}
	// Any other backend error: one standard probe decides both classification and error shape.
	// encoding/json validates the whole input before decoding, so every probe outcome except
	// *SyntaxError proves validity, and a *UnmarshalTypeError is exactly the error the previous
	// full-input re-decode produced. | 其他后端错误：一次标准探针同时决定归类与错误形态。
	// encoding/json 在解码前校验整个输入，因此除 *SyntaxError 外的探针结果都能证明输入合法，而
	// *UnmarshalTypeError 正是旧的全量复解析所得到的错误。
	t := reflect.TypeOf(v)
	if t != nil && t.Kind() == reflect.Pointer {
		probe := probeStdUnmarshal(data, t.Elem())
		switch probe.outcome {
		case stdProbeValidType:
			return errs.Wrap(probe.err, ErrTypeMismatch)
		case stdProbeSyntax:
			// A custom UnmarshalJSON may return *SyntaxError on valid input; only the validity
			// scan separates that from genuinely invalid input. Types that cannot call user code
			// have no such ambiguity, and when the input is invalid the probe's *SyntaxError is
			// the validity scan's own error, so no second scan is needed for the same result. |
			// 自定义 UnmarshalJSON 可能在合法输入上返回 *SyntaxError；只有合法性扫描能把它与真正
			// 非法的输入区分开。不可能调用用户代码的类型没有这种歧义；输入非法时探针的
			// *SyntaxError 就是合法性扫描自身的错误，因此无需为同一结果执行第二次扫描。
			if !typeMayCallUserCode(t.Elem()) || !stdjson.Valid(data) {
				return errs.Wrap(probe.err, ErrSyntax)
			}
			return errs.Wrap(err, ErrTypeMismatch)
		default:
			return errs.Wrap(err, ErrTypeMismatch)
		}
	}
	// Fallback for a destination that is not a pointer: the native path rejects it before
	// decoding, while the standard backend reaches here from Unmarshal. | 目标不是指针时的回退
	// 路径：原生路径在解码前已拒绝它，标准后端则会从 Unmarshal 来到这里。
	if !Valid(data) {
		return errs.Wrap(standardSyntaxError(data, err), ErrSyntax)
	}
	return errs.Wrap(standardTypeError(data, v, err), ErrTypeMismatch)
}
