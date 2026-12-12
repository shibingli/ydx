//go:build !jsonx_std

package json

import (
	"bytes"
	stdjson "encoding/json"
	"encoding/json/jsontext"
	stdjsonv2 "encoding/json/v2"
	"math"
	"reflect"
	"strconv"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/shibingli/ydx/errs"
)

func fieldOffset(t reflect.Type, index []int) (uintptr, bool) {
	var off uintptr
	for pos, i := range index {
		if t.Kind() != reflect.Struct || i >= t.NumField() {
			return 0, false
		}
		f := t.Field(i)
		off += f.Offset
		t = f.Type
		if pos < len(index)-1 && t.Kind() == reflect.Pointer {
			return 0, false
		}
	}
	return off, true
}

// Fast field kinds let the struct encoder inline primitive bodies instead of calling through a
// function value. | 快速字段类别让结构体编码器内联基础类型编码体，而不是经函数值调用。
const (
	fieldKindNone uint8 = iota
	fieldKindString
	fieldKindBool
	fieldKindInt
	fieldKindInt8
	fieldKindInt16
	fieldKindInt32
	fieldKindInt64
	fieldKindUint
	fieldKindUint8
	fieldKindUint16
	fieldKindUint32
	fieldKindUint64
	fieldKindUintptr
	fieldKindFloat32
	fieldKindFloat64
)

// fastFieldKind maps a primitive kind to its inline dispatch id; composite and special types keep
// fieldKindNone and use the regular fast closure. | fastFieldKind 把基础类型映射为内联分派标识；
// 复合类型与特殊类型保持 fieldKindNone，走常规快速闭包。
func fastFieldKind(t reflect.Type) uint8 {
	switch t.Kind() {
	case reflect.String:
		return fieldKindString
	case reflect.Bool:
		return fieldKindBool
	case reflect.Int:
		return fieldKindInt
	case reflect.Int8:
		return fieldKindInt8
	case reflect.Int16:
		return fieldKindInt16
	case reflect.Int32:
		return fieldKindInt32
	case reflect.Int64:
		return fieldKindInt64
	case reflect.Uint:
		return fieldKindUint
	case reflect.Uint8:
		return fieldKindUint8
	case reflect.Uint16:
		return fieldKindUint16
	case reflect.Uint32:
		return fieldKindUint32
	case reflect.Uint64:
		return fieldKindUint64
	case reflect.Uintptr:
		return fieldKindUintptr
	case reflect.Float32:
		return fieldKindFloat32
	case reflect.Float64:
		return fieldKindFloat64
	}
	return fieldKindNone
}

// buildFastFieldEncoder returns a direct-memory encoder for primitive fields. | buildFastFieldEncoder
// 为原生基础类型字段返回直接读写内存的编码器。
func buildFastFieldEncoder(t reflect.Type) func(*encoder, unsafe.Pointer) error {
	// json.Number needs its own validation/zero handling, and any other type with a custom
	// marshal method must go through the generic encoder so the method is called. time.Time and
	// []string keep their dedicated fast encoders. | json.Number 需要自身的校验与零值处理；其余带
	// 自定义编码方法的类型必须走通用编码器以调用该方法；time.Time 与 []string 保留专用快速编码器。
	if t == numberType {
		return nil
	}
	if t == durationType {
		// time.Duration has no v2 default representation; the closure decides at call time. |
		// time.Duration 在 v2 中没有默认表示；由闭包在调用时决定。
		return func(e *encoder, p unsafe.Pointer) error {
			if e.v2 != nil && !e.v2.formatDurationAsNano {
				return newMarshalSemanticError(t, "no default representation")
			}
			e.buf = appendIntFast(e.buf, *(*int64)(p))
			return nil
		}
	}
	if t != timeType && t != stringSliceType {
		tr := cachedTraits(t)
		if tr.marshaler || tr.marshalerTo || tr.textMarshaler {
			return nil
		}
		if t.Kind() != reflect.Pointer &&
			(reflect.PointerTo(t).Implements(marshalerType) || reflect.PointerTo(t).Implements(marshalerToType) ||
				reflect.PointerTo(t).Implements(textMarshalerType)) {
			return nil
		}
	}
	if t == stringSliceType {
		return func(e *encoder, p unsafe.Pointer) error {
			ss := *(*[]string)(p)
			if e.v2 != nil {
				var valid bool
				e.buf, valid = appendStringSliceChecked(e.buf, ss, e.escapeHTML, e.v2.escapeJS, nilSliceAsNull(e))
				if !valid && !e.v2.allowInvalidUTF8 {
					return newMarshalInvalidUTF8Error()
				}
				return nil
			}
			e.buf = appendStringSliceMode(e.buf, ss, e.escapeHTML, true, true)
			return nil
		}
	}
	if t == timeType {
		return func(e *encoder, p unsafe.Pointer) error {
			var err error
			e.buf, err = appendTimeValue(e.buf, e, (*time.Time)(p))
			return err
		}
	}
	switch t.Kind() {
	case reflect.String:
		return func(e *encoder, p unsafe.Pointer) error {
			e.str(*(*string)(p))
			return nil
		}
	case reflect.Bool:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = strconv.AppendBool(e.buf, *(*bool)(p))
			return nil
		}
	case reflect.Int:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendIntFast(e.buf, int64(*(*int)(p)))
			return nil
		}
	case reflect.Int8:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendIntFast(e.buf, int64(*(*int8)(p)))
			return nil
		}
	case reflect.Int16:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendIntFast(e.buf, int64(*(*int16)(p)))
			return nil
		}
	case reflect.Int32:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendIntFast(e.buf, int64(*(*int32)(p)))
			return nil
		}
	case reflect.Int64:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendIntFast(e.buf, *(*int64)(p))
			return nil
		}
	case reflect.Uint:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendUintFast(e.buf, uint64(*(*uint)(p)))
			return nil
		}
	case reflect.Uint8:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendUintFast(e.buf, uint64(*(*uint8)(p)))
			return nil
		}
	case reflect.Uint16:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendUintFast(e.buf, uint64(*(*uint16)(p)))
			return nil
		}
	case reflect.Uint32:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendUintFast(e.buf, uint64(*(*uint32)(p)))
			return nil
		}
	case reflect.Uint64:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendUintFast(e.buf, *(*uint64)(p))
			return nil
		}
	case reflect.Uintptr:
		return func(e *encoder, p unsafe.Pointer) error {
			e.buf = appendUintFast(e.buf, uint64(*(*uintptr)(p)))
			return nil
		}
	case reflect.Float32:
		return func(e *encoder, p unsafe.Pointer) error {
			return e.float(float64(*(*float32)(p)), 32)
		}
	case reflect.Float64:
		return func(e *encoder, p unsafe.Pointer) error {
			return e.float(*(*float64)(p), 64)
		}
	}
	return nil
}

// buildFastEmpty returns a direct emptiness check for primitive fields. | buildFastEmpty
// 为基础类型字段返回直接判空函数。
func buildFastEmpty(t reflect.Type) func(unsafe.Pointer) bool {
	switch t.Kind() {
	case reflect.String:
		return func(p unsafe.Pointer) bool { return len(*(*string)(p)) == 0 }
	case reflect.Bool:
		return func(p unsafe.Pointer) bool { return !*(*bool)(p) }
	case reflect.Int:
		return func(p unsafe.Pointer) bool { return *(*int)(p) == 0 }
	case reflect.Int8:
		return func(p unsafe.Pointer) bool { return *(*int8)(p) == 0 }
	case reflect.Int16:
		return func(p unsafe.Pointer) bool { return *(*int16)(p) == 0 }
	case reflect.Int32:
		return func(p unsafe.Pointer) bool { return *(*int32)(p) == 0 }
	case reflect.Int64:
		return func(p unsafe.Pointer) bool { return *(*int64)(p) == 0 }
	case reflect.Uint:
		return func(p unsafe.Pointer) bool { return *(*uint)(p) == 0 }
	case reflect.Uint8:
		return func(p unsafe.Pointer) bool { return *(*uint8)(p) == 0 }
	case reflect.Uint16:
		return func(p unsafe.Pointer) bool { return *(*uint16)(p) == 0 }
	case reflect.Uint32:
		return func(p unsafe.Pointer) bool { return *(*uint32)(p) == 0 }
	case reflect.Uint64:
		return func(p unsafe.Pointer) bool { return *(*uint64)(p) == 0 }
	case reflect.Uintptr:
		return func(p unsafe.Pointer) bool { return *(*uintptr)(p) == 0 }
	case reflect.Float32:
		return func(p unsafe.Pointer) bool { return *(*float32)(p) == 0 }
	case reflect.Float64:
		return func(p unsafe.Pointer) bool { return *(*float64)(p) == 0 }
	}
	return nil
}

func (e *encoder) marshaler(m stdjson.Marshaler) error {
	b, err := m.MarshalJSON()
	if err != nil {
		return err
	}
	if e.v2 != nil && !e.v2.allowInvalidUTF8 && !utf8.Valid(b) {
		return newMarshalInvalidUTF8Error()
	}
	var cerr error
	if e.v2 != nil {
		e.buf, cerr = appendV2Raw(e.buf, b, e.v2)
	} else {
		e.buf, cerr = appendCompactJSONMode(e.buf, b, e.escapeHTML, true)
	}
	return cerr
}

// marshalerTo executes the v2 MarshalerTo method against a jsontext encoder backed by a temporary
// buffer, then validates and compacts the produced value with the call's escaping options. |
// marshalerTo 在由临时缓冲支撑的 jsontext 编码器上执行 v2 的 MarshalerTo 方法，然后按本次调用的
// 转义选项校验并压缩产出的值。
func (e *encoder) marshalerTo(m stdjsonv2.MarshalerTo) error {
	var buf bytes.Buffer
	var opts Options
	if e.v2 != nil {
		opts = e.v2.opts
	}
	enc := jsontext.NewEncoder(&buf, opts)
	if err := m.MarshalJSONTo(enc); err != nil {
		return err
	}
	out := buf.Bytes()
	if e.v2 != nil && !e.v2.allowInvalidUTF8 && !utf8.Valid(out) {
		return newMarshalInvalidUTF8Error()
	}
	var cerr error
	if e.v2 != nil {
		e.buf, cerr = appendV2Raw(e.buf, out, e.v2)
	} else {
		e.buf, cerr = appendCompactJSONMode(e.buf, out, e.escapeHTML, true)
	}
	return cerr
}

// appendCompactJSONMode appends src after removing insignificant whitespace, validating the value
// and applying HTML / line-separator escaping as encoding/json does for Marshaler output. |
// appendCompactJSONMode 去除无意义空白后追加 src，同时校验值的合法性，并按 encoding/json 对
// Marshaler 输出的口径做 HTML 与行分隔符转义。
func appendCompactJSONMode(dst, src []byte, escapeHTML, escapeJS bool) ([]byte, error) {
	if !Valid(src) {
		return dst, syntaxErr("invalid JSON returned by Marshaler | Marshaler 返回了非法 JSON")
	}
	inString := false
	for i := 0; i < len(src); {
		if inString {
			end := scanCompactInsideRun(src, i, escapeHTML || escapeJS)
			dst = append(dst, src[i:end]...)
			i = end
			if i >= len(src) {
				break
			}
			c := src[i]
			switch {
			case c == '"':
				inString = false
				dst = append(dst, c)
				i++
			case c == '\\':
				dst = append(dst, c)
				i++
				if i < len(src) {
					dst = append(dst, src[i])
					i++
				}
			case escapeHTML && (c == '<' || c == '>' || c == '&'):
				dst = append(dst, '\\', 'u', '0', '0', hexDigit(c>>4), hexDigit(c))
				i++
			case escapeJS && c == 0xE2 && i+2 < len(src) && src[i+1] == 0x80 && src[i+2]&^1 == 0xA8:
				dst = append(dst, '\\', 'u', '2', '0', '2', hexDigit(src[i+2]&0xF))
				i += 3
			default:
				dst = append(dst, c)
				i++
			}
			continue
		}

		end := scanCompactOutsideRun(src, i)
		dst = append(dst, src[i:end]...)
		i = end
		if i >= len(src) {
			break
		}
		if src[i] == '"' {
			inString = true
			dst = append(dst, '"')
		}
		// Whitespace outside strings is dropped. | 字符串外的空白被丢弃。
		i++
	}
	return dst, nil
}

func (e *encoder) float(f float64, bits int) error {
	var err error
	e.buf, err = appendFloat(e.buf, f, bits)
	return err
}

// floatMode applies the v2 StringifyNumbers option around the normal float encoding. |
// floatMode 在常规浮点编码外应用 v2 的 StringifyNumbers 选项。
func (e *encoder) floatMode(f float64, bits int) error {
	if e.v2 != nil && e.v2.stringifyNumbers {
		e.buf = append(e.buf, '"')
		if err := e.float(f, bits); err != nil {
			return err
		}
		e.buf = append(e.buf, '"')
		return nil
	}
	return e.float(f, bits)
}

// appendFloat appends one JSON float to buf. It is the buffer-returning form
// used by the slice fast path so the encoder's buf field stays untouched. | appendFloat
// 把单个 JSON 浮点追加到 buf；它是切片快速路径使用的返回式版本，不触碰 encoder 的 buf 字段。
func appendFloat(buf []byte, f float64, bits int) ([]byte, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return buf, errs.Detail(errUnsupported, "unsupported float value %v | 不支持的浮点值 %v", f, f)
	}
	limit := float64(1 << 53)
	if bits == 32 {
		limit = 1 << 24
	}
	if f == math.Trunc(f) && f >= -limit && f <= limit {
		if f == 0 {
			if math.Signbit(f) {
				return append(buf, '-', '0'), nil
			}
			return append(buf, '0'), nil
		}
		return appendIntFast(buf, int64(f)), nil
	}
	if bits == 64 {
		if out, ok := appendShortFloat(buf, f); ok {
			return out, nil
		}
	}
	fmt := byte('f')
	if abs := math.Abs(f); abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		fmt = 'e'
	}
	buf = strconv.AppendFloat(buf, f, fmt, -1, bits)
	if fmt == 'e' {
		if n := len(buf); n >= 4 && buf[n-4] == 'e' && buf[n-3] == '-' && buf[n-2] == '0' {
			buf[n-2] = buf[n-1]
			buf = buf[:n-1]
		}
	}
	return buf, nil
}

// shortFloatGrid holds 10^-q for q = 0..6, the decimal spacing that a q-digit fractional
// candidate must beat with the binary ulp to be the unique nearest decimal. |
// shortFloatGrid 保存 q = 0..6 时的 10^-q，即 q 位小数候选值必须用二进制 ulp 战胜的十进制间距，
// 才能成为唯一最近的十进制值。
var shortFloatGrid = [7]float64{1, 1e-1, 1e-2, 1e-3, 1e-4, 1e-5, 1e-6}

// appendShortFloat formats a float64 with one to six decimal places when the decimal value both
// rounds back to f and is the nearest decimal with that many fractional digits; otherwise it
// reports !ok and the caller falls back to strconv. Trailing fractional zeros are trimmed so the
// result is the same shortest form encoding/json produces. One- and two-digit fractions take a
// dedicated path that skips the generic scale arithmetic; every acceptance rule (integral product,
// round trip, ulp uniqueness) is the same one the generic loop applies at those precisions. |
// appendShortFloat 在十进制值既能反解析回 f、又是该小数位数下最接近的十进制值时，用 1-6 位小数
// 格式化 float64；否则返回 !ok，由调用方回退到 strconv。小数尾零会被去掉，使结果与 encoding/json
// 生成的最短形式一致。一位与两位小数走专用路径，省去通用缩放运算；其接受规则（积为整数、反解析、
// ulp 唯一性）与通用循环在对应精度上的判定完全相同。
func appendShortFloat(buf []byte, f float64) ([]byte, bool) {
	abs := math.Abs(f)
	if abs < 1e-6 || abs >= 1e15 {
		return buf, false
	}
	neg := math.Signbit(f)
	if neg {
		f = -f
	}

	// One fractional digit. This mirrors prec=1 below: an integral f*10 that divides back to f and
	// whose one-decimal candidate is closer than the neighbouring decimal. A zero fraction means f
	// is integral, which prec=1 rejects outright. |
	// 一位小数。对应下方的 prec=1：f*10 为整数、除以 10 能还原 f，且一位小数候选比相邻十进制更近。
	// 小数部分为零说明 f 是整数，prec=1 会直接拒绝。
	g := f * 10
	if g > 1<<53 {
		return buf, false
	}
	n := int64(g)
	if float64(n) == g && float64(n)/10 == f {
		if n%10 == 0 {
			return buf, false
		}
		if math.Float64frombits(math.Float64bits(f)+1)-f < shortFloatGrid[1] {
			if neg {
				buf = append(buf, '-')
			}
			buf = appendIntFast(buf, n/10)
			return append(buf, '.', byte('0'+n%10)), true
		}
	}

	// Two fractional digits. A trailing zero would be trimmed to a one-digit candidate, which is
	// exactly what the generic loop does at prec=2, so that shape is handled here with the q=1 ulp
	// rule; an all-zero fraction is rejected like prec=2 rejects it. |
	// 两位小数。尾零会被裁剪成一位候选，通用循环在 prec=2 正是这样处理的，因此这里套用 q=1 的 ulp
	// 规则；小数部分全零时与 prec=2 一样直接拒绝。
	g = f * 100
	if g > 1<<53 {
		return buf, false
	}
	n = int64(g)
	if float64(n) == g && float64(n)/100 == f {
		frac := n % 100
		switch {
		case frac == 0:
			return buf, false
		case frac%10 == 0:
			if math.Float64frombits(math.Float64bits(f)+1)-f < shortFloatGrid[1] {
				if neg {
					buf = append(buf, '-')
				}
				buf = appendIntFast(buf, n/100)
				return append(buf, '.', byte('0'+frac/10)), true
			}
		default:
			if math.Float64frombits(math.Float64bits(f)+1)-f < shortFloatGrid[2] {
				if neg {
					buf = append(buf, '-')
				}
				buf = appendIntFast(buf, n/100)
				d := dec2[frac]
				return append(buf, '.', byte(d), byte(d>>8)), true
			}
		}
	}

	// Candidates with three to six fractional digits remain; precisions one and two were fully
	// decided above, so the generic loop resumes at prec=3 after the two multiplications it would
	// have performed for those precisions. | 剩下的是三到六位小数候选；一位与两位精度已在上方完全
	// 判定，通用循环从 prec=3 继续，scale 已完成该精度之前的两轮乘十。
	scale := 100.0
	for prec := 3; prec <= 6; prec++ {
		scale *= 10
		g := f * scale
		if g > 1<<53 {
			return buf, false
		}
		n := int64(g)
		if float64(n) != g {
			continue
		}
		// An integral product is not enough at large magnitudes, where the binary grid can be
		// coarser than one decimal digit. Require that the decimal value itself rounds back to f.
		// | 积为整数在大数量级并不充分：二进制网格可能比一个十进制位还粗。此处要求十进制值本身
		// 能反解析回 f。
		if float64(n)/scale != f {
			continue
		}
		ip := n / int64(scale)
		frac := n % int64(scale)
		if frac == 0 {
			return buf, false
		}
		div := int64(scale) / 10
		for frac%10 == 0 {
			frac /= 10
			div /= 10
		}
		// The trimmed candidate has q fractional digits. It is the nearest q-digit decimal only
		// when the binary ulp is finer than the 10^-q grid; otherwise a neighbouring decimal can
		// round back to f too and encoding/json may choose it instead. |
		// 去尾零后的候选值有 q 位小数。仅当二进制 ulp 细于 10^-q 网格时它才是最近的 q 位小数；
		// 否则相邻十进制也可能反解析回 f，encoding/json 可能改选相邻值。
		q := 0
		for d := div; d > 0; d /= 10 {
			q++
		}
		if math.Float64frombits(math.Float64bits(f)+1)-f >= shortFloatGrid[q] {
			continue
		}
		if neg {
			buf = append(buf, '-')
		}
		buf = appendIntFast(buf, ip)
		buf = append(buf, '.')
		for ; div > 0; div /= 10 {
			buf = append(buf, byte('0'+frac/div%10))
		}
		return buf, true
	}
	return buf, false
}

const (
	wordLo = 0x0101010101010101
	wordHi = 0x8080808080808080

	wordSpace     = 0x2020202020202020
	wordQuote     = 0x2222222222222222
	wordBackslash = 0x5c5c5c5c5c5c5c5c
	wordLessThan  = 0x3c3c3c3c3c3c3c3c
	wordGreater   = 0x3e3e3e3e3e3e3e3e
	wordAmpersand = 0x2626262626262626
)

// wordZeroMask marks the first zero byte of x with a high bit; later bytes may be false positives,
// but the lowest set bit always names a true zero byte. | wordZeroMask \u7528\u9ad8\u4f4d\u6807\u8bb0 x \u7684\u9996\u4e2a\u96f6\u5b57\u8282\uff1b
// \u540e\u7eed\u5b57\u8282\u53ef\u80fd\u662f\u5047\u9633\u6027\uff0c\u4f46\u6700\u4f4e\u7f6e\u4f4d\u59cb\u7ec8\u5bf9\u5e94\u771f\u5b9e\u7684\u96f6\u5b57\u8282\u3002
func wordZeroMask(x uint64) uint64 {
	return (x - wordLo) &^ x & wordHi
}

// wordControlMask is wordZeroMask for bytes below 0x20. | wordControlMask \u662f wordZeroMask \u7684\u5c0f\u4e8e
// 0x20 \u5b57\u8282\u7248\u672c\u3002
func wordControlMask(x uint64) uint64 {
	return (x - wordSpace) &^ x & wordHi
}

// wordHasZero reports whether any byte of x is zero. | wordHasZero \u62a5\u544a x \u4e2d\u662f\u5426\u6709\u4efb\u4e00\u5b57\u8282\u4e3a\u96f6\u3002
func wordHasZero(x uint64) bool {
	return (x-wordLo)&^x&wordHi != 0
}

// wordHasControl reports whether any byte of x is below 0x20. | wordHasControl \u62a5\u544a x \u4e2d\u662f\u5426\u6709\u4efb\u4e00
// \u5b57\u8282\u5c0f\u4e8e 0x20\u3002
func wordHasControl(x uint64) bool {
	return (x-wordSpace)&^x&wordHi != 0
}

const (
	wordQuote32     uint32 = 0x22222222
	wordBackslash32 uint32 = 0x5c5c5c5c
	wordLessThan32  uint32 = 0x3c3c3c3c
	wordGreater32   uint32 = 0x3e3e3e3e
	wordAmpersand32 uint32 = 0x26262626
)

// wordHasZero32 reports whether any byte of x is zero. | wordHasZero32 \u62a5\u544a x \u4e2d\u662f\u5426\u6709\u4efb\u4e00\u5b57\u8282\u4e3a\u96f6\u3002
func wordHasZero32(x uint32) bool {
	return (x-0x01010101)&^x&0x80808080 != 0
}

// wordHasControl32 reports whether any byte of x is below 0x20. | wordHasControl32 \u62a5\u544a x \u4e2d\u662f\u5426\u6709
// \u4efb\u4e00\u5b57\u8282\u5c0f\u4e8e 0x20\u3002
func wordHasControl32(x uint32) bool {
	return (x-0x20202020)&^x&0x80808080 != 0
}

// escapeTableHTML / escapeTablePlain classify bytes that need escaping in the two modes. The tail
// scan is at most three bytes, where a table load beats a chain of comparisons. | escapeTableHTML /
// escapeTablePlain 按两种模式标记需要转义的字节。尾部扫描最多三个字节，查表比一串比较更快。
var (
	escapeTableHTML  [256]bool
	escapeTablePlain [256]bool
)

func init() {
	for i := 0; i < 256; i++ {
		c := byte(i)
		plain := c < 0x20 || c == '"' || c == '\\' || c >= 0x80
		escapeTablePlain[i] = plain
		escapeTableHTML[i] = plain || c == '<' || c == '>' || c == '&'
	}
}

func (e *encoder) str(s string) {
	if e.v2 != nil {
		var valid bool
		e.buf, valid = appendJSONStringChecked(e.buf, s, e.escapeHTML, e.v2.escapeJS)
		if !valid && !e.v2.allowInvalidUTF8 && e.err == nil {
			e.err = newMarshalInvalidUTF8Error()
		}
		return
	}
	e.buf = appendJSONString(e.buf, s, e.escapeHTML)
}

// escapeJSFor reports whether the encoder escapes JavaScript line separators. A nil encoder is
// the v1 plan path. | escapeJSFor 报告编码器是否转义 JavaScript 行分隔符；nil 编码器表示 v1 计划
// 路径。
func escapeJSFor(e *encoder) bool {
	return e == nil || e.v2 == nil || e.v2.escapeJS
}

// nilSliceAsNull reports whether a nil slice is encoded as null, which is the v1 behavior and the
// v2 behavior when FormatNilSliceAsNull is set. | nilSliceAsNull 报告 nil 切片是否编码为 null，
// 这是 v1 行为，也是设置 FormatNilSliceAsNull 后的 v2 行为。
func nilSliceAsNull(e *encoder) bool {
	return e == nil || e.v2 == nil || e.v2.formatNilSliceAsNull
}

// appendStringSliceMode appends one JSON string array to buf. A nil slice becomes null when
// nilAsNull is set and otherwise becomes an empty array, matching the v1/v2 default distinction. |
// appendStringSliceMode 把单个 JSON 字符串数组追加到 buf。nilAsNull 为真时 nil 切片输出 null，
// 否则输出空数组，对应 v1/v2 的默认差异。
func appendStringSliceMode(buf []byte, ss []string, escapeHTML, escapeJS, nilAsNull bool) []byte {
	buf, _ = appendStringSliceChecked(buf, ss, escapeHTML, escapeJS, nilAsNull)
	return buf
}

// appendStringSliceChecked appends one JSON string array and reports whether every element was
// valid UTF-8. | appendStringSliceChecked 追加一个 JSON 字符串数组并报告每个元素是否为合法 UTF-8。
func appendStringSliceChecked(buf []byte, ss []string, escapeHTML, escapeJS, nilAsNull bool) ([]byte, bool) {
	if ss == nil && nilAsNull {
		return append(buf, "null"...), true
	}
	valid := true
	buf = append(buf, '[')
	for i, s := range ss {
		if i > 0 {
			buf = append(buf, ',')
		}
		var ok bool
		buf, ok = appendJSONStringChecked(buf, s, escapeHTML, escapeJS)
		valid = valid && ok
	}
	return append(buf, ']'), valid
}

// appendTimeValue appends one RFC3339Nano-quoted time to buf, reusing the
// encoder's small time cache. | appendTimeValue 把单个 RFC3339Nano 带引号时间
// 追加到 buf，并复用 encoder 的小型时间缓存。
func appendTimeValue(buf []byte, e *encoder, tt *time.Time) ([]byte, error) {
	if y := tt.Year(); y < 0 || y >= 10000 {
		return buf, errs.Detail(errUnsupported, "time year %d out of range | 时间年份 %d 超出范围", y, y)
	}
	entry := &e.timeCache[uint64(tt.UnixNano())&3]
	if entry.n != 0 && entry.k == *tt {
		buf = append(buf, '"')
		buf = append(buf, entry.b[:entry.n]...)
		return append(buf, '"'), nil
	}
	start := len(buf)
	buf = append(buf, '"')
	buf = tt.AppendFormat(buf, time.RFC3339Nano)
	buf = append(buf, '"')
	formatted := buf[start+1 : len(buf)-1]
	if len(formatted) <= len(entry.b) {
		copy(entry.b[:], formatted)
		entry.n = uint8(len(formatted))
		entry.k = *tt
		// The fast struct-field path shares entry.k but caches a different payload (full/key).
		// Invalidate it so a later fast-path lookup cannot return stale bytes for this time. |
		// 快速结构体字段路径共享 entry.k，但缓存的是另一份载荷（full/key）。此处使其失效，
		// 避免后续快速路径为该时间返回过期字节。
		entry.fullLen = 0
	}
	return buf, nil
}

func hexDigit(b byte) byte {
	const hex = "0123456789abcdef"
	return hex[b&0xF]
}

func (e *encoder) quotedValue(v reflect.Value) error {
	tmp := &encoder{escapeHTML: e.escapeHTML}
	if err := tmp.value(v); err != nil {
		return err
	}
	e.str(string(tmp.buf))
	return nil
}

// decoder parses one JSON value at a time. | decoder 每次解析一个 JSON 值。

// dec2 packs two ASCII decimal digits per entry. | dec2 每项打包两个 ASCII 十进制数字。
var dec2 [100]uint16

func init() {
	for i := 0; i < 100; i++ {
		dec2[i] = uint16('0'+i/10) | uint16('0'+i%10)<<8
	}
}

// appendIntFast appends a decimal integer, using a table for small non-negative values.
// | appendIntFast 追加十进制整数；小的非负值走查表路径。
func appendIntFast(buf []byte, n int64) []byte {
	if n >= 0 && n < 10000 {
		switch {
		case n < 10:
			return append(buf, byte('0'+n))
		case n < 100:
			v := dec2[n]
			return append(buf, byte(v), byte(v>>8))
		case n < 1000:
			v := dec2[n%100]
			return append(buf, byte('0'+n/100), byte(v), byte(v>>8))
		default:
			v, w := dec2[n/100], dec2[n%100]
			return append(buf, byte(v), byte(v>>8), byte(w), byte(w>>8))
		}
	}
	return strconv.AppendInt(buf, n, 10)
}

// appendUintFast appends a decimal unsigned integer with the same small-value fast path.
// | appendUintFast 追加无符号十进制整数，小值走同一快速路径。
func appendUintFast(buf []byte, n uint64) []byte {
	if n < 10000 {
		return appendIntFast(buf, int64(n))
	}
	return strconv.AppendUint(buf, n, 10)
}
