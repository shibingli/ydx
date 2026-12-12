//go:build !jsonx_std

package json

import (
	"bytes"
	"encoding"
	stdjson "encoding/json"
	stdjsonv2 "encoding/json/v2"
	"io"
	"reflect"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/sysinfo"
)

// Backend returns the active backend name for this build. | Backend 返回当前构建使用的后端名称。
func Backend() string { return "ydx-native" }

var (
	numberType          = reflect.TypeOf(stdjson.Number(""))
	rawMessageType      = reflect.TypeOf(stdjson.RawMessage(nil))
	timeType            = reflect.TypeOf(time.Time{})
	durationType        = reflect.TypeOf(time.Duration(0))
	stringSliceType     = reflect.TypeOf([]string(nil))
	marshalerType       = reflect.TypeOf((*stdjson.Marshaler)(nil)).Elem()
	marshalerToType     = reflect.TypeOf((*stdjsonv2.MarshalerTo)(nil)).Elem()
	unmarshalerType     = reflect.TypeOf((*stdjson.Unmarshaler)(nil)).Elem()
	unmarshalerFromType = reflect.TypeOf((*stdjsonv2.UnmarshalerFrom)(nil)).Elem()
	textMarshalerType   = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	textUnmarshalerType = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()
)

// encoderPool reuses output buffers across Marshal calls. | encoderPool 在多次 Marshal 调用间复用输出缓冲。
var encoderPool = sync.Pool{
	New: func() any { return &encoder{buf: make([]byte, 0, 16<<10)} },
}

// encoderPoolMax bounds the buffer retained by one pooled encoder. It scales
// with the process memory ceiling and GOMAXPROCS instead of assuming a desktop
// host: a small container does not keep one oversized encoder per P. | encoderPoolMax
// 限制单个池化编码器保留的缓冲；它按进程内存上限与 GOMAXPROCS 缩放，而不是假定
// 桌面主机，避免小容器在每个 P 上各保留一份超大缓冲。
var encoderPoolMax = computeEncoderPoolMax()

func computeEncoderPoolMax() int {
	const def = 1 << 20
	limit := sysinfo.MemoryLimit()
	if limit == 0 {
		return def
	}
	per := limit / uint64(sysinfo.Parallelism()) / 1024
	if per < 64<<10 {
		per = 64 << 10
	}
	if per > def {
		per = def
	}
	return int(per)
}

// maxDirectHint caps one large Marshal output buffer. The ceiling follows the
// process memory limit so a small cgroup does not allow a 4 MiB hint per call. | maxDirectHint
// 限制单次大载荷 Marshal 的输出缓冲上限；上限随进程内存限额缩放，避免小 cgroup
// 下每次调用仍预留 4 MiB。
var maxDirectHint = computeMaxDirectHint()

func computeMaxDirectHint() int {
	const def = 4 << 20
	limit := sysinfo.MemoryLimit()
	if limit == 0 {
		return def
	}
	n := limit / 1024
	if n < 64<<10 {
		n = 64 << 10
	}
	if n > def {
		n = def
	}
	return int(n)
}

// directAllocThreshold is the estimated size above which Marshal allocates the output directly
// instead of encoding into the pooled buffer and copying out. Below it the copy is cheaper than a
// fresh allocation, so the pooled path wins. | directAllocThreshold 是 Marshal 直接在估算体积上
// 分配输出缓冲、而非先写入池化缓冲再复制的最小估算体积；更小的载荷复制比新分配更便宜。
const directAllocThreshold = 512

// copyExactThreshold is the estimated size up to which the multi-core path copies the encoded
// bytes out of the pooled buffer instead of retaining the estimate-sized allocation. It follows
// the pool ceiling: above encoderPoolMax the pooled buffer is not retained, so a copy would only
// add work. | copyExactThreshold 是多核路径改为从池化缓冲复制精确结果的最大估算体积。它跟随池上限：
// 超过 encoderPoolMax 后池化缓冲不会被保留，复制只会增加开销。
var copyExactThreshold = encoderPoolMax

func getEncoder(escapeHTML bool) *encoder {
	e := encoderPool.Get().(*encoder)
	e.buf = e.buf[:0]
	e.escapeHTML = escapeHTML
	e.depth = 0
	e.v2 = nil
	e.err = nil
	return e
}

// getEncoderV2 returns a pooled encoder configured for one v2 call. | getEncoderV2 返回一次 v2 调用
// 配置好的池化编码器。
func getEncoderV2(cfg *v2Config) *encoder {
	e := encoderPool.Get().(*encoder)
	e.buf = e.buf[:0]
	e.escapeHTML = cfg.escapeHTML
	e.depth = 0
	e.v2 = cfg
	e.err = nil
	return e
}

func putEncoder(e *encoder) {
	if cap(e.buf) <= encoderPoolMax {
		e.buf = e.buf[:0]
		encoderPool.Put(e)
	}
}

// emptyInterface mirrors the runtime representation of the empty interface. | emptyInterface 对应空接口
// 的运行时表示。
type emptyInterface struct {
	typ  unsafe.Pointer
	data unsafe.Pointer
}

// Marshal returns the JSON encoding of v. | Marshal 返回 v 的 JSON 编码。
//
// With no options it keeps v1 semantics exactly. When options are given, the call starts from
// DefaultOptionsV2 and applies the options as encoding/json/v2 does; pass DefaultOptionsV1 to
// request v1 semantics explicitly. | 不传选项时完全保持 v1 语义。传入选项时，调用从
// DefaultOptionsV2 开始并按 encoding/json/v2 的规则应用选项；显式需要 v1 语义时传入
// DefaultOptionsV1。
func Marshal(in any, opts ...Options) ([]byte, error) {
	if len(opts) > 0 {
		if cfg := parseV2Config(opts); cfg != nil {
			b, err := marshalV2(in, cfg)
			if err != nil {
				return nil, v2MarshalError(in, cfg, err)
			}
			return b, nil
		}
	}
	b, err := marshalMode(in, nil)
	if err != nil {
		return nil, standardMarshalError(in, err)
	}
	return b, nil
}

// marshal is the hot path: it performs no error-path compatibility work. |
// marshal 是热路径，不执行任何错误路径兼容处理。
func marshalMode(v any, cfg *v2Config) ([]byte, error) {
	rv := reflect.ValueOf(v)
	// A struct passed by value sits behind a non-addressable reflect.Value, which used to send
	// the whole encoding through the reflective fallback. Hand the pointer-based fast encoder
	// storage that is valid for the whole call: for structs larger than one pointer word the
	// interface data word is the address of the boxed copy, so no extra copy is needed; smaller
	// values may store their bits (or a pointer to a constant table) directly in that word, so
	// they still get an addressable copy. Reading the data word of a word-sized struct would
	// treat the value's bits as a pointer (crash or arbitrary read). | 以值传递的结构体在
	// reflect.Value 中不可寻址，过去整段编码走反射回退。这里把在整个调用期间有效的存储交给快速
	// 编码器：大于一个指针字的结构体在接口数据字中必然是装箱副本的地址，因此无需再复制；更小的
	// 值可能把自身的比特（或常量表指针）直接存放在数据字中，仍使用可寻址副本。读取字大小结构体
	// 的数据字会把数值位当指针（崩溃或任意读）。
	if rv.IsValid() && rv.Kind() == reflect.Struct && !rv.CanAddr() {
		if info := fastStructFor(rv.Type()); info != nil && fastStructAllowed(cfg) {
			var base unsafe.Pointer
			if rv.Type().Size() > unsafe.Sizeof(uintptr(0)) {
				// The runtime boxes every struct that does not fit in one pointer word, and the
				// data word addresses that box. Keep the interface (and through it the box)
				// reachable until the encoding call returns. | 运行时会把所有无法放入一个指针字
				// 的结构体装箱，数据字指向该装箱副本。保持接口（及其装箱值）可达，直到编码调用
				// 返回。
				base = (*emptyInterface)(unsafe.Pointer(&v)).data
				defer runtime.KeepAlive(v)
			} else {
				pv := reflect.New(rv.Type())
				pv.Elem().Set(rv)
				base = pv.UnsafePointer()
			}
			e := getEncoderMode(cfg)
			if info.encBuf != nil {
				buf, err := info.encBuf(e, e.buf, base)
				e.buf = buf
				if err != nil {
					putEncoder(e)
					return nil, err
				}
				if err := finalizeBuf(e, cfg); err != nil {
					putEncoder(e)
					return nil, err
				}
				out := make([]byte, len(buf))
				copy(out, buf)
				putEncoder(e)
				return out, nil
			}
			if err := info.enc(e, base); err != nil {
				putEncoder(e)
				return nil, err
			}
			if err := finalizeBuf(e, cfg); err != nil {
				putEncoder(e)
				return nil, err
			}
			out := make([]byte, len(e.buf))
			copy(out, e.buf)
			putEncoder(e)
			return out, nil
		}
	}
	if rv.IsValid() && rv.Kind() == reflect.Slice && rv.Len() >= 8 {
		// For multi-element slices the type/shape estimate is reliable enough to allocate the
		// output directly, so no final copy and no repeated growth are needed. Small payloads use
		// the pooled buffer because the copy is cheaper than a fresh allocation, and maps are
		// excluded because their encoded size depends on content the estimate cannot see. |
		// 多元素切片按类型/形状估算直接分配输出缓冲，省去尾部整块复制与多次扩容；小载荷仍走
		// 池化缓冲（复制比新分配便宜），map 的编码体积取决于估算看不到的内容，因此也走池化路径。
		if est := estimateValueSize(rv); est >= directAllocThreshold {
			if est > maxDirectHint {
				est = maxDirectHint
			}
			est += est/32 + 512
			// Single-core environments benefit from reusing the encoder and its time
			// cache through the pool. With real parallelism the pool's cross-P traffic
			// costs more than the one extra allocation, so each call gets its own
			// encoder. Both paths choose themselves from the current GOMAXPROCS. | 单核
			// 环境经池复用 encoder 与其时间缓存更划算；存在真实并行时，池的跨 P 往返
			// 比多一次分配更贵，因此每次调用使用独立 encoder。两条路径都由当前
			// GOMAXPROCS 自动选择。
			if sysinfo.IsMultiCore() {
				if est <= copyExactThreshold {
					// Medium payloads fit the pooled buffer: encode there, then copy the exact
					// result out. One right-sized allocation replaces the oversized estimate
					// plus the encoder struct, which matches generated encoders' allocation
					// profile while the copy stays far cheaper than the saved allocation. |
					// 中等载荷可放入池化缓冲：在其中编码后复制出精确大小的结果。一次精准分配
					// 取代偏大的估算分配与编码器结构体分配，与代码生成型编码器的分配特征一致，
					// 且复制的成本远低于所省下的分配。
					e := getEncoderMode(cfg)
					if err := e.value(rv); err != nil {
						putEncoder(e)
						return nil, err
					}
					if err := finalizeBuf(e, cfg); err != nil {
						putEncoder(e)
						return nil, err
					}
					out := make([]byte, len(e.buf))
					copy(out, e.buf)
					putEncoder(e)
					return out, nil
				}
				e := &encoder{escapeHTML: cfgEscapeHTML(cfg), v2: cfg, buf: make([]byte, 0, est)}
				if err := e.value(rv); err != nil {
					return nil, err
				}
				if err := finalizeBuf(e, cfg); err != nil {
					return nil, err
				}
				return e.buf, nil
			}
			e := getEncoderMode(cfg)
			pooled := e.buf
			e.buf = make([]byte, 0, est)
			if err := e.value(rv); err != nil {
				e.buf = pooled[:0]
				putEncoder(e)
				return nil, err
			}
			if err := finalizeBuf(e, cfg); err != nil {
				e.buf = pooled[:0]
				putEncoder(e)
				return nil, err
			}
			out := e.buf
			e.buf = pooled[:0]
			putEncoder(e)
			return out, nil
		}
	}
	e := getEncoderMode(cfg)
	if err := e.value(rv); err != nil {
		putEncoder(e)
		return nil, err
	}
	if err := finalizeBuf(e, cfg); err != nil {
		putEncoder(e)
		return nil, err
	}
	out := make([]byte, len(e.buf))
	copy(out, e.buf)
	putEncoder(e)
	return out, nil
}

// MarshalIndent is like Marshal but indents the output. | MarshalIndent 与 Marshal 类似，但缩进输出。
func MarshalIndent(v any, prefix, indent string) ([]byte, error) {
	b, err := Marshal(v)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := indentJSON(&out, b, prefix, indent); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Valid reports whether data is a single valid JSON value. | Valid 报告 data 是否是单个合法 JSON 值。
func Valid(data []byte) bool {
	d := &decoder{data: data}
	d.skipSpace()
	if err := d.skipValue(); err != nil {
		return false
	}
	d.skipSpace()
	return d.pos == len(data)
}

// Marshaler and Unmarshaler interfaces are the standard library's; this backend uses them directly. | Marshaler 与
// Unmarshaler 接口直接采用标准库定义，保证与 encoding/json 的扩展点一致。

// Encoder writes JSON values to an io.Writer. | Encoder 把 JSON 值写入 io.Writer。
type Encoder struct {
	w          io.Writer
	prefix     string
	indent     string
	escapeHTML bool
	indented   bool
}

// NewEncoder returns an Encoder writing to w. | NewEncoder 返回写入 w 的 Encoder。
func NewEncoder(w io.Writer) *Encoder { return &Encoder{w: w, escapeHTML: true} }

// Encode writes v followed by a newline. | Encode 写入 v 并追加换行。
func (e *Encoder) Encode(v any) error {
	if err := e.encode(v); err != nil {
		return standardMarshalError(v, err)
	}
	return nil
}

// encode is the hot path of Encoder.Encode. | encode 是 Encoder.Encode 的热路径。
func (e *Encoder) encode(v any) error {
	enc := getEncoder(e.escapeHTML)
	if err := enc.value(reflect.ValueOf(v)); err != nil {
		putEncoder(enc)
		return err
	}
	if e.indented {
		// Format into a separate buffer: appendIndent reads src while writing dst, so reusing
		// enc.buf's array would overwrite input bytes it has not read yet. | 格式化写入独立缓冲：
		// appendIndent 边读 src 边写 dst，复用 enc.buf 的底层数组会覆盖尚未读取的输入字节。
		enc.buf = appendIndent(make([]byte, 0, len(enc.buf)+len(enc.buf)/2+32), enc.buf, e.prefix, e.indent)
	}
	enc.buf = append(enc.buf, '\n')
	_, err := e.w.Write(enc.buf)
	putEncoder(enc)
	return err
}

// SetEscapeHTML controls HTML escaping. | SetEscapeHTML 控制 HTML 转义。
func (e *Encoder) SetEscapeHTML(on bool) { e.escapeHTML = on }

// SetIndent instructs the Encoder to indent the output it produces, following
// encoding/json.Encoder.SetIndent: each element begins on a new line led by prefix and one or
// more copies of indent. | SetIndent 指示 Encoder 对输出进行缩进，行为与
// encoding/json.Encoder.SetIndent 一致：每个元素另起一行，由 prefix 与一层或多层 indent 引导。
func (e *Encoder) SetIndent(prefix, indent string) {
	e.prefix, e.indent, e.indented = prefix, indent, true
}

// Decoder reads JSON values from an io.Reader. | Decoder 从 io.Reader 读取 JSON 值。
type Decoder struct {
	r               io.Reader
	data            []byte
	tokens          []tokenFrame
	pos             int
	loaded          bool
	useNumber       bool
	disallowUnknown bool
}

// load buffers the whole reader on first use. | load 在首次使用时把读取器读入内存。
func (d *Decoder) load() error {
	if d.loaded {
		return nil
	}
	if d.r == nil {
		// A nil reader cannot deliver any value; report the empty stream instead of
		// panicking on a nil interface call. | nil 读取器不可能给出任何值；按空流上报，
		// 而不是在 nil 接口调用上 panic。
		d.loaded = true
		return nil
	}
	data, err := io.ReadAll(d.r)
	if err != nil {
		return err
	}
	d.data, d.loaded = data, true
	return nil
}

// NewDecoder returns a Decoder reading from r. | NewDecoder 返回从 r 读取的 Decoder。
//
// The native backend buffers the whole reader on the first Decode, then decodes values from that
// buffer one after another. It is therefore a compatibility decoder for complete inputs (an HTTP
// response, a file), not an incremental one: Decode blocks until the reader reaches EOF and memory
// grows with the input. Callers that consume a long-lived stream frame by frame must bound the
// input themselves (for example with io.LimitReader) instead of relying on Decode to return
// between frames. The generic and standard-library backends stream natively. | 原生后端在第一次
// Decode 时把整个读取器读入内存，随后从缓冲区逐值解码。因此它是面向完整输入（HTTP 响应、文件）的兼容解码器，
// 而不是增量解码器：Decode 会阻塞到读取器到达 EOF，内存随输入增长。逐帧消费长连接的调用方必须自行给输入设界
// （例如 io.LimitReader），不能指望 Decode 在帧之间返回。通用后端与标准库后端原生支持流式读取。
func NewDecoder(r io.Reader) *Decoder { return &Decoder{r: r} }

// UseNumber makes Decode store numbers as json.Number. | UseNumber 使 Decode 把数字存为 json.Number。
func (d *Decoder) UseNumber() { d.useNumber = true }

// Decode reads the next JSON value into v. | Decode 读取下一个 JSON 值并写入 v。
//
// The first call reads r to EOF (see NewDecoder); later calls continue from the buffered input and
// return io.EOF once the buffer is exhausted. | 第一次调用会把 r 读至 EOF（见 NewDecoder）；后续调用从
// 缓冲区继续，缓冲区耗尽后返回 io.EOF。
func (d *Decoder) Decode(v any) error {
	if err := d.load(); err != nil {
		return err
	}
	dec := &decoder{data: d.data, pos: d.pos, useNumber: d.useNumber, disallowUnknown: d.disallowUnknown}
	dec.skipSpace()
	if dec.pos >= len(dec.data) {
		d.pos = dec.pos
		return io.EOF
	}
	rv := reflect.ValueOf(v)
	if !rv.IsValid() || rv.Kind() != reflect.Pointer || rv.IsNil() {
		var t reflect.Type
		if rv.IsValid() {
			t = rv.Type()
		}
		return errs.Wrap(&stdjson.InvalidUnmarshalError{Type: t}, ErrTypeMismatch)
	}
	if err := dec.value(rv.Elem()); err != nil {
		// Keep the decoder position at the failure point, as encoding/json does, so a later
		// InputOffset call reports where decoding stopped. | 与 encoding/json 一样把解码位置留在
		// 失败处，使之后的 InputOffset 报告停止解码的位置。
		d.pos = dec.pos
		return err
	}
	d.pos = dec.pos
	return nil
}

func isValidNumber(s string) bool {
	if s == "" {
		return false
	}
	d := &decoder{data: []byte(s)}
	if _, err := d.parseNumber(); err != nil {
		return false
	}
	return d.pos == len(s)
}

func indentJSON(out *bytes.Buffer, src []byte, prefix, indent string) error {
	depth := 0
	inString := false
	escaped := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		case '"':
			inString = true
			out.WriteByte(c)
		case '{', '[':
			out.WriteByte(c)
			depth++
			if i+1 < len(src) && (src[i+1] == '}' || src[i+1] == ']') {
				continue
			}
			out.WriteByte('\n')
			out.WriteString(prefix)
			for j := 0; j < depth; j++ {
				out.WriteString(indent)
			}
		case '}', ']':
			depth--
			// An empty container opened on the previous non-space byte stays "{}"/"[]"; the
			// opening branch skipped its newline, so the closing branch must skip it too. | 前一
			// 个非空白字节是开括号时容器为空，保持 "{}"/"[]"；开括号分支跳过了换行，闭括号分支
			// 也必须跳过。
			j := i - 1
			for j >= 0 && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r') {
				j--
			}
			if j >= 0 && (src[j] == '{' || src[j] == '[') {
				out.WriteByte(c)
				continue
			}
			out.WriteByte('\n')
			out.WriteString(prefix)
			for j := 0; j < depth; j++ {
				out.WriteString(indent)
			}
			out.WriteByte(c)
		case ',':
			out.WriteByte(',')
			out.WriteByte('\n')
			out.WriteString(prefix)
			for j := 0; j < depth; j++ {
				out.WriteString(indent)
			}
		case ':':
			out.WriteString(": ")
		default:
			out.WriteByte(c)
		}
	}
	return nil
}
