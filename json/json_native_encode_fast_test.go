//go:build !jsonx_std

package json

import (
	"bytes"
	stdjson "encoding/json"
	"math"
	"math/rand"
	"strconv"
	"testing"
)

// appendShortFloatRef is the pre-fast-path implementation, kept verbatim as the differential
// oracle for the one- and two-digit fast paths. |
// appendShortFloatRef 是快路径之前的实现，逐字保留作为一位/两位小数快路径的差分基准。
func appendShortFloatRef(buf []byte, f float64) ([]byte, bool) {
	abs := math.Abs(f)
	if abs < 1e-6 || abs >= 1e15 {
		return buf, false
	}
	neg := math.Signbit(f)
	if neg {
		f = -f
	}
	scale := 1.0
	for prec := 1; prec <= 6; prec++ {
		scale *= 10
		g := f * scale
		if g > 1<<53 {
			return buf, false
		}
		n := int64(g)
		if float64(n) != g {
			continue
		}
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

// shortFloatTestScales holds 10^0..10^9 for the decimal-shaped generators. |
// shortFloatTestScales 保存十进制形态生成器使用的 10^0..10^9。
var shortFloatTestScales = [10]float64{1, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9}

// checkShortFloatOracle compares the optimized formatter with the reference implementation and,
// when the fast path accepts f, with strconv's shortest fixed-point form. |
// checkShortFloatOracle 把优化后的格式化器与参考实现对比，并在快速路径接受 f 时与 strconv 的最短
// 定点形式对比。
func checkShortFloatOracle(t *testing.T, f float64, got, ref, want []byte, gotOK, refOK bool) {
	t.Helper()
	if gotOK != refOK {
		t.Fatalf("appendShortFloat(%v) ok = %v, reference ok = %v | 接受结果与参考实现不一致", f, gotOK, refOK)
	}
	if !bytes.Equal(got, ref) {
		t.Fatalf("appendShortFloat(%v) = %q, reference = %q | 输出与参考实现不一致", f, got, ref)
	}
	if gotOK {
		want = strconv.AppendFloat(want[:0], f, 'f', -1, 64)
		if !bytes.Equal(got, want) {
			t.Fatalf("appendShortFloat(%v) = %q, strconv = %q | 输出与 strconv 不一致", f, got, want)
		}
	}
}

// checkMarshalFloatOracle compares full Marshal output for one float64 with encoding/json,
// including the NaN/Inf error paths. | checkMarshalFloatOracle 把一个 float64 的完整 Marshal 输出与
// encoding/json 对比，包含 NaN/Inf 错误路径。
func checkMarshalFloatOracle(t *testing.T, f float64) {
	t.Helper()
	got, gotErr := Marshal(f)
	want, wantErr := stdjson.Marshal(f)
	if (gotErr != nil) != (wantErr != nil) {
		t.Fatalf("Marshal(%v) error = %v, encoding/json error = %v | 错误语义不一致", f, gotErr, wantErr)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Marshal(%v) = %q, encoding/json = %q | 输出与 encoding/json 不一致", f, got, want)
	}
}

// TestAppendShortFloatFastPathRandom compares the optimized short-float formatter with the
// reference implementation over random float64 bit patterns and decimal-shaped values, and checks
// accepted outputs against strconv plus a deterministic sample of full Marshal outputs against
// encoding/json. | TestAppendShortFloatFastPathRandom 在随机 float64 位模式与十进制形态值上把优化后的
// 短浮点格式化器与参考实现对比，并用 strconv 校验接受结果，另按确定性子样本用 encoding/json 校验完整
// Marshal 输出。
func TestAppendShortFloatFastPathRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(0x5f3a9c71))
	got := make([]byte, 0, 64)
	ref := make([]byte, 0, 64)
	want := make([]byte, 0, 64)
	fastHits := 0
	marshalChecks := 0

	const bitPatterns = 1 << 20
	for i := 0; i < bitPatterns; i++ {
		f := math.Float64frombits(rng.Uint64())
		got = got[:0]
		ref = ref[:0]
		var gotOK, refOK bool
		got, gotOK = appendShortFloat(got, f)
		ref, refOK = appendShortFloatRef(ref, f)
		checkShortFloatOracle(t, f, got, ref, want, gotOK, refOK)
		if gotOK {
			fastHits++
		}
		if i%8 == 0 {
			checkMarshalFloatOracle(t, f)
			marshalChecks++
		}
	}

	// Decimal-shaped values dominate real JSON payloads: 1-6 fractional digits at magnitudes from
	// tiny to just below the 1e15 envelope. | 十进制形态值主导真实 JSON 载荷：1-6 位小数，数量级从
	// 极小到 1e15 包络之下。
	const decimalValues = 1_000_000
	decimalHits := 0
	for i := 0; i < decimalValues; i++ {
		q := 1 + rng.Intn(6)
		n := rng.Int63n(1 << 53)
		f := float64(n) / shortFloatTestScales[q]
		if rng.Intn(2) == 0 {
			f = -f
		}
		// Stretch part of the sample across the whole numeric envelope. | 一部分样本拉伸到整个数值包络。
		if i%4 == 0 {
			f *= shortFloatTestScales[rng.Intn(7)]
		}
		if i%7 == 0 {
			f /= shortFloatTestScales[rng.Intn(6)]
		}
		got = got[:0]
		ref = ref[:0]
		var gotOK, refOK bool
		got, gotOK = appendShortFloat(got, f)
		ref, refOK = appendShortFloatRef(ref, f)
		checkShortFloatOracle(t, f, got, ref, want, gotOK, refOK)
		if gotOK {
			decimalHits++
		}
		if i%16 == 0 {
			checkMarshalFloatOracle(t, f)
			marshalChecks++
		}
	}

	// The corpus must actually reach the new fast paths; otherwise the comparison proves nothing. |
	// 语料必须真正命中新快路径，否则对比没有意义。
	t.Logf("random bit patterns: %d fast-path hits, %d decimal hits, %d encoding/json checks",
		fastHits, decimalHits, marshalChecks)
	if fastHits < 1000 {
		t.Fatalf("random bit patterns hit the short path only %d times | 随机位模式仅命中短浮点路径 %d 次", fastHits, fastHits)
	}
	if decimalHits < 100000 {
		t.Fatalf("decimal-shaped values hit the short path only %d times | 十进制形态值仅命中短浮点路径 %d 次", decimalHits, decimalHits)
	}
	if marshalChecks < 100000 {
		t.Fatalf("only %d encoding/json comparisons | encoding/json 对比仅 %d 次", marshalChecks, marshalChecks)
	}
}

// TestAppendShortFloatFastPathExhaustive walks every one- and two-decimal value from -1e6 to 1e6
// in 0.01 steps (which includes the 0.1 grid), requires byte equality with the reference
// implementation for all of them, and validates a deterministic sample against strconv and
// encoding/json. | TestAppendShortFloatFastPathExhaustive 以 0.01 步进遍历 -1e6 到 1e6 的所有一位与
// 两位小数值（其中包含 0.1 网格），要求全部与参考实现逐字节一致，并按确定性子样本用 strconv 与
// encoding/json 校验。
func TestAppendShortFloatFastPathExhaustive(t *testing.T) {
	const limit = 100_000_000 // k/100 spans [-1e6, 1e6]. | k/100 覆盖 [-1e6, 1e6]。
	got := make([]byte, 0, 64)
	ref := make([]byte, 0, 64)
	want := make([]byte, 0, 64)
	accepted := 0
	strconvChecks := 0
	marshalChecks := 0

	for k := int64(-limit); k <= limit; k++ {
		f := float64(k) / 100
		got = got[:0]
		ref = ref[:0]
		var gotOK, refOK bool
		got, gotOK = appendShortFloat(got, f)
		ref, refOK = appendShortFloatRef(ref, f)
		if gotOK != refOK || !bytes.Equal(got, ref) {
			t.Fatalf("k=%d f=%v: fast = %q (ok=%v), reference = %q (ok=%v) | 输出与参考实现不一致",
				k, f, got, gotOK, ref, refOK)
		}
		if !gotOK {
			continue
		}
		accepted++
		// Every accepted value must equal strconv's shortest fixed-point form; a strided sample
		// also goes through the full Marshal/encoding/json comparison. |
		// 每个被接受的值都必须等于 strconv 的最短定点形式；等距子样本还要经过完整
		// Marshal/encoding/json 对比。
		want = strconv.AppendFloat(want[:0], f, 'f', -1, 64)
		if !bytes.Equal(got, want) {
			t.Fatalf("k=%d f=%v: fast = %q, strconv = %q | 输出与 strconv 不一致", k, f, got, want)
		}
		strconvChecks++
		if k%65537 == 0 || k > -1_000_100 && k < -999_900 || k > 999_900 && k < 1_000_100 {
			checkMarshalFloatOracle(t, f)
			marshalChecks++
		}
	}
	if accepted < limit {
		t.Fatalf("exhaustive grid accepted only %d values | 穷举网格仅接受 %d 个值", accepted, accepted)
	}
	t.Logf("exhaustive grid: %d accepted, %d strconv checks, %d encoding/json checks",
		accepted, strconvChecks, marshalChecks)
	if strconvChecks != accepted {
		t.Fatalf("strconv checked %d of %d accepted values | strconv 仅校验了 %d/%d 个接受值",
			strconvChecks, accepted, strconvChecks, accepted)
	}
	if marshalChecks < 3000 {
		t.Fatalf("only %d encoding/json comparisons | encoding/json 对比仅 %d 次", marshalChecks, marshalChecks)
	}
}

// TestAppendShortFloatFastPathEdges pins sign, zero, rounding-boundary, subnormal, large-magnitude
// and non-finite behavior for the short-float path. | TestAppendShortFloatFastPathEdges 固定短浮点
// 路径的符号、零、舍入边界、次正规、大数量级与非有限值行为。
func TestAppendShortFloatFastPathEdges(t *testing.T) {
	values := []float64{
		0, math.Copysign(0, -1), 0.1, -0.1, 0.01, -0.01, 0.5, -0.5, 98.5, -98.5,
		12.99, -12.99, 0.99, 9.99, 99.99, 999999.99, 0.07, 1.13, 3.14, -88.8,
		1e-6, math.Nextafter(1e-6, 0), math.Nextafter(1e-6, 2), 1e-7,
		math.Nextafter(1e15, 0), 1e15, 1e15 + 1, 1e14, 1e13, 1e21,
		1 << 49, 1<<49 + 0.5, 1<<49 - 0.5,
		1 << 46, 1<<45 + 0.25, 1<<46 + 0.25, 70368744177664.25,
		float64(1<<53) / 10, math.Nextafter(float64(1<<53)/10, 0), math.Nextafter(float64(1<<53)/10, math.Inf(1)),
		-float64(1<<53) / 10, -math.Nextafter(float64(1<<53)/10, 0), -math.Nextafter(float64(1<<53)/10, math.Inf(1)),
		float64(1<<53) / 100, math.Nextafter(float64(1<<53)/100, 0), math.Nextafter(float64(1<<53)/100, math.Inf(1)),
		-float64(1<<53) / 100, -math.Nextafter(float64(1<<53)/100, 0), -math.Nextafter(float64(1<<53)/100, math.Inf(1)),
		4503599627370497.5, 123456789012345.6, 123456789012345,
		2.2250738585072014e-308, 5e-324, -5e-324, math.MaxFloat64, -math.MaxFloat64,
		1e16, 1e20, 1.7976931348623157e308,
		math.NaN(), math.Inf(1), math.Inf(-1),
	}
	got := make([]byte, 0, 64)
	ref := make([]byte, 0, 64)
	want := make([]byte, 0, 64)
	for _, f := range values {
		got = got[:0]
		ref = ref[:0]
		var gotOK, refOK bool
		got, gotOK = appendShortFloat(got, f)
		ref, refOK = appendShortFloatRef(ref, f)
		checkShortFloatOracle(t, f, got, ref, want, gotOK, refOK)
		checkMarshalFloatOracle(t, f)
	}
}
