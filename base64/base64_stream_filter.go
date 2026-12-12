package base64

import (
	"bytes"
	"io"
)

// newlineFilteringReader removes CR and LF from a stream before Base64 decoding, matching
// encoding/base64's decoder. | newlineFilteringReader 在 Base64 解码前移除流中的 CR/LF，行为与
// encoding/base64 的解码器一致。
type newlineFilteringReader struct {
	wrapped io.Reader
}

func (r *newlineFilteringReader) Read(p []byte) (int, error) {
	n, err := r.wrapped.Read(p)
	for n > 0 {
		// Locate the first CR/LF with the SIMD byte search. Every byte before it is already
		// clean, so the scalar compaction starts there instead of rescanning the prefix; a
		// block without line breaks returns after the vector scan alone. |
		// 用 SIMD 字节搜索定位首个 CR/LF。它之前的字节都无需处理，因此标量压缩从该位置开始，
		// 不再重复扫描前缀；不含换行的块只经过向量扫描即可返回。
		first := bytes.IndexByte(p[:n], '\r')
		if j := bytes.IndexByte(p[:n], '\n'); j >= 0 && (first < 0 || j < first) {
			first = j
		}
		if first < 0 {
			return n, err
		}
		offset := first
		for _, b := range p[first:n] {
			if b != '\r' && b != '\n' {
				p[offset] = b
				offset++
			}
		}
		if offset > 0 {
			return offset, err
		}
		n, err = r.wrapped.Read(p)
	}
	return n, err
}
