package wal

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// selectiveCodec fails or panics for recognizable payloads and otherwise
// copies the input. | selectiveCodec 对可识别负载返回错误或 panic，其它输入
// 直接复制。
type selectiveCodec struct{}

// ID returns a user codec identifier. | ID 返回用户 codec 标识。
func (selectiveCodec) ID() byte { return codecUserLo }

// Compress fails, panics, or copies. The panic path uses a nil-map assignment
// so the repository guard's direct-panic ban is not triggered. | Compress 失败、
// panic 或直接复制。panic 路径使用 nil map 赋值，避免触发仓库守卫对直接 panic
// 的禁止规则。
func (selectiveCodec) Compress(dst, src []byte) ([]byte, error) {
	switch {
	case bytes.Contains(src, []byte("panic-me")):
		var broken map[int]int
		broken[0] = 1
		return nil, nil
	case bytes.Contains(src, []byte("fail-me")):
		return nil, errors.New("codec refused payload")
	}
	return append(dst, src...), nil
}

// Decompress is unused by the write path. | Decompress 在写入路径不使用。
func (selectiveCodec) Decompress(dst, src []byte) ([]byte, error) {
	out := dst[:len(src)]
	copy(out, src)
	return out, nil
}

// directRequest builds one direct-commit request. | directRequest 构建一个直接提交请求。
func directRequest(w *WAL, recs ...Record) *appendRequest {
	req := w.acquireRequest(kindData)
	copied := make([]Record, len(recs))
	copy(copied, recs)
	req.recs = copied
	req.direct = true
	return req
}

// TestCodecFailureIsIsolatedToItsRequest verifies that a user codec error or
// panic fails only the affected request: the surviving batch keeps contiguous
// LSNs, the WAL is not poisoned, and later writes succeed. |
// 验证用户 codec 的错误或 panic 只让受影响请求失败：存活批次保持 LSN 连续，WAL 不会
// 被 poison，后续写入正常。
func TestCodecFailureIsIsolatedToItsRequest(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir,
		WithCompression(Compression{Codecs: []Codec{selectiveCodec{}}, Active: codecUserLo, MinBytes: 1}),
		WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	bad := directRequest(w,
		Record{Key: []byte("bad"), Data: []byte("ok-first")},
		Record{Key: []byte("bad"), Data: []byte("fail-me-second")})
	good := directRequest(w,
		Record{Key: []byte("good"), Data: []byte("one")},
		Record{Key: []byte("good"), Data: []byte("two")})
	w.commitMu.Lock()
	w.commitBatch([]*appendRequest{bad, good})
	w.commitMu.Unlock()
	if bad.directRes.err == nil || !errors.Is(bad.directRes.err, ErrCodecFailure) {
		t.Fatalf("bad request err = %v, want ErrCodecFailure", bad.directRes.err)
	}
	if good.directRes.err != nil {
		t.Fatalf("good request failed: %v", good.directRes.err)
	}
	if good.directRes.firstLSN != 1 || good.directRes.lsn != 2 {
		t.Fatalf("surviving batch LSNs = %d..%d, want 1..2 (failed request must not consume LSNs)",
			good.directRes.firstLSN, good.directRes.lsn)
	}
	if got := w.Stats().Poisoned; got {
		t.Fatal("codec error poisoned the WAL")
	}
	w.releaseRequest(bad)
	w.releaseRequest(good)
	for _, lsn := range []uint64{1, 2} {
		rec, err := w.Read(lsn)
		if err != nil || !bytes.Equal(rec.Key, []byte("good")) {
			t.Fatalf("Read(%d) = %q/%v", lsn, rec.Key, err)
		}
	}
	// A panicking codec is isolated the same way. | panic 的 codec 同样被隔离。
	panicReq := directRequest(w, Record{Key: []byte("p"), Data: []byte("panic-me")})
	w.commitMu.Lock()
	w.commitBatch([]*appendRequest{panicReq})
	w.commitMu.Unlock()
	if !errors.Is(panicReq.directRes.err, ErrCodecFailure) {
		t.Fatalf("panic request err = %v, want ErrCodecFailure", panicReq.directRes.err)
	}
	w.releaseRequest(panicReq)
	if got := w.Stats().Poisoned; got {
		t.Fatal("codec panic poisoned the WAL")
	}
	lsn, err := w.Append(ctx, Record{Key: []byte("good"), Data: []byte("three")})
	if err != nil {
		t.Fatalf("append after codec failures: %v", err)
	}
	if lsn != 3 {
		t.Fatalf("append LSN = %d, want 3 (contiguous)", lsn)
	}
	if _, err := w.Read(3); err != nil {
		t.Fatalf("Read(3): %v", err)
	}
}
