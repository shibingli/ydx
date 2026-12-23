package wal

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shibingli/ydx/errs"
)

// sealGate is a deterministic test seam for the background sealer. The hook
// runs on the sealer goroutine before any sealing I/O; a test can hold it to
// observe the writer and control paths while a seal is in flight. |
// sealGate 是后台 sealer 的确定性测试接缝。钩子在 sealer 协程执行任何封段 I/O 前
// 运行；测试可据此在封段在途时观察写入与控制路径。
type sealGate struct {
	entered chan *segment
	release chan struct{}
	err     error
}

// newSealGate returns a gate whose hook announces each job once. | newSealGate
// 返回一个钩子会对每个任务通告一次的闸门。
func newSealGate() *sealGate {
	return &sealGate{
		entered: make(chan *segment, 16),
		release: make(chan struct{}),
	}
}

// hook is installed through the unexported options field. | hook 通过未导出选项字段安装。
func (g *sealGate) hook(seg *segment) error {
	g.entered <- seg
	<-g.release
	return g.err
}

// withSealHook installs the test seam. | withSealHook 安装测试接缝。
func withSealHook(fn func(*segment) error) Option {
	return func(o *options) { o.sealHook = fn }
}

// waitSealEntered waits for the next sealer job. | waitSealEntered 等待下一个封段任务。
func waitSealEntered(t *testing.T, g *sealGate) *segment {
	t.Helper()
	select {
	case seg := <-g.entered:
		return seg
	case <-time.After(10 * time.Second):
		t.Fatal("sealer did not enter the seal job")
		return nil
	}
}

// releaseSeal lets every current and future job proceed. | releaseSeal 放行当前与后续任务。
func releaseSeal(g *sealGate) { close(g.release) }

// TestBackgroundSealRunsSealerOffWriter verifies that an explicit Rotate waits
// for a background seal that writes .idx/.att and the sealed MANIFEST record,
// while the segment is only immutable in the meantime. |
// 验证显式 Rotate 等待后台封段写出 .idx/.att 与封段 MANIFEST 记录，期间分段仅不可变。
func TestBackgroundSealRunsSealerOffWriter(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(1<<30), withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := 0; i < 4; i++ {
		if _, err := w.Append(ctx, Record{Key: []byte{byte('a' + i)}, Data: []byte("payload")}); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- w.Rotate() }()
	seg := waitSealEntered(t, gate)
	if got := seg.currentState(); got != segmentSealing {
		t.Fatalf("segment state while queued = %d, want sealing", got)
	}
	select {
	case err := <-done:
		t.Fatalf("Rotate returned before the seal finished: %v", err)
	default:
	}
	if _, err := os.Stat(seg.idxPath); err == nil {
		t.Fatal("writer path wrote the full sidecar instead of the sealer")
	}
	releaseSeal(gate)
	if err := <-done; err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if got := seg.currentState(); got != segmentSealed {
		t.Fatalf("segment state after seal = %d, want sealed", got)
	}
	if _, err := os.Stat(seg.idxPath); err != nil {
		t.Fatalf("sidecar missing after background seal: %v", err)
	}
	var sealed bool
	for _, rec := range manifestRecordsForTest(t, dir) {
		if rec.kind == manifestKindSegment && rec.seq == seg.seq {
			sealed = true
		}
	}
	if !sealed {
		t.Fatal("sealed MANIFEST record missing after background seal")
	}
}

// TestBackgroundSealDoesNotBlockAppends verifies that a size-triggered rotation
// completes for its append while the sealer is still busy; the next append also
// commits instead of waiting for the seal. |
// 验证按大小触发的轮转在其封段仍在进行时就返回给追加方，下一次追加也不会等待封段。
func TestBackgroundSealDoesNotBlockAppends(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(256), WithSyncPolicy(SyncNever()),
		WithSegmentMaxAge(0), withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	data := bytes.Repeat([]byte("x"), 128)
	if _, err := w.Append(ctx, Record{Data: data}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(ctx, Record{Data: data}); err != nil {
		t.Fatal(err)
	}
	waitSealEntered(t, gate)
	// The sealer is blocked; appends that trigger another rotation must still
	// finish because they do not wait for the previous seal. |
	// 封段者被阻塞；触发下一次轮转的追加仍必须完成，因为它们不等待上一次封段。
	appendDone := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			if _, err := w.Append(ctx, Record{Data: data}); err != nil {
				appendDone <- err
				return
			}
		}
		appendDone <- nil
	}()
	select {
	case err := <-appendDone:
		if err != nil {
			t.Fatalf("append with rotation: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("append blocked behind the background seal")
	}
	releaseSeal(gate)
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	if got := len(readAllLSNs(t, w2)); got != 4 {
		t.Fatalf("records after reopen = %d, want 4", got)
	}
}

// TestSealQueueFullFallsBackToSynchronousSeal verifies that a full background
// queue seals the next rotation inline instead of dropping its metadata. |
// 验证后台队列已满时下一次轮转回落到同步封段，而不是丢弃封段元数据。
func TestSealQueueFullFallsBackToSynchronousSeal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(256), WithSyncPolicy(SyncNever()),
		WithSealQueueLimit(1, 1<<20), withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	data := bytes.Repeat([]byte("y"), 128)
	for i := 0; i < 2; i++ {
		if _, err := w.Append(ctx, Record{Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	first := waitSealEntered(t, gate)
	// The queue holds one in-flight seal, so the next rotation must seal inline
	// on the writer goroutine while the gate is still closed. |
	// 队列已有一个在途封段，下一次轮转必须在闸门仍关闭时由写入协程同步封段。
	for i := 0; i < 2; i++ {
		if _, err := w.Append(ctx, Record{Data: data}); err != nil {
			t.Fatalf("append %d with full sealer queue: %v", i, err)
		}
	}
	if _, err := os.Stat(sidecarPath(dir, first.seq+1)); err != nil {
		t.Fatalf("fallback rotation did not write its sidecar: %v", err)
	}
	releaseSeal(gate)
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	if got := len(readAllLSNs(t, w2)); got != 4 {
		t.Fatalf("records after reopen = %d, want 4", got)
	}
}

// TestSealerErrorPoisonsAndCloseReturnsError verifies that a background seal
// failure poisons the WAL, reaches the ErrorHandler, and is returned by Close. |
// 验证后台封段失败会 poison WAL、上报 ErrorHandler 并由 Close 返回。
func TestSealerErrorPoisonsAndCloseReturnsError(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	injected := errs.Wrap(errors.New("injected background seal failure"), ErrStorage)
	var mu sync.Mutex
	var reported []error
	w, err := Open(dir, WithSegmentMaxBytes(256),
		WithErrorHandler(func(err error) {
			mu.Lock()
			reported = append(reported, err)
			mu.Unlock()
		}),
		withSealHook(func(*segment) error { return injected }))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	data := bytes.Repeat([]byte("z"), 128)
	// The rotation may fire mid-loop; the injected seal failure then poisons the
	// WAL and later appends legitimately fail. |
	// 轮转可能在循环中触发；注入的封段故障随后 poison WAL，后续追加失败属预期。
	accepted := 0
	for i := 0; i < 8; i++ {
		if _, err := w.Append(ctx, Record{Data: data}); err != nil {
			if !errors.Is(err, ErrStorage) {
				t.Fatalf("append %d failed before the seal failure: %v", i, err)
			}
			break
		}
		accepted++
	}
	if accepted == 0 {
		t.Fatal("no record was acknowledged before the seal failure")
	}
	deadline := time.Now().Add(10 * time.Second)
	for !w.Stats().Poisoned {
		if time.Now().After(deadline) {
			t.Fatal("background seal failure did not poison the WAL")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("after-failure")}); !errors.Is(err, ErrStorage) {
		t.Fatalf("append after seal failure = %v, want ErrStorage", err)
	}
	closeErr := w.Close()
	if !errors.Is(closeErr, ErrStorage) {
		t.Fatalf("Close after seal failure = %v, want ErrStorage", closeErr)
	}
	mu.Lock()
	got := len(reported)
	mu.Unlock()
	if got == 0 {
		t.Fatal("ErrorHandler did not receive the seal failure")
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen after seal failure: %v", err)
	}
	defer w2.Close()
	if err := w2.Verify(ctx); err != nil {
		t.Fatalf("verify after seal failure: %v", err)
	}
	if got := len(readAllLSNs(t, w2)); got != accepted {
		t.Fatalf("records after seal failure = %d, want %d", got, accepted)
	}
}

// TestBackgroundSealCrashBeforeArtifacts verifies the crash window after META
// and the created record but before any sealed metadata: the image must reopen,
// verify, and serve every record by rescanning. |
// 验证 META/created 记录之后、任何封段元数据之前的崩溃窗口：镜像必须能重开、校验并
// 通过重扫提供全部记录。
func TestBackgroundSealCrashBeforeArtifacts(t *testing.T) {
	gate := newSealGate()
	w, dir, keys := openSealFixture(t, gate.hook)
	done := make(chan error, 1)
	go func() { done <- w.Rotate() }()
	seg := waitSealEntered(t, gate)
	if seg.seq != 1 {
		t.Fatalf("sealed seq = %d, want 1", seg.seq)
	}
	img := crashImage(t, dir)
	releaseSeal(gate)
	if err := <-done; err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close source: %v", err)
	}
	verifyRotationImage(t, img, keys)
}

// TestBackgroundSealCrashAfterAttestation verifies the crash window with a
// durable .att but no sidecar or sealed MANIFEST record. |
// 验证 .att 已持久但侧车与封段 MANIFEST 记录缺失的崩溃窗口。
func TestBackgroundSealCrashAfterAttestation(t *testing.T) {
	gate := newSealGate()
	w, dir, keys := openSealFixture(t, gate.hook)
	done := make(chan error, 1)
	go func() { done <- w.Rotate() }()
	seg := waitSealEntered(t, gate)
	if err := w.writeSegmentAttestation(seg, true); err != nil {
		t.Fatalf("write attestation: %v", err)
	}
	if _, err := os.Stat(seg.idxPath); err == nil {
		t.Fatal("sidecar exists inside the pre-manifest crash window")
	}
	img := crashImage(t, dir)
	releaseSeal(gate)
	if err := <-done; err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close source: %v", err)
	}
	verifyRotationImage(t, img, keys)
}

// openSealFixture builds a WAL whose sealer runs the supplied hook. |
// openSealFixture 构建运行指定 sealer 钩子的 WAL。
func openSealFixture(t *testing.T, hook func(*segment) error) (*WAL, string, [][]byte) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSegmentMaxBytes(1<<30), WithCheckpointBytes(1<<30),
		WithSyncPolicy(SyncNever()), withSealHook(hook))
	if err != nil {
		t.Fatal(err)
	}
	keys := make([][]byte, 8)
	for i := range keys {
		keys[i] = []byte{byte('k'), byte('0' + i)}
		if _, err := w.Append(ctx, Record{Key: keys[i], Data: []byte("payload")}); err != nil {
			_ = w.Close()
			t.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		_ = w.Close()
		t.Fatal(err)
	}
	return w, dir, keys
}

// TestSealSegmentRecordIdempotent verifies that sealing an already sealed
// segment is a no-op and never rewrites its sidecar. |
// 验证对已封段再次封段是无操作，且绝不重写其侧车。
func TestSealSegmentRecordIdempotent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSegmentMaxBytes(1<<30), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Append(ctx, Record{Data: []byte("idempotent")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	w.mu.RLock()
	seg := w.segBySeq[1]
	w.mu.RUnlock()
	if seg == nil {
		t.Fatal("segment 1 is not live after rotation")
	}
	before, err := os.ReadFile(seg.idxPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, sealed, err := w.sealSegmentRecord(seg, true, true); err != nil || sealed {
		t.Fatalf("second seal = sealed %v err %v, want no-op", sealed, err)
	}
	after, err := os.ReadFile(seg.idxPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("repeated seal rewrote the sidecar")
	}
}

// TestBackgroundSealNoSyncSkipsAttestation verifies that a rotation which never
// synchronized its bytes does not publish .att before a later Sync. |
// 验证从未同步字节的轮转在之后的 Sync 之前绝不写出 .att。
func TestBackgroundSealNoSyncSkipsAttestation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring, err := NewKeyRing(1, Key{ID: 1, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x31}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(1<<30), WithSyncPolicy(SyncNever()),
		WithSyncOnRotate(false), WithEncryption(ring), WithMetadataMAC(true),
		withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Append(ctx, Record{Data: []byte("unsynced")}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.Rotate() }()
	seg := waitSealEntered(t, gate)
	releaseSeal(gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(seg.attPath); !os.IsNotExist(err) {
		t.Fatalf(".att exists for a never-synchronized seal: %v", err)
	}
	if _, err := os.Stat(seg.idxPath); err != nil {
		t.Fatalf("sidecar missing after NoSync seal: %v", err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(seg.attPath); !os.IsNotExist(err) {
		t.Fatalf(".att appeared during Sync instead of the next writable Open: %v", err)
	}
}

// TestSealerCloseWaitsForPendingSeal verifies that Close blocks until the
// in-flight background seal completes. | 验证 Close 阻塞到在途后台封段完成。
func TestSealerCloseWaitsForPendingSeal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(256), WithSyncPolicy(SyncNever()),
		withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("c"), 128)
	for i := 0; i < 2; i++ {
		if _, err := w.Append(ctx, Record{Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	seg := waitSealEntered(t, gate)
	closed := make(chan error, 1)
	go func() { closed <- w.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned while a seal was pending: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	releaseSeal(gate)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return after the seal completed")
	}
	if _, err := os.Stat(seg.idxPath); err != nil {
		t.Fatalf("pending seal was not completed by Close: %v", err)
	}
}

// TestSealerSyncWaitsForPendingSeal verifies that Sync is a barrier over the
// background seal. | 验证 Sync 是后台封段的屏障。
func TestSealerSyncWaitsForPendingSeal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(256), WithSyncPolicy(SyncNever()),
		withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	data := bytes.Repeat([]byte("s"), 128)
	for i := 0; i < 2; i++ {
		if _, err := w.Append(ctx, Record{Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	seg := waitSealEntered(t, gate)
	synced := make(chan error, 1)
	go func() { synced <- w.Sync() }()
	select {
	case err := <-synced:
		t.Fatalf("Sync returned while a seal was pending: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	releaseSeal(gate)
	if err := <-synced; err != nil {
		t.Fatalf("sync: %v", err)
	}
	if _, err := os.Stat(seg.idxPath); err != nil {
		t.Fatalf("seal did not finish before Sync returned: %v", err)
	}
}

// TestSealerTruncateWaitsForPendingSeal verifies that Truncate waits for the
// seal and then retires the newly sealed segment. | 验证 Truncate 等待封段后退休新封段。
func TestSealerTruncateWaitsForPendingSeal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(256), WithSyncPolicy(SyncNever()),
		withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	data := bytes.Repeat([]byte("t"), 128)
	for i := 0; i < 2; i++ {
		if _, err := w.Append(ctx, Record{Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	seg := waitSealEntered(t, gate)
	// The seal pending at this point may cover fewer records than were appended:
	// a rotation triggers as soon as the active segment crosses its byte limit,
	// and later appends go to the next segment. Retiring everything below the
	// sealed segment's last LSN still exercises the wait. |
	// 此时在途的封段可能只覆盖部分追加：活动段跨过字节上限即触发轮转，后续追加进入
	// 下一段。退休封段 lastLSN 以下的全部内容仍能覆盖该等待。
	truncateBefore := seg.lastLSNSnapshot() + 1
	if truncateBefore <= w.FirstLSN() {
		t.Fatalf("fixture produced nothing to truncate: last=%d first=%d", truncateBefore-1, w.FirstLSN())
	}
	truncated := make(chan appendResult, 1)
	go func() {
		n, err := w.Truncate(truncateBefore)
		truncated <- appendResult{segments: n, err: err}
	}()
	select {
	case res := <-truncated:
		t.Fatalf("Truncate returned while a seal was pending: %d/%v", res.segments, res.err)
	case <-time.After(100 * time.Millisecond):
	}
	releaseSeal(gate)
	var res appendResult
	select {
	case res = <-truncated:
	case <-time.After(10 * time.Second):
		t.Fatal("Truncate did not return after the seal completed")
	}
	if res.err != nil {
		t.Fatalf("truncate: %v", res.err)
	}
	if res.segments != 1 {
		t.Fatalf("truncate retired %d segments, want 1", res.segments)
	}
	if err := w.FlushCleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(seg.path); !os.IsNotExist(err) {
		t.Fatalf("retired segment still exists: %v", err)
	}
}

// lastLSNSnapshot returns the segment's lastLSN under its lock. | lastLSNSnapshot
// 在锁内返回分段 lastLSN。
func (s *segment) lastLSNSnapshot() uint64 {
	s.metaMu.RLock()
	defer s.metaMu.RUnlock()
	return s.lastLSN
}

// TestSealerBackupCaptureWaitsForPendingSeal verifies that a backup capture
// cannot miss a segment whose seal is still in flight. |
// 验证备份捕获不会遗漏封段仍在途的分段。
func TestSealerBackupCaptureWaitsForPendingSeal(t *testing.T) {
	ctx := context.Background()
	src := t.TempDir()
	backupDir := t.TempDir()
	gate := newSealGate()
	w, err := Open(src, WithSegmentMaxBytes(256), WithSyncPolicy(SyncNever()),
		WithBackup(DirBackup(backupDir)), withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	data := bytes.Repeat([]byte("b"), 128)
	for i := 0; i < 2; i++ {
		if _, err := w.Append(ctx, Record{Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	seg := waitSealEntered(t, gate)
	now := make(chan error, 1)
	go func() { now <- w.BackupNow(ctx) }()
	select {
	case err := <-now:
		t.Fatalf("BackupNow returned while a seal was pending: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	releaseSeal(gate)
	if err := <-now; err != nil {
		t.Fatalf("BackupNow: %v", err)
	}
	if err := w.FlushBackups(ctx); err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(seg.path)
	if _, err := os.Stat(filepath.Join(backupDir, name)); err != nil {
		t.Fatalf("backup omitted the just-sealed segment: %v", err)
	}
	idxName := filepath.Base(seg.idxPath)
	if _, err := os.Stat(filepath.Join(backupDir, idxName)); err != nil {
		t.Fatalf("backup omitted the sealed sidecar: %v", err)
	}
}

// TestSealerSetActiveKeyWaitsForPendingSeal verifies that key rotation drains
// in-flight seals before re-signing sidecars and attestations. |
// 验证密钥轮换在重签侧车与认证前排空在途封段。
func TestSealerSetActiveKeyWaitsForPendingSeal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ring, err := NewKeyRing(1,
		Key{ID: 1, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x41}, 32)},
		Key{ID: 2, Suite: SuiteAESGCM, Bytes: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(1<<30), WithSyncPolicy(SyncNever()),
		WithEncryption(ring), WithMetadataMAC(true), withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Append(ctx, Record{Data: []byte("rotate-key")}); err != nil {
		t.Fatal(err)
	}
	// Rotate inside SetActiveKey seals under key 1 and enqueues the job. |
	// SetActiveKey 内部的轮转在密钥 1 下封段并入队。
	rotated := make(chan error, 1)
	go func() { rotated <- w.SetActiveKey(2) }()
	if seg := waitSealEntered(t, gate); seg.seq != 1 {
		t.Fatalf("sealed seq = %d, want 1", seg.seq)
	}
	select {
	case err := <-rotated:
		t.Fatalf("SetActiveKey returned while a seal was pending: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	releaseSeal(gate)
	if err := <-rotated; err != nil {
		t.Fatalf("SetActiveKey: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range attestationNames(t, dir) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := binaryLE32(data, attOffKeyID); got != 2 {
			t.Fatalf("%s keyID = %d after rotation, want 2", name, got)
		}
	}
}

// binaryLE32 decodes a little-endian uint32 at off. | binaryLE32 解码 off 处的
// 小端 uint32。
func binaryLE32(data []byte, off int) uint32 {
	return uint32(data[off]) | uint32(data[off+1])<<8 | uint32(data[off+2])<<16 | uint32(data[off+3])<<24
}

// TestBackgroundSealConcurrentAppendsRotations exercises many size-triggered
// rotations with a bounded queue under -race and verifies every record survives
// Close and reopen. | 在有界队列下以 -race 覆盖大量按大小触发的轮转，并验证 Close
// 与重开后全部记录存活。
func TestBackgroundSealConcurrentAppendsRotations(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSegmentMaxBytes(2<<10), WithSyncPolicy(SyncNever()),
		WithSealQueueLimit(2, 16<<10), WithSegmentMaxAge(0))
	if err != nil {
		t.Fatal(err)
	}
	const writers = 4
	const perWriter = 64
	var wg sync.WaitGroup
	errsCh := make(chan error, writers)
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if _, err := w.Append(ctx, Record{Key: []byte{byte('a' + g)}, Data: bytes.Repeat([]byte{byte(g)}, 96)}); err != nil {
					errsCh <- err
					return
				}
				if i%16 == 15 {
					if err := w.Sync(); err != nil {
						errsCh <- err
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errsCh)
	for err := range errsCh {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	if got := len(readAllLSNs(t, w2)); got != writers*perWriter {
		t.Fatalf("records after reopen = %d, want %d", got, writers*perWriter)
	}
}

// TestBackgroundSealEmptyAndSmallSegments verifies that an empty rotation is a
// no-op and a one-record segment seals through the queue. |
// 验证空轮转是无操作，单记录分段经队列封段。
func TestBackgroundSealEmptyAndSmallSegments(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w, err := Open(dir, WithSegmentMaxBytes(1<<30), WithSyncPolicy(SyncNever()))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatalf("empty rotate: %v", err)
	}
	if _, err := w.Append(ctx, Record{Data: []byte("one")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatalf("single-record rotate: %v", err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	if got := len(readAllLSNs(t, w2)); got != 1 {
		t.Fatalf("records after reopen = %d, want 1", got)
	}
}

// TestBackgroundSealDisabledKeepsSynchronousRotation pins the compatibility
// switch: WithBackgroundSeal(false) seals inside Rotate without the hook. |
// 固定兼容开关：WithBackgroundSeal(false) 在 Rotate 内同步封段，不经过钩子。
func TestBackgroundSealDisabledKeepsSynchronousRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	gate := newSealGate()
	w, err := Open(dir, WithSegmentMaxBytes(1<<30), WithSyncPolicy(SyncNever()),
		WithBackgroundSeal(false), withSealHook(gate.hook))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Append(ctx, Record{Data: []byte("sync-seal")}); err != nil {
		t.Fatal(err)
	}
	if err := w.Rotate(); err != nil {
		t.Fatal(err)
	}
	select {
	case seg := <-gate.entered:
		t.Fatalf("sealer hook ran with background sealing disabled (seq %d)", seg.seq)
	default:
	}
	if _, err := os.Stat(sidecarPath(dir, 1)); err != nil {
		t.Fatalf("synchronous rotation did not write the sidecar: %v", err)
	}
}
