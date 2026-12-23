package wal

import (
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"runtime"
	"testing"

	rosewal "github.com/rosedblabs/wal"
	ydxwal "github.com/shibingli/ydx/wal"
	tidwal "github.com/tidwall/wal"
)

// BenchmarkYdxAppendBatch512Encrypted measures the encrypted direct path,
// including the in-place AEAD seal. | BenchmarkYdxAppendBatch512Encrypted 测量
// 加密直写路径，包括就地 AEAD 封装。
func BenchmarkYdxAppendBatch512Encrypted(b *testing.B) {
	dir := b.TempDir()
	ring, err := ydxwal.NewKeyRing(1, ydxwal.Key{
		ID: 1, Suite: ydxwal.SuiteAESGCM, Bytes: make([]byte, 32),
	})
	if err != nil {
		b.Fatal(err)
	}
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30),
		ydxwal.WithCheckpointBytes(1<<30), ydxwal.WithEncryption(ring))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	batch := make([]ydxwal.Record, 512)
	for i := range batch {
		batch[i] = ydxwal.Record{Data: benchPayload}
	}
	b.SetBytes(int64(len(benchPayload) * len(batch)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.AppendBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkYdxAppendBatch512EncryptedNoSync measures the same encrypted path
// without per-batch fsync. | BenchmarkYdxAppendBatch512EncryptedNoSync 测量同一
// 加密路径但每批不做 fsync。
func BenchmarkYdxAppendBatch512EncryptedNoSync(b *testing.B) {
	dir := b.TempDir()
	ring, err := ydxwal.NewKeyRing(1, ydxwal.Key{
		ID: 1, Suite: ydxwal.SuiteAESGCM, Bytes: make([]byte, 32),
	})
	if err != nil {
		b.Fatal(err)
	}
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30),
		ydxwal.WithCheckpointBytes(1<<30), ydxwal.WithEncryption(ring),
		ydxwal.WithSyncPolicy(ydxwal.SyncNever()))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	batch := make([]ydxwal.Record, 512)
	for i := range batch {
		batch[i] = ydxwal.Record{Data: benchPayload}
	}
	b.SetBytes(int64(len(benchPayload) * len(batch)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.AppendBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
}

var benchPayload = make([]byte, 256)

func init() {
	for i := range benchPayload {
		benchPayload[i] = byte(i)
	}
}

func BenchmarkYdxAppend(b *testing.B) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30), ydxwal.WithCheckpointBytes(1<<30))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Append(ctx, ydxwal.Record{Data: benchPayload}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkYdxAppendNoSync isolates the user-space append path from fsync.
// The SyncAlways variant measures the storage device; this one measures queue,
// validation, encoding and publication cost. |
// BenchmarkYdxAppendNoSync 把用户态追加路径与 fsync 分离。SyncAlways 变体测量
// 存储设备；本变体测量队列、校验、编码与发布成本。
func BenchmarkYdxAppendNoSync(b *testing.B) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30), ydxwal.WithCheckpointBytes(1<<30), ydxwal.WithSyncPolicy(ydxwal.SyncNever()))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Append(ctx, ydxwal.Record{Data: benchPayload}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkYdxAppendParallel8NoSync measures concurrent NoSync appends. With
// contention the direct fast path falls back to group commit, which is exactly
// the behavior this benchmark guards. | BenchmarkYdxAppendParallel8NoSync 测量
// 并发 NoSync 追加。有竞争时直提交快路径回落到组提交，这正是本基准守护的行为。
func BenchmarkYdxAppendParallel8NoSync(b *testing.B) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30), ydxwal.WithCheckpointBytes(1<<30), ydxwal.WithSyncPolicy(ydxwal.SyncNever()))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := w.Append(ctx, ydxwal.Record{Data: benchPayload}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkTidwallAppend(b *testing.B) {
	dir := b.TempDir()
	l, err := tidwal.Open(dir, &tidwal.Options{SegmentSize: 1 << 30, NoSync: true})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := l.Write(uint64(i+1), benchPayload); err != nil {
			b.Fatal(err)
		}
		// NoSync disables tidwall's internal per-write fsync; the explicit Sync
		// is the only durable sync, matching ydx's SyncAlways per append. |
		// NoSync 关闭 tidwall 每次写入的内部 fsync；显式 Sync 是唯一的持久同步，
		// 与 ydx 每次 Append 的 SyncAlways 对齐。
		if err := l.Sync(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRosedbAppend(b *testing.B) {
	dir := b.TempDir()
	w, err := rosewal.Open(rosewal.Options{DirPath: dir, SegmentSize: 1 << 30, SegmentFileExt: ".SEG", Sync: false})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Write(benchPayload); err != nil {
			b.Fatal(err)
		}
		// Sync:false avoids rosedb's internal per-write fsync; the explicit
		// Sync is the only durable sync, matching ydx's SyncAlways. |
		// Sync:false 关闭 rosedb 每次写入的内部 fsync；显式 Sync 是唯一的持久同步，
		// 与 ydx 的 SyncAlways 对齐。
		if err := w.Sync(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkYdxAppendBatch512(b *testing.B) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30), ydxwal.WithCheckpointBytes(1<<30))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	batch := make([]ydxwal.Record, 512)
	for i := range batch {
		batch[i] = ydxwal.Record{Data: benchPayload}
	}
	b.SetBytes(int64(len(benchPayload) * len(batch)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.AppendBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkYdxAppendBatch512NoSync(b *testing.B) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30), ydxwal.WithCheckpointBytes(1<<30), ydxwal.WithSyncPolicy(ydxwal.SyncNever()))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	batch := make([]ydxwal.Record, 512)
	for i := range batch {
		batch[i] = ydxwal.Record{Data: benchPayload}
	}
	b.SetBytes(int64(len(benchPayload) * len(batch)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.AppendBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkYdxAppendBatch512NoSyncWriteBuf measures the same NoSync path with
// the userspace write buffer enabled. Without it, every batch pays at least one
// positional write; the README's NoSync number came from this configuration. |
// BenchmarkYdxAppendBatch512NoSyncWriteBuf 测量开启用户态写缓冲的同一 NoSync
// 路径。未开启时每批至少一次位置写；README 的 NoSync 数字来自该配置。
func BenchmarkYdxAppendBatch512NoSyncWriteBuf(b *testing.B) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir,
		ydxwal.WithSegmentMaxBytes(1<<30),
		ydxwal.WithCheckpointBytes(1<<30),
		ydxwal.WithSyncPolicy(ydxwal.SyncNever()),
		ydxwal.WithWriteBuffer(-1))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	batch := make([]ydxwal.Record, 512)
	for i := range batch {
		batch[i] = ydxwal.Record{Data: benchPayload}
	}
	b.SetBytes(int64(len(benchPayload) * len(batch)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.AppendBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTidwallWriteBatch512(b *testing.B) {
	dir := b.TempDir()
	l, err := tidwal.Open(dir, &tidwal.Options{SegmentSize: 1 << 30, NoSync: true})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	b.SetBytes(int64(len(benchPayload) * 512))
	b.ReportAllocs()
	b.ResetTimer()
	index := uint64(1)
	// WriteBatch clears the batch on success; reusing it removes a large
	// per-iteration allocation that is not part of the library's write path. |
	// WriteBatch 成功后会清空批次；复用它可去掉不属于库写路径的每轮大分配。
	var batch tidwal.Batch
	for i := 0; i < b.N; i++ {
		for j := 0; j < 512; j++ {
			batch.Write(index, benchPayload)
			index++
		}
		if err := l.WriteBatch(&batch); err != nil {
			b.Fatal(err)
		}
		// Match ydx's per-batch durability. | 与 ydx 每批持久化对齐。
		if err := l.Sync(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRosedbWriteAll512(b *testing.B) {
	dir := b.TempDir()
	w, err := rosewal.Open(rosewal.Options{DirPath: dir, SegmentSize: 1 << 30, SegmentFileExt: ".SEG", Sync: false})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	b.SetBytes(int64(len(benchPayload) * 512))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < 512; j++ {
			w.PendingWrites(benchPayload)
		}
		if _, err := w.WriteAll(); err != nil {
			b.Fatal(err)
		}
		if err := w.Sync(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkYdxAppendParallel8(b *testing.B) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30), ydxwal.WithCheckpointBytes(1<<30))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := w.Append(ctx, ydxwal.Record{Data: benchPayload}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkYdxAppendBatch512Parallel measures concurrent 512-record callers.
// It exercises the group-commit record limit: with the old 512-record cap one
// caller filled a group by itself and concurrent batches could not share an
// fsync. | BenchmarkYdxAppendBatch512Parallel 测量并发 512 条调用方。它覆盖组提交
// 记录上限：旧的 512 条上限会被单个调用方填满，并发批次无法共享一次 fsync。
func BenchmarkYdxAppendBatch512Parallel(b *testing.B) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30), ydxwal.WithCheckpointBytes(1<<30))
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	batch := make([]ydxwal.Record, 512)
	for i := range batch {
		batch[i] = ydxwal.Record{Data: benchPayload}
	}
	b.SetBytes(int64(len(benchPayload) * len(batch)))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := w.AppendBatch(context.Background(), batch); err != nil {
				b.Fatal(err)
				return
			}
		}
	})
}

func prefilledYdx(b *testing.B, count int) (*ydxwal.WAL, string) {
	dir := b.TempDir()
	w, err := ydxwal.Open(dir, ydxwal.WithSyncPolicy(ydxwal.SyncNever()), ydxwal.WithSegmentMaxBytes(1<<30))
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	batch := make([]ydxwal.Record, count)
	for i := range batch {
		batch[i] = ydxwal.Record{Data: benchPayload}
	}
	if _, err := w.AppendBatch(ctx, batch); err != nil {
		b.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		b.Fatal(err)
	}
	return w, dir
}

func BenchmarkYdxReadRandom(b *testing.B) {
	w, _ := prefilledYdx(b, 10000)
	defer w.Close()
	rng := rand.New(rand.NewSource(1))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lsn := uint64(rng.Intn(10000) + 1)
		if _, err := w.Read(lsn); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkYdxReadRandomSealed(b *testing.B) {
	w, dir := prefilledYdx(b, 10000)
	if err := w.Close(); err != nil {
		b.Fatal(err)
	}
	w2, err := ydxwal.Open(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer w2.Close()
	rng := rand.New(rand.NewSource(1))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		lsn := uint64(rng.Intn(10000) + 1)
		if _, err := w2.Read(lsn); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTidwallReadRandom(b *testing.B) {
	dir := b.TempDir()
	l, err := tidwal.Open(dir, &tidwal.Options{SegmentSize: 1 << 30, NoSync: true})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 10000; i++ {
		if err := l.Write(uint64(i+1), benchPayload); err != nil {
			b.Fatal(err)
		}
	}
	if err := l.Sync(); err != nil {
		b.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := l.Read(uint64(rng.Intn(10000) + 1)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRosedbReadRandom(b *testing.B) {
	dir := b.TempDir()
	w, err := rosewal.Open(rosewal.Options{DirPath: dir, SegmentSize: 1 << 30, SegmentFileExt: ".SEG", Sync: false})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	positions := make([]*rosewal.ChunkPosition, 0, 10000)
	for i := 0; i < 10000; i++ {
		pos, err := w.Write(benchPayload)
		if err != nil {
			b.Fatal(err)
		}
		positions = append(positions, pos)
	}
	if err := w.Sync(); err != nil {
		b.Fatal(err)
	}
	rng := rand.New(rand.NewSource(1))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.Read(positions[rng.Intn(len(positions))]); err != nil {
			b.Fatal(err)
		}
	}
}

func prefilledYdxKeyed(b *testing.B, count int, keyIndex bool) *ydxwal.WAL {
	dir := b.TempDir()
	opts := []ydxwal.Option{
		ydxwal.WithSyncPolicy(ydxwal.SyncNever()),
		ydxwal.WithSegmentMaxBytes(1 << 30),
		ydxwal.WithKeyIndex(keyIndex),
	}
	w, err := ydxwal.Open(dir, opts...)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	batch := make([]ydxwal.Record, count)
	for i := range batch {
		batch[i] = ydxwal.Record{Key: []byte(fmt.Sprintf("k%05d", i)), Data: benchPayload}
	}
	if _, err := w.AppendBatch(ctx, batch); err != nil {
		b.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		b.Fatal(err)
	}
	return w
}

func BenchmarkYdxQueryKeyIndexActive(b *testing.B) {
	w := prefilledYdxKeyed(b, 10000, true)
	defer w.Close()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		count, err := w.Query(ctx, ydxwal.Query{Key: []byte("k05000")}, nil)
		if err != nil || count != 1 {
			b.Fatalf("count=%d err=%v", count, err)
		}
	}
}

func BenchmarkYdxQueryKeyIndex(b *testing.B) {
	w := prefilledYdxKeyed(b, 10000, true)
	defer w.Close()
	// Seal the segment so the query exercises the on-disk Key index instead of
	// the active-segment in-memory index. | 封段，使查询走磁盘 Key 索引而不是
	// 活动段内存索引。
	if err := w.Rotate(); err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		count, err := w.Query(ctx, ydxwal.Query{Key: []byte("k05000")}, nil)
		if err != nil || count != 1 {
			b.Fatalf("count=%d err=%v", count, err)
		}
	}
}

func BenchmarkYdxQueryKeyLinear(b *testing.B) {
	w := prefilledYdxKeyed(b, 10000, false)
	defer w.Close()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		count, err := w.Query(ctx, ydxwal.Query{Key: []byte("k05000")}, nil)
		if err != nil || count != 1 {
			b.Fatalf("count=%d err=%v", count, err)
		}
	}
}

func BenchmarkYdxScan10000(b *testing.B) {
	w, _ := prefilledYdx(b, 10000)
	defer w.Close()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		count := 0
		if err := w.Scan(ctx, 0, 0, func(ydxwal.Record) error { count++; return nil }); err != nil {
			b.Fatal(err)
		}
		if count != 10000 {
			b.Fatalf("count=%d", count)
		}
	}
}

func BenchmarkTidwallReadAll10000(b *testing.B) {
	dir := b.TempDir()
	l, err := tidwal.Open(dir, &tidwal.Options{SegmentSize: 1 << 30, NoSync: true})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	for i := 0; i < 10000; i++ {
		if err := l.Write(uint64(i+1), benchPayload); err != nil {
			b.Fatal(err)
		}
	}
	if err := l.Sync(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := uint64(1); j <= 10000; j++ {
			if _, err := l.Read(j); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkRosedbReadAll10000(b *testing.B) {
	dir := b.TempDir()
	w, err := rosewal.Open(rosewal.Options{DirPath: dir, SegmentSize: 1 << 30, SegmentFileExt: ".SEG", Sync: false})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	positions := make([]*rosewal.ChunkPosition, 0, 10000)
	for i := 0; i < 10000; i++ {
		pos, err := w.Write(benchPayload)
		if err != nil {
			b.Fatal(err)
		}
		positions = append(positions, pos)
	}
	if err := w.Sync(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reader := w.NewReader()
		for {
			if _, _, err := reader.Next(); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkYdxOpen1000(b *testing.B) {
	w, dir := prefilledYdx(b, 1000)
	if err := w.Close(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		inst, err := ydxwal.Open(dir, ydxwal.WithSegmentMaxBytes(1<<30))
		if err != nil {
			b.Fatal(err)
		}
		if err := inst.Close(); err != nil {
			b.Fatal(err)
		}
	}
	_ = os.RemoveAll(dir)
}

func BenchmarkTidwallOpen1000(b *testing.B) {
	dir := b.TempDir()
	l, err := tidwal.Open(dir, &tidwal.Options{SegmentSize: 1 << 30, NoSync: true})
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		if err := l.Write(uint64(i+1), benchPayload); err != nil {
			b.Fatal(err)
		}
	}
	if err := l.Sync(); err != nil {
		b.Fatal(err)
	}
	_ = l.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		inst, err := tidwal.Open(dir, &tidwal.Options{SegmentSize: 1 << 30})
		if err != nil {
			b.Fatal(err)
		}
		if err := inst.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRosedbOpen1000(b *testing.B) {
	dir := b.TempDir()
	w, err := rosewal.Open(rosewal.Options{DirPath: dir, SegmentSize: 1 << 30, SegmentFileExt: ".SEG", Sync: false})
	if err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		if _, err := w.Write(benchPayload); err != nil {
			b.Fatal(err)
		}
	}
	if err := w.Sync(); err != nil {
		b.Fatal(err)
	}
	_ = w.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		inst, err := rosewal.Open(rosewal.Options{DirPath: dir, SegmentSize: 1 << 30, SegmentFileExt: ".SEG"})
		if err != nil {
			b.Fatal(err)
		}
		if err := inst.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

// benchPayload4KCompressible is a 4 KiB flate-friendly payload: a repeating
// block exercises the compression path without depending on random data. |
// benchPayload4KCompressible 是 4 KiB 的 flate 友好负载：重复块驱动压缩路径，
// 不依赖随机数据。
var benchPayload4KCompressible = func() []byte {
	p := make([]byte, 4096)
	block := []byte("ydx-wal-4k-compressible-")
	for i := range p {
		p[i] = block[i%len(block)]
	}
	return p
}()

// benchPayload4KEncrypted is a 4 KiB incompressible payload for the AEAD path. |
// benchPayload4KEncrypted 是用于 AEAD 路径的 4 KiB 不可压缩负载。
var benchPayload4KEncrypted = func() []byte {
	p := make([]byte, 4096)
	x := uint32(0x9e3779b9)
	for i := range p {
		x = x*1664525 + 1013904223
		p[i] = byte(x >> 24)
	}
	return p
}()

// benchSerialPins runs the rest of the benchmark on a single P. With
// GOMAXPROCS=1 the WAL's parallel pipeline selects one chunk and executes it
// inline, so this is the no-parallelism baseline of the same build. It lets the
// serial/parallel comparison live in this module without a private knob, so the
// benchmark compiles against the pinned release as well as the local tree. |
// benchSerialPins 让基准余下部分在单个 P 上运行。GOMAXPROCS=1 时 WAL 的并行
// 流程只选择一个分块并原地执行，即同一构建的无并行基线。这样串行/并行对比无需
// 私有开关即可留在本模块，使基准对固定版本与本地树都能编译。
func benchSerialPins() func() {
	old := runtime.GOMAXPROCS(1)
	return func() { runtime.GOMAXPROCS(old) }
}

// benchmarkYdxBatch4K measures one 128-record (512 KiB) batch of 4 KiB records
// on the encrypted or compressed path. NoSync and the userspace write buffer
// keep the storage device out of the measurement, so the number reflects
// encoding cost. | benchmarkYdxBatch4K 测量 4 KiB 记录、128 条一批（512 KiB）
// 的加密或压缩路径。NoSync 与用户态写缓冲把存储设备排除在测量之外，使数字反映
// 编码成本。
func benchmarkYdxBatch4K(b *testing.B, encrypted, compressed, serial bool) {
	if serial {
		restore := benchSerialPins()
		defer restore()
	}
	opts := []ydxwal.Option{
		ydxwal.WithSegmentMaxBytes(8 << 30),
		ydxwal.WithCheckpointBytes(1 << 30),
		ydxwal.WithSyncPolicy(ydxwal.SyncNever()),
		ydxwal.WithWriteBuffer(-1),
	}
	if encrypted {
		ring, err := ydxwal.NewKeyRing(1, ydxwal.Key{
			ID: 1, Suite: ydxwal.SuiteAESGCM, Bytes: make([]byte, 32),
		})
		if err != nil {
			b.Fatal(err)
		}
		opts = append(opts, ydxwal.WithEncryption(ring))
	}
	payload := benchPayload4KEncrypted
	if compressed {
		codec := ydxwal.FlateCodec(flate.DefaultCompression)
		opts = append(opts, ydxwal.WithCompression(ydxwal.Compression{
			Codecs: []ydxwal.Codec{codec}, Active: codec.ID(), MinBytes: 1 << 10,
		}))
		payload = benchPayload4KCompressible
	}
	w, err := ydxwal.Open(b.TempDir(), opts...)
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	ctx := context.Background()
	batch := make([]ydxwal.Record, 128)
	for i := range batch {
		batch[i] = ydxwal.Record{Data: payload}
	}
	b.SetBytes(int64(len(payload) * len(batch)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.AppendBatch(ctx, batch); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkYdxAppendBatch4KEncrypted measures the parallel AEAD path. Run with
// a fixed -benchtime (for example -benchtime=1000x) because the default clock
// resolution on Windows can stop a short benchmark early. |
// BenchmarkYdxAppendBatch4KEncrypted 测量并行 AEAD 路径。请使用固定
// -benchtime（例如 -benchtime=1000x），因为 Windows 的默认时钟粒度可能让短基准
// 提前结束。
func BenchmarkYdxAppendBatch4KEncrypted(b *testing.B) {
	benchmarkYdxBatch4K(b, true, false, false)
}

// BenchmarkYdxAppendBatch4KEncryptedSerial is the single-P AEAD baseline. |
// BenchmarkYdxAppendBatch4KEncryptedSerial 是单 P 的 AEAD 基线。
func BenchmarkYdxAppendBatch4KEncryptedSerial(b *testing.B) {
	benchmarkYdxBatch4K(b, true, false, true)
}

// BenchmarkYdxAppendBatch4KCompressed measures the parallel compression path. |
// BenchmarkYdxAppendBatch4KCompressed 测量并行压缩路径。
func BenchmarkYdxAppendBatch4KCompressed(b *testing.B) {
	benchmarkYdxBatch4K(b, false, true, false)
}

// BenchmarkYdxAppendBatch4KCompressedSerial is the single-P compression
// baseline. | BenchmarkYdxAppendBatch4KCompressedSerial 是单 P 的压缩基线。
func BenchmarkYdxAppendBatch4KCompressedSerial(b *testing.B) {
	benchmarkYdxBatch4K(b, false, true, true)
}
