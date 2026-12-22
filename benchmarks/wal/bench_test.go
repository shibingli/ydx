package wal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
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
