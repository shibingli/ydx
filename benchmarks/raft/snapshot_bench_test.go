package raft

import (
	"bytes"
	"io"
	"path/filepath"
	"testing"

	ydx "github.com/shibingli/ydx/raft"
)

// snapshotPayload returns a deterministic snapshot image. | snapshotPayload 返回
// 确定性的快照镜像。
func snapshotPayload(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i * 31)
	}
	return data
}

// BenchmarkYdxFileStorageSnapshotWrite measures snapshot file creation,
// checksumming, fsync and pruning. | BenchmarkYdxFileStorageSnapshotWrite 测量
// 快照文件创建、校验、fsync 与清理。
func BenchmarkYdxFileStorageSnapshotWrite(b *testing.B) {
	for _, noSync := range []bool{false, true} {
		name := "sync"
		if noSync {
			name = "nosync"
		}
		for _, size := range []int{64 << 10, 1 << 20, 8 << 20} {
			b.Run(name+"/"+itoa(size), func(b *testing.B) {
				storage, err := ydx.NewFileStorage(ydx.FileStorageOptions{
					Dir:         filepath.Join(b.TempDir(), "snap-write"),
					NoSync:      noSync,
					SegmentSize: 1 << 20,
				})
				if err != nil {
					b.Fatal(err)
				}
				defer storage.Close()
				data := snapshotPayload(size)
				conf := ydx.ConfState{Voters: []ydx.NodeID{1}}
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					snap := &ydx.Snapshot{Index: uint64(i + 1), Term: 1, ConfState: conf, Data: data}
					if err := storage.Persist(ydx.PersistBatch{HardState: &ydx.HardState{Term: 1}, Snapshot: snap}); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkYdxFileStorageSnapshotRead measures startup snapshot loading and
// validation. | BenchmarkYdxFileStorageSnapshotRead 测量启动时快照加载与校验。
func BenchmarkYdxFileStorageSnapshotRead(b *testing.B) {
	for _, size := range []int{64 << 10, 1 << 20, 8 << 20} {
		b.Run(itoa(size), func(b *testing.B) {
			dir := filepath.Join(b.TempDir(), "snap-read")
			storage, err := ydx.NewFileStorage(ydx.FileStorageOptions{
				Dir: dir, NoSync: true, SegmentSize: 1 << 20,
			})
			if err != nil {
				b.Fatal(err)
			}
			snap := &ydx.Snapshot{
				Index: 1, Term: 1, ConfState: ydx.ConfState{Voters: []ydx.NodeID{1}},
				Data: snapshotPayload(size),
			}
			if err := storage.Persist(ydx.PersistBatch{HardState: &ydx.HardState{Term: 1}, Snapshot: snap}); err != nil {
				b.Fatal(err)
			}
			if err := storage.Close(); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			// Validate the public payload contract once before timing: FileStorage
			// recovery returns a file-backed Snapshot whose Data is nil, so the
			// bytes are read through OpenPayload instead of the private fields. |
			// 计时前先验证公开负载契约：FileStorage 恢复返回文件支持的 Snapshot，
			// Data 为空，因此通过 OpenPayload 读取字节，而不是访问私有字段。
			check, err := ydx.NewFileStorage(ydx.FileStorageOptions{Dir: dir, NoSync: true})
			if err != nil {
				b.Fatal(err)
			}
			rec, err := check.Load()
			if err != nil {
				_ = check.Close()
				b.Fatal(err)
			}
			if rec.Snapshot == nil || rec.Snapshot.Index != 1 {
				_ = check.Close()
				b.Fatalf("snapshot = %+v, want index 1", rec.Snapshot)
			}
			// OpenPayload exists in the new file-backed Load contract, while older
			// released raft versions expose Data. Use an interface assertion so
			// this benchmark compiles against both until the dependency is bumped.
			// | 新文件支持 Load 契约提供 OpenPayload，旧发布版只暴露 Data。用接口
			// 断言使基准在依赖升级前后都能编译。
			var payload io.ReadCloser
			if opener, ok := any(rec.Snapshot).(interface {
				OpenPayload() (io.ReadCloser, error)
			}); ok {
				payload, err = opener.OpenPayload()
			} else if rec.Snapshot.Data != nil {
				payload = io.NopCloser(bytes.NewReader(rec.Snapshot.Data))
			} else {
				err = io.ErrUnexpectedEOF
			}
			if err != nil {
				_ = check.Close()
				b.Fatal(err)
			}
			n, copyErr := io.Copy(io.Discard, payload)
			closeErr := payload.Close()
			if copyErr != nil || closeErr != nil || n != int64(size) {
				_ = check.Close()
				b.Fatalf("snapshot payload = %d bytes (errors %v/%v), want %d",
					n, copyErr, closeErr, size)
			}
			if err := check.Close(); err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				read, err := ydx.NewFileStorage(ydx.FileStorageOptions{Dir: dir, NoSync: true})
				if err != nil {
					b.Fatal(err)
				}
				rec, err := read.Load()
				if err != nil {
					_ = read.Close()
					b.Fatal(err)
				}
				if rec.Snapshot == nil || rec.Snapshot.Index != 1 {
					_ = read.Close()
					b.Fatalf("snapshot = %+v, want index 1", rec.Snapshot)
				}
				// Read and verify the payload inside the timed loop; loading only
				// metadata would report open throughput, not snapshot read
				// throughput. | 在计时循环内读取并校验负载；只加载元数据会把“打开
				// 吞吐”误报成快照读取吞吐。
				var payload io.ReadCloser
				if opener, ok := any(rec.Snapshot).(interface {
					OpenPayload() (io.ReadCloser, error)
				}); ok {
					payload, err = opener.OpenPayload()
				} else if rec.Snapshot.Data != nil {
					payload = io.NopCloser(bytes.NewReader(rec.Snapshot.Data))
				} else {
					err = io.ErrUnexpectedEOF
				}
				if err != nil {
					_ = read.Close()
					b.Fatal(err)
				}
				n, copyErr := io.Copy(io.Discard, payload)
				closeErr := payload.Close()
				if copyErr != nil || closeErr != nil || n != int64(size) {
					_ = read.Close()
					b.Fatalf("snapshot payload = %d bytes (errors %v/%v), want %d",
						n, copyErr, closeErr, size)
				}
				if err := read.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
