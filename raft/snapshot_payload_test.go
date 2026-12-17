package raft

import "testing"

// snapshotPayloadBytes returns the logical payload of a loaded snapshot. A
// FileStorage recovery keeps the image file-backed, so tests that inspect the
// payload must read it through the same verifying parser instead of assuming
// Snapshot.Data. | snapshotPayloadBytes 返回已加载快照的逻辑负载。FileStorage 恢复
// 保持镜像由文件支持，因此检查负载的测试必须通过与生产相同的校验解析器读取，而不能
// 假定 Snapshot.Data 已填充。
func snapshotPayloadBytes(t *testing.T, snap *Snapshot) []byte {
	t.Helper()
	if snap == nil {
		t.Fatal("nil snapshot")
	}
	if snap.Data != nil {
		return snap.Data
	}
	if snap.file == "" {
		t.Fatalf("snapshot %d/%d has neither data nor file", snap.Index, snap.Term)
	}
	var cipher *dataCipher
	if snap.crypto != nil {
		cipher = snap.crypto.cipher
	}
	loaded, err := readSnapshotFileWith(snap.file, cipher)
	if err != nil {
		t.Fatalf("read snapshot payload %s: %v", snap.file, err)
	}
	return loaded.Data
}
