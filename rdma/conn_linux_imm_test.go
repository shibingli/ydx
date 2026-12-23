//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"bytes"
	"testing"
)

// TestConnWriteImmBatchRepost proves several WRITE_WITH_IMM completions drained
// by one poll replenish the receive queue in one batch: every immediate is
// still delivered and a following SEND succeeds instead of hitting an
// exhausted receive queue. It needs RDMA hardware. |
// TestConnWriteImmBatchRepost 证明一次轮询取回的多个 WRITE_WITH_IMM 完成会批量
// 补给接收队列：每个立即数仍被交付，随后的一次 SEND 成功而不是撞到耗尽的接收队列。
// 该测试需要 RDMA 硬件。
func TestConnWriteImmBatchRepost(t *testing.T) {
	cfg := testConnConfig(t)
	cfg.QPAccess = AccessLocalWrite | AccessRemoteWrite
	client, server := dialPair(t, cfg)
	region := make([]byte, 64<<10)
	mr, err := server.Device().RegisterMemory(region, AccessLocalWrite|AccessRemoteWrite)
	if err != nil {
		t.Fatalf("RegisterMemory = %v | 注册内存失败", err)
	}
	t.Cleanup(func() { _ = mr.Close() })

	const writes = 16
	for i := 0; i < writes; i++ {
		payload := []byte{byte(i), 0x11, 0x22, 0x33}
		if err := client.WriteImm(payload, uint64(mr.Addr())+uint64(i*8), mr.RKey(), uint32(i)); err != nil {
			t.Fatalf("WriteImm #%d = %v | 单边写失败", i, err)
		}
	}
	for i := 0; i < writes; i++ {
		imm, err := server.RecvImm()
		if err != nil {
			t.Fatalf("RecvImm #%d = %v | 接收立即数失败", i, err)
		}
		if imm != uint32(i) {
			t.Fatalf("imm #%d = %d, want %d | 立即数顺序不符", i, imm, i)
		}
	}
	// The batched re-post must keep the receive queue usable for SEND. |
	// 批量补给后接收队列必须仍可用于 SEND。
	msg := []byte("after write-with-imm")
	if err := client.Send(msg); err != nil {
		t.Fatalf("Send after WriteImm = %v | 单边写后发送失败", err)
	}
	got, err := server.Recv()
	if err != nil {
		t.Fatalf("Recv after WriteImm = %v | 单边写后接收失败", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload = %q, want %q | 负载不符", got, msg)
	}
}
