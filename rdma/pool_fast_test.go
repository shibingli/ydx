package rdma

import "testing"

// TestPoolSingleOwnerFastPath proves the single-owner LIFO hands out every slot
// exactly once and accepts releases through both Pool.Release and
// Buffer.Release. | TestPoolSingleOwnerFastPath 证明单属主后进先出表恰好分发每个
// 槽位一次，并接受 Pool.Release 与 Buffer.Release 两种归还方式。
func TestPoolSingleOwnerFastPath(t *testing.T) {
	const slots = 4
	p, err := newPoolMaxMode(newTestMR(slots*64), 64, 0, slots, true)
	if err != nil {
		t.Fatalf("newPoolMaxMode = %v | 创建单属主池失败", err)
	}
	defer p.Close()
	if p.free != nil {
		t.Fatal("single-owner pool allocated the lock-free stack | 单属主池不应分配无锁栈")
	}
	held := make([]*Buffer, slots)
	for i := range held {
		b, ok := p.Acquire()
		if !ok {
			t.Fatalf("Acquire #%d failed | 第 %d 次获取失败", i, i)
		}
		if !b.inUse.Load() {
			t.Fatalf("slot %d not marked in use | 槽位 %d 未标记占用", i, i)
		}
		held[i] = b
	}
	if _, ok := p.Acquire(); ok {
		t.Fatal("exhausted pool handed out a slot | 空池不应返回槽位")
	}
	held[0].Release()
	if _, ok := p.Acquire(); !ok {
		t.Fatal("Buffer.Release did not return the slot | Buffer.Release 未归还槽位")
	}
	// Release through the pool API and verify LIFO reuse. | 通过池 API 归还并验证
	// 后进先出复用。
	p.Release(held[1])
	reused, ok := p.Acquire()
	if !ok || reused != held[1] {
		t.Fatalf("LIFO reuse = %p, want %p | 后进先出复用不符", reused, held[1])
	}
}

// TestPoolSingleOwnerIgnoresDoubleRelease proves a duplicate release cannot
// duplicate a slot in the free list. | TestPoolSingleOwnerIgnoresDoubleRelease
// 证明重复释放不会在空闲表中产生重复槽位。
func TestPoolSingleOwnerIgnoresDoubleRelease(t *testing.T) {
	p, err := newPoolMaxMode(newTestMR(2*64), 64, 0, 2, true)
	if err != nil {
		t.Fatalf("newPoolMaxMode = %v | 创建单属主池失败", err)
	}
	defer p.Close()
	b, ok := p.Acquire()
	if !ok {
		t.Fatal("Acquire failed | 获取失败")
	}
	b.Release()
	b.Release() // must be ignored | 应被忽略
	if _, ok := p.Acquire(); !ok {
		t.Fatal("first slot missing | 第一个槽位缺失")
	}
	if _, ok := p.Acquire(); !ok {
		t.Fatal("second slot missing | 第二个槽位缺失")
	}
	if _, ok := p.Acquire(); ok {
		t.Fatal("double release duplicated a slot | 重复释放复制了槽位")
	}
}

// TestPoolSingleOwnerCloseRejectsAcquire proves close still blocks new
// acquisitions and ignores releases afterwards. | TestPoolSingleOwnerCloseRejectsAcquire
// 证明关闭后阻止新的获取并忽略归还。
func TestPoolSingleOwnerCloseRejectsAcquire(t *testing.T) {
	p, err := newPoolMaxMode(newTestMR(2*64), 64, 0, 2, true)
	if err != nil {
		t.Fatalf("newPoolMaxMode = %v | 创建单属主池失败", err)
	}
	b, ok := p.Acquire()
	if !ok {
		t.Fatal("Acquire failed | 获取失败")
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close = %v | 关闭失败", err)
	}
	if _, ok := p.Acquire(); ok {
		t.Fatal("closed pool handed out a slot | 关闭后仍返回槽位")
	}
	b.Release() // must not corrupt the free list | 不得破坏空闲表
	if p.fastN != 1 {
		t.Fatalf("fastN = %d after release on closed pool, want 1 | 关闭后的归还未被忽略", p.fastN)
	}
}
