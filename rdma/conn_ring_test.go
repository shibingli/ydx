package rdma

import "testing"

// TestRxRingRoundsCapacityToPowerOfTwo proves the receive ring masks indices
// instead of dividing and still keeps FIFO order. | TestRxRingRoundsCapacityToPowerOfTwo
// 证明接收环使用掩码而非取模，并保持先进先出顺序。
func TestRxRingRoundsCapacityToPowerOfTwo(t *testing.T) {
	r := newRxRing(5)
	if len(r.bufs) != 8 {
		t.Fatalf("capacity = %d, want 8 | 容量未向上取整为 8", len(r.bufs))
	}
	if r.mask != 7 {
		t.Fatalf("mask = %d, want 7 | 掩码不符", r.mask)
	}
	bufs := make([]*Buffer, 8)
	for i := range bufs {
		bufs[i] = &Buffer{index: uint32(i)}
	}
	for i := 0; i < 7; i++ {
		if !r.push(bufs[i], i) {
			t.Fatalf("push #%d failed | 第 %d 次入环失败", i, i)
		}
	}
	for i := 0; i < 5; i++ {
		b, n, ok := r.pop()
		if !ok || b != bufs[i] || n != i {
			t.Fatalf("pop #%d = %v/%d/%v | 出环顺序不符", i, b, n, ok)
		}
	}
	// Refill across the wrap point: tail is 7, two more pushes wrap to 1. |
	// 跨回绕点续填：tail 为 7，再入两个后回绕到 1。
	if !r.push(bufs[7], 7) || !r.push(bufs[0], 8) {
		t.Fatal("push across wrap failed | 回绕后入环失败")
	}
	want := []*Buffer{bufs[5], bufs[6], bufs[7], bufs[0]}
	for i, exp := range want {
		b, _, ok := r.pop()
		if !ok || b != exp {
			t.Fatalf("wrapped pop #%d = %v, want %v | 回绕后出环顺序不符", i, b, exp)
		}
	}
	if _, _, ok := r.pop(); ok {
		t.Fatal("pop on empty ring succeeded | 空环出环不应成功")
	}
}

// TestRxRingFullRejectsPush proves the full check is unchanged after rounding.
// | TestRxRingFullRejectsPush 证明取整后满环检查不变。
func TestRxRingFullRejectsPush(t *testing.T) {
	r := newRxRing(1)
	if len(r.bufs) != 1 || !r.push(&Buffer{}, 0) {
		t.Fatal("single-slot ring push failed | 单槽环入环失败")
	}
	if r.push(&Buffer{}, 0) {
		t.Fatal("full ring accepted a push | 满环不应接受入环")
	}
}

// TestRxRingZeroSizeStillAllocates proves a zero capacity request cannot
// create a zero-length ring that would divide by zero on modulo indexing. |
// TestRxRingZeroSizeStillAllocates 证明零容量请求不会创建取模索引会除零的零长环。
func TestRxRingZeroSizeStillAllocates(t *testing.T) {
	r := newRxRing(0)
	if len(r.bufs) != 1 || !r.push(&Buffer{}, 1) {
		t.Fatal("zero-size ring is unusable | 零容量环不可用")
	}
}
