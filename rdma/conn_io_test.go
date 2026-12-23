package rdma

import (
	"errors"
	"testing"
)

// newTxOrderConn builds a Conn with only the transmit pool and post-order FIFO
// required to test completion release ordering without a device. | newTxOrderConn
// 构建仅带发送池与提交顺序 FIFO 的 Conn，用于在无设备时验证完成事件的按序释放。
func newTxOrderConn(t *testing.T, slots int) *Conn {
	t.Helper()
	p, err := newPoolMaxMode(newTestMR(slots*64), 64, 0, slots, true)
	if err != nil {
		t.Fatalf("newPoolMaxMode = %v | 创建单属主池失败", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	fifo := 1
	for fifo < slots {
		fifo <<= 1
	}
	return &Conn{
		tx:           p,
		txBufs:       p.Buffers(),
		txPostedBuf:  make([]uint32, fifo),
		txPostedSeq:  make([]uint32, fifo),
		txPostedMask: fifo - 1,
		// Non-nil placeholders satisfy Conn.check; no test reaches the device. |
		// 非空占位对象用于通过 Conn.check；测试不会访问设备。
		qp:   &QP{},
		cq:   &CQ{},
		rx:   &Pool{},
		ring: &rxRing{},
	}
}

// postTestBuffer marks b posted as the send paths do and records its sequence.
// | postTestBuffer 按发送路径的方式把 b 标记为已提交并记录其提交序号。
func postTestBuffer(t *testing.T, c *Conn, b *Buffer, seq uint64) {
	t.Helper()
	b.posted.Store(true)
	if !c.pushTxPosted(b, seq) {
		t.Fatalf("pushTxPosted(seq=%d) failed | 提交顺序入队失败", seq)
	}
}

// TestTxPostedReleasesPrefixInOrder proves a signaled completion releases every
// earlier unsignaled send buffer, keeping pool slots reusable. | TestTxPostedReleasesPrefixInOrder
// 证明一个请求完成的完成事件会释放此前所有未请求完成的发送缓冲区，池槽位可复用。
func TestTxPostedReleasesPrefixInOrder(t *testing.T) {
	c := newTxOrderConn(t, 8)
	held := make([]*Buffer, 5)
	for i := range held {
		b, ok := c.tx.Acquire()
		if !ok {
			t.Fatalf("Acquire #%d failed | 第 %d 次获取失败", i, i)
		}
		held[i] = b
		postTestBuffer(t, c, b, uint64(i+1))
	}
	if err := c.releaseTxPosted(3, int(held[2].index)); err != nil {
		t.Fatalf("releaseTxPosted = %v | 按序释放失败", err)
	}
	if c.txPostedCount != 2 {
		t.Fatalf("pending = %d, want 2 | 待释放数量不符", c.txPostedCount)
	}
	for i := 0; i < 3; i++ {
		if held[i].posted.Load() {
			t.Fatalf("slot %d still posted | 槽位 %d 仍为已提交", i, i)
		}
	}
	for i := 3; i < 5; i++ {
		if !held[i].posted.Load() {
			t.Fatalf("slot %d released early | 槽位 %d 被提前释放", i, i)
		}
	}
	for i := 0; i < 3; i++ {
		if _, ok := c.tx.Acquire(); !ok {
			t.Fatalf("released slot %d not reusable | 已释放槽位 %d 不可复用", i, i)
		}
	}
	if err := c.releaseTxPosted(5, int(held[4].index)); err != nil {
		t.Fatalf("releaseTxPosted(final) = %v | 尾部释放失败", err)
	}
	if c.txPostedCount != 0 {
		t.Fatalf("pending after final = %d | 尾部释放后仍有待释放条目", c.txPostedCount)
	}
}

// TestTxPostedRejectsMismatchedCompletion proves a WRID that is not the last
// released slot fails closed instead of double-freeing another buffer. |
// TestTxPostedRejectsMismatchedCompletion 证明不是最后释放槽位的 WRID 会失败关闭，
// 而不是重复释放其它缓冲区。
func TestTxPostedRejectsMismatchedCompletion(t *testing.T) {
	c := newTxOrderConn(t, 4)
	a, ok := c.tx.Acquire()
	if !ok {
		t.Fatal("Acquire failed | 获取失败")
	}
	b, ok := c.tx.Acquire()
	if !ok {
		t.Fatal("Acquire #2 failed | 第二次获取失败")
	}
	postTestBuffer(t, c, a, 1)
	postTestBuffer(t, c, b, 2)
	if err := c.releaseTxPosted(1, int(b.index)); !errors.Is(err, ErrDevice) {
		t.Fatalf("mismatched completion err = %v, want ErrDevice | 错配完成应返回 ErrDevice", err)
	}
}

// TestTxPostedWrapAround proves sequence comparison stays correct after the
// 30-bit post sequence wraps. | TestTxPostedWrapAround 证明 30 位提交序号回绕后
// 比较仍然正确。
func TestTxPostedWrapAround(t *testing.T) {
	c := newTxOrderConn(t, 8)
	seqs := []uint64{uint64(txSeqMask) - 1, uint64(txSeqMask), uint64(txSeqMask) + 1}
	held := make([]*Buffer, len(seqs))
	for i, seq := range seqs {
		b, ok := c.tx.Acquire()
		if !ok {
			t.Fatalf("Acquire #%d failed | 第 %d 次获取失败", i, i)
		}
		held[i] = b
		postTestBuffer(t, c, b, seq)
	}
	// The completion carries the wrapped low bits of the last sequence. |
	// 完成事件携带最后一条序号回绕后的低位。
	if err := c.releaseTxPosted(uint32(seqs[2])&txSeqMask, int(held[2].index)); err != nil {
		t.Fatalf("release after wrap = %v | 回绕后释放失败", err)
	}
	if c.txPostedCount != 0 {
		t.Fatalf("pending after wrap = %d | 回绕后仍有待释放条目", c.txPostedCount)
	}
}

// TestSeqAtOrBefore covers the wrapping comparison edges. | TestSeqAtOrBefore
// 覆盖回绕比较的边界。
func TestSeqAtOrBefore(t *testing.T) {
	cases := []struct {
		a, b uint32
		want bool
	}{
		{1, 1, true},
		{1, 2, true},
		{2, 1, false},
		{txSeqMask, 0, true},  // mask wraps to 0 | mask 回绕到 0
		{0, txSeqMask, false}, // 0 is after mask | 0 晚于 mask
		{txSeqMask - 1, 1, true},
	}
	for _, tc := range cases {
		if got := seqAtOrBefore(tc.a, tc.b); got != tc.want {
			t.Fatalf("seqAtOrBefore(%d, %d) = %v, want %v | 回绕比较不符", tc.a, tc.b, got, tc.want)
		}
	}
}

// TestBatchSignaled proves the last request of every chunk asks for a
// completion and the rest follow the periodic cadence. | TestBatchSignaled 证明
// 每个分块最后一条请求总是请求完成事件，其余按周期请求。
func TestBatchSignaled(t *testing.T) {
	// Tail is always signaled regardless of the cadence. | 无论周期如何，尾部总是请求。
	if !batchSignaled(7, 8, 0, 1000) {
		t.Fatal("tail request was not signaled | 尾部请求未请求完成")
	}
	// Periodic cadence. | 周期节奏。
	if !batchSignaled(0, 8, 0, 4) || !batchSignaled(4, 8, 0, 4) {
		t.Fatal("periodic request was not signaled | 周期请求未请求完成")
	}
	if batchSignaled(1, 8, 0, 4) || batchSignaled(3, 8, 0, 4) {
		t.Fatal("non-periodic request was signaled | 非周期请求被请求完成")
	}
	// The cadence follows the global post sequence. | 节奏按全局提交序号计算。
	if !batchSignaled(1, 8, 3, 4) || batchSignaled(0, 8, 3, 4) {
		t.Fatal("post sequence offset ignored | 提交序号偏移被忽略")
	}
	// A zero cadence must not divide by zero. | 零周期不得除零。
	if !batchSignaled(0, 2, 0, 0) {
		t.Fatal("zero cadence did not signal | 零周期未请求完成")
	}
}

// TestSendWRIDRoundTrip proves the transmit completion id carries the slot
// index and post sequence without colliding with the marker bits. |
// TestSendWRIDRoundTrip 证明发送完成 id 携带槽位索引与提交序号且不占用标记位。
func TestSendWRIDRoundTrip(t *testing.T) {
	const index = uint32(0xdeadbeef)
	const seq = uint64(0x2fffffff)
	wrid := makeSendWRID(index, seq)
	if wrid&txBit == 0 || wrid&oneSidedBit != 0 {
		t.Fatalf("wrid %#x marker bits wrong | WRID 标记位错误", wrid)
	}
	gotIdx, gotSeq := sendWRIDParts(wrid)
	if gotIdx != int(index) || gotSeq != uint32(seq)&txSeqMask {
		t.Fatalf("parts = %d/%#x, want %d/%#x | WRID 解码不符", gotIdx, gotSeq, index, uint32(seq)&txSeqMask)
	}
}
