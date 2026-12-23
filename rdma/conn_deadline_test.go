package rdma

import (
	"testing"
	"time"
)

// TestDeadlineStateExpiry proves the deferred deadline preserves timeout
// semantics: zero expires, negative never expires and a positive timeout only
// expires after it elapses. | TestDeadlineStateExpiry 证明延迟截止时间保持超时
// 语义：零值到期、负值永不到期、正值只在经过后到期。
func TestDeadlineStateExpiry(t *testing.T) {
	c := &Conn{}

	var unset deadlineState
	if unset.expired() {
		t.Fatal("uninitialised deadline reported expired | 未初始化的截止时间报告已到期")
	}

	var forever deadlineState
	forever.init(c, -1)
	if forever.expired() {
		t.Fatal("negative timeout expired | 负超时不应到期")
	}

	var immediate deadlineState
	immediate.init(c, 0)
	time.Sleep(2 * time.Millisecond) // coarse Windows clocks need a margin | Windows 时钟粒度较粗，留出余量
	if !immediate.expired() {
		t.Fatal("zero timeout did not expire | 零超时未到期")
	}

	var later deadlineState
	later.init(c, time.Hour)
	if later.expired() {
		t.Fatal("one-hour timeout expired immediately | 一小时超时不应立即到期")
	}
}

// TestDeadlineStateInitIsIdempotent proves the first slow iteration fixes the
// deadline and later iterations do not extend it. | TestDeadlineStateInitIsIdempotent
// 证明首次慢路径迭代固定截止时间，后续迭代不会延长它。
func TestDeadlineStateInitIsIdempotent(t *testing.T) {
	c := &Conn{}
	var d deadlineState
	d.init(c, time.Hour)
	first := d.at
	d.init(c, time.Nanosecond)
	if !d.at.Equal(first) {
		t.Fatalf("deadline was recomputed: %v -> %v | 截止时间被重新计算", first, d.at)
	}
}

// TestAllocFastPathStillSucceeds proves the lazy deadline does not change the
// fast path: a free transmit slot is returned without polling completions. |
// TestAllocFastPathStillSucceeds 证明延迟截止时间不改变快路径：空闲发送槽位直接
// 返回，不需要轮询完成事件。
func TestAllocFastPathStillSucceeds(t *testing.T) {
	c := newTxOrderConn(t, 4)
	c.cfg.SendTimeout = 10 * time.Millisecond
	b, err := c.allocLocked(8)
	if err != nil || b == nil {
		t.Fatalf("allocLocked = %v/%v | 快路径获取失败", b, err)
	}
}
