//go:build linux && rdma && (amd64 || arm64)

package rdma

import (
	"math/bits"

	"github.com/shibingli/ydx/errs"
)

// cqScratchSlots is the per-CQ completion staging buffer. It matches the
// Conn completion batch (256) so one ibv_poll_cq call can drain a full batch;
// each entry is about 64 bytes, keeping the per-CQ cost near 16 KiB. |
// cqScratchSlots 是每个 CQ 的完成事件暂存容量。它与 Conn 的完成批量（256）一致，
// 使一次 ibv_poll_cq 调用即可取回整批；每项约 64 字节，每个 CQ 约 16 KiB。
const cqScratchSlots = 256

// Poll drains up to len(events) completions in batches of cqScratchSlots and
// returns the number written. It returns zero when the queue is empty. | Poll
// 以 cqScratchSlots 为批取出至多 len(events) 个完成事件并返回写入数量。队列为空
// 时返回零。
func (c *CQ) Poll(events []Completion) (int, error) {
	if c == nil || c.closed.Load() || c.state == nil {
		return 0, ErrClosed
	}
	if len(events) == 0 {
		return 0, nil
	}
	total := 0
	for total < len(events) {
		batch := len(events) - total
		if batch > len(c.state.scratch) {
			batch = len(c.state.scratch)
		}
		n := int(c.dev.state.api.poll(c.state.pollFn, c.state.cq, int32(batch), &c.state.scratch[0]))
		if n < 0 {
			return total, errs.WrapDetail(errnoOf(-n), ErrDevice, "poll completion queue | 轮询完成队列")
		}
		if n == 0 {
			break
		}
		for i := 0; i < n; i++ {
			wc := &c.state.scratch[i]
			events[total] = Completion{
				WRID:      wc.WRID,
				Opcode:    CompletionOpcode(wc.Opcode),
				Status:    CompletionStatus(wc.Status),
				Bytes:     wc.ByteLen,
				QP:        wc.QPNum,
				Imm:       bits.ReverseBytes32(wc.ImmData),
				VendorErr: wc.VendorErr,
			}
			total++
		}
		if n < batch {
			break
		}
	}
	return total, nil
}

// Close destroys the completion queue. Queue pairs using it must be closed
// first. | Close 销毁完成队列。使用它的队列对必须先关闭。
func (c *CQ) Close() error {
	if c == nil {
		return nil
	}
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closed.Load() {
		return c.closeErr
	}
	c.closed.Store(true)
	if c.state != nil && c.state.cq != nil {
		if rc := c.dev.state.api.removeCQ(c.state.cq); rc != 0 {
			c.closed.Store(false)
			c.closeErr = errnoError("destroy completion queue", rc)
			return c.closeErr
		}
		c.state.cq = nil
	}
	c.closeErr = nil
	c.dev.releaseChild()
	return nil
}
