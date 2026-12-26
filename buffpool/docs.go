// Package buffpool provides a size-classed pool of reusable byte buffers.
// | Package buffpool 提供按尺寸分级复用的字节缓冲池。
//
// Buffers are grouped into fixed size classes, one sync.Pool per class, so a
// request for a few hundred bytes never occupies a quarter-megabyte block and
// a large response never forces small allocations to follow it. The nine
// classes are 1, 2, 4, 8, 16, 32, 64, 128 and 256 KiB (2x spacing): requests
// of 512 bytes or more receive at most twice their size, and every request
// receives at least the 1 KiB class. | 缓冲按固定尺寸分级，每级一个 sync.Pool；因此
// 几百字节的请求不会占用 256 KiB 的大块，大响应也不会迫使小分配跟随它迁移。九个分级为
// 1、2、4、8、16、32、64、128、256 KiB（2× 间隔）：不小于 512 字节的请求最多得到自身
// 两倍的容量，所有请求至少占用 1 KiB 分级。
//
// Get returns a slice whose length is zero and whose capacity is at least the
// requested size, so appending within that capacity never reallocates. Get
// panics like make when the requested buffer cannot be allocated; callers must
// bound sizes taken from untrusted input. | Get 返回长度为 0、容量不小于请求值的切片，
// 因此在该容量内 append 不会再次分配。请求的缓冲无法分配时，Get 与 make 一样 panic；
// 调用方必须对来自不可信输入的大小设置上限。
//
// The contents of a returned buffer are NOT guaranteed to be zero: bytes
// written by an earlier owner may still be visible across the whole capacity.
// Callers that rely on zero-filled memory must clear the slice before use;
// callers that write secrets should clear the full capacity before Put, so a
// later request cannot observe them. Clearing only len(buf) is not enough when
// the buffer starts at length zero: use clear(buf[:cap(buf)]). | 返回缓冲的内容
// **不保证为零值**：前一个使用者写入的字节可能在整个容量范围内仍然可见。依赖零值内存的
// 调用方必须在使用前清零；写入敏感数据的调用方应在 Put 前清零整个容量，避免后续请求观察
// 到这些数据。缓冲长度为 0 时仅 clear(buf) 不够，应使用 clear(buf[:cap(buf)])。
//
// Put accepts a buffer only when its capacity is exactly one of the size
// classes and never exceeds MaxSize; everything else is dropped instead of
// pooled, so the pool never hands out more than MaxSize per buffer. Put also
// accepts caller-built slices with a class-sized capacity, but a class-sized
// window inside a larger allocation keeps that whole allocation alive while
// pooled, so pass slices that own their backing array end to end. | Put 只接纳
// 容量恰好等于某一分级且不超过 MaxSize 的缓冲，其余一律丢弃而不归还，因此池分发的单个
// 缓冲不会超过 MaxSize。Put 也接纳调用方自建、容量恰好为分级大小的切片；但大分配区中容量
// 等于分级的窗口会在入池期间让整个分配区保持存活，因此应传入完整拥有其底层数组的切片。
//
// A buffer passed to Put must not be used afterwards: ownership returns to the
// pool and the same memory may be handed out to another goroutine. Put each
// buffer exactly once and do not narrow its capacity first; a narrowed slice
// returns only that window to the pool while the caller keeps the rest of the
// same allocation. | 传给 Put 的缓冲此后不得继续使用：所有权已归还池，同一块内存可能
// 被交给其它 goroutine。每个缓冲只能归还一次，且归还前不得缩小容量；缩小后的切片只把该
// 窗口交还池，调用方仍持有同一分配区的其余部分。
//
// Typical usage | 典型用法：
//
//	buf := buffpool.Get(4096)
//	defer buffpool.Put(buf)
package buffpool
