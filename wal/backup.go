package wal

import (
	"container/heap"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shibingli/ydx/buffpool"
	"github.com/shibingli/ydx/errs"
)

// backupState is the lifecycle of one backup item. | backupState 是一个备份条目的生命周期。
type backupState uint8

const (
	backupPending backupState = iota
	backupRunning
	backupDone
	backupDeleted
)

// backupItem tracks one sealed segment. | backupItem 跟踪一个封段。
type backupItem struct {
	nextTry  time.Time
	seg      *segment
	attempts int
	gen      uint64
	state    backupState
	// deleted is set when Truncate retires the segment before upload. A worker
	// that already took the item checks it before opening or uploading. |
	// Truncate 在上传前退休分段时置位；已取出条目的 worker 在打开或上传前检查。
	deleted atomic.Bool
}

// errBackupDeleted marks a segment removed before upload. | errBackupDeleted 标记上传前已删除的分段。
var errBackupDeleted = errs.New("wal: backup segment was deleted | wal：备份分段已删除")

// enqueueBackup adds one sealed segment to the backup queue. | enqueueBackup 把一个封段加入备份队列。
func (w *WAL) enqueueBackup(seg *segment) {
	if w.opts.backup == nil || seg == nil || seg.size <= int64(segmentHeaderSize) {
		return
	}
	w.backupMu.Lock()
	if _, ok := w.backupItems[seg.seq]; ok {
		w.backupMu.Unlock()
		return
	}
	item := &backupItem{seg: seg}
	w.backupItems[seg.seq] = item
	w.backupPendingN++
	w.scheduleBackupLocked(item)
	pending := w.backupPendingN
	warn := w.opts.backupMaxPending > 0 && pending > w.opts.backupMaxPending && !w.backupWarned
	if warn {
		w.backupWarned = true
	}
	w.backupMu.Unlock()
	w.counters.backupQueued.Add(1)
	if warn {
		w.reportAsync(errs.Detail(ErrBackup, "backup backlog %[1]d exceeds %[2]d | 备份积压 %[1]d 超过阈值 %[2]d",
			pending, w.opts.backupMaxPending))
	}
	w.notifyBackup()
}

// backupPendingLocked counts pending/running items in O(1); the caller holds
// backupMu. | backupPendingLocked 以 O(1) 统计待办/运行中的条目；调用方持有
// backupMu。
func (w *WAL) backupPendingLocked() int {
	return w.backupPendingN
}

// startBackupReconciliation enqueues every sealed segment; workers skip ones
// with a valid .bak marker. | startBackupReconciliation 把所有封段加入队列；worker
// 会跳过已有有效 .bak 标记的分段。
func (w *WAL) startBackupReconciliation() {
	w.mu.RLock()
	sealed := make([]*segment, 0, len(w.segments))
	for _, seg := range w.segments {
		if seg.currentState() == segmentSealed && seg.size > int64(segmentHeaderSize) {
			sealed = append(sealed, seg)
		}
	}
	w.mu.RUnlock()
	for _, seg := range sealed {
		w.enqueueBackup(seg)
	}
}

// backupLoop runs one backup worker. | backupLoop 运行一个备份 worker。
func (w *WAL) backupLoop() {
	defer w.backupWG.Done()
	for {
		if w.backupCtx.Err() != nil {
			return
		}
		item, waitCh, nextTry := w.takeBackup()
		if item == nil {
			if !nextTry.IsZero() {
				timer := time.NewTimer(time.Until(nextTry))
				select {
				case <-w.backupCtx.Done():
					timer.Stop()
					return
				case <-waitCh:
					timer.Stop()
				case <-timer.C:
				}
				continue
			}
			select {
			case <-w.backupCtx.Done():
				return
			case <-waitCh:
				continue
			}
		}
		err := w.runBackup(item)
		switch {
		case err == nil:
			w.finishBackup(item, backupDone, nil)
		case errors.Is(err, errBackupDeleted):
			w.finishBackupDeleted(item)
		default:
			w.counters.backupFailed.Add(1)
			// Schedule a retry without blocking this worker or reporting the
			// error twice; finishBackup sets nextTry and reports once. | 只安排
			// 重试，不阻塞 worker，也不重复上报；finishBackup 设置 nextTry 并
			// 只上报一次。
			w.finishBackup(item, backupPending, err)
		}
	}
}

// takeBackup removes one eligible pending item and returns the current wake
// channel when the queue is empty. The heap keeps this O(log n) instead of
// rescanning every tracked segment on each seal. | takeBackup 取出一个可执行的
// 待办条目；队列为空时返回当前唤醒通道。堆使该操作保持 O(log n)，无需在每次
// 封段时重扫全部跟踪条目。
func (w *WAL) takeBackup() (*backupItem, chan struct{}, time.Time) {
	w.backupMu.Lock()
	defer w.backupMu.Unlock()
	now := time.Now()
	for w.backupQ.Len() > 0 {
		e := heap.Pop(&w.backupQ).(backupQueueEntry)
		item := e.item
		if item.state != backupPending || item.gen != e.gen {
			continue
		}
		if item.nextTry.After(now) {
			w.scheduleBackupLocked(item)
			return nil, w.backupCh, item.nextTry
		}
		item.state = backupRunning
		item.attempts++
		item.seg.retain()
		return item, nil, time.Time{}
	}
	return nil, w.backupCh, time.Time{}
}

// backoffFor returns an exponential retry delay. | backoffFor 返回指数退避延迟。
func backoffFor(item *backupItem) time.Duration {
	d := 100 * time.Millisecond
	for i := 1; i < item.attempts && i < 9; i++ {
		d *= 2
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

// runBackup uploads one item and writes its .bak marker. | runBackup 上传一个条目并写入 .bak 标记。
func (w *WAL) runBackup(item *backupItem) error {
	if item.deleted.Load() {
		return errBackupDeleted
	}
	seg := item.seg
	if seg.size <= int64(segmentHeaderSize) {
		return nil
	}
	seg.metaMu.RLock()
	meta := SegmentMeta{
		Seq: seg.seq, BaseLSN: seg.baseLSN, LastLSN: seg.lastLSN,
		Records: seg.recordCount, Bytes: uint64(seg.size), MinTime: seg.minTime,
		MaxTime: seg.maxTime, SegmentCRC: seg.crc, IdxCRC: seg.idxCRC,
		CommitSeq: seg.commitSeq, CreatedNano: seg.createdNano, WalID: seg.walID,
	}
	seg.metaMu.RUnlock()
	targetID := backupTargetID(w.backupTarget)
	if validBackupMarker(seg.bakPath, targetID, meta, w.metaMAC) {
		// A marker only proves this WAL once observed success. When the target
		// implements BackupVerifier, confirm the object still exists there before
		// trusting it; otherwise a lost remote object would never be re-uploaded.
		// | 标记只证明本 WAL 曾观察到成功。目标实现 BackupVerifier 时必须确认
		// 远端对象仍存在才可信任标记，否则丢失的远端对象永远不会被重传。
		v, ok := w.opts.backup.(BackupVerifier)
		if !ok {
			return nil
		}
		vctx, cancel := context.WithTimeout(w.backupCtx, w.opts.backupVerifyTimeout)
		verr := safeVerify(vctx, v, meta)
		cancel()
		if verr == nil {
			return nil
		}
		// The marker is stale or the object is gone. Re-upload instead of trusting
		// an unverifiable marker: returning an error here would only retry the
		// verification forever and never repair the target. A transient verify
		// failure costs one re-upload; a real target loss is repaired. | 标记已陈旧
		// 或对象已丢失。不能信任无法校验的标记，应重新上传：在此返回错误只会永远
		// 重试校验而不会修复目标。校验的瞬时失败只多一次上传；目标确实丢失时则被
		// 修复。
	}
	f, err := openMetadataRead(seg.path)
	if err != nil {
		if os.IsNotExist(err) {
			return errBackupDeleted
		}
		return errs.WrapDetail(err, ErrBackup, "open %s | 打开 %s 失败", seg.path, seg.path)
	}
	defer f.Close()
	if err := validateSegmentIdentity(seg, f); err != nil {
		return err
	}
	// validateSegmentIdentity performs a positional read. On Windows blocking
	// handles that advances the shared file cursor, so rewind before exposing the
	// file to a sequential Backup implementation; otherwise the uploaded object
	// silently loses its 64-byte header. | validateSegmentIdentity 执行位置读；
	// Windows 阻塞句柄上这会推进共享文件游标。交给顺序读取的 Backup 实现前必须
	// 回退，否则上传对象会静默丢失 64 字节段头。
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errs.WrapDetail(err, ErrBackup, "seek segment %s to start | 定位分段 %s 到起点失败", seg.path, seg.path)
	}
	var idx *os.File
	if idf, err := openMetadataRead(seg.idxPath); err == nil {
		idx = idf
		defer idx.Close()
	}
	var att *os.File
	if af, err := openMetadataRead(seg.attPath); err == nil {
		att = af
		defer att.Close()
	}
	bundle := SegmentBundle{Meta: meta, Data: f}
	if idx != nil {
		bundle.Index = idx
	}
	if att != nil {
		bundle.Attestation = att
	}
	if err := safeBackup(w.backupCtx, w.opts.backup, bundle); err != nil {
		return errs.WrapDetail(err, ErrBackup, "backup segment %d | 备份分段 %d 失败", seg.seq, seg.seq)
	}
	if err := writeBackupMarker(seg.bakPath, targetID, meta, w.opts.fileMode,
		w.metaMAC, w.activeKeyID); err != nil {
		return err
	}
	return nil
}

// finishBackup records a terminal or retry state. | finishBackup 记录终态或重试状态。
func (w *WAL) finishBackup(item *backupItem, state backupState, cause error) {
	w.backupMu.Lock()
	item.state = state
	if state == backupPending {
		item.nextTry = time.Now().Add(backoffFor(item))
		w.scheduleBackupLocked(item)
	} else {
		// Done items need no durable in-memory record; the .bak marker is the
		// durable evidence. Keeping every historical item would pin segments
		// and grow the queue without bound. | 完成条目无需常驻内存；.bak 标记是
		// 持久证据。保留全部历史条目会钉住分段并使队列无限增长。
		if cur, ok := w.backupItems[item.seg.seq]; ok && cur == item {
			delete(w.backupItems, item.seg.seq)
			if w.backupPendingN > 0 {
				w.backupPendingN--
			}
		}
	}
	if w.opts.backupMaxPending > 0 && w.backupPendingN <= w.opts.backupMaxPending {
		w.backupWarned = false
	}
	w.backupMu.Unlock()
	if state == backupDone {
		w.counters.backupDone.Add(1)
		// Drop page cache before retention can delete the segment. | 在保留策略
		// 可能删除分段前回收页缓存。
		w.maybeFadvise(item.seg)
	}
	item.seg.release(w)
	w.notifyBackup()
	if state == backupDone {
		w.triggerRetention()
	}
	if cause != nil {
		w.reportAsync(cause)
	}
}

// finishBackupDeleted retires an in-flight item whose segment was truncated.
// Pending items are removed synchronously by markBackupDeleted, so this only
// handles a running upload that observed the deletion flag. |
// finishBackupDeleted 结束一个分段已被截断的在途条目。待办条目由
// markBackupDeleted 同步移除，因此这里只处理观察到删除标志的运行中上传。
func (w *WAL) finishBackupDeleted(item *backupItem) {
	w.backupMu.Lock()
	if cur, ok := w.backupItems[item.seg.seq]; ok && cur == item {
		delete(w.backupItems, item.seg.seq)
		if w.backupPendingN > 0 {
			w.backupPendingN--
		}
	}
	if w.opts.backupMaxPending > 0 && w.backupPendingN <= w.opts.backupMaxPending {
		w.backupWarned = false
	}
	w.backupMu.Unlock()
	item.seg.release(w)
	w.notifyBackup()
}

// markBackupDeleted marks an item as deleted by truncation. Pending items are
// removed from the queue immediately; a running item keeps its in-flight
// reference and observes the flag before its next upload step. | markBackupDeleted
// 把条目标记为已被截断删除。待办条目立即出队；运行中的条目保留在途引用，
// 并在下一步上传前观察到该标志。
func (w *WAL) markBackupDeleted(seq uint64) {
	w.backupMu.Lock()
	if item, ok := w.backupItems[seq]; ok {
		item.deleted.Store(true)
		if item.state == backupPending {
			// The heap entry becomes stale because its state is no longer
			// pending; no map rescan is needed. | 该堆条目因状态不再是 pending 而
			// 失效；无需重扫映射。
			item.state = backupDeleted
			delete(w.backupItems, seq)
			if w.backupPendingN > 0 {
				w.backupPendingN--
			}
		}
	}
	if w.opts.backupMaxPending > 0 && w.backupPendingN <= w.opts.backupMaxPending {
		w.backupWarned = false
	}
	w.backupMu.Unlock()
	w.notifyBackup()
}

// BackupConfigured reports whether a backup target was configured at Open. |
// BackupConfigured 报告 Open 时是否配置了备份目标。
func (w *WAL) BackupConfigured() bool {
	return w.opts.backup != nil
}

// SupportsSnapshotBackup reports whether the configured backup target
// implements SnapshotBackup, which BackupNow requires. | SupportsSnapshotBackup
// 报告配置的备份目标是否实现 BackupNow 所需的 SnapshotBackup。
func (w *WAL) SupportsSnapshotBackup() bool {
	if w.opts.backup == nil {
		return false
	}
	_, ok := w.opts.backup.(SnapshotBackup)
	return ok
}

// FlushBackups waits for the backups queued before the barrier. | FlushBackups
// 等待屏障之前入队的备份完成。
func (w *WAL) FlushBackups(ctx context.Context) error {
	if w.opts.readOnly {
		return ErrReadOnly
	}
	if w.opts.backup == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := w.control(ctx, kindBarrier); err != nil {
		return err
	}
	w.backupMu.Lock()
	seqs := make([]uint64, 0, len(w.backupItems))
	for seq, item := range w.backupItems {
		if item.state == backupPending || item.state == backupRunning {
			seqs = append(seqs, seq)
		}
	}
	w.backupMu.Unlock()
	return w.waitBackups(ctx, seqs, nil)
}

// BackupNow rotates the active segment, waits for every referenced segment,
// and atomically publishes a restore-complete BackupSet. Targets that do not
// implement SnapshotBackup return ErrUnsupported. | BackupNow 轮转活动段、等待
// 所有引用分段完成备份，并原子发布可完整恢复的 BackupSet；未实现
// SnapshotBackup 的目标返回 ErrUnsupported。
func (w *WAL) BackupNow(ctx context.Context) error {
	if w.opts.readOnly {
		return ErrReadOnly
	}
	if w.opts.backup == nil {
		return nil
	}
	sb, ok := w.opts.backup.(SnapshotBackup)
	if !ok {
		return errs.Detail(ErrUnsupported, "BackupNow requires a SnapshotBackup target | BackupNow 需要支持 SnapshotBackup 的备份目标")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Capture and publication are one ordered operation; concurrent calls must
	// not let an older capture overwrite a newer BACKUP.snap. | 捕获与发布是一次有序
	// 操作；并发调用不得让较旧捕获覆盖较新的 BACKUP.snap。
	w.backupNowMu.Lock()
	defer w.backupNowMu.Unlock()
	// Share verifications between the upload/verify/snapshot phases of this one
	// BackupNow. The default has no cross-call trust. | 在本次 BackupNow 的上传/
	// 校验/快照阶段共享校验结果。默认不跨调用信任。
	if vb, ok := w.opts.backup.(VerifyBatcher); ok {
		vb.BeginVerifyBatch()
		defer vb.EndVerifyBatch()
	}
	if err := w.Rotate(); err != nil {
		return err
	}
	if err := w.FlushBackups(ctx); err != nil {
		return err
	}
	res, err := w.control(ctx, kindBackupSnapshot)
	if err != nil {
		return err
	}
	set := res.backupSet
	if set == nil {
		return errs.Detail(ErrBackup, "no backup set was captured | 未捕获到备份集")
	}
	if err := w.waitBackups(ctx, backupSetSeqs(set), set); err != nil {
		return err
	}
	// Authenticate every segment before any target can publish the set. The tag
	// covers the complete segment bytes, so a forged CRC32 equation can no longer
	// substitute a payload that keeps the sealed CRC. |
	// 在任何目标发布集合前认证每个分段。标签覆盖完整分段字节，伪造 CRC32 方程不再能
	// 替换保持封段 CRC 的负载。
	if err := w.populateBackupSegmentHMACs(ctx, set); err != nil {
		w.counters.backupSnapshotErr.Add(1)
		return err
	}
	if err := w.verifyBackupSet(ctx, set); err != nil {
		return err
	}
	if err := safeSnapshotBackup(ctx, sb, *set); err != nil {
		w.counters.backupSnapshotErr.Add(1)
		return errs.WrapDetail(err, ErrBackup, "publish backup snapshot | 发布备份快照失败")
	}
	w.counters.backupSnapshots.Add(1)
	return nil
}

// backupSetSeqs returns the set's segment sequences. | backupSetSeqs 返回集合的
// 分段序号。
func backupSetSeqs(set *BackupSet) []uint64 {
	seqs := make([]uint64, 0, len(set.Segments))
	for _, m := range set.Segments {
		seqs = append(seqs, m.Seq)
	}
	return seqs
}

// verifyBackupSet proves that every segment in the set has a durable .bak
// marker and, when the target implements BackupVerifier, still exists at the
// target. | verifyBackupSet 证明集合内每个分段都有持久 .bak 标记；目标实现
// BackupVerifier 时还要证明目标对象仍存在。
func (w *WAL) verifyBackupSet(ctx context.Context, set *BackupSet) error {
	targetID := backupTargetID(w.backupTarget)
	for _, m := range set.Segments {
		if !validBackupMarker(backupPath(w.dir, m.Seq), targetID, m, w.metaMAC) {
			return errs.Detail(ErrBackup, "segment %[1]d has no valid backup marker | 分段 %[1]d 没有有效备份标记", m.Seq)
		}
	}
	if v, ok := w.opts.backup.(BackupVerifier); ok {
		for _, m := range set.Segments {
			vctx, cancel := context.WithTimeout(ctx, w.opts.backupVerifyTimeout)
			err := safeVerify(vctx, v, m)
			cancel()
			if err != nil {
				return errs.WrapDetail(err, ErrBackup, "verify segment %d at backup target | 在备份目标校验分段 %d 失败", m.Seq, m.Seq)
			}
		}
	}
	return nil
}

// safeSnapshotBackup isolates user callback panics. | safeSnapshotBackup 隔离
// 用户回调 panic。
func safeSnapshotBackup(ctx context.Context, b SnapshotBackup, set BackupSet) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errs.Detail(ErrBackup, "snapshot backup callback panicked: %v | 快照备份回调 panic：%v", r, r)
		}
	}()
	return b.BackupSnapshot(ctx, set)
}

// waitBackups waits for the given sequences to reach a terminal state. In
// strict mode (set non-nil, used by BackupNow) a sequence that left the queue
// must still have a valid .bak marker; otherwise the referenced segment can no
// longer be proven backed up and ErrNotFound is returned. Non-strict
// FlushBackups ignores segments retired while it waited. |
// waitBackups 等待给定序号进入终态。严格模式（set 非 nil，用于 BackupNow）下，
// 已离开队列的序号仍必须有有效 .bak 标记；否则被引用分段无法证明已备份，返回
// ErrNotFound。非严格的 FlushBackups 忽略等待期间被退休的分段。
func (w *WAL) waitBackups(ctx context.Context, seqs []uint64, set *BackupSet) error {
	if len(seqs) == 0 {
		return nil
	}
	strict := set != nil
	bySeq := make(map[uint64]SegmentMeta, len(seqs))
	if strict {
		for _, m := range set.Segments {
			bySeq[m.Seq] = m
		}
	}
	targetID := backupTargetID(w.backupTarget)
	for {
		w.backupMu.Lock()
		allTerminal := true
		var verify []uint64
		for _, seq := range seqs {
			item, ok := w.backupItems[seq]
			if !ok || item.state == backupDone || item.state == backupDeleted {
				verify = append(verify, seq)
				continue
			}
			allTerminal = false
			break
		}
		ch := w.backupCh
		w.backupMu.Unlock()
		if allTerminal {
			if !strict {
				return nil
			}
			for _, seq := range verify {
				m, ok := bySeq[seq]
				if !ok || !validBackupMarker(backupPath(w.dir, seq), targetID, m, w.metaMAC) {
					return ErrNotFound
				}
			}
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		case <-w.closing:
			return ErrClosed
		case <-w.closedCh:
			return ErrClosed
		}
	}
}

// safeBackup isolates user callback panics. | safeBackup 隔离用户回调 panic。
func safeBackup(ctx context.Context, b Backup, bundle SegmentBundle) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errs.Detail(ErrBackup, "backup callback panicked: %v | 备份回调 panic：%v", r, r)
		}
	}()
	return b.Backup(ctx, bundle)
}

// safeVerify isolates BackupVerifier panics. | safeVerify 隔离 BackupVerifier panic。
func safeVerify(ctx context.Context, v BackupVerifier, meta SegmentMeta) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errs.Detail(ErrBackup, "verifier panicked: %v | 校验器 panic：%v", r, r)
		}
	}()
	return v.Verify(ctx, meta)
}

// Backup marker constants. | 备份标记常量。
const (
	backupMagic = "YDXBAK01"
	// backupHeaderSize is the single marker size. The MAC occupies 76..100 and
	// the CRC follows; markers without a MAC keep the tag area zeroed. |
	// backupHeaderSize 是唯一的标记大小。MAC 位于 76..100，CRC 紧随其后；无 MAC
	// 的标记把标签区保持为零。
	backupHeaderSize = uint32(104)
	// backupOffFlags stores the format flag bits, including the unified marker
	// and backupFlagMAC. | backupOffFlags 存储格式标志位，包括统一标记与
	// backupFlagMAC。
	backupOffFlags     = 72
	backupOffDataVer   = 74
	backupFlagMAC      = uint16(1 << 0)
	backupMAGICOffset  = 76
	backupCRCOffsetMAC = 100
	// maxBackupSnapshotBytes bounds BACKUP.snap. The file lists segments and
	// sidecar metadata, so a legitimate snapshot is far smaller; reading an
	// unbounded file from an untrusted backup directory could exhaust memory. |
	// maxBackupSnapshotBytes 限制 BACKUP.snap。该文件只列出分段与侧车元数据，正规
	// 快照远小于该值；从不可信备份目录读取无上限文件可能耗尽内存。
	maxBackupSnapshotBytes = int64(64 << 20)
	backupCRCOffset        = 76
)

// backupTargetID hashes a stable target string. | backupTargetID 对稳定目标字符串做哈希。
func backupTargetID(target string) [16]byte {
	sum := sha256.Sum256([]byte(target))
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

// writeBackupMarker atomically writes a .bak marker. With metadata MACs enabled
// it writes version 2, whose HMAC proves that a member holding the key observed
// the successful upload; otherwise it writes a CRC-only marker. | writeBackupMarker 原子写入 .bak 标记。启用元数据 MAC 时写入
// 认证标签，证明持有密钥的成员观察到上传成功；否则写仅 CRC 标记。
func writeBackupMarker(path string, targetID [16]byte, meta SegmentMeta, mode os.FileMode,
	mac *metadataMAC, activeKeyID uint32) error {
	var buf [backupHeaderSize]byte
	copy(buf[0:], backupMagic)
	binary.LittleEndian.PutUint16(buf[8:], FormatVersion)
	flags := formatFlagUnified
	authenticated := mac != nil && mac.enabled
	if authenticated {
		flags |= backupFlagMAC
	}
	binary.LittleEndian.PutUint16(buf[backupOffFlags:], flags)
	// The marker carries the backup data-semantics version, separate from the
	// container FormatVersion. | 标记携带备份数据语义版本，与容器 FormatVersion
	// 分离。
	binary.LittleEndian.PutUint16(buf[backupOffDataVer:], BackupDataVersion)
	binary.LittleEndian.PutUint32(buf[12:], backupHeaderSize)
	binary.LittleEndian.PutUint64(buf[16:], meta.Seq)
	binary.LittleEndian.PutUint32(buf[24:], meta.SegmentCRC)
	binary.LittleEndian.PutUint64(buf[32:], uint64(time.Now().UnixNano()))
	copy(buf[40:], targetID[:])
	copy(buf[56:], meta.WalID[:])
	if authenticated {
		tag, err := mac.sign(metadataMACDomainBackupMarker,
			buf[:backupMAGICOffset], activeKeyID)
		if err != nil {
			return err
		}
		if len(tag) < metadataMACSize {
			return errs.Detail(ErrInvalidKey, "backup marker MAC is unavailable | 备份标记 MAC 不可用")
		}
		copy(buf[backupMAGICOffset:backupCRCOffsetMAC], tag[:metadataMACSize])
	}
	binary.LittleEndian.PutUint32(buf[backupCRCOffsetMAC:], checksum(buf[:backupCRCOffsetMAC]))
	return writeFileAtomic(path, buf[:], mode)
}

// validBackupMarker reports whether path holds a marker for meta. A marker that
// with the authentication flag is verified only with a configured metadata key;
// a CRC-only marker is accepted only when MACs are disabled. Any stale marker is treated as absent,
// causing a safe re-upload rather than trusting an unauthenticated claim. |
// validBackupMarker 返回 path 是否保存了 meta 的有效标记。声称版本 2 的标记只会在
// 配置了元数据密钥时校验；仅 CRC 标记仅在 MAC 关闭时接受。任何陈旧标记都被视为不存在，
// 触发安全重传，而不是信任未认证的声明。
func validBackupMarker(path string, targetID [16]byte, meta SegmentMeta,
	mac *metadataMAC) bool {
	data, err := readFileLimited(path, int64(backupHeaderSize))
	if err != nil || len(data) != int(backupHeaderSize) {
		return false
	}
	if string(data[0:8]) != backupMagic {
		return false
	}
	version := binary.LittleEndian.Uint16(data[8:])
	flags := binary.LittleEndian.Uint16(data[backupOffFlags:])
	if err := checkFormatVersion(version, flags); err != nil {
		return false
	}
	if binary.LittleEndian.Uint32(data[12:]) != backupHeaderSize ||
		flags&^(formatFlagUnified|backupFlagMAC) != 0 {
		return false
	}
	// Markers are regenerated, not migrated: only a current-version, current
	// data-version marker proves an upload of data this build can describe. |
	// 标记会被重新生成而不是迁移：只有当前版本与当前数据版本的标记才能证明上传数据
	// 可被本构建描述。
	if version != FormatVersion ||
		binary.LittleEndian.Uint16(data[backupOffDataVer:]) != BackupDataVersion {
		return false
	}
	if binary.LittleEndian.Uint32(data[backupCRCOffsetMAC:]) !=
		checksum(data[:backupCRCOffsetMAC]) {
		return false
	}
	if flags&backupFlagMAC != 0 {
		if mac == nil || !mac.enabled {
			return false
		}
		if !mac.verify(metadataMACDomainBackupMarker,
			data[:backupMAGICOffset], data[backupMAGICOffset:backupCRCOffsetMAC]) {
			return false
		}
	} else if mac != nil && mac.enabled {
		// A marker without a MAC cannot prove key possession. |
		// 没有 MAC 的标记无法证明持有密钥。
		return false
	}
	var gotTarget [16]byte
	copy(gotTarget[:], data[40:])
	var gotWAL [16]byte
	copy(gotWAL[:], data[56:])
	return binary.LittleEndian.Uint64(data[16:]) == meta.Seq &&
		binary.LittleEndian.Uint32(data[24:]) == meta.SegmentCRC &&
		gotTarget == targetID && gotWAL == meta.WalID
}

// dirBackup is the built-in local-directory Backup. | dirBackup 是内置的本地目录备份。
type dirBackup struct {
	dir    string
	target string
	// snapshotMu serializes BACKUP.snap publication. Concurrent BackupNow calls
	// share the fixed BACKUP.snap.tmp path, so an unlocked write could mix two
	// snapshots and publish a corrupt commit point. | snapshotMu 串行化
	// BACKUP.snap 发布；并发 BackupNow 共用固定的 BACKUP.snap.tmp 路径，未加锁
	// 的写入可能混合两份快照并发布损坏的提交点。
	snapshotMu sync.Mutex
	// verified caches successful CRC checks keyed by segment sequence for an
	// explicitly configured TTL. The default TTL is zero: cross-call trust is
	// off, because only a full re-read detects in-place corruption that keeps
	// size and modification time. | verified 按分段序号缓存成功的 CRC 校验，仅供
	// 显式配置的 TTL 使用。默认 TTL 为零：跨调用信任关闭，因为只有完整重读才能
	// 检测保持大小与修改时间的就地损坏。
	verifiedMu sync.Mutex
	verified   map[uint64]verifiedTarget
	cacheTTL   atomic.Int64
	// batchMu/batchN/batchCache share verification results only within one
	// BackupNow verify+snapshot operation. | batchMu/batchN/batchCache 只在单次
	// BackupNow 的校验+快照操作内共享校验结果。
	batchMu    sync.Mutex
	batchCache map[uint64]verifiedTarget
	batchN     int
	// crcChecks counts full target CRC computations and cacheHits counts reused
	// verifications for observability and tests. | crcChecks 统计目标 CRC 全量
	// 计算次数，cacheHits 统计复用的校验次数，用于观测与测试。
	crcChecks atomic.Int64
	cacheHits atomic.Int64
}

// verifiedTarget is one cached verification result. | verifiedTarget 是一条缓存
// 的校验结果。
type verifiedTarget struct {
	modTime time.Time
	checked time.Time
	size    int64
	crc     uint32
}

// backupVerifiedMax bounds the cross-call verified cache; exceeding it prunes
// expired entries and then clears the map. | backupVerifiedMax 限制跨调用校验
// 缓存；超出时先清理过期条目，仍超出则清空。
const backupVerifiedMax = 8192

// setCacheTTL configures cross-call verification trust. Zero disables it and
// clears any previously cached results. | setCacheTTL 配置跨调用校验信任。零值
// 关闭并清空此前缓存的结果。
func (b *dirBackup) setCacheTTL(d time.Duration) {
	if d < 0 {
		d = 0
	}
	b.cacheTTL.Store(int64(d))
	if d == 0 {
		b.verifiedMu.Lock()
		b.verified = nil
		b.verifiedMu.Unlock()
	}
}

// BeginVerifyBatch starts one operation-scoped verification cache. |
// BeginVerifyBatch 启动一个操作级校验缓存。
func (b *dirBackup) BeginVerifyBatch() {
	b.batchMu.Lock()
	if b.batchN == 0 {
		b.batchCache = make(map[uint64]verifiedTarget)
	}
	b.batchN++
	b.batchMu.Unlock()
}

// EndVerifyBatch releases one operation-scoped verification cache. |
// EndVerifyBatch 释放一个操作级校验缓存。
func (b *dirBackup) EndVerifyBatch() {
	b.batchMu.Lock()
	if b.batchN > 0 {
		b.batchN--
	}
	if b.batchN == 0 {
		b.batchCache = nil
	}
	b.batchMu.Unlock()
}

// VerifyStats reports full CRC scans and reused verifications. | VerifyStats
// 报告完整 CRC 扫描与复用校验次数。
func (b *dirBackup) VerifyStats() (crcReads, cacheHits uint64) {
	return uint64(b.crcChecks.Load()), uint64(b.cacheHits.Load())
}

// cachedVerified reports whether seq was verified for exactly this size, CRC,
// and modification time. The operation-scoped batch cache is always consulted;
// the cross-call cache only while a positive TTL is configured. |
// cachedVerified 返回 seq 是否以完全相同的大小、CRC 与修改时间通过校验。操作级
// 批次缓存总会查询；跨调用缓存仅在配置了正 TTL 时查询。
func (b *dirBackup) cachedVerified(seq uint64, size int64, crc uint32, info os.FileInfo) bool {
	if info == nil || info.Size() != size {
		return false
	}
	b.batchMu.Lock()
	e, ok := b.batchCache[seq]
	b.batchMu.Unlock()
	if ok && e.size == size && e.crc == crc && e.modTime.Equal(info.ModTime()) {
		b.cacheHits.Add(1)
		return true
	}
	ttl := time.Duration(b.cacheTTL.Load())
	if ttl <= 0 {
		return false
	}
	b.verifiedMu.Lock()
	e, ok = b.verified[seq]
	b.verifiedMu.Unlock()
	if ok && e.size == size && e.crc == crc && e.modTime.Equal(info.ModTime()) &&
		time.Since(e.checked) < ttl {
		b.cacheHits.Add(1)
		return true
	}
	return false
}

// recordVerified caches one successful verification. The operation-scoped cache
// always receives it; the cross-call cache only while a positive TTL is set. |
// recordVerified 缓存一次成功的校验。操作级缓存总会记录；跨调用缓存仅在设置了
// 正 TTL 时记录。
func (b *dirBackup) recordVerified(seq uint64, size int64, crc uint32, info os.FileInfo) {
	if info == nil {
		return
	}
	entry := verifiedTarget{size: size, crc: crc, modTime: info.ModTime(), checked: time.Now()}
	b.batchMu.Lock()
	if b.batchN > 0 {
		b.batchCache[seq] = entry
	}
	b.batchMu.Unlock()
	ttl := time.Duration(b.cacheTTL.Load())
	if ttl <= 0 {
		return
	}
	b.verifiedMu.Lock()
	if b.verified == nil {
		b.verified = make(map[uint64]verifiedTarget)
	}
	if len(b.verified) >= backupVerifiedMax {
		for k, e := range b.verified {
			if time.Since(e.checked) >= ttl {
				delete(b.verified, k)
			}
		}
		if len(b.verified) >= backupVerifiedMax {
			b.verified = make(map[uint64]verifiedTarget)
		}
	}
	b.verified[seq] = entry
	b.verifiedMu.Unlock()
}

// DirBackup returns a local-directory backup implementation. | DirBackup 返回本地目录备份实现。
func DirBackup(dir string) Backup {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	return &dirBackup{dir: abs, target: "dir:" + abs}
}

// Target returns the stable target identifier. | Target 返回稳定目标标识。
func (b *dirBackup) Target() string { return b.target }

// Backup copies one segment into the target directory. | Backup 把一个分段复制到目标目录。
func (b *dirBackup) Backup(ctx context.Context, bundle SegmentBundle) error {
	if err := ensureDir(b.dir, 0o700); err != nil {
		return err
	}
	walPath := filepath.Join(b.dir, fmt.Sprintf(segmentNameFormat, bundle.Meta.Seq))
	copyNeeded := true
	if info, err := os.Stat(walPath); err == nil && uint64(info.Size()) == bundle.Meta.Bytes {
		// A same-size destination is only trustworthy when its header names the
		// same segment and a compatible format, and its CRC matches the source
		// summary; otherwise a future-version object could be adopted by a
		// current marker and never restored. | 只有目标段头指向同一分段且格式兼容、
		// 并且 CRC 与源摘要一致时才信任同尺寸目标；否则未来版本对象可能被当前标记
		// 收养，导致永远无法恢复。
		if h, _, herr := readSegmentHeaderFile(walPath); herr == nil &&
			h.seq == bundle.Meta.Seq && h.baseLSN == bundle.Meta.BaseLSN &&
			(bundle.Meta.WalID == ([16]byte{}) || h.walID == bundle.Meta.WalID) {
			if b.cachedVerified(bundle.Meta.Seq, int64(bundle.Meta.Bytes), bundle.Meta.SegmentCRC, info) {
				copyNeeded = false
			} else {
				b.crcChecks.Add(1)
				if crc, err := segmentFileCRC(ctx, walPath); err == nil && crc == bundle.Meta.SegmentCRC {
					b.recordVerified(bundle.Meta.Seq, int64(bundle.Meta.Bytes), crc, info)
					copyNeeded = false
				}
			}
		}
	}
	if copyNeeded {
		if err := copyBackupFile(ctx, walPath, bundle.Data); err != nil {
			return errs.WrapDetail(err, ErrBackup, "copy wal %d | 复制 wal %d 失败", bundle.Meta.Seq, bundle.Meta.Seq)
		}
		// A copied target is only trusted after its bytes are CRC-verified
		// against the sealed summary. Recording the expected CRC without reading
		// the copy would let a corrupted source publish a non-restore-complete
		// BACKUP.snap when the snapshot phase reuses the batch cache. |
		// 复制后的目标只有在字节 CRC 与封段摘要一致时才可信。未读取副本就记录期望
		// CRC，会让损坏的源在快照阶段复用批次缓存时发布不可完整恢复的 BACKUP.snap。
		info, statErr := os.Stat(walPath)
		if statErr != nil {
			return errs.WrapDetail(statErr, ErrBackup, "stat copied wal %d | 检查复制后的 wal %d 失败", bundle.Meta.Seq, bundle.Meta.Seq)
		}
		if uint64(info.Size()) != bundle.Meta.Bytes {
			return errs.Detail(ErrBackup, "copied segment %[1]d has %[2]d bytes, want %[3]d | 复制后的分段 %[1]d 为 %[2]d 字节，期望 %[3]d",
				bundle.Meta.Seq, info.Size(), bundle.Meta.Bytes)
		}
		b.crcChecks.Add(1)
		crc, err := segmentFileCRC(ctx, walPath)
		if err != nil {
			return errs.WrapDetail(err, ErrBackup, "checksum copied wal %d | 校验复制后的 wal %d 失败", bundle.Meta.Seq, bundle.Meta.Seq)
		}
		if crc != bundle.Meta.SegmentCRC {
			return errs.Detail(ErrBackup, "copied segment %[1]d CRC mismatch: source bytes disagree with its sealed summary | 复制后的分段 %[1]d CRC 不匹配：源字节与封段摘要不一致", bundle.Meta.Seq)
		}
		b.recordVerified(bundle.Meta.Seq, int64(bundle.Meta.Bytes), crc, info)
	}
	if bundle.Index != nil {
		idxPath := filepath.Join(b.dir, fmt.Sprintf(indexNameFormat, bundle.Meta.Seq))
		copyIdx := true
		if data, err := readFileLimited(idxPath, maxSidecarBytes); err == nil && bundle.Meta.IdxCRC != 0 && checksum(data) == bundle.Meta.IdxCRC {
			copyIdx = false
		}
		if copyIdx {
			if err := copyBackupFile(ctx, idxPath, bundle.Index); err != nil {
				return errs.WrapDetail(err, ErrBackup, "copy idx %d | 复制 idx %d 失败", bundle.Meta.Seq, bundle.Meta.Seq)
			}
		}
	}
	if bundle.Attestation != nil {
		// .att is not referenced by BACKUP.snap (restore regenerates it), but a
		// target that keeps it can audit segment provenance. |
		// .att 不被 BACKUP.snap 引用（恢复会重新生成），但保留它的目标可以审计分段来源。
		attPath := filepath.Join(b.dir, zeroPad20(bundle.Meta.Seq)+attestSuffix)
		if err := copyBackupFile(ctx, attPath, bundle.Attestation); err != nil {
			return errs.WrapDetail(err, ErrBackup, "copy attestation %d | 复制认证文件 %d 失败", bundle.Meta.Seq, bundle.Meta.Seq)
		}
	}
	return nil
}

// BackupSnapshot verifies every referenced segment and atomically publishes
// BACKUP.snap. The verification makes the snapshot the commit point of a
// restore-complete set: a partially uploaded segment can never be referenced. |
// BackupSnapshot 校验每个引用分段并原子发布 BACKUP.snap。校验使快照成为完整
// 恢复集的提交点：未完整上传的分段永远不会被引用。
func (b *dirBackup) BackupSnapshot(ctx context.Context, set BackupSet) error {
	b.snapshotMu.Lock()
	defer b.snapshotMu.Unlock()
	if err := ensureDir(b.dir, 0o700); err != nil {
		return err
	}
	for _, m := range set.Segments {
		path := filepath.Join(b.dir, fmt.Sprintf(segmentNameFormat, m.Seq))
		info, err := os.Stat(path)
		if err != nil {
			return errs.WrapDetail(err, ErrBackup, "stat backup segment %d | 检查备份分段 %d 失败", m.Seq, m.Seq)
		}
		if uint64(info.Size()) != m.Bytes {
			return errs.Detail(ErrBackup, "backup segment %[1]d size %[2]d, want %[3]d | 备份分段 %[1]d 大小 %[2]d，期望 %[3]d",
				m.Seq, info.Size(), m.Bytes)
		}
		// A snapshot must never reference a target whose header is unreadable,
		// from another WAL, or from a future format. | 快照绝不能引用段头不可读、
		// 来自其它 WAL 或未来格式的目标。
		h, _, herr := readSegmentHeaderFile(path)
		if herr != nil {
			return errs.WrapDetail(herr, ErrBackup, "read backup segment %d header | 读取备份分段 %d 段头失败", m.Seq, m.Seq)
		}
		if h.seq != m.Seq || h.baseLSN != m.BaseLSN ||
			(m.WalID != ([16]byte{}) && h.walID != m.WalID) {
			return errs.Detail(ErrBackup, "backup segment %[1]d header identity does not match the set | 备份分段 %[1]d 段头标识与集合不匹配", m.Seq)
		}
		if !b.cachedVerified(m.Seq, int64(m.Bytes), m.SegmentCRC, info) {
			b.crcChecks.Add(1)
			crc, err := segmentFileCRC(ctx, path)
			if err != nil {
				return errs.WrapDetail(err, ErrBackup, "checksum backup segment %d | 校验备份分段 %d 失败", m.Seq, m.Seq)
			}
			if crc != m.SegmentCRC {
				return errs.Detail(ErrBackup, "backup segment %[1]d CRC mismatch | 备份分段 %[1]d CRC 不匹配", m.Seq)
			}
			b.recordVerified(m.Seq, int64(m.Bytes), crc, info)
		}
		if m.IdxCRC != 0 {
			idxPath := filepath.Join(b.dir, fmt.Sprintf(indexNameFormat, m.Seq))
			if data, err := readFileLimited(idxPath, maxSidecarBytes); err == nil && checksum(data) != m.IdxCRC {
				return errs.Detail(ErrBackup, "backup sidecar %[1]d CRC mismatch | 备份侧车 %[1]d CRC 不匹配", m.Seq)
			}
		}
	}
	data, err := EncodeBackupSet(set)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(b.dir, backupSnapshotName), data, 0o600)
}

// Verify checks the target segment and its header. | Verify 校验目标分段及其段头。
func (b *dirBackup) Verify(ctx context.Context, meta SegmentMeta) error {
	path := filepath.Join(b.dir, fmt.Sprintf(segmentNameFormat, meta.Seq))
	info, err := os.Stat(path)
	if err != nil {
		return errs.WrapDetail(err, ErrBackup, "stat %s | 检查 %s 失败", path, path)
	}
	if uint64(info.Size()) != meta.Bytes {
		return errs.Detail(ErrBackup, "backup %[1]s size %[2]d, want %[3]d | 备份 %[1]s 大小 %[2]d，期望 %[3]d",
			path, info.Size(), meta.Bytes)
	}
	if b.cachedVerified(meta.Seq, int64(meta.Bytes), meta.SegmentCRC, info) {
		// The cheap header identity check still runs on a cache hit. | 命中缓存
		// 时仍执行廉价的段头身份校验。
		h, _, err := readSegmentHeaderFile(path)
		if err != nil {
			return errs.Wrap(err, ErrBackup)
		}
		if h.seq != meta.Seq || h.baseLSN != meta.BaseLSN ||
			(meta.WalID != ([16]byte{}) && h.walID != meta.WalID) {
			return errs.Detail(ErrBackup, "backup %s header mismatch | 备份 %s 段头不匹配", path, path)
		}
		return nil
	}
	h, _, err := readSegmentHeaderFile(path)
	if err != nil {
		return errs.Wrap(err, ErrBackup)
	}
	if h.seq != meta.Seq || h.baseLSN != meta.BaseLSN ||
		(meta.WalID != ([16]byte{}) && h.walID != meta.WalID) {
		return errs.Detail(ErrBackup, "backup %s header mismatch | 备份 %s 段头不匹配", path, path)
	}
	b.crcChecks.Add(1)
	crc, err := segmentFileCRC(ctx, path)
	if err != nil {
		return errs.WrapDetail(err, ErrBackup, "checksum backup %s | 校验备份 %s 失败", path, path)
	}
	if crc != meta.SegmentCRC {
		return errs.Detail(ErrBackup, "backup %[1]s CRC mismatch | 备份 %[1]s CRC 不匹配", path)
	}
	b.recordVerified(meta.Seq, int64(meta.Bytes), crc, info)
	return nil
}

// segmentFileCRC computes the segment CRC over [64, size), honoring ctx during
// the read so a verifier timeout can interrupt a large target. | segmentFileCRC
// 计算 [64, size) 区间的分段 CRC 并在读取期间响应 ctx，使校验超时可中断大文件。
func segmentFileCRC(ctx context.Context, path string) (uint32, error) {
	f, err := openMetadataRead(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := info.Size()
	buf := buffpool.Get(64 << 10)
	buf = buf[:64<<10]
	defer buffpool.Put(buf[:0])
	crc := uint32(0)
	for off := int64(segmentHeaderSize); off < size; {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		n := int64(len(buf))
		if off+n > size {
			n = size - off
		}
		if err := readFullAt(f, buf[:n], off); err != nil {
			return 0, err
		}
		crc = appendCRC(crc, buf[:n])
		off += n
	}
	return crc, nil
}

// backupSegmentHMAC computes the data-version 3 segment tag over
// domain || walID || seq || size || complete segment bytes. The domain and the
// fixed-width identity fields prevent a tag from being reused for another
// segment or artifact. | backupSegmentHMAC 计算数据版本 3 分段标签，覆盖
// domain || walID || seq || size || 完整分段字节。域与定宽身份字段防止标签被
// 重用于其它分段或产物。
func backupSegmentHMAC(ctx context.Context, f *os.File, meta SegmentMeta, key []byte) ([32]byte, error) {
	var out [32]byte
	if len(key) == 0 {
		return out, errs.Detail(ErrInvalidKey, "backup segment HMAC requires a metadata key | 备份分段 HMAC 需要元数据密钥")
	}
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(backupSegmentHMACDomain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(meta.WalID[:])
	var width [16]byte
	binary.LittleEndian.PutUint64(width[0:], meta.Seq)
	binary.LittleEndian.PutUint64(width[8:], meta.Bytes)
	_, _ = h.Write(width[:])
	info, err := f.Stat()
	if err != nil {
		return out, errs.WrapDetail(err, ErrStorage, "stat backup segment | 检查备份分段失败")
	}
	if uint64(info.Size()) != meta.Bytes {
		return out, errs.Detail(ErrBackup,
			"backup segment %[1]d is %[2]d bytes, want %[3]d | 备份分段 %[1]d 为 %[2]d 字节，期望 %[3]d",
			meta.Seq, info.Size(), meta.Bytes)
	}
	buf := buffpool.Get(64 << 10)
	buf = buf[:64<<10]
	defer buffpool.Put(buf[:0])
	for off := int64(0); off < info.Size(); {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		n := int64(len(buf))
		if off+n > info.Size() {
			n = info.Size() - off
		}
		if err := readFullAt(f, buf[:n], off); err != nil {
			return out, errs.WrapDetail(err, ErrStorage, "read backup segment %d | 读取备份分段 %d 失败", meta.Seq, meta.Seq)
		}
		_, _ = h.Write(buf[:n])
		off += n
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

// segmentFileHMAC opens path and computes its v3 segment tag. |
// segmentFileHMAC 打开 path 并计算其 v3 分段标签。
func segmentFileHMAC(ctx context.Context, path string, meta SegmentMeta, key []byte) ([32]byte, error) {
	f, err := openMetadataRead(path)
	if err != nil {
		return [32]byte{}, err
	}
	defer f.Close()
	return backupSegmentHMAC(ctx, f, meta, key)
}

// verifyBackupSegmentHMACFile proves a source or target segment matches the
// tag sealed into BACKUP.snap. A missing tag or tag under no configured key
// fails closed; candidate keys are tried so a snapshot signed by another key in
// the ring still restores. | verifyBackupSegmentHMACFile 证明源或目标分段与
// BACKUP.snap 中封印的标签一致。标签缺失或没有已配置密钥能校验时失败关闭；逐个尝试
// 候选密钥，使环中其它密钥签名的快照仍可恢复。
func verifyBackupSegmentHMACFile(ctx context.Context, path string, meta SegmentMeta, mac *metadataMAC) error {
	if mac == nil || !mac.enabled {
		return nil
	}
	var zero [32]byte
	if meta.SegmentHMAC == zero {
		return errs.Detail(ErrAuth,
			"backup segment %[1]d has no segment HMAC; restore it explicitly with legacy segments allowed | 备份分段 %[1]d 没有分段 HMAC；需显式允许旧分段后恢复", meta.Seq)
	}
	for _, key := range mac.candidates {
		if len(key) == 0 {
			continue
		}
		got, err := segmentFileHMAC(ctx, path, meta, key)
		if err != nil {
			return err
		}
		if hmac.Equal(got[:], meta.SegmentHMAC[:]) {
			return nil
		}
	}
	return errs.Detail(ErrAuth,
		"backup segment %[1]d failed segment HMAC verification | 备份分段 %[1]d 分段 HMAC 校验失败", meta.Seq)
}

// populateBackupSegmentHMACs attaches a segment tag to every entry of an
// authenticated set. It runs on the BackupNow caller goroutine after every
// segment upload completed, before any target can publish the snapshot. |
// populateBackupSegmentHMACs 为已认证集合的每个条目附加分段标签。它在 BackupNow
// 调用协程上、全部段上传完成后、任何目标发布快照前运行。
func (w *WAL) populateBackupSegmentHMACs(ctx context.Context, set *BackupSet) error {
	if set == nil || len(set.macKey) == 0 {
		return nil
	}
	for i := range set.Segments {
		m := &set.Segments[i]
		path := segmentPath(w.dir, m.Seq)
		tag, err := segmentFileHMAC(ctx, path, *m, set.macKey)
		if err != nil {
			return errs.WrapDetail(err, ErrBackup,
				"compute segment HMAC for %d | 计算分段 %d 的 HMAC 失败", m.Seq, m.Seq)
		}
		m.SegmentHMAC = tag
	}
	return nil
}

// copyBackupFile copies src to dst atomically, preferring reflink. | copyBackupFile
// 原子复制 src 到 dst，优先使用 reflink。
func copyBackupFile(ctx context.Context, dst string, src io.Reader) error {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if srcFile, isFile := src.(*os.File); isFile {
		if err := cloneFile(f, srcFile); err == nil {
			if err := f.Sync(); err != nil {
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			if err := os.Rename(tmp, dst); err != nil {
				return err
			}
			if err := syncDir(filepath.Dir(dst)); err != nil {
				return err
			}
			ok = true
			return nil
		}
		if _, err := srcFile.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := f.Truncate(0); err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	buf := buffpool.Get(64 << 10)
	buf = buf[:64<<10]
	defer buffpool.Put(buf[:0])
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if err := writeAll(f, buf[:n]); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(dst)); err != nil {
		return err
	}
	ok = true
	return nil
}

// backupFunc adapts a function to Backup. | backupFunc 把函数适配为 Backup。
type backupFunc struct {
	fn     func(context.Context, SegmentBundle) error
	target string
}

// BackupFunc adapts fn to the Backup interface. | BackupFunc 把 fn 适配为 Backup 接口。
func BackupFunc(target string, fn func(context.Context, SegmentBundle) error) Backup {
	return &backupFunc{target: target, fn: fn}
}

// Target returns the stable target identifier. | Target 返回稳定目标标识。
func (b *backupFunc) Target() string { return b.target }

// Backup calls the wrapped function. | Backup 调用包装的函数。
func (b *backupFunc) Backup(ctx context.Context, bundle SegmentBundle) error {
	return b.fn(ctx, bundle)
}
