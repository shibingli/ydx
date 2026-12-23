package legacy

import (
	"context"
	"crypto/sha256"
	"io"

	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/wal"
)

// aggregateDigest hashes the concatenation of per-record payload digests. It
// gives the report one deterministic value without listing every record. |
// aggregateDigest 对逐记录负载摘要的拼接做哈希，为报告提供一个确定值而无需列出
// 每条记录。
func aggregateDigest(hashes [][sha256.Size]byte) [sha256.Size]byte {
	h := sha256.New()
	for i := range hashes {
		_, _ = h.Write(hashes[i][:])
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// verifyDestination reopens the migrated WAL read-only and checks its LSN
// sequence, every payload SHA-256 and the fully replayed state. |
// verifyDestination 以只读方式重新打开迁移后的 WAL，校验 LSN 序列、每条负载的
// SHA-256 以及完整重放状态。
func verifyDestination(ctx context.Context, dir string, wantHashes [][sha256.Size]byte,
	wantState legacyState) (uint64, uint64, [sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	w, err := wal.Open(dir,
		wal.WithReadOnly(true),
		wal.WithNoLock(true),
		wal.WithMaxRecordBytes(legacyMaxRecord+4096),
	)
	if err != nil {
		return 0, 0, empty, errs.WrapDetail(err, ErrVerify, "reopen %q", dir)
	}
	defer w.Close()
	first := w.FirstLSN()
	last := w.LastLSN()
	r, err := w.NewReader()
	if err != nil {
		return first, last, empty, errs.WrapDetail(err, ErrVerify, "reader for %q", dir)
	}
	defer r.Close()
	var state legacyState
	h := sha256.New()
	index := 0
	for {
		rec, err := r.NextContext(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			return first, last, empty, errs.WrapDetail(err, ErrVerify, "read record %d", index+1)
		}
		if index >= len(wantHashes) {
			return first, last, empty, errs.Detail(ErrVerify,
				"destination has more than %d records", len(wantHashes))
		}
		if rec.LSN != first+uint64(index) {
			return first, last, empty, errs.Detail(ErrVerify,
				"record %d has LSN %d, want %d", index+1, rec.LSN, first+uint64(index))
		}
		sum := sha256.Sum256(rec.Data)
		if sum != wantHashes[index] {
			return first, last, empty, errs.Detail(ErrVerify,
				"record %d payload SHA-256 mismatch", index+1)
		}
		batch, err := decodeLegacyBatch(rec.Data)
		if err != nil {
			return first, last, empty, errs.WrapDetail(err, ErrVerify,
				"record %d batch", index+1)
		}
		if err := state.apply(batch); err != nil {
			return first, last, empty, errs.WrapDetail(err, ErrVerify,
				"record %d replay", index+1)
		}
		_, _ = h.Write(sum[:])
		index++
	}
	if index != len(wantHashes) {
		return first, last, empty, errs.Detail(ErrVerify,
			"destination has %d records, want %d", index, len(wantHashes))
	}
	if len(wantHashes) == 0 {
		if last != 0 {
			return first, last, empty, errs.Detail(ErrVerify,
				"empty destination has LastLSN %d", last)
		}
	} else if last != first+uint64(len(wantHashes))-1 {
		return first, last, empty, errs.Detail(ErrVerify,
			"destination LSN range %d..%d for %d records", first, last, len(wantHashes))
	}
	if err := state.finalCheck(); err != nil {
		return first, last, empty, errs.Wrap(err, ErrVerify)
	}
	if !equalLegacyState(state, wantState) {
		return first, last, empty, errs.Detail(ErrVerify, "replayed state differs from source")
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return first, last, out, nil
}
