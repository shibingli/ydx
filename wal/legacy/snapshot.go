package legacy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/shibingli/ydx/errs"
)

// Legacy snapshot constants. They describe raft/v0.1.9 images only, which the
// current raft still reads as versions 1 and 2. | 以下旧快照常量仅描述
// raft/v0.1.9 镜像，当前 raft 仍可读取其中的版本 1 与 2。
const (
	legacySnapshotMagic      = "YDRSNP01"
	legacySnapshotVersionSHA = byte(1)
	legacySnapshotVersionCRC = byte(2)
	legacySnapshotFlagSHA    = byte(1 << 0)
	legacySnapshotMaxConf    = 4 << 20
	legacySnapshotMaxNodes   = 1 << 16
	legacySnapshotMaxAddress = 1 << 20
	// defaultMaxSnapshotBytes bounds one copied image. | defaultMaxSnapshotBytes
	// 限制单个复制镜像的大小。
	defaultMaxSnapshotBytes = int64(4 << 30)
)

// snapshotFile is one validated legacy snapshot image. | snapshotFile 是一个已校验
// 的旧快照镜像。
type snapshotFile struct {
	info       os.FileInfo
	path       string
	name       string
	digest     [sha256.Size]byte
	fileDigest [sha256.Size]byte
	index      uint64
	term       uint64
	size       int64
}

// collectSnapshots validates every canonical snapshot image in the source. An
// empty or absent directory returns no images. | collectSnapshots 校验源中所有
// 规范快照镜像；目录为空或不存在时返回空列表。
func collectSnapshots(ctx context.Context, layout sourceLayout, opts options) ([]snapshotFile, error) {
	if layout.snapDir == "" {
		return nil, nil
	}
	dirInfo, err := os.Lstat(layout.snapDir)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrInvalidSource, "stat snapshot dir %q", layout.snapDir)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, errs.Detail(ErrUnsafeSource, "snapshot dir %q is not a real directory", layout.snapDir)
	}
	entries, err := os.ReadDir(layout.snapDir)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrInvalidSource, "read snapshot dir %q", layout.snapDir)
	}
	snaps := make([]snapshotFile, 0, len(entries))
	for _, entry := range entries {
		if err := checkContext(ctx); err != nil {
			return nil, err
		}
		name := entry.Name()
		if !hasLegacySuffix(name, ".snap") {
			continue
		}
		if !strings.HasSuffix(name, ".snap") {
			return nil, errs.Detail(ErrInvalidName, "non-canonical snapshot %q", name)
		}
		info, err := entry.Info()
		if err != nil {
			return nil, errs.WrapDetail(err, ErrInvalidSource, "stat snapshot %q", name)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errs.Detail(ErrUnsafeSource, "snapshot %q is not a regular file", name)
		}
		index, term, ok := parseSnapshotName(name)
		if !ok {
			return nil, errs.Detail(ErrInvalidName, "snapshot %q is not %%020d-%%020d.snap", name)
		}
		if info.Size() > opts.maxSnapshotBytes {
			return nil, errs.Detail(ErrTooLarge, "snapshot %q is %d bytes, limit %d",
				name, info.Size(), opts.maxSnapshotBytes)
		}
		snap, err := inspectSnapshot(ctx, entry, layout.snapDir, index, term)
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, snap)
	}
	return snaps, nil
}

// inspectSnapshot validates one legacy image and computes the SHA-256 of its
// payload. | inspectSnapshot 校验一个旧镜像并计算其负载的 SHA-256。
func inspectSnapshot(ctx context.Context, entry os.DirEntry, dir string, index, term uint64) (snapshotFile, error) {
	info, err := entry.Info()
	if err != nil {
		return snapshotFile{}, errs.WrapDetail(err, ErrInvalidSource, "stat snapshot %q", entry.Name())
	}
	path := filepath.Join(dir, entry.Name())
	f, err := openRegular(path, info)
	if err != nil {
		return snapshotFile{}, err
	}
	defer f.Close()
	size := info.Size()
	fileHash := sha256.New()
	br := bufio.NewReaderSize(io.TeeReader(contextReader{ctx: ctx, r: f}, fileHash), 1<<20)
	var prefix [9]byte
	if _, err := io.ReadFull(br, prefix[:]); err != nil {
		return snapshotFile{}, errs.WrapDetail(err, ErrSnapshotInvalid, "short header %q", path)
	}
	if string(prefix[:8]) != legacySnapshotMagic {
		return snapshotFile{}, errs.Detail(ErrSnapshotInvalid, "bad magic in %q", path)
	}
	version := prefix[8]
	if version != legacySnapshotVersionSHA && version != legacySnapshotVersionCRC {
		return snapshotFile{}, errs.Detail(ErrSnapshotInvalid, "snapshot version %d in %q", version, path)
	}
	var fixed [20]byte
	if _, err := io.ReadFull(br, fixed[:]); err != nil {
		return snapshotFile{}, errs.WrapDetail(err, ErrSnapshotInvalid, "short header %q", path)
	}
	gotIndex := binary.LittleEndian.Uint64(fixed[0:8])
	gotTerm := binary.LittleEndian.Uint64(fixed[8:16])
	confLen := int64(binary.LittleEndian.Uint32(fixed[16:20]))
	if gotIndex != index || gotTerm != term || gotIndex == 0 || gotTerm == 0 {
		return snapshotFile{}, errs.Detail(ErrSnapshotInvalid,
			"snapshot %q names %d/%d but contains %d/%d", path, index, term, gotIndex, gotTerm)
	}
	if confLen < 0 || confLen > legacySnapshotMaxConf {
		return snapshotFile{}, errs.Detail(ErrSnapshotInvalid, "conf length %d in %q", confLen, path)
	}
	confData := make([]byte, int(confLen))
	if _, err := io.ReadFull(br, confData); err != nil {
		return snapshotFile{}, errs.WrapDetail(err, ErrSnapshotInvalid, "short conf %q", path)
	}
	if err := validateLegacyConfState(confData); err != nil {
		return snapshotFile{}, errs.WrapDetail(err, ErrSnapshotInvalid, "conf state in %q", path)
	}
	var tail [12]byte
	if _, err := io.ReadFull(br, tail[:]); err != nil {
		return snapshotFile{}, errs.WrapDetail(err, ErrSnapshotInvalid, "short header %q", path)
	}
	dataLen := binary.LittleEndian.Uint64(tail[0:8])
	wantCRC := binary.LittleEndian.Uint32(tail[8:12])
	trailerLen := int64(32)
	hasSHA := true
	if version == legacySnapshotVersionCRC {
		var flags [1]byte
		if _, err := io.ReadFull(br, flags[:]); err != nil {
			return snapshotFile{}, errs.WrapDetail(err, ErrSnapshotInvalid, "short flags %q", path)
		}
		if flags[0]&^legacySnapshotFlagSHA != 0 {
			return snapshotFile{}, errs.Detail(ErrSnapshotInvalid, "checksum flags %d in %q", flags[0], path)
		}
		hasSHA = flags[0]&legacySnapshotFlagSHA != 0
		trailerLen = 33
	}
	var wantSum [sha256.Size]byte
	if _, err := io.ReadFull(br, wantSum[:]); err != nil {
		return snapshotFile{}, errs.WrapDetail(err, ErrSnapshotInvalid, "short checksum %q", path)
	}
	headerLen := int64(9) + int64(20) + confLen + int64(12) + trailerLen
	if headerLen > size || dataLen != uint64(size-headerLen) {
		return snapshotFile{}, errs.Detail(ErrSnapshotInvalid,
			"snapshot %q data length %d does not match file size %d", path, dataLen, size)
	}
	crc := crc32.New(legacyCastagnoli)
	hash := sha256.New()
	remaining := int64(dataLen)
	buf := make([]byte, 64<<10)
	for remaining > 0 {
		n := int64(len(buf))
		if n > remaining {
			n = remaining
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			return snapshotFile{}, errs.WrapDetail(err, ErrSnapshotInvalid, "short payload %q", path)
		}
		_, _ = crc.Write(buf[:n])
		_, _ = hash.Write(buf[:n])
		remaining -= n
	}
	if crc.Sum32() != wantCRC {
		return snapshotFile{}, errs.Detail(ErrSnapshotInvalid, "CRC mismatch in %q", path)
	}
	sum := hash.Sum(nil)
	if hasSHA && !equalDigest(sum, wantSum[:]) {
		return snapshotFile{}, errs.Detail(ErrSnapshotInvalid, "SHA-256 mismatch in %q", path)
	}
	after, err := f.Stat()
	if err != nil || after.Size() != size {
		return snapshotFile{}, errs.Detail(ErrSourceChanged, "snapshot %q changed while reading", path)
	}
	var digest [sha256.Size]byte
	copy(digest[:], sum)
	var fileDigest [sha256.Size]byte
	copy(fileDigest[:], fileHash.Sum(nil))
	return snapshotFile{
		path:       path,
		name:       entry.Name(),
		info:       info,
		size:       size,
		index:      index,
		term:       term,
		digest:     digest,
		fileDigest: fileDigest,
	}, nil
}

// copySnapshot copies one validated image into dir and verifies the copied
// digest. | copySnapshot 把一个已校验镜像复制到 dir 并校验复制后的摘要。
func copySnapshot(ctx context.Context, snap snapshotFile, dir string) error {
	src, err := openRegular(snap.path, snap.info)
	if err != nil {
		return err
	}
	defer src.Close()
	dstPath := filepath.Join(dir, snap.name)
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errs.WrapDetail(err, ErrDestinationIO, "create snapshot %q", dstPath)
	}
	cleanup := true
	defer func() {
		_ = dst.Close()
		if cleanup {
			_ = os.Remove(dstPath)
		}
	}()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hash), contextReader{ctx: ctx, r: src})
	if err != nil {
		return errs.WrapDetail(err, ErrSnapshotInvalid, "copy snapshot %q", snap.path)
	}
	if n != snap.size || !equalDigest(hash.Sum(nil), snap.fileDigest[:]) {
		return errs.Detail(ErrSnapshotInvalid, "snapshot %q changed while copying", snap.path)
	}
	if err := dst.Sync(); err != nil {
		return errs.WrapDetail(err, ErrDestinationIO, "sync snapshot %q", dstPath)
	}
	if err := dst.Close(); err != nil {
		return errs.WrapDetail(err, ErrDestinationIO, "close snapshot %q", dstPath)
	}
	cleanup = false
	return nil
}

// checkSnapshotReference requires a referenced newest snapshot image. |
// checkSnapshotReference 要求被引用的最新快照镜像存在。
func checkSnapshotReference(marker legacyMarker, snaps []snapshotFile, allowMissing bool) error {
	if !marker.found || allowMissing {
		return nil
	}
	name := snapshotName(marker.index, marker.term)
	for i := range snaps {
		if snaps[i].name == name {
			return nil
		}
	}
	return errs.Detail(ErrSnapshotMissing, "WAL references %s", name)
}

// snapshotName formats the canonical legacy image name. |
// snapshotName 格式化规范旧镜像名称。
func snapshotName(index, term uint64) string {
	var b strings.Builder
	b.Grow(46)
	b.WriteString(leftPadUint(index, 20))
	b.WriteByte('-')
	b.WriteString(leftPadUint(term, 20))
	b.WriteString(".snap")
	return b.String()
}

// parseSnapshotName parses the strict legacy %020d-%020d.snap form. |
// parseSnapshotName 解析严格的旧 %020d-%020d.snap 形式。
func parseSnapshotName(name string) (uint64, uint64, bool) {
	if len(name) != 46 || !strings.HasSuffix(name, ".snap") || name[20] != '-' {
		return 0, 0, false
	}
	index, err := strconv.ParseUint(name[:20], 10, 64)
	if err != nil || index == 0 {
		return 0, 0, false
	}
	term, err := strconv.ParseUint(name[21:41], 10, 64)
	if err != nil || term == 0 {
		return 0, 0, false
	}
	return index, term, true
}

// leftPadUint renders v as exactly width decimal digits. |
// leftPadUint 把 v 渲染为恰好 width 位十进制数字。
func leftPadUint(v uint64, width int) string {
	s := strconv.FormatUint(v, 10)
	if len(s) >= width {
		return s
	}
	var b strings.Builder
	b.Grow(width)
	for i := len(s); i < width; i++ {
		b.WriteByte('0')
	}
	b.WriteString(s)
	return b.String()
}

// validateLegacyConfState parses the legacy configuration encoding with the
// same bounds as raft/v0.1.9. | validateLegacyConfState 以与 raft/v0.1.9 相同的
// 边界解析旧配置编码。
func validateLegacyConfState(data []byte) error {
	d := legacyBatchDecoder{src: data}
	for list := 0; list < 4; list++ {
		count := d.uvarint()
		if d.err != nil {
			return d.err
		}
		if count > legacySnapshotMaxNodes {
			return errs.Detail(ErrTooLarge, "conf nodes %d", count)
		}
		if count > uint64(len(d.src)-d.pos) {
			return errs.Detail(ErrTooLarge, "conf nodes %d for %d bytes", count, len(d.src)-d.pos)
		}
		for i := uint64(0); i < count; i++ {
			id := d.uvarint()
			if d.err != nil {
				return d.err
			}
			if id == 0 {
				return errs.Detail(ErrCorrupt, "zero node in conf")
			}
		}
	}
	count := d.uvarint()
	if d.err != nil {
		return d.err
	}
	if count > legacySnapshotMaxNodes {
		return errs.Detail(ErrTooLarge, "conf addresses %d", count)
	}
	if count > uint64(len(d.src)-d.pos)/2 {
		return errs.Detail(ErrTooLarge, "conf addresses %d for %d bytes", count, len(d.src)-d.pos)
	}
	for i := uint64(0); i < count; i++ {
		id := d.uvarint()
		if d.err != nil {
			return d.err
		}
		if id == 0 {
			return errs.Detail(ErrCorrupt, "zero address node")
		}
		_ = d.bytes(legacySnapshotMaxAddress)
		if d.err != nil {
			return d.err
		}
	}
	if d.pos != len(d.src) {
		return errs.Detail(ErrCorrupt, "trailing %d conf bytes", len(d.src)-d.pos)
	}
	return nil
}

// equalDigest compares two SHA-256 digests. | equalDigest 比较两个 SHA-256 摘要。
func equalDigest(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// contextReader aborts a read when the migration context is canceled. |
// contextReader 在迁移上下文取消时中止读取。
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

// Read implements io.Reader. | Read 实现 io.Reader。
func (c contextReader) Read(p []byte) (int, error) {
	if err := checkContext(c.ctx); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
