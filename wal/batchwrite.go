package wal

import (
	"encoding/binary"

	"github.com/shibingli/ydx/errs"
)

// fillRecordCRC stores the record CRC and, when the record is large enough for
// CRC combination to pay off, derives the segment contribution from the same
// scan. The derivation reuses the already-written header prefix (CRC field
// included) instead of rescanning the payload or combining part-by-part. |
// fillRecordCRC 写入记录 CRC；记录足够大、合并划算时，用同一次扫描推导分段贡献。
// 推导复用已写好的头部前缀（含 CRC 字段），无需重扫负载或逐分片合并。
func (p *preparedRecord) fillRecordCRC(combineMin int) {
	header := p.header[:p.headerLen]
	if p.payload != nil {
		if p.size >= combineMin {
			p.segmentCRC = fillRecordCRCWithSegment(header, p.payload)
			p.crcReady = true
		} else {
			fillRecordCRCPartsDirect(header, p.payload)
		}
		return
	}
	switch p.nparts {
	case 1:
		if p.size >= combineMin {
			p.segmentCRC = fillRecordCRCWithSegment(header, nil)
			p.crcReady = true
		} else {
			fillRecordCRCPartsDirect(header, nil)
		}
	case 2:
		part := p.parts[1]
		if p.size >= combineMin {
			p.segmentCRC = fillRecordCRCWithSegment(header, part)
			p.crcReady = true
		} else {
			fillRecordCRCPartsDirect(header, part)
		}
	default:
		if p.size >= combineMin {
			p.segmentCRC = fillRecordCRCWithSegment3(header, p.parts[1], p.parts[2])
			p.crcReady = true
		} else {
			fillRecordCRCParts3Direct(header, p.parts[1], p.parts[2])
		}
	}
}

// fillRecordCRCWithSegment computes the record CRC over header[4:] and one
// payload, stores it, and returns the CRC of the complete record. |
// fillRecordCRCWithSegment 计算 header[4:] 与单个负载的记录 CRC，写入头部，并返回
// 完整记录的 CRC。
func fillRecordCRCWithSegment(header, payload []byte) uint32 {
	crc := checksum(header[recOffSize:])
	crc = appendCRC(crc, payload)
	binaryPutU32(header[recOffCRC:], crc)
	return crc32Combine(checksum(header[:recOffSize]), crc, int64(len(header)+len(payload)-recOffSize))
}

// fillRecordCRCWithSegment3 is the two-part variant of fillRecordCRCWithSegment.
// | fillRecordCRCWithSegment3 是 fillRecordCRCWithSegment 的双分片变体。
func fillRecordCRCWithSegment3(header, key, data []byte) uint32 {
	crc := checksum(header[recOffSize:])
	crc = appendCRC(crc, key)
	crc = appendCRC(crc, data)
	binaryPutU32(header[recOffCRC:], crc)
	return crc32Combine(checksum(header[:recOffSize]), crc, int64(len(header)+len(key)+len(data)-recOffSize))
}

// encodeDedupRefPayloadInto fills a caller buffer with key||reference. |
// encodeDedupRefPayloadInto 用 key||引用块填充调用方缓冲。
func encodeDedupRefPayloadInto(buf, key []byte, ref dedupRef) []byte {
	buf = buf[:len(key)+dedupRefBlockSize]
	copy(buf, key)
	off := len(key)
	binary.LittleEndian.PutUint64(buf[off:], ref.offset)
	buf[off+8] = ref.hashAlg
	// Arena bytes are not guaranteed zero, but the v1 reference block keeps
	// seven reserved bytes zero. | 复用区字节不保证为零，而 v1 引用块要求七个
	// 保留字节为零。
	clear(buf[off+9 : off+16])
	copy(buf[off+16:], ref.digest[:])
	return buf
}

// compressEligible reports whether the record passes the configured
// compression size gate. | compressEligible 返回记录是否满足配置的压缩大小门槛。
func (w *WAL) compressEligible(keyLen, dataLen int) bool {
	return w.opts.compression.enabled() && keyLen+dataLen >= w.opts.compression.MinBytes
}

// prepareUserRecord encodes one user record. The caller must have validated rec
// already; commitBatch performs that check once per request before any LSN is
// allocated. | prepareUserRecord 编码一条用户记录。调用方必须已校验 rec；
// commitBatch 在分配任何 LSN 之前按请求完成该检查。
func (w *WAL) prepareUserRecord(p *preparedRecord, active *segment, off int64, rec Record, lsn, txnID uint64, ctx *batchWriteCtx) (*preparedRecord, error) {
	p.offset, p.lsn, p.txnID, p.timestamp = off, lsn, txnID, rec.Timestamp
	p.key, p.data = rec.Key, rec.Data
	headerFlags := recordHeaderFlags(rec.Flags)
	keyLen, dataLen := uint32(len(rec.Key)), uint32(len(rec.Data))
	isRef := false
	var refOffset uint64
	p.ordinary = true
	// The parallel prepass already hashed dedup candidates and resolved
	// references against the unchanged table; reuse that decision so the serial
	// and parallel paths take the identical branch. | 并行预计算阶段已对去重候选
	// 求摘要并在未变的表上解析引用；复用该决策，使串行与并行路径走完全相同的
	// 分支。
	pre := ctx.parWork()
	if pre != nil {
		if pre.hasDigest {
			p.digest = pre.digest
			p.hasDigest = true
		}
		if pre.isRef {
			isRef = true
			refOffset = pre.refOffset
			headerFlags |= recordFlagDedupRef
			p.ordinary = false
		}
	} else if w.opts.dedupEnabled && len(rec.Data) >= w.opts.dedup.MinBytes && len(rec.Data) > dedupRefBlockSize {
		p.digest = digestKeyData(w.hashAlg, rec.Key, rec.Data)
		p.hasDigest = true
		// Dedup references are forbidden inside transactions by the v1 format;
		// store transaction records normally so they remain readable by older
		// readers. Their digest is still recorded so later non-transaction
		// records may reference them. | v1 格式禁止事务内的去重引用；事务记录按
		// 普通记录存储以保持旧读者可读，同时记录摘要供之后的非事务记录引用。
		if txnID == 0 {
			if target, ok := w.dedup.lookup(p.digest); ok && target.offset < uint64(active.size) &&
				target.keyLen == keyLen && target.dataLen == dataLen {
				isRef = true
				refOffset = target.offset
				headerFlags |= recordFlagDedupRef
				p.ordinary = false
			}
		}
	}
	p.isRef = isRef
	p.refOffset = refOffset
	if ctx.staged {
		return w.prepareUserRecordStaged(p, active, off, rec, lsn, txnID, headerFlags, keyLen, dataLen, ctx, pre)
	}
	return w.prepareUserRecordDirect(p, active, off, rec, lsn, txnID, headerFlags, keyLen, dataLen, ctx, pre)
}

// prepareUserRecordDirect encodes one user record on the low-overhead direct
// path. Payload buffers for encryption, compression, and dedup references come
// from the batch arena; caller slices stay zero-copy whenever possible. |
// prepareUserRecordDirect 在低开销直写路径上编码一条用户记录。加密、压缩与去重
// 引用的负载缓冲来自批次复用区；调用方切片尽可能保持零拷贝。
func (w *WAL) prepareUserRecordDirect(p *preparedRecord, active *segment, off int64, rec Record, lsn, txnID uint64, headerFlags uint16, keyLen, dataLen uint32, ctx *batchWriteCtx, pre *parWork) (*preparedRecord, error) {
	var payload []byte
	var plain []byte
	compressed := false
	codec := codecNone
	if p.isRef {
		buf, ok := ctx.allocOut(len(rec.Key) + dedupRefBlockSize)
		if !ok {
			return nil, errBatchArenaExhausted
		}
		payload = encodeDedupRefPayloadInto(buf, rec.Key, dedupRef{offset: p.refOffset, hashAlg: byte(w.hashAlg), digest: p.digest})
	} else if pre != nil {
		// Reuse the parallel prepass result. A codec failure recorded there is
		// surfaced at this exact record so isolation matches the serial path. |
		// 复用并行预计算结果。预计算阶段记录的 codec 失败在完全相同的记录上抛出，
		// 使隔离行为与串行路径一致。
		if pre.err != nil {
			return nil, pre.err
		}
		if pre.compressed {
			payload = pre.out
			compressed = true
			codec = pre.codec
			headerFlags |= recordFlagCompressed
		}
	} else if w.compressEligible(len(rec.Key), len(rec.Data)) {
		if codecImpl, err := w.opts.compression.lookup(w.opts.compression.Active); err == nil && codecImpl != nil {
			plain = ctx.plainKeyData(rec.Key, rec.Data)
			outBuf, ok := ctx.allocOut(len(plain))
			if !ok {
				return nil, errBatchArenaExhausted
			}
			out, err := safeCompress(codecImpl, outBuf[:0], plain)
			if err != nil {
				// Any codec error is isolated to the affected request; it must
				// never poison the WAL before any byte is written. | 任何 codec
				// 错误都只影响该请求；在写入任何字节前绝不能 poison WAL。
				return nil, errs.Wrap(err, ErrCodecFailure)
			}
			if len(out) < len(plain) {
				payload = out
				compressed = true
				codec = codecImpl.ID()
				headerFlags |= recordFlagCompressed
			}
		}
	}
	// On the deferred path no single plaintext scratch is built here: the seal
	// phase concatenates key||data in a per-chunk buffer, so one batch never
	// aliases every record's plaintext onto the same slice. | 推迟路径不在此构建
	// 单一明文暂存：封装阶段在逐分块缓冲中拼接 key||data，避免整批记录的明文
	// 都别名到同一块切片。
	if w.encrypted && !ctx.parSeal && plain == nil && !p.isRef {
		plain = ctx.plainKeyData(rec.Key, rec.Data)
	}
	headerLen := recordHeaderSize
	cipher := cipherNone
	var keyID uint32
	if w.encrypted {
		n, err := w.nonce.next()
		if err != nil {
			return nil, err
		}
		p.nonce = n
		headerLen = recordHeaderSizeEncrypted
		headerFlags |= recordFlagEncrypted
		cipher = diskCipher(ctx.bwk.suite)
		keyID = ctx.bwk.id
		plainText := payload
		if plainText == nil {
			plainText = plain
		}
		plainLen := len(plainText)
		if plainText == nil {
			plainLen = len(rec.Key) + len(rec.Data)
		}
		binaryPutHeader(p.header[:], uint32(headerLen+plainLen+aeadTagSize), lsn, rec.Timestamp, txnID, keyLen, dataLen, headerFlags, cipher, codec, keyID)
		copy(p.header[recOffNonce:], p.nonce[:])
		out, ok := ctx.allocOut(plainLen + aeadTagSize)
		if !ok {
			return nil, errBatchArenaExhausted
		}
		if ctx.parSeal {
			// The offset, header, and nonce are final now; only the AEAD call
			// and the ciphertext CRC wait for the parallel seal phase. |
			// 此时偏移、头部与 nonce 已确定；只有 AEAD 调用与密文 CRC 留到并行
			// 封装阶段。
			payload = out
			ctx.par.tasks = append(ctx.par.tasks, parSealTask{p: p, plain: plainText, key: rec.Key, data: rec.Data})
		} else {
			aad := buildAAD(w.aadScratch[:0], w.walID, active.seq, off, p.header[4:headerLen])
			payload = ctx.bwk.aead.Seal(out[:0], p.nonce[:], plainText, aad)
		}
	} else {
		p.headerLen = recordHeaderSize
		if payload != nil {
			binaryPutHeader(p.header[:], uint32(recordHeaderSize+len(payload)), lsn, rec.Timestamp, txnID, keyLen, dataLen, headerFlags, cipher, codec, keyID)
		} else {
			binaryPutHeader(p.header[:], uint32(recordHeaderSize+len(rec.Key)+len(rec.Data)), lsn, rec.Timestamp, txnID, keyLen, dataLen, headerFlags, cipher, codec, keyID)
		}
	}
	p.size = int(binary.LittleEndian.Uint32(p.header[recOffSize:]))
	p.headerLen = headerLen
	p.payload = payload
	p.compressed = compressed
	p.codec = codec
	if payload != nil {
		p.parts[0], p.parts[1], p.nparts = p.header[:headerLen], payload, 2
	} else {
		// Omit empty Key or Data parts entirely. A missing part would otherwise
		// cost an extra iovec on writev platforms and force compactParts to
		// rebuild the slice on every batch. | 直接省略空的 Key 或 Data 分片；
		// 否则在 writev 平台会多一个 iovec，并让 compactParts 每批重建切片。
		switch {
		case len(rec.Key) == 0 && len(rec.Data) == 0:
			p.parts[0], p.nparts = p.header[:headerLen], 1
		case len(rec.Key) == 0:
			p.parts[0], p.parts[1], p.nparts = p.header[:headerLen], rec.Data, 2
		case len(rec.Data) == 0:
			p.parts[0], p.parts[1], p.nparts = p.header[:headerLen], rec.Key, 2
		default:
			p.parts[0], p.parts[1], p.parts[2], p.nparts = p.header[:headerLen], rec.Key, rec.Data, 3
		}
	}
	if !ctx.parSeal {
		p.fillRecordCRC(w.crcCombineMin())
	}
	return p, nil
}

// prepareUserRecordStaged encodes one user record directly into the contiguous
// staged stream. The record CRC is one scan over the contiguous bytes; the
// segment checksum is computed once for the whole stream by the caller. |
// prepareUserRecordStaged 把一条用户记录直接编码进连续的暂存流。记录 CRC 对连续
// 字节做一次扫描；分段校验由调用方对整个流一次计算。
func (w *WAL) prepareUserRecordStaged(p *preparedRecord, active *segment, off int64, rec Record, lsn, txnID uint64, headerFlags uint16, keyLen, dataLen uint32, ctx *batchWriteCtx, pre *parWork) (*preparedRecord, error) {
	headerLen := recordHeaderSize
	tag := 0
	if w.encrypted {
		headerLen = recordHeaderSizeEncrypted
		tag = aeadTagSize
	}
	stagedStart := ctx.stagedLen()
	region, ok := ctx.allocOut(headerLen + len(rec.Key) + len(rec.Data) + tag)
	if !ok {
		return nil, errBatchArenaExhausted
	}
	header := region[:headerLen]
	payload := region[headerLen:headerLen:len(region)]
	compressed := false
	codec := codecNone
	var plainText []byte
	if p.isRef {
		payload = encodeDedupRefPayloadInto(payload, rec.Key, dedupRef{offset: p.refOffset, hashAlg: byte(w.hashAlg), digest: p.digest})
		plainText = payload
	} else if pre != nil {
		// Copy the prepass result into the contiguous staged stream instead of
		// recompressing on the writer goroutine. | 把预计算结果复制进连续暂存流，
		// 而不是在写协程上重新压缩。
		if pre.err != nil {
			return nil, pre.err
		}
		if pre.compressed {
			compressed = true
			codec = pre.codec
			headerFlags |= recordFlagCompressed
			payload = append(payload[:0], pre.out...)
			plainText = payload
		}
	} else if w.compressEligible(len(rec.Key), len(rec.Data)) {
		if codecImpl, err := w.opts.compression.lookup(w.opts.compression.Active); err == nil && codecImpl != nil {
			plain := ctx.plainKeyData(rec.Key, rec.Data)
			out, err := safeCompress(codecImpl, payload, plain)
			if err != nil {
				return nil, errs.Wrap(err, ErrCodecFailure)
			}
			if len(out) < len(plain) {
				compressed = true
				codec = codecImpl.ID()
				headerFlags |= recordFlagCompressed
				plainText = out
			} else {
				plainText = plain
			}
		}
	}
	if plainText == nil {
		payload = payload[:len(rec.Key)+len(rec.Data)]
		copy(payload, rec.Key)
		copy(payload[len(rec.Key):], rec.Data)
		plainText = payload
	}
	if w.encrypted {
		n, err := w.nonce.next()
		if err != nil {
			return nil, err
		}
		p.nonce = n
		headerFlags |= recordFlagEncrypted
		size := headerLen + len(plainText) + aeadTagSize
		binaryPutHeader(p.header[:], uint32(size), lsn, rec.Timestamp, txnID, keyLen, dataLen, headerFlags, diskCipher(ctx.bwk.suite), codec, ctx.bwk.id)
		copy(p.header[recOffNonce:], p.nonce[:])
		copy(header, p.header[:headerLen])
		if ctx.parSeal {
			// The staged position is final, but the AEAD call and the record CRC
			// wait for a parallel pass over the contiguous stream. | 暂存位置已
			// 确定，但 AEAD 调用与记录 CRC 留到对连续流的并行处理阶段。
			record := region[:headerLen+len(plainText)+aeadTagSize]
			ctx.truncateStaged(stagedStart + len(record))
			ctx.par.stagedTasks = append(ctx.par.stagedTasks, parStagedTask{
				record: record, headerLen: headerLen, plainLen: len(plainText),
				off: off, nonce: p.nonce,
			})
			p.size = len(record)
			p.headerLen = headerLen
			p.payload = payload
			p.compressed = compressed
			p.codec = codec
			p.parts[0], p.nparts = record, 1
			return p, nil
		}
		aad := buildAAD(w.aadScratch[:0], w.walID, active.seq, off, header[recOffSize:headerLen])
		payload = ctx.bwk.aead.Seal(payload[:0], p.nonce[:], plainText, aad)
	} else {
		size := headerLen + len(plainText)
		binaryPutHeader(p.header[:], uint32(size), lsn, rec.Timestamp, txnID, keyLen, dataLen, headerFlags, cipherNone, codec, 0)
		copy(header, p.header[:headerLen])
		copy(payload[:len(plainText)], plainText)
		payload = payload[:len(plainText)]
	}
	record := region[:headerLen+len(payload)]
	// Compression and dedup references can be shorter than the reserved
	// upper bound; trim the staged stream so the next record starts at its
	// real offset. | 压缩与去重引用可能短于预留上界；裁剪暂存流，使下一条
	// 记录从真实偏移开始。
	ctx.truncateStaged(stagedStart + len(record))
	binaryPutU32(record[recOffCRC:], checksum(record[recOffSize:]))
	p.size = len(record)
	p.headerLen = headerLen
	p.payload = payload
	p.compressed = compressed
	p.codec = codec
	p.parts[0], p.nparts = record, 1
	return p, nil
}

// prepareControlRecord encodes one control record. | prepareControlRecord 编码一条控制记录。
func (w *WAL) prepareControlRecord(p *preparedRecord, active *segment, off int64, lsn, txnID uint64, headerFlags uint16, codec byte, keyLen, dataLen uint32, payload []byte, timestamp int64, ctx *batchWriteCtx) (*preparedRecord, error) {
	if ctx.staged {
		return w.prepareControlRecordStaged(p, active, off, lsn, txnID, headerFlags, codec, keyLen, dataLen, payload, timestamp, ctx)
	}
	if len(payload) <= len(p.inlinePayload) {
		// Keep small control payloads (the commit marker) inside the arena. | 把
		// 小控制负载（提交标记）保存在复用区内。
		copy(p.inlinePayload[:], payload)
		payload = p.inlinePayload[:len(payload)]
	}
	p.offset, p.lsn, p.txnID, p.timestamp, p.payload = off, lsn, txnID, timestamp, payload
	headerLen := recordHeaderSize
	cipher := cipherNone
	var keyID uint32
	var out []byte
	if w.encrypted {
		n, err := w.nonce.next()
		if err != nil {
			return nil, err
		}
		p.nonce = n
		headerLen = recordHeaderSizeEncrypted
		headerFlags |= recordFlagEncrypted
		cipher = diskCipher(ctx.bwk.suite)
		keyID = ctx.bwk.id
		p.headerLen = headerLen
		binaryPutHeader(p.header[:], uint32(headerLen+len(payload)+aeadTagSize), lsn, timestamp, txnID, keyLen, dataLen, headerFlags, cipher, codec, keyID)
		copy(p.header[recOffNonce:], p.nonce[:])
		buf, ok := ctx.allocOut(len(payload) + aeadTagSize)
		if !ok {
			return nil, errBatchArenaExhausted
		}
		if ctx.parSeal {
			// Transaction controls follow the same deferred schedule as user
			// records, keeping the batch CRC contribution in record order. |
			// 事务控制记录与用户记录使用同一推迟调度，保持批次 CRC 贡献按记录顺序。
			out = buf
			ctx.par.tasks = append(ctx.par.tasks, parSealTask{p: p, plain: payload})
		} else {
			aad := buildAAD(w.aadScratch[:0], w.walID, active.seq, off, p.header[4:headerLen])
			out = ctx.bwk.aead.Seal(buf[:0], p.nonce[:], payload, aad)
		}
	} else {
		p.headerLen = recordHeaderSize
		binaryPutHeader(p.header[:], uint32(recordHeaderSize+len(payload)), lsn, timestamp, txnID, keyLen, dataLen, headerFlags, cipher, codec, keyID)
		out = payload
	}
	p.size = int(binary.LittleEndian.Uint32(p.header[recOffSize:]))
	p.payload = out
	if !ctx.parSeal {
		// Control payloads are tiny; a direct scan is cheaper than CRC
		// combination. | 控制负载很小，直接扫描比 CRC 合并更便宜。
		fillRecordCRCPartsDirect(p.header[:headerLen], out)
	}
	p.parts[0], p.parts[1], p.nparts = p.header[:headerLen], out, 2
	return p, nil
}

// prepareControlRecordStaged encodes one control record into the staged stream.
// | prepareControlRecordStaged 把一条控制记录编码进暂存流。
func (w *WAL) prepareControlRecordStaged(p *preparedRecord, active *segment, off int64, lsn, txnID uint64, headerFlags uint16, codec byte, keyLen, dataLen uint32, payload []byte, timestamp int64, ctx *batchWriteCtx) (*preparedRecord, error) {
	headerLen := recordHeaderSize
	tag := 0
	if w.encrypted {
		headerLen = recordHeaderSizeEncrypted
		tag = aeadTagSize
	}
	stagedStart := ctx.stagedLen()
	region, ok := ctx.allocOut(headerLen + len(payload) + tag)
	if !ok {
		return nil, errBatchArenaExhausted
	}
	header := region[:headerLen]
	payloadRegion := region[headerLen:headerLen:len(region)]
	var out []byte
	cipher := cipherNone
	var keyID uint32
	if w.encrypted {
		n, err := w.nonce.next()
		if err != nil {
			return nil, err
		}
		p.nonce = n
		headerFlags |= recordFlagEncrypted
		cipher = diskCipher(ctx.bwk.suite)
		keyID = ctx.bwk.id
		binaryPutHeader(p.header[:], uint32(headerLen+len(payload)+aeadTagSize), lsn, timestamp, txnID, keyLen, dataLen, headerFlags, cipher, codec, keyID)
		copy(p.header[recOffNonce:], p.nonce[:])
		copy(header, p.header[:headerLen])
		aad := buildAAD(w.aadScratch[:0], w.walID, active.seq, off, header[recOffSize:headerLen])
		out = ctx.bwk.aead.Seal(payloadRegion[:0], p.nonce[:], payload, aad)
	} else {
		binaryPutHeader(p.header[:], uint32(headerLen+len(payload)), lsn, timestamp, txnID, keyLen, dataLen, headerFlags, cipher, codec, keyID)
		copy(header, p.header[:headerLen])
		copy(payloadRegion[:len(payload)], payload)
		out = payloadRegion[:len(payload)]
	}
	record := region[:headerLen+len(out)]
	ctx.truncateStaged(stagedStart + len(record))
	binaryPutU32(record[recOffCRC:], checksum(record[recOffSize:]))
	p.offset, p.lsn, p.txnID, p.timestamp = off, lsn, txnID, timestamp
	p.size = len(record)
	p.headerLen = headerLen
	p.payload = out
	p.parts[0], p.nparts = record, 1
	return p, nil
}
