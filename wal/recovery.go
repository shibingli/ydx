package wal

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shibingli/ydx/errs"
)

// scanOutcome is the result of scanning one segment. | scanOutcome 是一个分段的扫描结果。
type scanOutcome struct {
	keyIndex     map[string][]uint64
	sparse       []sparseEntry
	offsets      []uint64
	lastLSN      uint64
	recordCount  uint64
	size         int64
	minTime      int64
	maxTime      int64
	commitSeq    uint64
	verifiedEnd  int64
	truncateTo   int64
	crc          uint32
	lastKeyID    uint32
	truncated    bool
	corrupt      bool
	sawPlain     bool
	sawEncrypted bool
	// Completeness flags describe whether an index covers the whole segment
	// from its header, not only the scanned tail. A partial index must never be
	// persisted as a full sidecar or used as a dense LSN-to-offset table. |
	// 完整标志表示索引是否覆盖从段头开始的整个分段，而不只是扫描尾部。部分索引
	// 不得作为完整侧车持久化，也不得当作稠密 LSN→偏移表使用。
	sparseComplete   bool
	offsetsComplete  bool
	keyIndexComplete bool
	keyIndexOverflow bool
}

// scanBase is the trusted prefix state for a segment scan. A zero-value base
// scans from the segment header and produces complete indexes. confirmedLast
// and confirmedEnd describe durable evidence that records up to those bounds
// were acknowledged; they let the scan escalate a corruption followed by a
// valid marker to ErrCorrupt only when the marker is provably committed. |
// scanBase 是分段扫描的可信前缀状态；零值表示从段头扫描并生成完整索引。
// confirmedLast 与 confirmedEnd 描述记录已确认的持久证据范围；扫描仅在标记可证明
// 已提交时，才把“损坏之后仍有有效标记”升级为 ErrCorrupt。
type scanBase struct {
	keyIndex         map[string][]uint64
	sparse           []sparseEntry
	lastLSN          uint64
	recordCount      uint64
	commitSeq        uint64
	confirmedLast    uint64
	confirmedEnd     int64
	minTime          int64
	maxTime          int64
	crc              uint32
	keyIndexOverflow bool
	keyIndexComplete bool
	atHeader         bool
	// durable records that the scan base's confirmed range is backed by
	// persisted evidence (a synced seal, a synced prefix or a MAC-verified
	// sidecar), not by the opener's syncOnRotate assumption. A corrupt marker
	// inside that range is proven acknowledged data, so it must fail instead of
	// being truncated as a torn tail. | durable 记录扫描基线的已确认区间由持久证据
	// （已同步封印、已同步前缀或 MAC 校验过的侧车）支撑，而不是打开方的
	// syncOnRotate 假设。该区间内的损坏标记属于已证明的确认数据，必须失败而不是当作
	// 撕裂尾截断。
	durable bool
}

// scanCommit is the committed state at the last verified commit marker. | scanCommit
// 是最近一个已验证提交标记处的已提交状态。
type scanCommit struct {
	lastLSN       uint64
	recordCount   uint64
	committedEnd  uint64
	crc           uint32
	commitSeq     uint64
	minTime       int64
	maxTime       int64
	sparseLen     int
	offsetsLen    int
	keyIndexLimit uint64
	sawPlain      bool
	sawEncrypted  bool
	lastKeyID     uint32
}

// txnPending tracks an open transaction block inside a scan. | txnPending 跟踪扫描中的未闭合事务块。
type txnPending struct {
	active   bool
	txnID    uint64
	first    uint64
	last     uint64
	count    uint64
	bytes    uint64
	startOff int64
}

// recover restores the WAL state. | recover 恢复 WAL 状态。
func (w *WAL) recover() error {
	// Leftover atomic-write .tmp files are ignored by recovery and truncated by
	// the next write to the same path; cleanup is opportunistic inside the
	// directory scans instead of two extra readdirs on every clean Open. |
	// 残留的原子写 .tmp 会被恢复忽略，并会被同一路径的下一次写覆盖；清理改为
	// 目录扫描中的机会式动作，避免每次干净 Open 多两次 readdir。
	meta, err := openMetaStore(w.dir, w.opts.fileMode, w.metaMAC)
	if err != nil {
		return err
	}
	w.meta = meta
	// A derived metadata key needs an identity for Open-time MANIFEST migration,
	// before resolveEncryption publishes w.activeKeyID. META is the durable
	// source of that identity; without it, the encryption ring's suggested key
	// is the best available hint. An existing signed .mac header overrides a
	// zero hint inside openManifest. | 派生元数据密钥在 resolveEncryption 发布
	// w.activeKeyID 之前需要身份来完成打开期 MANIFEST 迁移。META 是该身份的持久
	// 来源；没有 META 时，加密密钥环的建议密钥是最佳提示。openManifest 内已存在的
	// 已签 .mac 头部会覆盖零提示。
	manifestKeyIDHint := uint32(0)
	metaHintUsable := meta.hasState
	if w.metaMAC != nil && w.metaMAC.enabled && meta.hasState && !meta.macSeen {
		// A CRC-only META in an authenticated directory is attacker-controlled;
		// never let it choose the key identity used for migration signing, even
		// during an explicit legacy upgrade. |
		// 已认证目录中的仅 CRC META 受攻击者控制；即使显式旧目录升级，也绝不让它选择
		// 迁移签名使用的密钥身份。
		metaHintUsable = false
	}
	if metaHintUsable {
		manifestKeyIDHint = meta.state.activeKeyID
	}
	if manifestKeyIDHint == 0 && w.opts.keyRing != nil {
		manifestKeyIDHint = w.opts.keyRing.SuggestedActiveID()
	}
	man, manExists, manCorrupt, manAuthenticated, err := openManifest(w.dir, w.opts.manifestEnabled, w.opts.manifestShardRecords,
		w.opts.manifestCompactRatio, w.opts.fileMode, w.opts.readOnly,
		manifestAuth{mac: w.metaMAC, keyID: func() uint32 { return w.activeKeyID }, keyIDHint: manifestKeyIDHint})
	if err != nil {
		return err
	}
	w.manifest = man
	metaValid := meta.hasState
	state := meta.state
	metaDowngradeSeen := false
	if w.metaMAC != nil && w.metaMAC.enabled && metaValid && !meta.macSeen &&
		(manAuthenticated || !w.opts.allowUnauthenticatedMetadata) {
		metaDowngradeSeen = true
		// A CRC-only META in an authenticated directory must not supply any
		// authoritative field: a forged firstLSN would retire and delete sealed
		// segments (and launder the high-water mark) without the metadata key.
		// Treat it as absent; an authenticated anchor or MANIFEST supplies the
		// trusted state and the directory scan supplies segment membership. |
		// 已认证目录中的仅 CRC META 不得提供任何权威字段：伪造的 firstLSN 会在没有
		// 元数据密钥的情况下退休并删除封段（并洗白高水位）。把它视为不存在；由已认证
		// 锚点或 MANIFEST 提供可信状态，目录扫描提供分段成员。
		metaValid = false
		state = metaState{}
		w.meta.markUntrusted()
	}
	manifestUsableRaw := w.opts.manifestEnabled && manExists && !manCorrupt
	var anchor anchorState
	anchorValid := false
	// Read the anchor only when META is unusable, a gap exists, MANIFEST cannot
	// corroborate the truncation watermark, or an unauthenticated META must be
	// checked against an authenticated witness. A clean default open then skips
	// one file read entirely. | 仅在 META 不可用、存在缺口、MANIFEST 无法佐证截断
	// 水位，或需要用已认证见证核对未认证 META 时读取锚点；干净的默认打开因此完全
	// 跳过该文件读取。
	forceAnchorAuth := w.metaMAC != nil && w.metaMAC.enabled && metaValid && !meta.macSeen
	if !metaValid || state.gapFloor > 0 || !manifestUsableRaw || forceAnchorAuth {
		anchorMode := w.opts.fileMode
		if w.opts.readOnly {
			// A read-only open must never truncate evidence, even when the anchor
			// uses a larger layout from a newer writer. | 只读打开绝不能截断证据，
			// 即使锚点来自使用更大布局的更新写入方。
			anchorMode = 0
		}
		anchorFile, err := openAnchorStore(anchorPath(w.dir), anchorMode, w.metaMAC)
		if err != nil {
			return err
		}
		w.anchorFile = anchorFile
		anchor = anchorFile.state
		anchorValid = anchorFile.has
		w.anchorPersisted = anchorFile.has
		if anchorValid {
			w.anchor = &anchorFile.state
		}
		// A CRC-only v1 anchor must not be accepted as the surviving witness in
		// an authenticated directory and then re-signed. It could carry forged
		// firstLSN/nextLSN values. A v1 anchor is harmless only when an
		// authenticated META already provides the authoritative state. |
		// 已认证目录中不得把仅 CRC 的 v1 锚点当作幸存见证接受后再签名；它可能携带伪造
		// 的 firstLSN/nextLSN。只有已认证 META 已提供权威状态时，v1 锚点才无害。
		if w.metaMAC != nil && w.metaMAC.enabled && anchorFile.has && !anchorFile.macSeen {
			metaAuthoritative := metaValid && meta.macSeen
			if !metaAuthoritative && !w.opts.allowUnauthenticatedMetadata {
				return errs.Detail(ErrAuth,
					"unauthenticated recovery anchor in an authenticated directory | 已认证目录中存在未认证恢复锚点")
			}
			// Never merge a CRC-only v1 anchor's firstLSN/nextLSN/commitSeq and
			// then sign them into a v2 slot. Treat the selected slot as absent;
			// the next persist rewrites both slots from authoritative state. This
			// blocks the two-step "launder a forged v1 anchor, then delete
			// MANIFEST/META" attack. | 绝不合并仅 CRC 的 v1 锚点的
			// firstLSN/nextLSN/commitSeq 再把它们签入 v2 槽。把选中槽视为不存在；
			// 下一次持久化会用权威状态重写两个槽。这阻断“先洗白伪造 v1 锚点，再删除
			// MANIFEST/META”的两步攻击。
			anchorValid = false
			w.anchor = nil
			anchor = anchorState{}
			anchorFile.invalidate()
		}
	}
	// A valid META is authoritative over the redundant anchor; a mismatch
	// means the anchor was copied from another WAL. | 有效 META 优先于冗余锚点；
	// walID 不一致说明锚点来自另一个 WAL。
	if metaValid && anchorValid && anchor.walID != state.walID {
		anchorValid = false
		w.anchor = nil
	}
	// A v9 MANIFEST authenticates every record with a per-shard .mac sidecar. In
	// an authenticated directory a verified MANIFEST is a trustworthy witness:
	// segment membership, retirement, synced-seal evidence and firstLSN/commitSeq
	// may come from it and drive the fast path. A CRC-only MANIFEST (no .mac) is
	// still forgeable and must not drive membership, retirement, deletion or
	// high-water adoption; the directory scan remains authoritative. Without an
	// authenticated witness the manifest is equally unsafe: it decides whether the
	// directory looks empty, so a forged retire-only shard could hide every
	// segment and bypass the no-witness downgrade gate. Plaintext directories (no
	// metadata key) keep the CRC fast path. | v9 MANIFEST 用每分片的 .mac 旁挂文件
	// 认证每条记录。已认证目录中通过校验的 MANIFEST 是可信见证：分段成员、退休、
	// 封印同步证据与 firstLSN/commitSeq 可来自它并驱动快路径。仅含 CRC 的 MANIFEST
	// （没有 .mac）仍可伪造，不得驱动分段成员、退休、删除或水位采纳；目录扫描仍是
	// 权威。没有已认证见证时同样不能信任它：它决定目录是否为空，伪造一条仅含退休
	// 记录的分片就能隐藏所有分段并绕过无见证降级门禁。无元数据密钥的明文目录保留
	// CRC 快路径。
	authenticatedDir := w.metaMAC != nil && w.metaMAC.enabled
	manifestAuthenticated := manAuthenticated
	manifestTrusted := !authenticatedDir || manifestAuthenticated
	manifestUsable := manifestUsableRaw && manifestTrusted
	stateFromAnchor := false
	usedDirScan := false
	manifestRecovered := false
	var segs map[uint64]*segment
	var retired *retiredSet
	var maxSeq, maxCreatedSeq uint64
	var manRetired *retiredSet
	var manSegs map[uint64]*segment
	var manMaxSeq, manMaxCreated uint64

	if w.opts.manifestEnabled && manExists && !manCorrupt && manifestTrusted {
		data := man.snapshot()
		segs = data.segments
		retired = &retiredSet{floor: data.retireFloor, m: data.retired}
		maxSeq = data.maxSeq
		maxCreatedSeq = data.maxCreatedSeq
		manRetired = retired
		manSegs = data.segments
		manMaxSeq = data.maxSeq
		manMaxCreated = data.maxCreatedSeq
		if !metaValid {
			// An unauthenticated MANIFEST must not supply high water when an
			// authenticated anchor is the witness; it may still describe segment
			// files, but adoption happens only in trusted mode. |
			// 已认证锚点是见证时，未认证 MANIFEST 不得提供高水位；它仍可描述分段
			// 文件，但只有可信模式才采纳其水位。
			if manifestTrusted {
				if data.firstLSN > state.firstLSN {
					state.firstLSN = data.firstLSN
				}
				if data.commitSeq > state.commitSeq {
					state.commitSeq = data.commitSeq
				}
				if data.walIDSet {
					state.walID = data.walID
				}
			}
		}
		// Validate the fast path; any inconsistency falls back to a full readdir. | 校验快速路径；任何不一致回退全目录扫描。
		if metaValid {
			if data.walIDSet && data.walID != state.walID {
				return errs.Detail(ErrCorrupt, "MANIFEST walID does not match META | MANIFEST walID 与 META 不一致")
			}
			// This branch is only reached for a trusted manifest: a plaintext
			// directory or one whose .mac tags verified. Adopting its watermarks
			// preserves the fast path. | 只有可信 MANIFEST 会进入本分支：明文目录或
			// .mac 标签已校验通过的目录。采纳其水位以保留快路径。
			if data.firstLSN > state.firstLSN {
				state.firstLSN = data.firstLSN
			}
			if data.commitSeq > state.commitSeq {
				state.commitSeq = data.commitSeq
			}
		} else if data.walIDSet {
			state.walID = data.walID
		}
		// Do not stat or open every segment: sealed summaries are trusted and
		// their headers/files are validated on the first read. Missing manifest
		// entries are probed per sequence up to ManifestGapProbeMax; only a
		// probe overflow or an ambiguous head falls back to a directory scan. |
		// 不逐段 stat/打开：封段摘要可信，段头与文件在首次读取时校验；MANIFEST
		// 缺失条目按序号探测至 ManifestGapProbeMax，只有探测超限或头部不明确
		// 才回退目录扫描。
		if !usedDirScan {
			recovered, ok := w.probeUnsealedManifest(segs, retired, &maxSeq, &maxCreatedSeq)
			manifestRecovered = manifestRecovered || recovered
			if !ok {
				usedDirScan = true
			}
		}
		if !usedDirScan && (hasSequenceGap(segs, retired) || hasManifestHeadGap(segs, retired, state.firstLSN)) {
			recovered, ok := w.probeManifestGaps(segs, retired, state.firstLSN, &maxSeq, &maxCreatedSeq)
			manifestRecovered = manifestRecovered || recovered
			if !ok {
				usedDirScan = true
			}
		}
	} else {
		usedDirScan = true
	}
	if usedDirScan {
		dirSegs, dirRetired, dirMax, dirCreated, err := w.scanDirectory()
		if err != nil {
			return err
		}
		segs = dirSegs
		retired = dirRetired
		maxSeq = dirMax
		maxCreatedSeq = dirCreated
		// Preserve manifest retirement and high-water evidence. | 保留 MANIFEST 的退休与高水位证据。
		retired.union(manRetired)
		maxSeq = maxU64(maxSeq, manMaxSeq)
		maxCreatedSeq = maxU64(maxCreatedSeq, manMaxCreated)
		if w.opts.manifestEnabled && manCorrupt {
			// Rebuild below. | 下方重建。
		}
	}
	// Validate the anchor against the directory truth before trusting its
	// high-water marks. With a valid META the walID was already checked; with
	// only MANIFEST/segment headers, compare against those. | 在信任锚点高水位前
	// 先与目录事实核对；有 META 时已校验 walID，这里用 MANIFEST/段头核对。
	if anchorValid && !metaValid {
		expected := state.walID
		if expected == ([16]byte{}) && len(segs) > 0 {
			if id, ok := firstSegmentWALID(segs); ok {
				expected = id
			}
		}
		if expected != ([16]byte{}) && expected != anchor.walID {
			anchorValid = false
			w.anchor = nil
		}
	}
	if anchorValid {
		state.firstLSN = maxU64(state.firstLSN, anchor.firstLSN)
		state.nextSeq = maxU64(state.nextSeq, anchor.nextSeq)
		state.nextLSN = maxU64(state.nextLSN, anchor.nextLSN)
		state.commitSeq = maxU64(state.commitSeq, anchor.commitSeq)
		if state.createdNano == 0 {
			state.createdNano = anchor.createdNano
		}
		if state.walID == ([16]byte{}) {
			state.walID = anchor.walID
		}
		if !metaValid {
			// The anchor is the only policy evidence when META is gone. |
			// META 丢失时锚点是唯一的策略证据。
			state.flags = anchor.flags
			state.activeKeyID = anchor.activeKeyID
			state.activeKeyKCV = anchor.activeKeyKCV
			stateFromAnchor = true
			w.recoveredFromAnchor = true
		} else {
			if state.activeKeyID == 0 {
				state.activeKeyID = anchor.activeKeyID
				state.activeKeyKCV = anchor.activeKeyKCV
			}
			if state.flags != anchor.flags {
				empty := state.firstLSN == state.nextLSN && state.commitSeq == 0
				if empty && (anchor.flags&^state.flags)&(metaFlagEncrypted|metaFlagSerializable) != 0 {
					state.flags = anchor.flags
				}
			}
		}
		// The durable-high-water flag is sticky. An authenticated anchor that
		// recorded it must keep rollback detection enabled even when an older
		// authenticated META is replayed and TAIL is deleted; otherwise deleting
		// TAIL plus replaying pre-DWHM metadata silently disables the witness. |
		// 持久高水位标志具有粘性。已认证锚点记录该标志时，即使重放的是启用前的旧认证
		// META 且 TAIL 被删除，也必须保持回滚检测启用；否则“删除 TAIL + 重放启用前
		// 元数据”会静默关闭见证。
		if w.anchorFile != nil && w.anchorFile.macSeen &&
			anchor.flags&metaFlagDurableHWM != 0 {
			state.flags |= metaFlagDurableHWM
		}
		// The attestation flag is sticky for the same reason: replaying an
		// authenticated META generation written before attestation existed must
		// not silently drop segment-header authentication. |
		// 认证标志同理具有粘性：重放认证存在之前写出的已认证 META 代次不得静默放弃
		// 段头认证。
		if w.anchorFile != nil && w.anchorFile.macSeen && anchor.flags&metaFlagAttested != 0 {
			state.flags |= metaFlagAttested
		}
		state.gapFloor = maxU64(state.gapFloor, gapsMaxEnd(anchor.gaps))
		w.gaps.merge(anchor.gaps)
	}
	if !anchorValid && state.gapFloor > 0 {
		// v1 WAL: gapFloor is a single upper bound; seed its exact interval. |
		// v1 WAL：gapFloor 是单一上界；以精确区间播种子。
		w.gaps.add(state.gapFloor, state.gapFloor)
	}
	// An authenticated directory must never silently downgrade to CRC-only
	// metadata. Replacing every META slot with a self-consistent v2 slot while
	// deleting or downgrading the anchor is indistinguishable from a legitimate
	// pre-MAC directory unless the caller explicitly opts into a one-time
	// migration. | 已认证目录绝不能静默降级为仅 CRC 元数据。把全部 META 槽替换为
	// 自洽的 v2 槽并删除或降级锚点，与合法的 MAC 之前目录无法区分，除非调用方显式
	// 选择一次性迁移。
	if w.metaMAC != nil && w.metaMAC.enabled {
		metaAuthenticated := metaValid && meta.macSeen
		anchorAuthenticated := anchorValid && w.anchorFile != nil && w.anchorFile.macSeen
		anchorInspected := anchorValid || forceAnchorAuth
		if metaDowngradeSeen && anchorAuthenticated && !w.opts.allowUnauthenticatedMetadata {
			// A CRC-only META next to an authenticated anchor is a downgrade
			// attempt: the anchor could have supplied authoritative state, but the
			// attacker replaced META. Refuse instead of silently discarding the
			// forged copy. | 已认证锚点旁的仅 CRC META 属于降级尝试：锚点本可提供
			// 权威状态，但攻击者替换了 META。拒绝，而不是静默丢弃伪造副本。
			return errs.Detail(ErrAuth,
				"unauthenticated META alongside an authenticated anchor; refusing a downgrade | 已认证锚点旁存在未认证 META；拒绝降级")
		}
		if anchorInspected && metaValid && anchorValid && metaAuthenticated != anchorAuthenticated && !w.opts.allowUnauthenticatedMetadata {
			return errs.Detail(ErrAuth,
				"authenticated and unauthenticated metadata copies disagree; refusing a downgrade | 已认证与未认证元数据副本不一致；拒绝降级")
		}
		if !metaAuthenticated && !anchorAuthenticated && !manifestAuthenticated {
			// Derive the evidence from directory truth and an authenticated
			// MANIFEST only: a forged CRC-only retire shard must not make a
			// non-empty directory look empty. Sidecars, authenticated manifests and
			// backups survive a deletion of every .wal file and still prove prior
			// data. | 证据只来自目录事实与已认证 MANIFEST：伪造的仅含 CRC 的退休分片
			// 不得让非空目录看起来为空。侧车、已认证 MANIFEST 与备份即使所有 .wal 都被
			// 删除也仍然证明曾经存在数据。
			dataExists := len(segs) > 0 || state.nextLSN > state.firstLSN ||
				state.commitSeq > 0 || w.recoveryArtifactsPresent()
			if dataExists && !w.opts.allowUnauthenticatedMetadata {
				return errs.Detail(ErrAuth,
					"no authenticated metadata witness for a non-empty WAL; use WithAllowUnauthenticatedMetadata only for a one-time legacy upgrade | 非空 WAL 没有已认证元数据见证；仅一次性旧目录升级可显式启用 WithAllowUnauthenticatedMetadata")
			}
		}
	}
	// Deleting every authenticated metadata copy must not silently downgrade to
	// a CRC-only auto-repair when the caller supplied a metadata key. An
	// authenticated MANIFEST is itself a durable witness and may drive the
	// repair. | 调用方提供元数据密钥时，删除全部已认证元数据副本不得静默降级为
	// 仅 CRC 的自动修复。已认证 MANIFEST 本身就是持久见证，可以驱动修复。
	if w.metaMAC != nil && w.metaMAC.enabled && !metaValid && !anchorValid && !manifestAuthenticated && len(segs) > 0 {
		return errs.Detail(ErrAuth,
			"authenticated metadata is missing; refusing to auto-repair from unauthenticated segments | 已认证元数据缺失；拒绝从未认证分段自动修复")
	}
	stateTrusted := metaValid || anchorValid
	if !stateTrusted && len(segs) > 0 && !manifestUsable {
		// B2: without META, anchor, or a usable MANIFEST the directory is the
		// only evidence. Auto repair rebuilds high-water marks from segment
		// headers/sidecars and records any unavoidable gap. | B2：没有 META、
		// 锚点或可用 MANIFEST 时，目录是唯一证据；自动修复从段头/侧车重建
		// 高水位，并记录无法避免的缺口。
		if !w.opts.autoRepair {
			return errs.Detail(ErrCorrupt, "segments exist without a valid META slot, recovery anchor, or usable MANIFEST | 分段存在但没有有效 META 槽、恢复锚点或可用 MANIFEST")
		}
		w.autoRepaired = true
		w.queueRecoveryReport(errs.Detail(ErrCorrupt, "rebuilt high-water metadata from segment headers and sidecars | 已从段头与侧车重建高水位元数据"))
	}
	if segs == nil {
		segs = make(map[uint64]*segment)
	}
	if retired == nil {
		retired = newRetiredSet()
	}
	// A segment header is CRC-only. When META or the anchor is trusted, no
	// segment may claim a baseLSN above the recovered nextLSN: an attacker could
	// otherwise raise the high water through an empty segment header and have it
	// signed into META/TAIL. A segment created just before a crash equals the
	// recovered nextLSN, so only a strict excess is rejected. | 段头仅含 CRC。
	// META 或锚点可信时，任何分段的 baseLSN 都不得高于恢复出的 nextLSN：否则攻击者
	// 可通过空段头抬高水位，并让它被签入 META/TAIL。崩溃前刚创建的分段等于恢复出的
	// nextLSN，因此只拒绝严格超出。
	authenticatedWitness := (metaValid && meta.macSeen) ||
		(anchorValid && w.anchorFile != nil && w.anchorFile.macSeen)
	if authenticatedWitness && state.nextLSN > 0 {
		if err := validateSegmentBases(segs, state.nextLSN); err != nil {
			return err
		}
	}
	// Probe the durable nextSeq and nextSeq-1; manifest entries can lag file
	// creation. | 探测持久 nextSeq 与 nextSeq-1；MANIFEST 可能滞后于建段。
	if stateTrusted {
		for _, seq := range []uint64{state.nextSeq, state.nextSeq - 1} {
			if seq == 0 {
				continue
			}
			if _, ok := segs[seq]; ok {
				continue
			}
			path := segmentPath(w.dir, seq)
			info, err := os.Stat(path)
			if err != nil {
				continue
			}
			if info.Size() < int64(segmentHeaderSize) {
				// META.nextSeq can name a segment whose header write was torn by
				// a crash. It never accepted records, so the only safe action is
				// to discard the partial file; a shorter active predecessor or a
				// non-retired known segment is corruption. | META.nextSeq 可能
				// 指向头写入被崩溃撕裂的分段；它从未接受记录，只能丢弃残缺文件；
				// 更低的或已知未退休分段缺头则属于损坏。
				if seq != state.nextSeq {
					if retired.has(seq) {
						continue
					}
					return errs.Detail(ErrCorrupt, "segment %[1]d has an incomplete header | 分段 %[1]d 的段头不完整", seq)
				}
				if w.opts.readOnly {
					continue
				}
				if err := removeIfExists(path); err != nil {
					return errs.WrapDetail(err, ErrStorage, "remove partial segment %d | 删除残缺分段 %d 失败", seq, seq)
				}
				_ = removeIfExists(sidecarPath(w.dir, seq))
				_ = removeIfExists(backupPath(w.dir, seq))
				_ = removeIfExists(attestPath(w.dir, seq))
				if err := syncDir(w.dir); err != nil {
					return errs.WrapDetail(err, ErrStorage, "sync directory after removing partial segment | 删除残缺分段后同步目录失败")
				}
				continue
			}
			seg, err := w.summaryFromFile(seq, info.Size())
			if err != nil {
				return err
			}
			segs[seq] = seg
			if seq > maxSeq {
				maxSeq = seq
			}
		}
	}
	// Determine the WAL ID and first LSN. | 确定 WAL ID 与 firstLSN。
	walID := state.walID
	walIDSet := walID != ([16]byte{})
	if !walIDSet && len(segs) > 0 {
		seqs := sortedSeqs(segs)
		h, err := readSegmentHeaderOnly(segs[seqs[0]].path)
		if err != nil {
			return errs.WrapDetail(err, ErrCorrupt, "read first segment header | 读取首个分段头失败")
		}
		walID = h.walID
		walIDSet = true
		if state.firstLSN == 0 {
			state.firstLSN = h.baseLSN
		}
	}
	if !walIDSet {
		var err error
		walID, err = randomWALID()
		if err != nil {
			return err
		}
	}
	if state.firstLSN == 0 {
		state.firstLSN = 1
	}
	// Bind keys and publish the WAL ID before scanning encrypted controls. | 在扫描加密控制记录前绑定密钥并发布 WAL ID。
	w.walID = walID
	if w.opts.keyRing != nil && w.bound == nil {
		bound, err := w.opts.keyRing.bind(walID)
		if err != nil {
			return err
		}
		w.bound = bound
	}
	// Directory-scanned summaries are validated eagerly; manifest fast-path
	// summaries defer header validation to the first read. | 目录扫描得到的摘要
	// 立即校验；MANIFEST 快速路径的摘要把段头校验推迟到首次读取。
	if usedDirScan {
		for seq, seg := range segs {
			if seg.missing {
				continue
			}
			h, err := readSegmentHeaderOnly(seg.path)
			if err != nil {
				if os.IsNotExist(err) {
					seg.missing = true
					continue
				}
				return errs.WrapDetail(err, ErrCorrupt, "read segment %d header | 读取分段 %d 头失败", seq, seq)
			}
			if h.seq != seq || h.walID != walID {
				return errs.Detail(ErrCorrupt, "segment %d header identity mismatch | 分段 %d 段头身份不匹配", seq, seq)
			}
			if seg.baseLSN == 0 {
				seg.baseLSN = h.baseLSN
			}
		}
	}
	// Tail and highest-created-sequence gaps. | 尾部与最高创建序号缺口。
	maxFileSeq := uint64(0)
	for seq := range segs {
		if seq > maxFileSeq {
			maxFileSeq = seq
		}
	}
	if maxCreatedSeq > maxFileSeq && !retired.has(maxCreatedSeq) {
		var evidence *segment
		if manSegs != nil {
			evidence = manSegs[maxCreatedSeq]
		}
		if evidence != nil && sealedEmptyEvidence(evidence) {
			// A sealed record with lastLSN=base-1 proves the missing highest file
			// held no records; losing it loses no data. | lastLSN=base-1 的封段
			// 记录证明缺失的最高文件不含记录；丢失它不丢数据。
			state.nextLSN = maxU64(state.nextLSN, evidence.baseLSN)
		} else if evidence != nil && evidence.lastLSN >= evidence.baseLSN && (w.opts.allowLSNGaps || w.opts.autoRepair) {
			if evidence.lastLSN == math.MaxUint64 {
				return errs.Detail(ErrCorrupt, "highest created segment %[1]d exhausted the LSN space | 最高创建分段 %[1]d 已耗尽 LSN 空间", maxCreatedSeq)
			}
			state.nextLSN = maxU64(state.nextLSN, evidence.lastLSN+1)
			w.queueRecoveryReport(errs.Detail(ErrMissingSegment, "highest created segment %[1]d is missing; resuming after its recorded lastLSN %[2]d | 最高创建分段 %[1]d 缺失，按其记录的 lastLSN %[2]d 继续",
				maxCreatedSeq, evidence.lastLSN))
		} else {
			return errs.Detail(ErrMissingSegment, "highest created segment %[1]d is missing | 最高创建分段 %[1]d 缺失", maxCreatedSeq)
		}
	}
	if state.nextSeq > 0 && maxSeq > 0 && state.nextSeq > maxSeq+1 {
		return errs.Detail(ErrMissingSegment, "META.nextSeq %[1]d exceeds known segments %[2]d | META.nextSeq %[1]d 超出已知分段 %[2]d", state.nextSeq, maxSeq)
	}
	// Zero-segment rebuild gate. | 零段重建门禁。
	if len(segs) == 0 {
		initEmpty := func() {
			state.firstLSN, state.nextLSN, state.nextSeq = 1, 1, 1
			state.commitSeq = 0
			state.walID = walID
		}
		if !stateTrusted {
			switch {
			case w.opts.manifestEnabled && manExists:
				if manCorrupt {
					if !w.opts.autoRepair {
						return errs.Detail(ErrCorrupt, "MANIFEST is corrupt and no valid META slot exists | MANIFEST 损坏且没有有效 META 槽")
					}
					w.autoRepaired = true
					w.queueRecoveryReport(errs.Detail(ErrCorrupt, "MANIFEST is corrupt; initializing an empty WAL | MANIFEST 损坏，初始化为空 WAL"))
					initEmpty()
					break
				}
				if maxCreatedSeq > 0 && !retired.has(maxCreatedSeq) {
					// A created-but-unretired segment is missing. Without a
					// persisted lastLSN we cannot know its high water. | 最高创建
					// 段缺失且没有持久 lastLSN 时无法得知其高水位。
					evidence := manSegs[maxCreatedSeq]
					if evidence == nil || evidence.lastLSN < evidence.baseLSN {
						return errs.Detail(ErrMissingSegment, "highest created segment %[1]d has no retirement record or lastLSN evidence | 最高创建分段 %[1]d 没有退休记录或 lastLSN 证据", maxCreatedSeq)
					}
					if evidence.lastLSN == math.MaxUint64 {
						return errs.Detail(ErrCorrupt, "highest created segment %[1]d exhausted the LSN space | 最高创建分段 %[1]d 已耗尽 LSN 空间", maxCreatedSeq)
					}
					state.nextLSN = maxU64(state.nextLSN, evidence.lastLSN+1)
				}
				if state.firstLSN == 0 {
					state.firstLSN = 1
				}
				if state.nextLSN == 0 {
					state.nextLSN = state.firstLSN
				}
				if state.nextSeq == 0 {
					state.nextSeq = maxCreatedSeq + 1
				}
				if state.walID == ([16]byte{}) {
					state.walID = walID
				}
			case w.opts.manifestEnabled:
				if _, err := os.Stat(filepath.Join(w.dir, manifestDirName)); err == nil && !w.opts.autoRepair {
					return errs.Detail(ErrCorrupt, "manifest directory exists without valid records | MANIFEST 目录存在但没有有效记录")
				}
				if w.opts.autoRepair {
					w.autoRepaired = true
					w.queueRecoveryReport(errs.Detail(ErrCorrupt, "no readable metadata; initializing an empty WAL | 没有可读元数据，初始化为空 WAL"))
				}
				initEmpty()
			default:
				initEmpty()
			}
		} else if state.firstLSN < state.nextLSN {
			if !w.opts.autoRepair {
				return errs.Detail(ErrMissingSegment, "META expects records but no segment exists | META 期望记录但不存在任何分段")
			}
			// The durable high water is known, so continuing at nextLSN never
			// reuses an LSN. Record the missing prefix as an accepted gap. |
			// 持久高水位已知，从 nextLSN 继续不会复用 LSN；把缺失前缀记录为
			// 已接受缺口。
			w.gaps.add(state.firstLSN, state.nextLSN-1)
			state.gapFloor = maxU64(state.gapFloor, state.nextLSN-1)
			state.firstLSN = state.nextLSN
			w.autoRepaired = true
			w.queueRecoveryReport(errs.Detail(ErrMissingSegment, "all segments are missing; continuing at LSN %[1]d | 所有分段缺失，从 LSN %[1]d 继续", state.nextLSN))
		}
	}

	// Retire logically truncated segments. | 退休逻辑上已截断的分段。
	firstLSN := state.firstLSN
	if firstLSN == 0 {
		firstLSN = 1
	}
	seqs := sortedSeqs(segs)
	lastSeq := uint64(0)
	if len(seqs) > 0 {
		lastSeq = seqs[len(seqs)-1]
	}
	for _, seq := range seqs {
		seg := segs[seq]
		seg.metaMu.RLock()
		last := seg.lastLSN
		seg.metaMu.RUnlock()
		if seg.missing {
			if retired.has(seq) {
				delete(segs, seq)
				continue
			}
			continue
		}
		// Only a complete seal proves a segment's full tail. A created or
		// checkpoint summary is a placeholder/prefix, and the highest sequence is
		// the unsealed active segment until rotation. Retiring from such a
		// summary can unlink a segment that still holds live records; leave it
		// for openLastSegment or the non-last scan pass to establish the real tail.
		// 只有完整封存摘要才能证明分段的真实尾部。创建/检查点摘要只是占位或前缀，
		// 最高序号在轮转前是未封存的活跃段；据此退休会删除仍含存活记录的分段。交由
		// openLastSegment 或非末段扫描确定真实尾部。
		if seq == lastSeq || seg.currentState() != segmentSealed {
			continue
		}
		if last != 0 && last < firstLSN && !(seg.size <= int64(segmentHeaderSize) && seg.baseLSN == firstLSN) {
			retired.mark(seq)
			if !w.opts.readOnly && w.manifest.enabled {
				if err := w.manifest.append(manifestRecord{kind: manifestKindRetire, seq: seq, walID: walID}); err != nil {
					return err
				}
			}
			if !w.opts.readOnly {
				_ = os.Remove(seg.path)
				_ = removeIfExists(seg.idxPath)
				_ = removeIfExists(seg.bakPath)
				_ = removeIfExists(seg.attPath)
			}
			delete(segs, seq)
		}
	}
	// Reconcile sealed evidence: detect ghost files listed by durable metadata
	// and rescan sealed segments whose bytes were never proven durable (NoSync)
	// or whose file size disagrees with their summary. | 核对封段证据：发现持久
	// 元数据列出但文件已丢失的“幽灵”分段，并重扫字节从未被证明持久化（NoSync）或
	// 文件大小与摘要不一致的封段。
	acceptedSealedLoss, err := w.reconcileSealedSegments(segs, retired, &state, walID, &manifestRecovered)
	if err != nil {
		return err
	}
	seqs = sortedSeqs(segs)
	for i := 0; i+1 < len(seqs); i++ {
		seq := seqs[i]
		seg := segs[seq]
		if retired.has(seq) || seg.missing {
			continue
		}
		if seg.currentState() == segmentSealed && seg.recordCount >= 0 && seg.size > int64(segmentHeaderSize) {
			// A manifest kind=1 or a full sidecar already supplied a summary. | MANIFEST kind=1 或完整侧车已提供摘要。
			if seg.lastLSN != 0 || seg.baseLSN == seg.lastLSN+1 {
				continue
			}
		}
		info, statErr := os.Stat(seg.path)
		if statErr != nil {
			return errs.WrapDetail(statErr, ErrStorage, "stat segment %d | 检查分段 %d 失败", seq, seq)
		}
		f, err := openMetadataRead(seg.path)
		if err != nil {
			if os.IsNotExist(err) {
				return errs.Detail(ErrMissingSegment, "segment %[1]d is missing | 分段 %[1]d 缺失", seq)
			}
			return errs.WrapDetail(err, ErrStorage, "open segment %d | 打开分段 %d 失败", seq, seq)
		}
		if err := validateSegmentIdentity(seg, f); err != nil {
			_ = f.Close()
			return err
		}
		if w.opts.maxSegmentReadBytes > 0 && info.Size() > w.opts.maxSegmentReadBytes {
			_ = f.Close()
			return errs.Detail(ErrTooLarge,
				"segment %[1]d is %[2]d bytes, read limit %[3]d | 分段 %[1]d 为 %[2]d 字节，读取上限 %[3]d",
				seq, info.Size(), w.opts.maxSegmentReadBytes)
		}
		out, err := w.scanSegment(context.Background(), seg, f, int64(segmentHeaderSize), info.Size(),
			scanBase{lastLSN: seg.baseLSN - 1, atHeader: true}, false)
		_ = f.Close()
		if err != nil {
			return err
		}
		w.applyScan(seg, out, false)
		seg.setState(segmentSealed)
		// Persist the recovered full summary as a sealed MANIFEST record. | 把
		// 恢复出的完整摘要补写为封段 MANIFEST 记录。
		manifestRecovered = true
	}
	// A retired highest sequence must never become the active segment. This can
	// happen if a retire watermark outlives a cleaner failure. | 已退休的最高
	// 序号绝不能成为活动段；清理失败时退休水位可能仍覆盖它。
	for len(seqs) > 0 && retired.has(seqs[len(seqs)-1]) {
		delete(segs, seqs[len(seqs)-1])
		seqs = seqs[:len(seqs)-1]
	}
	// Open and validate the last segment. | 打开并校验最后一段。
	var lastKeyID uint32
	var active *segment
	if len(seqs) > 0 {
		lastSeq := seqs[len(seqs)-1]
		last := segs[lastSeq]
		if last.missing {
			if retired.has(lastSeq) {
				delete(segs, lastSeq)
			} else {
				return errs.Detail(ErrMissingSegment, "last segment %[1]d is missing | 最后分段 %[1]d 缺失", lastSeq)
			}
		} else {
			var err error
			active, lastKeyID, state.commitSeq, state.firstLSN, err = w.openLastSegment(last, state, walID, firstLSN, stateTrusted)
			if err != nil {
				return err
			}
			// Publish the writer handle early so abortOpen can close it if a
			// later continuity check fails. | 提前发布写侧句柄，使后续连续性
			// 校验失败时 abortOpen 能关闭它。
			w.active = active
			firstLSN = state.firstLSN
		}
	}
	// Rebuild the final segment list and validate continuity. | 重建最终分段列表并校验连续性。
	seqs = sortedSeqs(segs)
	live := make([]*segment, 0, len(seqs))
	for _, seq := range seqs {
		seg := segs[seq]
		if retired.has(seq) || seg.missing {
			continue
		}
		live = append(live, seg)
	}
	sort.Slice(live, func(i, j int) bool { return live[i].seq < live[j].seq })
	live, err = w.validateContinuity(live, &firstLSN, &state)
	if err != nil {
		return err
	}
	state.firstLSN = firstLSN
	// Determine nextLSN/nextSeq/commitSeq. | 确定 nextLSN/nextSeq/commitSeq。
	observedNext := firstLSN
	observedCommit := uint64(0)
	highestLast := uint64(0)
	for _, seg := range live {
		seg.metaMu.RLock()
		last, recordCount, size, minTime, maxTime, crc, idxCRC, commitSeq :=
			seg.lastLSN, seg.recordCount, seg.size, seg.minTime, seg.maxTime, seg.crc, seg.idxCRC, seg.commitSeq
		base := seg.baseLSN
		seg.metaMu.RUnlock()
		if last == math.MaxUint64 {
			return errs.Detail(ErrCorrupt, "segment %[1]d exhausted the LSN space | 分段 %[1]d 已耗尽 LSN 空间", seg.seq)
		}
		if last+1 > observedNext {
			observedNext = last + 1
		}
		if base > observedNext {
			observedNext = base
		}
		if last > highestLast {
			highestLast = last
		}
		if commitSeq > observedCommit {
			observedCommit = commitSeq
		}
		if commitSeq > state.commitSeq {
			state.commitSeq = commitSeq
		}
		_ = recordCount
		_ = size
		_ = minTime
		_ = maxTime
		_ = crc
		_ = idxCRC
	}
	if w.active != nil {
		w.active.metaMu.RLock()
		if w.active.baseLSN > observedNext {
			observedNext = w.active.baseLSN
		}
		w.active.metaMu.RUnlock()
	}
	if stateTrusted && state.nextLSN > observedNext && !acceptedSealedLoss {
		// A restored tail backup writes LSNs that were never in the image plus a
		// durable gap covering them (v5-v8). Such an interval is already proven
		// lost by authenticated metadata; keep the high water instead of demanding
		// WithSyncOnRotate(false), which would make every restored tail backup
		// unopenable under the default. | 尾部备份恢复会写入镜像中从未存在的
		// LSN，并用持久缺口覆盖它们（v5–v8）。该区间已由认证元数据证明丢失；保留
		// 高水位，而不是要求 WithSyncOnRotate(false)，否则默认配置下每个尾部备份
		// 恢复后都无法打开。
		covered := w.gaps.covers(observedNext, state.nextLSN-1)
		if (len(live) != 0 || state.firstLSN != state.nextLSN) && !covered {
			if w.opts.syncOnRotate {
				return errs.Detail(ErrCorrupt, "META.nextLSN %[1]d is ahead of recovered records %[2]d | META.nextLSN %[1]d 超前于已恢复记录 %[2]d",
					state.nextLSN, observedNext)
			}
			// Rotation without syncing writes metadata from the in-memory high-water, so
			// a crash can leave META advertising bytes that never reached the disk.
			// NoSync already accepts losing that unsynced tail, but the advertised
			// LSNs may already have been returned to callers. Never reuse them:
			// keep the high-water and record the hole as an accepted gap. |
			// 未同步轮转按内存高水位写元数据，掉电后 META 可能声明了从未落盘的字节。
			// NoSync 本就接受丢失未同步尾部，但这些 LSN 可能已经返回给调用方，绝不能
			// 复用：保留高水位并把空洞记录为已接受缺口。
			if state.nextLSN > observedNext {
				if w.gaps.add(observedNext, state.nextLSN-1) {
					if end := w.gaps.maxEnd(); end > state.gapFloor {
						state.gapFloor = end
					}
				}
			}
		}
	}
	// The commit watermark follows the same rule: an unsynchronized rotation may
	// persist a commit sequence whose records never reached the disk. Callers
	// may already have observed that sequence, so keep the persisted high-water
	// instead of lowering it; a higher watermark only makes older snapshots
	// invalid, which is conservative. | 提交水位遵循同一规则：未同步轮转可能持久化了
	// 记录从未落盘的提交序号。调用方可能已观察到该序号，因此保留已持久化的高水位
	// 而不是降低它；更高的水位只会使较旧快照失效，属于保守方向。
	state.nextLSN = maxU64(state.nextLSN, observedNext)
	state.nextLSN = maxU64(state.nextLSN, state.firstLSN)
	if maxSeq == 0 {
		for _, seg := range live {
			if seg.seq > maxSeq {
				maxSeq = seg.seq
			}
		}
	}
	state.nextSeq = maxU64(state.nextSeq, maxSeq+1)
	if state.nextSeq == 0 {
		state.nextSeq = 1
	}
	if state.nextSeq < 1 {
		state.nextSeq = 1
	}
	if state.nextLSN == 0 || state.nextSeq == 0 {
		return errs.Detail(ErrCorrupt, "recovered LSN or sequence high-water is zero | 恢复出的 LSN 或序号高水位为零")
	}
	if state.nextLSN > math.MaxInt64 || state.nextSeq > math.MaxInt64 || state.commitSeq > math.MaxInt64 {
		return errs.Detail(ErrCorrupt, "recovered counters exceed the format limit | 恢复出的计数超过格式上限")
	}
	// Resolve encryption and serializable durability. | 解析加密与可串行化持久化。
	if err := w.resolveEncryption(state, stateTrusted, walID, lastKeyID, live); err != nil {
		return err
	}
	if err := w.resolveSerializable(state, stateTrusted, stateFromAnchor, live, highestLast); err != nil {
		return err
	}
	// Publish the state. | 发布状态。
	w.walID = walID
	w.createdNano = state.createdNano
	if w.createdNano == 0 {
		w.createdNano = time.Now().UnixNano()
	}
	w.firstLSN = state.firstLSN
	w.firstLSNAtomic.Store(state.firstLSN)
	w.nextLSN = state.nextLSN
	w.nextSeq = state.nextSeq
	w.commitSeq = state.commitSeq
	w.gapFloor = state.gapFloor
	// The attestation flag is sticky: once a directory published it, every
	// durable sealed segment must keep a valid .att. Recovery enforces it after
	// the live segment list is known. | 认证标志具有粘性：目录一旦发布该标志，
	// 每个已持久封印的分段都必须继续携带有效 .att。恢复在存活分段列表确定后强制校验。
	w.attested = state.flags&metaFlagAttested != 0
	w.segments = live
	w.segBySeq = make(map[uint64]*segment, len(live))
	for _, seg := range live {
		w.segBySeq[seg.seq] = seg
	}
	w.active = active
	if err := w.verifyAttestedSealedSegments(); err != nil {
		return err
	}
	lastCommitted := uint64(0)
	if highestLast > 0 {
		lastCommitted = highestLast
	} else if w.firstLSN > 0 {
		lastCommitted = w.firstLSN - 1
	}
	w.publishSnapshot(w.commitSeq, lastCommitted)
	if len(live) > 0 {
		last := live[len(live)-1]
		last.metaMu.RLock()
		w.lastTimestamp = last.maxTime
		last.metaMu.RUnlock()
	}
	if w.opts.durableHighWater || state.flags&metaFlagDurableHWM != 0 {
		// Seed the synchronized-prefix watermarks so an explicit Sync on a freshly
		// opened WAL records only records that were actually flushed by that Sync.
		// Recovered bytes were read from disk, so they form the initial durable
		// prefix. | 预置已同步前缀水位，使刚打开的 WAL 上的显式 Sync 只记录该次
		// Sync 实际刷新的记录。恢复读取的字节来自磁盘，构成初始持久前缀。
		if w.active != nil {
			w.active.metaMu.RLock()
			w.syncedSize = w.active.size
			w.syncedLSN = w.active.lastLSN
			w.syncedRecordCount = w.active.recordCount
			w.syncedCRC = w.active.crc
			w.active.metaMu.RUnlock()
		}
		w.syncedCommitSeq = w.commitSeq
		w.pendingSync = false
	}
	// Validate the rollback witness before any repair write (the MANIFEST
	// rewrite below) can overwrite evidence of the rolled-back state. |
	// 在任何修复写入（下方 MANIFEST 重写）覆盖回退状态证据之前校验回滚见证。
	if err := w.initDurableHighWater(state.flags, metaValid); err != nil {
		return err
	}
	// Consult an external witness before any repair write can replace the
	// evidence of a rolled-back directory. | 在任何修复写入覆盖目录回退证据之前
	// 咨询外部见证。
	if w.opts.rollbackGuard != nil {
		if err := w.opts.rollbackGuard(RollbackWitness{
			WALID: walID, FirstLSN: w.firstLSN, NextLSN: w.nextLSN, CommitSeq: w.commitSeq,
			DurableHighWater: w.hwmEnabled,
		}); err != nil {
			return errs.WrapDetail(err, ErrLSNRollback,
				"external rollback guard rejected recovered state | 外部回滚守卫拒绝了恢复状态")
		}
	}
	// Rewrite the manifest when the fast path was unusable. | 快速路径不可用时重建 MANIFEST。
	if !w.opts.readOnly && w.manifest.enabled &&
		(usedDirScan || manCorrupt || !manExists || manifestRecovered || w.manifestNeedsRewrite.Load()) {
		data := buildManifestData(live, retired, firstLSN, state.commitSeq, walID)
		if err := w.manifest.rewrite(data); err != nil {
			return err
		}
	}
	return nil
}

// sweepOrphanSidecars removes .idx/.bak/.att files whose .wal no longer exists.
// The cleaner unlinks the segment first and its sidecars best-effort afterwards,
// so a crash between the unlinks leaves an orphan that recovery would otherwise
// ignore forever. | sweepOrphanSidecars 删除没有对应 .wal 的 .idx/.bak/.att 文件。
// cleaner 先删除分段、再尽力删除侧车，两次 unlink 之间崩溃会留下恢复永远忽略
// 的孤儿文件。
func (w *WAL) sweepOrphanSidecars() {
	entries, err := readDirEntries(w.dir)
	if err != nil {
		w.counters.cleanupErrors.Add(1)
		return
	}
	live := make(map[uint64]struct{}, len(entries))
	for _, e := range entries {
		if seq, ok := parseSequence(e.name, segmentSuffix); ok {
			live[seq] = struct{}{}
		}
	}
	removed := false
	// While the directory listing is in hand, capture every live sidecar's
	// format version. detectOldSidecars would otherwise re-list the directory
	// and reopen each .idx on every writable Open; the version check must still
	// fail closed for a sidecar this build cannot honor, so such a listing is
	// left for detectOldSidecars to report. | 趁目录列表在手时记录每个存活侧车的
	// 格式版本；否则 detectOldSidecars 会在每次可写 Open 时重新列目录并逐个打开
	// .idx。本构建无法兑现的侧车仍必须失败关闭，因此遇到它时不标记目录已扫描，
	// 交给 detectOldSidecars 报告。
	versionsKnown := true
	var lowest uint16
	for _, e := range entries {
		if e.isDir {
			continue
		}
		seq, ok := parseSequence(e.name, indexSuffix)
		if !ok {
			continue
		}
		if _, exists := live[seq]; !exists {
			// The orphan is removed below; its version is irrelevant. | 孤儿侧车
			// 将在下面删除，其版本无关紧要。
			continue
		}
		v, verr := sidecarVersionAt(filepath.Join(w.dir, e.name))
		if errors.Is(verr, ErrUnsupported) {
			versionsKnown = false
			continue
		}
		if verr == nil && v < FormatVersion && (lowest == 0 || v < lowest) {
			lowest = v
		}
	}
	if lowest != 0 {
		w.sawOldSidecars = true
		w.noteOldFormatVersion(lowest)
	}
	if versionsKnown {
		// Equivalent to what detectOldSidecars derives from its own listing. |
		// 与 detectOldSidecars 自行列目录得到的结果等价。
		w.dirScanned = true
	}
	for _, e := range entries {
		if e.isDir {
			continue
		}
		seq, ok := parseSequence(e.name, indexSuffix)
		if !ok {
			seq, ok = parseSequence(e.name, ".bak")
		}
		if !ok {
			seq, ok = parseSequence(e.name, attestSuffix)
		}
		if !ok {
			continue
		}
		if _, exists := live[seq]; exists {
			continue
		}
		if err := os.Remove(filepath.Join(w.dir, e.name)); err != nil && !os.IsNotExist(err) {
			w.counters.cleanupErrors.Add(1)
			continue
		}
		removed = true
	}
	if removed {
		if err := syncDir(w.dir); err != nil {
			w.counters.cleanupErrors.Add(1)
		}
	}
}

// recoveryArtifactsPresent reports whether the directory holds any file that
// can only come from a WAL that once accepted data. It refuses a silent
// downgrade to a "new empty WAL" when every authenticated witness and every
// segment has been removed but sidecars, manifests or backups remain. |
// recoveryArtifactsPresent 报告目录中是否存在只能由曾经接收数据的 WAL 产生的文件。
// 当全部已认证见证与分段都被删除、但侧车/MANIFEST/备份仍在时，用它拒绝静默降级为
// “全新空 WAL”。
func (w *WAL) recoveryArtifactsPresent() bool {
	entries, err := readDirEntries(w.dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.isDir {
			if e.name == manifestDirName {
				return true
			}
			continue
		}
		name := e.name
		switch {
		case strings.HasSuffix(name, segmentSuffix),
			strings.HasSuffix(name, indexSuffix),
			strings.HasSuffix(name, attestSuffix),
			name == backupSnapshotName,
			name == recoveryFileName,
			name == metaFileName,
			name == metaMirrorName:
			return true
		}
	}
	return false
}

// readSegmentHeaderOnly decodes one segment header without the extra stat and
// *os.File bookkeeping of readSegmentHeaderFile; every recovery caller already
// knows the file size or ignores it. | readSegmentHeaderOnly 解码一个段头，省去
// readSegmentHeaderFile 的额外 stat 与 *os.File 簿记；恢复路径的调用方都已知道
// 文件大小或忽略它。
func readSegmentHeaderOnly(path string) (segmentHeader, error) {
	var buf [segmentHeaderSize]byte
	if err := readSmallFileExact(path, buf[:]); err != nil {
		return segmentHeader{}, err
	}
	return decodeSegmentHeader(buf[:])
}

// readSegmentMagic reads the first eight bytes of a segment file. | readSegmentMagic
// 读取分段文件的前八个字节。
func readSegmentMagic(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	var buf [8]byte
	if _, err := io.ReadFull(f, buf[:]); err != nil {
		return "", false
	}
	return string(buf[:]), true
}

// scanDirectory rebuilds segment summaries by reading the directory. | scanDirectory
// 通过读取目录重建分段摘要。
func (w *WAL) scanDirectory() (map[uint64]*segment, *retiredSet, uint64, uint64, error) {
	w.dirScanned = true
	segs := make(map[uint64]*segment)
	retired := newRetiredSet()
	entries, err := readDirEntries(w.dir)
	if err != nil {
		return nil, nil, 0, 0, errs.WrapDetail(err, ErrStorage, "read directory | 读取目录失败")
	}
	var maxSeq uint64
	type shortSegment struct {
		seq  uint64
		size int64
	}
	var shortSeqs []shortSegment
	for _, e := range entries {
		if !w.opts.readOnly && !e.isDir && isTempFileName(e.name) {
			_ = os.Remove(filepath.Join(w.dir, e.name))
			continue
		}
		if _, isIndex := parseSequence(e.name, indexSuffix); isIndex {
			// A newer sidecar carries fields this binary cannot honor. Rebuilding
			// it as the current version would silently downgrade acknowledged
			// metadata, so the directory is treated as unreadable. | 更新的侧车
			// 携带本二进制无法兑现的字段。按当前版本重建会静默降级已确认元数据，因此
			// 把目录视为不可读。
			sv, verr := sidecarVersionAt(filepath.Join(w.dir, e.name))
			if errors.Is(verr, ErrUnsupported) {
				return nil, nil, 0, 0, verr
			}
			if verr == nil && sv < FormatVersion {
				w.sawOldSidecars = true
				// Record the exact version seen by the directory scan so the
				// migration report's FromFormatVersion is not zero. |
				// 记录目录扫描看到的精确版本，使迁移报告的 FromFormatVersion 不为零。
				w.noteOldFormatVersion(sv)
			}
			continue
		}
		seq, ok := parseSequence(e.name, segmentSuffix)
		if !ok {
			continue
		}
		info, err := os.Stat(filepath.Join(w.dir, e.name))
		if err != nil {
			continue
		}
		if info.Size() < int64(segmentHeaderSize) {
			// A file shorter than the segment header is a creation that crashed
			// before its header became durable. It never accepted a record, so the
			// highest such file can be discarded; anything else is corruption. |
			// 短于段头的文件是段头尚未持久化就崩溃的创建过程，从未接受记录；
			// 仅最高序号的这种文件可丢弃，其它情况属于损坏。
			shortSeqs = append(shortSeqs, shortSegment{seq: seq, size: info.Size()})
			continue
		}
		seg, err := w.summaryFromFile(seq, info.Size())
		if err != nil {
			return nil, nil, 0, 0, err
		}
		segs[seq] = seg
		if seq > maxSeq {
			maxSeq = seq
		}
	}
	if len(shortSeqs) > 0 {
		if len(shortSeqs) > 1 || (maxSeq > 0 && shortSeqs[0].seq < maxSeq) {
			return nil, nil, 0, 0, errs.Detail(ErrCorrupt, "incomplete segment %[1]d is not the newest segment | 不完整分段 %[1]d 不是最高序号分段", shortSeqs[0].seq)
		}
		seq, size := shortSeqs[0].seq, shortSeqs[0].size
		if size > 0 {
			// Any bytes may include acknowledged records: a legacy YDRWAL01
			// segment can be shorter than the current 64-byte header, and a torn
			// current header may still sit above a durable record. Deleting such
			// a file would silently lose those records and let LSNs be reused. |
			// 任何字节都可能包含已确认记录：旧 YDRWAL01 分段可以短于当前 64 字节头，
			// 撕裂的当前头之下也可能仍有持久记录。删除该文件会静默丢失这些记录并允许
			// LSN 被复用。
			// Only the legacy YDRWAL01 container can carry acknowledged records
			// below the 64-byte current header: a YDXWAL01 record always starts
			// after that header. A truncated legacy segment must never be deleted;
			// every other short file is a creation that crashed before its header
			// became durable. Deleting it would only be unsafe for legacy data,
			// which the magic identifies. | 只有旧 YDRWAL01 容器能在当前 64 字节
			// 段头之下携带已确认记录：YDXWAL01 记录总是从该段头之后开始。截断的旧分段
			// 绝不能删除；其他短文件都是段头持久化前崩溃的创建过程。删除只对旧格式数据
			// 不安全，而旧格式由 magic 识别。
			magic, magicOK := readSegmentMagic(segmentPath(w.dir, seq))
			if !magicOK {
				return nil, nil, 0, 0, errs.Detail(ErrCorrupt,
					"incomplete segment %[1]d holds %[2]d bytes and cannot be identified; refusing to delete it | 不完整分段 %[1]d 含有 %[2]d 字节且无法识别；拒绝删除", seq, size)
			}
			if magic == legacySegmentMagic {
				return nil, nil, 0, 0, errs.Detail(ErrUnsupported,
					"legacy YDRWAL01 segment %[1]d is truncated; migrate it with the old version instead of deleting it | 旧 YDRWAL01 分段 %[1]d 被截断；请用旧版本迁移，不要删除", seq)
			}
		}
		// A zero-length file is a creation that crashed before writing its
		// header. It never accepted a record. | 零长度文件是写头前崩溃的创建过程，
		// 从未接受记录。
		if !w.opts.readOnly {
			_ = removeIfExists(segmentPath(w.dir, seq))
			_ = removeIfExists(sidecarPath(w.dir, seq))
			_ = removeIfExists(backupPath(w.dir, seq))
			_ = removeIfExists(attestPath(w.dir, seq))
		}
	}
	return segs, retired, maxSeq, maxSeq, nil
}

// sealedEmptyEvidence reports whether seg carries durable sealed evidence that
// it contains no records. Losing such a file loses no data, unlike a kind=5
// existence-only record whose contents are unknown. | sealedEmptyEvidence 返回
// seg 是否带有“不含记录”的持久封段证据。丢失这样的文件不会丢数据；kind=5 仅有
// 存在性证据且内容未知，不能等同处理。
func sealedEmptyEvidence(seg *segment) bool {
	if seg == nil || seg.currentState() != segmentSealed {
		return false
	}
	seg.metaMu.RLock()
	defer seg.metaMu.RUnlock()
	return seg.recordCount == 0 && seg.lastLSN == seg.baseLSN-1 && seg.size <= int64(segmentHeaderSize)
}

// summaryFromFile builds a summary from a .wal file, preferring its sidecar. | summaryFromFile
// 优先使用侧车从 .wal 文件构建摘要。
func (w *WAL) summaryFromFile(seq uint64, size int64) (*segment, error) {
	if w.opts.maxSegmentReadBytes > 0 && size > w.opts.maxSegmentReadBytes {
		return nil, errs.Detail(ErrTooLarge,
			"segment %[1]d is %[2]d bytes, read limit %[3]d | 分段 %[1]d 为 %[2]d 字节，读取上限 %[3]d",
			seq, size, w.opts.maxSegmentReadBytes)
	}
	path := segmentPath(w.dir, seq)
	h, err := readSegmentHeaderOnly(path)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrCorrupt, "read segment %d | 读取分段 %d 失败", seq, seq)
	}
	seg := newSegmentSummary(seq, h.baseLSN, h.baseLSN-1, size, h.walID, w.dir)
	seg.createdNano = h.createdNano
	seg.validated.Store(true)
	sc, scErr := loadSidecarCtxMAC(context.Background(), seg.idxPath, w.metaMAC)
	if errors.Is(scErr, ErrUnsupported) {
		// A newer sidecar carries fields this binary cannot honor. Rescanning
		// would then re-seal the segment and overwrite it with the current
		// layout, silently downgrading durable metadata. | 更新的侧车携带本二进制
		// 无法兑现的字段。重扫后重新封印会用当前布局覆盖它，静默降级持久元数据。
		return nil, scErr
	}
	if scErr == nil && sc.seq == seq && sc.baseLSN == h.baseLSN && sc.walID == h.walID {
		if !sc.checkpoint && sc.segmentBytes == uint64(size) {
			seg.lastLSN = sc.lastLSN
			seg.recordCount = sc.recordCount
			seg.minTime = sc.minTime
			seg.maxTime = sc.maxTime
			seg.crc = sc.segmentCRC
			seg.commitSeq = sc.commitSeq
			seg.syncedSeal = sc.dataSynced
			seg.setState(segmentSealed)
		}
	}
	return seg, nil
}

// openLastSegment validates, scans, and seals or reuses the last segment. | openLastSegment
// 校验、扫描并封存或复用最后分段。
func (w *WAL) openLastSegment(seg *segment, state metaState, walID [16]byte, firstLSN uint64, stateTrusted bool) (*segment, uint32, uint64, uint64, error) {
	// A sealed last segment with a matching size needs no open at all when rotation
	// synchronized the data before writing its metadata. With syncOnRotate disabled
	// that premise does not hold: the metadata may describe bytes that never reached
	// the disk, so the segment must be scanned and CRC-validated. | 轮转在写元数据前
	// 已同步数据时，已封且大小匹配的最后分段无需打开。禁用 syncOnRotate 后该前提不成立：
	// 元数据可能描述了从未落盘的字节，必须扫描并校验 CRC。
	if stateTrusted && seg.syncedSeal && seg.currentState() == segmentSealed && seg.size > int64(segmentHeaderSize) {
		info, statErr := os.Stat(seg.path)
		switch {
		case statErr == nil && info.Size() == seg.size:
			// The summary came from a MAC-verified sidecar or a trusted manifest,
			// but the file itself is replaced independently. Decode the header
			// before skipping the scan so a future-version or foreign segment
			// cannot be adopted, appended to, or deleted by retention through this
			// fast path. A mismatch falls through to the full open, which reports
			// the precise error or rescans. | 摘要来自 MAC 校验过的侧车或可信
			// MANIFEST，但文件本身可被独立替换。跳过扫描前先解码段头，避免未来版本或
			// 外来分段经此快路径被采纳、追加或被保留策略删除；不一致则落到完整打开，
			// 由它报告精确错误或重扫。
			if h, herr := readSegmentHeaderOnly(seg.path); herr == nil &&
				h.seq == seg.seq && h.baseLSN == seg.baseLSN {
				if !w.opts.readOnly {
					w.enqueueBackup(seg)
				}
				return nil, 0, seg.commitSeq, state.firstLSN, nil
			}
		case os.IsNotExist(statErr):
			if !w.opts.allowLSNGaps {
				return nil, 0, state.commitSeq, state.firstLSN, errs.Detail(ErrMissingSegment, "last segment %[1]d is missing | 最后分段 %[1]d 缺失", seg.seq)
			}
			return nil, 0, seg.commitSeq, state.firstLSN, nil
		case statErr != nil:
			return nil, 0, state.commitSeq, state.firstLSN, wrapStorage("stat last segment", statErr)
		}
	}
	flags := os.O_RDWR
	if w.opts.readOnly {
		flags = os.O_RDONLY
	}
	f, err := os.OpenFile(seg.path, flags, w.opts.fileMode)
	if err != nil {
		if os.IsNotExist(err) {
			if sealedEmptyEvidence(seg) {
				// Durable sealed evidence with lastLSN=base-1 proves the missing
				// file held no records. Adopt the absence instead of failing. |
				// lastLSN=base-1 的持久封段证据证明缺失文件不含记录，应接受缺失而
				// 不是让 Open 失败。
				return nil, 0, state.commitSeq, state.firstLSN, nil
			}
			// A lossy open already recorded this ghost's exact LSN range as an
			// accepted gap (reconcileSealedSegments). Keep the summary live so
			// reads fail loudly, but do not turn the accepted absence into a
			// hard failure. This also covers MANIFEST-only recovery, where no
			// META/anchor makes the fast stat path available. | 有损打开已把该幽灵
			// 的精确 LSN 区间记录为已接受缺口。摘要保留在存活集合中使读取继续显式
			// 失败，但不得把已接受的缺失变成硬失败。这也覆盖只有 MANIFEST、没有
			// META/锚点因而无法走 stat 快速路径的情形。
			seg.metaMu.RLock()
			base, last := seg.baseLSN, seg.lastLSN
			seg.metaMu.RUnlock()
			if w.opts.allowLSNGaps && (last < base || w.gaps.covers(base, last)) {
				return nil, 0, state.commitSeq, state.firstLSN, nil
			}
			return nil, 0, state.commitSeq, state.firstLSN, errs.Detail(ErrMissingSegment, "last segment %[1]d is missing | 最后分段 %[1]d 缺失", seg.seq)
		}
		if w.opts.readOnly && os.IsPermission(err) {
			return nil, 0, state.commitSeq, state.firstLSN, errs.WrapDetail(err, ErrStorage, "open last segment read-only | 只读打开最后分段失败")
		}
		return nil, 0, state.commitSeq, state.firstLSN, errs.WrapDetail(err, ErrStorage, "open last segment | 打开最后分段失败")
	}
	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, state.commitSeq, state.firstLSN, err
	}
	fileSize := stat.Size()
	if w.opts.maxSegmentReadBytes > 0 && fileSize > w.opts.maxSegmentReadBytes {
		_ = f.Close()
		return nil, 0, state.commitSeq, state.firstLSN, errs.Detail(ErrTooLarge,
			"segment %[1]d is %[2]d bytes, read limit %[3]d | 分段 %[1]d 为 %[2]d 字节，读取上限 %[3]d",
			seg.seq, fileSize, w.opts.maxSegmentReadBytes)
	}
	// Creation crashes at state.nextSeq are discarded by the earlier probe or by
	// a directory scan. Reaching this point means a manifest-known segment lost
	// its header; never emit a retire floor here, because the floor is a prefix
	// watermark and would retire lower live sequences. | 创建期崩溃已由前面的
	// nextSeq 探测或目录扫描处理；到这里说明 MANIFEST 已知的分段丢失段头。绝不能
	// 写退休水位：水位是前缀语义，会连带退休更低的存活序号。
	if fileSize < int64(segmentHeaderSize) {
		_ = f.Close()
		seg.missing = true
		return nil, 0, state.commitSeq, state.firstLSN,
			errs.Detail(ErrCorrupt, "segment %[1]d has an incomplete header | 分段 %[1]d 的段头不完整", seg.seq)
	}
	// Reuse the already-open handle instead of opening the path again. | 复用已打开的
	// 句柄，避免再按路径打开一次。
	var hdrBuf [segmentHeaderSize]byte
	if err := w.readAtFull(f, hdrBuf[:], 0); err != nil {
		_ = f.Close()
		return nil, 0, state.commitSeq, state.firstLSN, err
	}
	h, err := decodeSegmentHeader(hdrBuf[:])
	if err != nil {
		_ = f.Close()
		return nil, 0, state.commitSeq, state.firstLSN, err
	}
	if h.walID != walID || h.seq != seg.seq {
		_ = f.Close()
		return nil, 0, state.commitSeq, state.firstLSN, errs.Detail(ErrCorrupt, "last segment header mismatch | 最后分段段头不匹配")
	}
	seg.validated.Store(true)
	start := int64(segmentHeaderSize)
	// Durable coverage for commit-marker corroboration. A full synced seal proves
	// every byte through size was acknowledged. A checkpoint proves only its
	// prefix; bytes after it may be unsynced and must remain truncatable. When no
	// persisted sync evidence exists, the opener's syncOnRotate is a fail-safe
	// that prefers keeping markers over truncating possibly acknowledged data,
	// but it never lets the summary skip validation. | 提交标记佐证的持久覆盖范围。
	// 完整同步封印证明 size 之前的每个字节都已确认；检查点只证明其前缀，之后的字节
	// 可能未同步、必须仍可截断。没有持久同步证据时，打开方的 syncOnRotate 只是
	// 宁可保留标记也不截断可能已确认数据的失败安全策略，绝不能让摘要跳过校验。
	var confirmedLast uint64
	var confirmedEnd int64
	durable := false
	switch {
	case seg.syncedSeal && seg.size >= fileSize:
		confirmedLast = math.MaxUint64
		confirmedEnd = fileSize
		durable = true
	case seg.syncedSeal:
		confirmedLast = seg.lastLSN + 1
		confirmedEnd = seg.size
		durable = true
	case seg.prefixSynced && seg.size > 0:
		confirmedLast = seg.lastLSN + 1
		confirmedEnd = seg.size
		durable = true
	case w.opts.syncOnRotate:
		confirmedLast = math.MaxUint64
		confirmedEnd = fileSize
	case stateTrusted:
		confirmedLast = state.nextLSN
		confirmedEnd = fileSize
	}
	base := scanBase{lastLSN: seg.baseLSN - 1, atHeader: true, confirmedLast: confirmedLast, confirmedEnd: confirmedEnd, durable: durable}
	trusted := false
	// Use persisted evidence as a trusted full description or checkpoint prefix.
	// Without persisted evidence the summary may describe bytes that never
	// reached the disk, so it is only a hint and the scan starts at the header. |
	// 只有持久证据可作为可信完整描述或检查点前缀；没有持久证据时摘要可能描述从未
	// 落盘的字节，只能作为提示，扫描从段头开始。
	durablePrefix := seg.syncedSeal || seg.prefixSynced
	if stateTrusted && durablePrefix {
		if seg.size > fileSize && seg.size > int64(segmentHeaderSize) {
			_ = f.Close()
			return nil, 0, state.commitSeq, state.firstLSN, errs.Detail(ErrCorrupt, "MANIFEST segmentBytes exceeds the file | MANIFEST segmentBytes 超过文件大小")
		}
		if seg.currentState() == segmentSealed && seg.size == fileSize {
			_ = f.Close()
			if !w.opts.readOnly {
				w.enqueueBackup(seg)
			}
			return nil, 0, seg.commitSeq, state.firstLSN, nil
		}
		if seg.size > int64(segmentHeaderSize) && seg.size < fileSize {
			start = seg.size
			base = scanBase{
				lastLSN: seg.lastLSN, recordCount: seg.recordCount, crc: seg.crc,
				commitSeq: seg.commitSeq, minTime: seg.minTime, maxTime: seg.maxTime,
				atHeader: false, confirmedLast: confirmedLast, confirmedEnd: confirmedEnd,
				durable: durable,
			}
			trusted = true
		}
	}
	staleSidecar := false
	// A sidecar is usable only when its own decoded state says its bytes were
	// synchronized (dataSynced). The flag is persisted inside the CRC-protected
	// sidecar and is independent of the opener's options and of MANIFEST
	// availability, so a sidecar written after an unsynced seal is never
	// promoted to evidence by a later strict open. | 只有侧车自身解码出的
	// dataSynced 表明其字节已同步时才可使用。该标志位于受 CRC 保护的侧车内，独立于
	// 打开方选项与 MANIFEST 可用性；未同步封段写下的侧车不会被之后的严格打开提升为
	// 证据。
	sc2, sc2Err := loadSidecarCtxMAC(context.Background(), seg.idxPath, w.metaMAC)
	if errors.Is(sc2Err, ErrUnsupported) {
		return nil, 0, state.commitSeq, state.firstLSN, sc2Err
	}
	if sc2Err == nil && sc2.seq == seg.seq && sc2.baseLSN == h.baseLSN && sc2.walID == walID {
		if sc2.segmentBytes > uint64(fileSize) {
			// B5: a crash before the sidecar invalidation can leave a sidecar that
			// claims bytes past the current file end. Do not trust it as a prefix;
			// scan from the header (or MANIFEST prefix) and accept only when the
			// committed waterline reaches the file end, after which the normal
			// non-empty path rewrites the sidecar. | B5：侧车失效前崩溃可能留下
			// segmentBytes 超过当前文件大小的侧车。不得把它当作可信前缀；从段头
			// （或 MANIFEST 前缀）扫描，仅当已提交水位到达文件末尾时接受，随后正常的
			// 非空路径会重写侧车。
			staleSidecar = true
		} else if sc2.dataSynced && !sc2.checkpoint && sc2.segmentBytes == uint64(fileSize) {
			seg.metaMu.Lock()
			seg.lastLSN = sc2.lastLSN
			seg.recordCount = sc2.recordCount
			seg.size = fileSize
			seg.minTime = sc2.minTime
			seg.maxTime = sc2.maxTime
			seg.crc = sc2.segmentCRC
			seg.commitSeq = sc2.commitSeq
			seg.syncedSeal = true
			seg.metaMu.Unlock()
			seg.setState(segmentSealed)
			_ = f.Close()
			if !w.opts.readOnly {
				w.enqueueBackup(seg)
			}
			return nil, 0, sc2.commitSeq, state.firstLSN, nil
		} else if sc2.dataSynced {
			// The sidecar prefix carries the sparse/key index and commitSeq. It is
			// at least as new as the MANIFEST summary and keeps the indexes complete,
			// so prefer it. A checkpoint sidecar proves only its prefix, never the
			// tail. | 侧车前缀携带稀疏/Key 索引与 commitSeq，不旧于 MANIFEST 摘要且
			// 能保持索引完整，因此优先使用。检查点侧车只证明其前缀，绝不证明尾部。
			if sc2.checkpoint {
				seg.metaMu.Lock()
				seg.prefixSynced = true
				seg.metaMu.Unlock()
			}
			start = int64(sc2.segmentBytes)
			// The sidecar is durable evidence for its own prefix; extend the
			// corroboration window to cover it. | 侧车是其前缀的持久证据；把佐证
			// 窗口扩展到覆盖该前缀。
			if sc2.lastLSN+1 > confirmedLast {
				confirmedLast = sc2.lastLSN + 1
			}
			if int64(sc2.segmentBytes) > confirmedEnd {
				confirmedEnd = int64(sc2.segmentBytes)
			}
			// A MAC-verified sidecar is durable evidence for its prefix even when
			// it is a checkpoint. | 经 MAC 校验的侧车即使属于检查点，也是其前缀的
			// 持久证据。
			durable = true
			base = scanBase{
				lastLSN: sc2.lastLSN, recordCount: sc2.recordCount, crc: sc2.segmentCRC,
				commitSeq: sc2.commitSeq, minTime: sc2.minTime, maxTime: sc2.maxTime,
				sparse: sc2.sparse, keyIndex: sc2.keyIndex, keyIndexComplete: sc2.keyIndexComplete,
				atHeader: false, confirmedLast: confirmedLast, confirmedEnd: confirmedEnd,
				durable: true,
			}
			trusted = true
		}
	}
	out, err := w.scanSegment(context.Background(), seg, f, start, fileSize, base, true)
	if err != nil {
		_ = f.Close()
		return nil, 0, state.commitSeq, state.firstLSN, err
	}
	if !trusted && out.verifiedEnd < int64(segmentHeaderSize) {
		out.truncateTo = int64(segmentHeaderSize)
	}
	if staleSidecar && out.truncateTo != fileSize {
		_ = f.Close()
		return nil, 0, state.commitSeq, state.firstLSN,
			errs.Detail(ErrCorrupt, "stale segment sidecar exceeds the file and the scan does not reach its end | 陈旧分段侧车超过文件大小且扫描水位未达文件末尾")
	}
	if stateTrusted {
		if state.encrypted() && out.sawPlain {
			_ = f.Close()
			return nil, 0, state.commitSeq, state.firstLSN, errs.Detail(ErrCipherMismatch, "plaintext record in encrypted WAL | 加密 WAL 中出现明文记录")
		}
		if !state.encrypted() && out.sawEncrypted {
			_ = f.Close()
			return nil, 0, state.commitSeq, state.firstLSN, errs.Detail(ErrCipherMismatch, "encrypted record in plaintext WAL | 明文 WAL 中出现加密记录")
		}
	} else if out.sawPlain && out.sawEncrypted {
		_ = f.Close()
		return nil, 0, state.commitSeq, state.firstLSN, errs.Detail(ErrCipherMismatch, "WAL mixes plaintext and encrypted records | WAL 混用明文与加密记录")
	}
	w.applyScan(seg, out, true)
	if out.truncated {
		if !w.opts.readOnly {
			// The previous MANIFEST/sidecar described a larger segment; a normal
			// append of the corrected record is rejected as a rollback, so force a
			// full rebuild from the live summaries. | 旧 MANIFEST/侧车描述了更大的
			// 分段；追加修正记录会被当作回退拒绝，因此强制从存活摘要完整重建。
			w.manifestNeedsRewrite.Store(true)
			// Invalidate the sidecar before truncating; otherwise a crash in between
			// leaves segmentBytes > fileSize and makes the WAL unopenable. | 先失效侧车
			// 再截断；否则中途崩溃会留下 segmentBytes > fileSize 使 WAL 无法打开。
			if trusted {
				_ = removeIfExists(seg.idxPath)
				_ = syncDir(w.dir)
			}
			if err := f.Truncate(out.truncateTo); err != nil {
				_ = f.Close()
				return nil, 0, state.commitSeq, state.firstLSN, wrapStorage("truncate segment", err)
			}
			if err := f.Sync(); err != nil {
				_ = f.Close()
				return nil, 0, state.commitSeq, state.firstLSN, wrapStorage("sync truncated segment", err)
			}
		}
		w.counters.recTruncated.Add(fileSize - out.truncateTo)
	}
	empty := out.lastLSN == seg.baseLSN-1 && out.recordCount == 0 && out.truncateTo <= int64(segmentHeaderSize)
	if empty {
		emptyBase := maxU64(seg.baseLSN, state.nextLSN)
		if emptyBase < firstLSN {
			emptyBase = firstLSN
		}
		if emptyBase < seg.baseLSN {
			emptyBase = seg.baseLSN
		}
		seg.baseLSN = emptyBase
		seg.lastLSN = emptyBase - 1
		seg.size = int64(segmentHeaderSize)
		seg.crc = 0
		seg.recordCount = 0
		seg.commitSeq = state.commitSeq
		seg.minTime, seg.maxTime = 0, 0
		if !w.opts.readOnly && (emptyBase != h.baseLSN || h.version != FormatVersion) {
			// A rewritten empty header also changes the summary a manifest may hold.
			// An empty active segment from an older version is upgraded here even
			// when its base is unchanged; otherwise later appends would keep
			// writing records under the old version and every writer must emit the
			// highest format version. | 重写空段头同样会改变 MANIFEST 可能持有的
			// 摘要。旧版本的空活动段即使 base 未变也在此升级；否则后续追加仍会在
			// 旧版本下写记录，而所有写方都必须写最高格式版本。
			w.manifestNeedsRewrite.Store(true)
			// The segment is empty, so replace the whole file with a fresh header
			// instead of rewriting it in place: rename is atomic, while a torn
			// 64-byte in-place write would leave an unreadable header. |
			// 分段为空，因此用全新段头原子替换整个文件，而不是原位重写：rename
			// 是原子的，撕裂的 64 字节原位写会留下无法读取的段头。
			h.baseLSN = emptyBase
			h.createdNano = time.Now().UnixNano()
			_ = f.Close()
			var hdr [segmentHeaderSize]byte
			encodeSegmentHeader(hdr[:], h)
			if err := writeFileAtomic(seg.path, hdr[:], w.opts.fileMode); err != nil {
				return nil, 0, state.commitSeq, state.firstLSN, err
			}
			nf, err := os.OpenFile(seg.path, os.O_RDWR, w.opts.fileMode)
			if err != nil {
				return nil, 0, state.commitSeq, state.firstLSN, errs.WrapDetail(err, ErrStorage, "reopen rewritten empty segment | 重新打开重写后的空分段失败")
			}
			f = nf
			seg.createdNano = h.createdNano
		}
		if !w.opts.readOnly {
			_ = removeIfExists(seg.idxPath)
			_ = removeIfExists(seg.bakPath)
		}
		seg.sparseComplete = true
		seg.keyIndexComplete = true
		seg.sparseLoaded = true
		seg.keyIndexLoaded = true
		if w.opts.readOnly {
			// Read-only recovery never writes; do not keep an active writer
			// handle. | 只读恢复从不写入，不保留活动写句柄。
			_ = f.Close()
			seg.setState(segmentSealed)
			return nil, 0, state.commitSeq, state.firstLSN, nil
		}
		seg.setState(segmentActive)
		seg.f = f
		return seg, 0, state.commitSeq, state.firstLSN, nil
	}
	// A non-empty last segment is immutable. | 非空最后分段不可变。
	seg.setState(segmentSealing)
	if !w.opts.readOnly {
		// The scan read the bytes but did not make them durable. Synchronize them
		// before publishing seal metadata that claims they are. | 扫描只读取了字节，
		// 并未使其持久化；在发布声称已持久化的封段元数据前先同步。
		if err := w.engine.Sync(f); err != nil {
			_ = f.Close()
			return nil, 0, state.commitSeq, state.firstLSN, wrapStorage("sync recovered last segment", err)
		}
		seg.metaMu.Lock()
		seg.syncedSeal = true
		seg.metaMu.Unlock()
		// The recovered segment's bytes are durable now. Publish its .att before
		// the sealed MANIFEST record: the sticky attested check would otherwise
		// reject the next open with "sealed segment N is missing a valid .att".
		// recovery_seal.go follows the same ordering for the same reason. |
		// 恢复段字节现已持久。在封段 MANIFEST 之前发布 .att；否则粘性认证检查会在下一次
		// 打开时以“sealed segment N is missing a valid .att”拒绝。
		// recovery_seal.go 出于同样原因采用相同顺序。
		if err := w.writeSegmentAttestation(seg, true); err != nil {
			_ = f.Close()
			return nil, 0, state.commitSeq, state.firstLSN, err
		}
		data, idxCRC, buildErr := w.buildFullSidecar(seg)
		if buildErr != nil {
			_ = f.Close()
			return nil, 0, state.commitSeq, state.firstLSN, buildErr
		}
		if err := writeFileAtomic(seg.idxPath, data, w.opts.fileMode); err != nil {
			_ = f.Close()
			return nil, 0, state.commitSeq, state.firstLSN, err
		}
		seg.metaMu.Lock()
		seg.idxCRC = idxCRC
		seg.missSidecar = false
		seg.metaMu.Unlock()
		if w.manifest.enabled {
			lastLSN, recordCount, size, minTime, maxTime, crc, _, commitSeq := seg.summarySnapshot()
			if err := w.manifest.append(manifestRecord{
				kind: manifestKindSegment, flags: manifestFlagDataSynced, seq: seg.seq, baseLSN: seg.baseLSN,
				lastLSN: lastLSN, segmentBytes: uint64(size), recordCount: recordCount,
				minTime: minTime, maxTime: maxTime, segmentCRC: crc, idxCRC: idxCRC,
				walID: walID, createdNano: seg.createdNano, commitSeq: commitSeq,
			}); err != nil {
				_ = f.Close()
				return nil, 0, state.commitSeq, state.firstLSN, err
			}
		}
	}
	seg.setState(segmentSealed)
	_ = f.Close()
	if !w.opts.readOnly {
		w.enqueueBackup(seg)
	}
	return nil, out.lastKeyID, state.commitSeq, state.firstLSN, nil
}

// applyScan installs a scan outcome on a segment. | applyScan 把扫描结果安装到分段。
func (w *WAL) applyScan(seg *segment, out scanOutcome, last bool) {
	seg.metaMu.Lock()
	seg.lastLSN = out.lastLSN
	seg.recordCount = out.recordCount
	seg.size = out.truncateTo
	seg.minTime = out.minTime
	seg.maxTime = out.maxTime
	seg.crc = out.crc
	seg.commitSeq = out.commitSeq
	seg.sparse = out.sparse
	seg.sparseLoaded = true
	seg.sparseComplete = out.sparseComplete
	// denseLoaded means "a complete dense table is installed". A partial scan
	// that only saw the tail must leave it false so ensureDense can still build
	// the full table; marking it true with nil offsets permanently disabled the
	// fast random-read path after every checkpoint-prefix recovery. |
	// denseLoaded 表示“已安装完整稠密表”。只看到尾部的部分扫描必须保持 false，
	// 以便 ensureDense 仍可构建完整表；若置 true 却 offsets 为 nil，每次检查点前缀
	// 恢复后都会永久关闭快速随机读路径。
	denseComplete := out.offsetsComplete && len(out.offsets) == int(out.recordCount) &&
		out.recordCount <= maxDenseRecords
	if denseComplete {
		seg.offsets = out.offsets
	} else {
		seg.offsets = nil
	}
	seg.denseLoaded = denseComplete
	if out.keyIndex != nil {
		seg.keyIndex = out.keyIndex
		seg.keyIndexLoaded = true
	}
	seg.keyIndexComplete = out.keyIndexComplete
	seg.keyIndexOverflow = out.keyIndexOverflow
	seg.metaMu.Unlock()
	if last {
		seg.setState(segmentSealed)
	}
}

// validateContinuity checks head and adjacent LSN coverage. | validateContinuity
// 校验头部与相邻 LSN 覆盖。
func (w *WAL) validateContinuity(live []*segment, firstLSN *uint64, state *metaState) ([]*segment, error) {
	allow := w.opts.allowLSNGaps
	if len(live) == 0 {
		return live, nil
	}
	filtered := live[:0]
	for i, seg := range live {
		seg.metaMu.RLock()
		base, last := seg.baseLSN, seg.lastLSN
		seg.metaMu.RUnlock()
		// Keep the highest-sequence segment even when all of its records are
		// below firstLSN: it is the active tail segment and appends continue at
		// firstLSN. Dropping it while w.active still points at it would leave the
		// segment outside w.segments.
		// 最高序号段即使全部记录都低于 firstLSN 也必须保留：它是活跃尾段，后续追加
		// 从 firstLSN 继续；若在此丢弃而 w.active 仍指向它，会使其脱离 w.segments。
		if i != len(live)-1 && last < *firstLSN && !(last == base-1 && *firstLSN == base) {
			seg.retired = true
			continue
		}
		filtered = append(filtered, seg)
	}
	live = filtered
	if len(live) == 0 {
		return live, nil
	}
	auto := w.opts.autoRepair
	acceptGap := func(start, end uint64) error {
		if w.gaps.covers(start, end) {
			return nil
		}
		if !allow && !auto {
			return errs.Detail(ErrMissingSegment, "missing LSN range [%[1]d,%[2]d] has no persisted acceptance | LSN 区间 [%[1]d,%[2]d] 缺失且没有持久化接受记录",
				start, end)
		}
		// Explicit lossy recovery without auto repair keeps the B7 rule: a new
		// lower-address gap is never accepted. | 未开启自动修复的显式有损
		// 恢复仍保留 B7：绝不接受新出现的低地址缺口。
		if allow && !auto && end < state.gapFloor {
			return errs.Detail(ErrMissingSegment, "new lower LSN gap [%[1]d,%[2]d] | 出现新的低地址 LSN 缺口 [%[1]d,%[2]d]", start, end)
		}
		changed := w.gaps.add(start, end)
		if changed {
			w.queueRecoveryReport(errs.Detail(ErrMissingSegment, "accepted missing LSN range [%[1]d,%[2]d] | 已接受缺失 LSN 区间 [%[1]d,%[2]d]",
				start, end))
		}
		if w.gaps.maxEnd() > state.gapFloor {
			state.gapFloor = w.gaps.maxEnd()
		}
		return nil
	}
	prevLast := uint64(0)
	for i, seg := range live {
		seg.metaMu.RLock()
		base, last := seg.baseLSN, seg.lastLSN
		seg.metaMu.RUnlock()
		if i == 0 {
			if *firstLSN < base {
				if err := acceptGap(*firstLSN, base-1); err != nil {
					return nil, errs.Detail(ErrMissingSegment, "head segment starts at %[1]d but FirstLSN is %[2]d: %[3]v | 首个分段从 %[1]d 开始但 FirstLSN 为 %[2]d：%[3]v",
						base, *firstLSN, err)
				}
				w.counters.recMissingLSNs.Add(base - *firstLSN)
				*firstLSN = base
			}
		} else if base != prevLast+1 {
			if base > prevLast+1 {
				if err := acceptGap(prevLast+1, base-1); err != nil {
					return nil, errs.Detail(ErrMissingSegment, "LSN gap after %[1]d up to %[2]d: %[3]v | %[1]d 之后到 %[2]d 存在 LSN 缺口：%[3]v",
						prevLast, base-1, err)
				}
				w.counters.recMissingLSNs.Add(base - prevLast - 1)
			} else {
				// base <= prevLast: two segments claim overlapping LSN ranges. |
				// base <= prevLast：两个分段声明了重叠的 LSN 区间。
				return nil, errs.Detail(ErrCorrupt, "segment %[1]d starts at LSN %[2]d, overlapping previous last LSN %[3]d | 分段 %[1]d 从 LSN %[2]d 开始，与前段 lastLSN %[3]d 重叠",
					seg.seq, base, prevLast)
			}
		}
		prevLast = last
	}
	state.gapFloor = maxU64(state.gapFloor, w.gaps.maxEnd())
	return live, nil
}

// resolveEncryption binds keys and applies the encryption policy. | resolveEncryption
// 绑定密钥并应用加密策略。
func (w *WAL) resolveEncryption(state metaState, trusted bool, walID [16]byte, lastKeyID uint32, live []*segment) error {
	empty := state.firstLSN == state.nextLSN && state.commitSeq == 0
	for _, seg := range live {
		seg.metaMu.RLock()
		rc := seg.recordCount
		seg.metaMu.RUnlock()
		if rc > 0 {
			empty = false
			break
		}
	}
	if w.opts.keyRing != nil && w.bound == nil {
		bound, err := w.opts.keyRing.bind(walID)
		if err != nil {
			return err
		}
		w.bound = bound
	}
	switch {
	case trusted && state.encrypted():
		if w.bound == nil {
			return ErrKeyNotFound
		}
		id := state.activeKeyID
		fromRecord := false
		if lastKeyID != 0 && lastKeyID != id {
			id = lastKeyID
			fromRecord = true
		}
		key, err := w.bound.key(id)
		if err != nil {
			return err
		}
		w.encrypted = true
		w.activeKeyID = id
		w.activeKCV = key.kcv
		// The KCV in META authenticates only META.activeKeyID. When the last
		// record names a different key (a rotation/crash boundary), the record
		// header is authoritative and comparing it with the old KCV would
		// reject a valid WAL. | META 的 KCV 只认证 META.activeKeyID。最后一条记录
		// 指向另一个密钥时（轮换/崩溃边界），以记录头为准；拿它和旧 KCV 比较会
		// 误拒一个有效 WAL。
		if !w.opts.skipKeyCheck && !fromRecord && state.activeKeyKCV != key.kcv {
			return errs.Detail(ErrAuth, "META KCV does not match the active key | META KCV 与活动密钥不匹配")
		}
	case trusted && !state.encrypted():
		if lastKeyID != 0 && w.bound != nil {
			key, err := w.bound.key(lastKeyID)
			if err != nil {
				return err
			}
			w.encrypted = true
			w.activeKeyID = lastKeyID
			w.activeKCV = key.kcv
			break
		}
		if w.bound != nil && !empty && !w.opts.allowPlaintext {
			return errs.Detail(ErrCipherMismatch, "plaintext WAL opened with encryption keys | 带密钥打开明文 WAL")
		}
		if w.bound != nil && empty {
			id := w.opts.keyRing.SuggestedActiveID()
			key, err := w.bound.key(id)
			if err != nil {
				return err
			}
			w.encrypted = true
			w.activeKeyID = id
			w.activeKCV = key.kcv
		}
	case !trusted:
		id := lastKeyID
		if id == 0 && !empty {
			found, ferr := w.lastNonEmptyKeyID(live)
			if ferr != nil {
				return ferr
			}
			id = found
		}
		if id != 0 {
			if w.bound == nil {
				return ErrKeyNotFound
			}
			key, err := w.bound.key(id)
			if err != nil {
				return err
			}
			w.encrypted = true
			w.activeKeyID = id
			w.activeKCV = key.kcv
		} else if w.bound != nil {
			if !empty && !w.opts.allowPlaintext {
				// Without META the on-disk policy must be inferred from records.
				// A non-empty plaintext WAL opened with encryption keys is a
				// downgrade, not an empty WAL that may adopt a suggested key. |
				// META 缺失时只能从记录推断磁盘策略。带密钥打开非空明文 WAL 属于
				// 加密降级，绝不能当作“可用建议密钥初始化的空 WAL”。
				return errs.Detail(ErrCipherMismatch, "plaintext WAL opened with encryption keys | 带密钥打开明文 WAL")
			}
			if empty {
				id = w.opts.keyRing.SuggestedActiveID()
				key, err := w.bound.key(id)
				if err != nil {
					return err
				}
				w.encrypted = true
				w.activeKeyID = id
				w.activeKCV = key.kcv
			}
		}
	}
	if w.encrypted {
		nonce, err := newNonceGen()
		if err != nil {
			return err
		}
		w.nonce = nonce
	}
	return nil
}

// resolveSerializable applies serializable-durability policy and rebuilds OCC. | resolveSerializable
// 应用可串行化持久化策略并重建 OCC。
func (w *WAL) resolveSerializable(state metaState, trusted, infer bool, live []*segment, highestLast uint64) error {
	if trusted && state.serializable() {
		w.serializableDurable = true
		w.hashAlg = state.hashAlgorithm()
		if w.opts.hashAlgorithmSet && w.opts.hashAlgorithm != w.hashAlg {
			return errs.Detail(ErrInvalidOptions, "WithHashAlgorithm does not match META | WithHashAlgorithm 与 META 不一致")
		}
		return w.rebuildOCC(live)
	}
	if !trusted || infer {
		// A rebuilt or anchor-derived META may need to infer the flag from
		// persisted write keys. | 重建或由锚点推导的 META 可能需要从持久化写键推断标志。
		hasKeys, hashAlg, err := w.scanSerializableEvidence(live)
		if err != nil {
			return err
		}
		if hasKeys {
			w.serializableDurable = true
			w.hashAlg = hashAlg
			if w.opts.hashAlgorithmSet && w.opts.hashAlgorithm != hashAlg {
				return errs.Detail(ErrInvalidOptions, "WithHashAlgorithm does not match persisted write keys | WithHashAlgorithm 与持久化写键不一致")
			}
			return w.rebuildOCC(live)
		}
	}
	if w.opts.serializableDurability {
		if state.commitSeq > 0 {
			return errs.Detail(ErrInvalidOptions, "SerializableDurability must be enabled when the WAL is created | 可串行化持久化必须在创建 WAL 时启用")
		}
		w.serializableDurable = true
		w.hashAlg = w.opts.hashAlgorithm
	}
	return nil
}

// lastNonEmptyKeyID scans backward to find the last encrypted record key ID. |
// lastNonEmptyKeyID 向前回溯最后一个加密记录的密钥 ID。
func (w *WAL) lastNonEmptyKeyID(live []*segment) (uint32, error) {
	for i := len(live) - 1; i >= 0; i-- {
		seg := live[i]
		seg.metaMu.RLock()
		count, size := seg.recordCount, seg.size
		seg.metaMu.RUnlock()
		if count == 0 || size <= int64(segmentHeaderSize) {
			continue
		}
		start := int64(segmentHeaderSize)
		if sc, err := loadSidecarCtxMAC(context.Background(), seg.idxPath, w.metaMAC); err == nil && len(sc.sparse) > 0 {
			start = sc.sparse[len(sc.sparse)-1].offset
		}
		f, err := openMetadataRead(seg.path)
		if err != nil {
			if os.IsNotExist(err) {
				if w.acceptedSealedGhost(seg) {
					// A lossy open already recorded this segment's exact range;
					// it cannot identify an active key, so skip it. | 有损打开
					// 已记录该段的精确区间；它无法标识活动密钥，直接跳过。
					continue
				}
				return 0, errs.Detail(ErrMissingSegment, "segment %[1]d is missing while scanning for the active key | 扫描活动密钥时分段 %[1]d 缺失", seg.seq)
			}
			return 0, errs.WrapDetail(err, ErrStorage, "open segment %d for key scan | 为密钥扫描打开分段 %d 失败", seg.seq, seg.seq)
		}
		var id uint32
		br := bufio.NewReaderSize(io.NewSectionReader(segmentReaderAt{w: w, f: f}, start, size-start), 256<<10)
		for off := start; off < size; {
			hdr, err := w.readRecordHeaderBuffered(br, off, size)
			if err != nil {
				_ = f.Close()
				// An unreadable live segment cannot prove the active key. |
				// 不可读的存活分段无法证明活动密钥。
				return 0, err
			}
			if hdr.cipher != cipherNone {
				id = hdr.keyID
			}
			off += int64(hdr.size)
		}
		_ = f.Close()
		if id != 0 {
			return id, nil
		}
	}
	return 0, nil
}

// scanSerializableEvidence scans control records for persisted write keys. | scanSerializableEvidence
// 扫描控制记录中的持久化写键。
func (w *WAL) scanSerializableEvidence(live []*segment) (bool, HashAlgorithm, error) {
	budget := w.opts.txnConflictScanBytes
	alg := HashSHA256
	found := false
	for i := len(live) - 1; i >= 0 && budget > 0; i-- {
		seg := live[i]
		seg.metaMu.RLock()
		size := seg.size
		seg.metaMu.RUnlock()
		f, err := openMetadataRead(seg.path)
		if err != nil {
			if os.IsNotExist(err) {
				if w.acceptedSealedGhost(seg) {
					continue
				}
				return false, alg, errs.Detail(ErrMissingSegment, "segment %[1]d is missing while scanning serializable evidence | 扫描可串行化证据时分段 %[1]d 缺失", seg.seq)
			}
			return false, alg, errs.WrapDetail(err, ErrStorage, "open segment %d for serializable evidence | 为可串行化证据打开分段 %d 失败", seg.seq, seg.seq)
		}
		ev, err := w.scanTxnControls(f, seg, int64(segmentHeaderSize), size, &budget)
		_ = f.Close()
		if err != nil {
			// Dropping an unreadable segment would silently discard persisted
			// write-key digests and let an older snapshot miss a conflict. |
			// 跳过不可读分段会静默丢弃持久写键摘要，使较旧快照漏掉冲突。
			return false, alg, err
		}
		for _, e := range ev {
			if len(e.keys) > 0 {
				a := HashAlgorithm(e.hashAlg)
				if found && alg != a {
					return false, alg, errs.Detail(ErrCorrupt, "mixed transaction hash algorithms | 事务哈希算法混用")
				}
				found = true
				alg = a
			}
		}
	}
	return found, alg, nil
}

// txnEvidence is one control record observation. | txnEvidence 是一次控制记录观察。
type txnEvidence struct {
	keys      [][32]byte
	commitSeq uint64
	hashAlg   byte
}

// rebuildOCC scans recent segments and rebuilds the conflict window. | rebuildOCC
// 扫描近期分段并重建冲突窗口。
func (w *WAL) rebuildOCC(live []*segment) error {
	budget := w.opts.txnConflictScanBytes
	var all []txnEvidence
	var ghostCommit uint64
	for i := len(live) - 1; i >= 0 && budget > 0; i-- {
		seg := live[i]
		seg.metaMu.RLock()
		size := seg.size
		seg.metaMu.RUnlock()
		f, err := openMetadataRead(seg.path)
		if err != nil {
			if os.IsNotExist(err) {
				if w.acceptedSealedGhost(seg) {
					// The persisted write keys of this accepted ghost are gone.
					// Bound the conflict window at its recorded commit so older
					// snapshots are rejected instead of silently missing keys. |
					// 已接受幽灵的持久写键已丢失。用其记录的提交号界定冲突窗口，
					// 使较旧快照被拒绝，而不是静默漏掉键。
					seg.metaMu.RLock()
					cs := seg.commitSeq
					seg.metaMu.RUnlock()
					if cs > ghostCommit {
						ghostCommit = cs
					}
					continue
				}
				return errs.Detail(ErrMissingSegment, "segment %[1]d is missing while rebuilding the conflict window | 重建冲突窗口时分段 %[1]d 缺失", seg.seq)
			}
			return errs.WrapDetail(err, ErrStorage, "open segment %d for OCC rebuild | 为 OCC 重建打开分段 %d 失败", seg.seq, seg.seq)
		}
		ev, err := w.scanTxnControls(f, seg, int64(segmentHeaderSize), size, &budget)
		_ = f.Close()
		if err != nil {
			return err
		}
		all = append(all, ev...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].commitSeq < all[j].commitSeq })
	for _, e := range all {
		w.occ.apply(e.commitSeq, e.keys)
	}
	if len(all) > 0 && all[0].commitSeq > w.occ.minSeq {
		// Snapshots older than the oldest scanned commit may miss a key. | 早于
		// 最旧扫描提交的快照可能漏掉键。
		w.occ.minSeq = all[0].commitSeq
	}
	if ghostCommit > w.occ.minSeq {
		// Accepted ghost segments make the window incomplete below their commit. |
		// 已接受的幽灵分段使窗口在其提交号之前不完整。
		w.occ.minSeq = ghostCommit
	}
	return nil
}

// scanTxnControls scans transaction control records. | scanTxnControls 扫描事务控制记录。
func (w *WAL) scanTxnControls(f *os.File, seg *segment, start, limit int64, budget *int64) ([]txnEvidence, error) {
	var out []txnEvidence
	var buf []byte
	br := bufio.NewReaderSize(io.NewSectionReader(segmentReaderAt{w: w, f: f}, start, limit-start), 256<<10)
	for off := start; off < limit; {
		hdr, rawHeader, payload, newBuf, err := w.readRawRecordBuffered(br, off, limit, buf)
		buf = newBuf
		if err != nil {
			// An unreadable record in a live segment makes the conflict window
			// incomplete; callers must fail instead of dropping digests. |
			// 存活分段中的不可读记录会使冲突窗口不完整；调用方必须失败而不是丢弃摘要。
			return nil, err
		}
		*budget -= int64(hdr.size)
		if hdr.codec == codecTxnControl {
			plain, err := w.plainControl(seg, off, hdr, rawHeader[:hdr.headerLen], payload)
			if err != nil {
				return nil, err
			}
			tc, err := parseTxnControlPayload(plain)
			if err != nil {
				return nil, err
			}
			out = append(out, txnEvidence{commitSeq: tc.commitSeq, keys: tc.writeKeys, hashAlg: tc.hashAlg})
		}
		off += int64(hdr.size)
		if *budget <= 0 {
			break
		}
	}
	return out, nil
}

// randomWALID generates a directory-unique identifier. | randomWALID 生成目录唯一标识。
func randomWALID() ([16]byte, error) {
	var id [16]byte
	if _, err := cryptoRandRead(id[:]); err != nil {
		return id, errs.Wrap(err, ErrRandomSource)
	}
	return id, nil
}

// firstSegmentWALID reads the WAL ID from the lowest readable segment header.
// It is used to validate a recovery anchor before trusting it. | firstSegmentWALID
// 从最低可读段头读取 WAL ID，用于在信任恢复锚点前校验它。
func firstSegmentWALID(segs map[uint64]*segment) ([16]byte, bool) {
	for _, seq := range sortedSeqs(segs) {
		seg := segs[seq]
		if seg.missing {
			continue
		}
		h, err := readSegmentHeaderOnly(seg.path)
		if err == nil {
			return h.walID, true
		}
	}
	return [16]byte{}, false
}

// sortedSeqs returns the sorted segment map keys. | sortedSeqs 返回排序后的分段序号。
func sortedSeqs(segs map[uint64]*segment) []uint64 {
	out := make([]uint64, 0, len(segs))
	for seq := range segs {
		out = append(out, seq)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// hasManifestHeadGap reports whether the first live manifest segment starts
// after META.firstLSN; a directory fallback may recover an omitted head
// segment file. | hasManifestHeadGap 报告首个非退休 MANIFEST 分段是否晚于
// META.firstLSN；目录回退可能找回遗漏的头部段文件。
func hasManifestHeadGap(segs map[uint64]*segment, retired *retiredSet, firstLSN uint64) bool {
	if firstLSN == 0 {
		return false
	}
	var first *segment
	for seq, seg := range segs {
		if retired.has(seq) {
			continue
		}
		if first == nil || seq < first.seq {
			first = seg
		}
	}
	if first == nil {
		return false
	}
	first.metaMu.RLock()
	base := first.baseLSN
	first.metaMu.RUnlock()
	return firstLSN < base
}

// probeUnsealedManifest upgrades created-only (kind=5) summaries whose file
// already contains a complete sidecar. Without this, a lost kind=1 record
// would leave the segment looking empty for the whole run. | probeUnsealedManifest
// 升级“仅有 kind=5、但文件已有完整侧车”的摘要；否则丢失的 kind=1 会让该段在
// 整个运行期看似为空。
func (w *WAL) probeUnsealedManifest(segs map[uint64]*segment, retired *retiredSet, maxSeq, maxCreatedSeq *uint64) (recovered, ok bool) {
	maxProbe := w.opts.manifestGapProbeMax
	if maxProbe <= 0 {
		return false, false
	}
	lastSeq := uint64(0)
	for seq := range segs {
		if !retired.has(seq) && seq > lastSeq {
			lastSeq = seq
		}
	}
	probes := 0
	for seq, seg := range segs {
		if retired.has(seq) || seg.currentState() == segmentSealed {
			continue
		}
		if seq == lastSeq {
			// openLastSegment owns the newest segment's summary, scan, and
			// seal; only a missing highest created file needs the directory
			// fallback here. | 最新分段的摘要、扫描与封段由 openLastSegment 负责；
			// 这里只需对缺失的最高创建文件回退目录扫描。
			if _, err := os.Stat(seg.path); err != nil && os.IsNotExist(err) && seq >= *maxCreatedSeq {
				return recovered, false
			}
			continue
		}
		probes++
		if probes > maxProbe {
			return recovered, false
		}
		info, err := os.Stat(seg.path)
		if err != nil {
			if os.IsNotExist(err) && seq >= *maxCreatedSeq {
				// The highest created segment could have accepted records. Force
				// the directory fallback so the tail-gap gate can report
				// ErrMissingSegment. | 最高创建分段可能已接受记录；强制回退目录
				// 扫描，让尾部缺口门禁报告 ErrMissingSegment。
				return recovered, false
			}
			continue // Missing files are handled by continuity/openLastSegment.
		}
		if info.Size() == seg.size {
			continue
		}
		fresh, err := w.summaryFromFile(seq, info.Size())
		if err != nil {
			return recovered, false
		}
		segs[seq] = fresh
		if seq > *maxSeq {
			*maxSeq = seq
		}
		if seq > *maxCreatedSeq {
			*maxCreatedSeq = seq
		}
		if fresh.currentState() == segmentSealed {
			recovered = true
		}
	}
	return recovered, true
}

// probeManifestGaps recovers segment files that exist on disk but are missing
// from the MANIFEST. It returns recovered=true when at least one summary was
// added and ok=false when the caller must fall back to a full directory scan. |
// probeManifestGaps 找回磁盘存在但 MANIFEST 缺失的分段；recovered 表示加入了
// 至少一个摘要，ok=false 表示调用方必须回退全目录扫描。
func (w *WAL) probeManifestGaps(segs map[uint64]*segment, retired *retiredSet, firstLSN uint64, maxSeq, maxCreatedSeq *uint64) (recovered, ok bool) {
	maxProbe := w.opts.manifestGapProbeMax
	if maxProbe <= 0 {
		return false, false
	}
	probes := 0
	live := make([]uint64, 0, len(segs))
	for seq := range segs {
		if !retired.has(seq) {
			live = append(live, seq)
		}
	}
	sort.Slice(live, func(i, j int) bool { return live[i] < live[j] })
	add := func(seq uint64, info os.FileInfo) bool {
		seg, err := w.summaryFromFile(seq, info.Size())
		if err != nil {
			return false
		}
		segs[seq] = seg
		if seq > *maxSeq {
			*maxSeq = seq
		}
		if seq > *maxCreatedSeq {
			*maxCreatedSeq = seq
		}
		recovered = true
		return true
	}
	for i := 1; i < len(live); i++ {
		for seq := live[i-1] + 1; seq < live[i]; seq++ {
			probes++
			if probes > maxProbe {
				return recovered, false
			}
			info, err := os.Stat(segmentPath(w.dir, seq))
			if err != nil {
				continue
			}
			if !add(seq, info) {
				return recovered, false
			}
		}
	}
	if firstLSN > 0 && len(live) > 0 {
		first := live[0]
		base := segmentBaseLSN(segs[first])
		for base > firstLSN {
			if first == 0 {
				return recovered, false
			}
			seq := first - 1
			probes++
			if probes > maxProbe {
				return recovered, false
			}
			info, err := os.Stat(segmentPath(w.dir, seq))
			if err != nil {
				// Ambiguous head: confirm with one directory scan. | 头部不明确：
				// 用一次目录扫描确认。
				return recovered, false
			}
			if !add(seq, info) {
				return recovered, false
			}
			first = seq
			base = segmentBaseLSN(segs[first])
		}
	}
	return recovered, true
}

// segmentBaseLSN reads a segment's base LSN under its lock. | segmentBaseLSN
// 在分段锁下读取 baseLSN。
func segmentBaseLSN(seg *segment) uint64 {
	seg.metaMu.RLock()
	defer seg.metaMu.RUnlock()
	return seg.baseLSN
}

// hasSequenceGap reports a non-retired sequence hole. | hasSequenceGap 报告非退休序号空洞。
func hasSequenceGap(segs map[uint64]*segment, retired *retiredSet) bool {
	seqs := sortedSeqs(segs)
	prev := uint64(0)
	for _, seq := range seqs {
		if retired.has(seq) {
			continue
		}
		if prev != 0 && seq != prev+1 {
			return true
		}
		prev = seq
	}
	return false
}

// parseSequence parses a fixed-name file. | parseSequence 解析固定命名文件。
func parseSequence(name, suffix string) (uint64, bool) {
	if !strings.HasSuffix(name, suffix) {
		return 0, false
	}
	base := strings.TrimSuffix(name, suffix)
	if len(base) == 0 || len(base) > 20 {
		return 0, false
	}
	var seq uint64
	for i := 0; i < len(base); i++ {
		if base[i] < '0' || base[i] > '9' {
			return 0, false
		}
		d := uint64(base[i] - '0')
		if seq > (math.MaxUint64-d)/10 {
			return 0, false
		}
		seq = seq*10 + d
	}
	return seq, seq > 0
}

// maxU64 returns the larger value. | maxU64 返回较大值。
func maxU64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

// buildManifestData builds a manifest snapshot from recovered segments. | buildManifestData
// 从恢复的分段构建 MANIFEST 快照。
func buildManifestData(live []*segment, retired *retiredSet, firstLSN, commitSeq uint64, walID [16]byte) manifestData {
	data := newManifestData()
	data.firstLSN = firstLSN
	data.commitSeq = commitSeq
	data.walID = walID
	data.walIDSet = true
	// The records this view produces are written at the current backup data
	// version, so the view itself is durable evidence for that version. Without
	// this a rebuild would leave the in-memory manifest unable to label a
	// version-3 backup. | 本视图产出的记录以当前备份数据版本写出，因此视图本身就是
	// 该版本的持久证据。否则重建后的内存 MANIFEST 无法标记版本 3 备份。
	data.dataVersion = BackupDataVersion
	data.dataVersionSet = true
	for _, seg := range live {
		seg.metaMu.RLock()
		c := newSegmentSummary(seg.seq, seg.baseLSN, seg.lastLSN, seg.size, seg.walID, filepath.Dir(seg.path))
		c.recordCount = seg.recordCount
		c.minTime = seg.minTime
		c.maxTime = seg.maxTime
		c.crc = seg.crc
		c.idxCRC = seg.idxCRC
		c.commitSeq = seg.commitSeq
		c.createdNano = seg.createdNano
		synced := seg.syncedSeal
		seg.metaMu.RUnlock()
		c.setState(seg.currentState())
		c.syncedSeal = synced
		data.segments[seg.seq] = c
		if seg.seq > data.maxSeq {
			data.maxSeq = seg.seq
		}
		if seg.seq > data.maxCreatedSeq {
			data.maxCreatedSeq = seg.seq
		}
	}
	data.retireFloor = retired.floor
	for seq := range retired.m {
		data.retired[seq] = true
		if seq > data.maxSeq {
			data.maxSeq = seq
		}
		if seq > data.maxCreatedSeq {
			data.maxCreatedSeq = seq
		}
	}
	if retired.floor > data.maxSeq {
		data.maxSeq = retired.floor
	}
	if retired.floor > data.maxCreatedSeq {
		data.maxCreatedSeq = retired.floor
	}
	return data
}

// plainControl decrypts a control record payload. | plainControl 解密控制记录负载。
func (w *WAL) plainControl(seg *segment, off int64, hdr recordHeader, rawHeader, payload []byte) ([]byte, error) {
	if hdr.cipher == cipherNone {
		return payload, nil
	}
	if w.bound == nil {
		return nil, ErrKeyNotFound
	}
	bk, err := w.bound.key(hdr.keyID)
	if err != nil {
		return nil, err
	}
	var nonce [nonceSize]byte
	copy(nonce[:], rawHeader[recOffNonce:recordHeaderSizeEncrypted])
	var aadBuf [32 + recordHeaderSizeEncrypted]byte
	aad := buildAAD(aadBuf[:0], w.walID, seg.seq, off, rawHeader[recOffSize:recordHeaderSizeEncrypted])
	plain, err := bk.aead.Open(nil, nonce[:], payload, aad)
	if err != nil {
		return nil, errs.Wrap(err, ErrAuth)
	}
	return plain, nil
}

// readRawRecord reads one record without decrypting it. | readRawRecord 读取一条记录但不解密。
func (w *WAL) readRawRecord(f *os.File, off, limit int64, buf []byte) (recordHeader, [recordHeaderSizeEncrypted]byte, []byte, []byte, error) {
	var raw [recordHeaderSizeEncrypted]byte
	if err := w.readAtFull(f, raw[:recordHeaderSize], off); err != nil {
		return recordHeader{}, raw, nil, buf, classifyRecordReadError(err)
	}
	hdr, err := parseRecordHeader(raw[:recordHeaderSize])
	if err != nil {
		return recordHeader{}, raw, nil, buf, err
	}
	if hdr.headerLen == recordHeaderSizeEncrypted {
		if err := w.readAtFull(f, raw[recordHeaderSize:recordHeaderSizeEncrypted], off+recordHeaderSize); err != nil {
			return recordHeader{}, raw, nil, buf, classifyRecordReadError(err)
		}
	}
	if off < 0 || int64(hdr.size) > limit-off {
		return recordHeader{}, raw, nil, buf, errs.Detail(ErrCorrupt, "record at %[1]d exceeds limit | 偏移 %[1]d 的记录超出上限", off)
	}
	if err := validateRecordHeader(hdr); err != nil {
		return recordHeader{}, raw, nil, buf, err
	}
	if err := validatePayloadLength(hdr); err != nil {
		return recordHeader{}, raw, nil, buf, err
	}
	if err := w.checkDecodedRecordLimit(hdr); err != nil {
		return recordHeader{}, raw, nil, buf, err
	}
	payloadLen := int(hdr.size) - hdr.headerLen
	buf = ensureCap(buf, payloadLen)
	if payloadLen > 0 {
		if err := w.readAtFull(f, buf[:payloadLen], off+int64(hdr.headerLen)); err != nil {
			return recordHeader{}, raw, nil, buf, classifyRecordReadError(err)
		}
	}
	crc := checksum(raw[recOffSize:hdr.headerLen])
	crc = appendCRC(crc, buf[:payloadLen])
	if got := binary.LittleEndian.Uint32(raw[recOffCRC:]); got != crc {
		return recordHeader{}, raw, nil, buf, errs.Detail(ErrCorrupt, "record CRC mismatch at %[1]d | 偏移 %[1]d 的记录 CRC 不匹配", off)
	}
	return hdr, raw, buf[:payloadLen], buf, nil
}

// classifyRecordReadError separates a short tail (a normal torn write) from an
// I/O failure. A torn tail may be truncated during recovery; a storage error
// must abort recovery so a transient EIO or driver retry can never be mistaken
// for the end of confirmed data and silently truncate an fsynced prefix. |
// classifyRecordReadError 区分短尾（正常的撕裂写）与 I/O 故障。撕裂尾可在恢复时
// 截断；存储错误必须中止恢复，瞬时 EIO 或驱动重试绝不能被当成已确认数据的结尾而
// 静默截断已 fsync 的前缀。
func classifyRecordReadError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, ErrCorrupt) || errors.Is(err, ErrStorage) {
		return err
	}
	return errs.Wrap(err, ErrStorage)
}

// segmentReaderAt adapts a segment file to io.ReaderAt through the configured
// IOEngine. Buffered scans use this adapter so an io_uring or custom backend
// still serves recovery reads instead of being bypassed by a direct ReadAt. |
// segmentReaderAt 通过配置的 IOEngine 把分段文件适配为 io.ReaderAt。缓冲扫描
// 使用该适配器，使 io_uring 或自定义后端仍能服务恢复读取，而不是被直接 ReadAt 绕过。
type segmentReaderAt struct {
	w *WAL
	f *os.File
}

// ReadAt implements io.ReaderAt. | ReadAt 实现 io.ReaderAt。
func (r segmentReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if err := r.w.readAtFull(r.f, p, off); err != nil {
		return 0, err
	}
	return len(p), nil
}

// readRawRecordBuffered reads one record from a forward-only buffered reader.
// Recovery scans are strictly sequential, so one buffered stream replaces the
// two positional reads per record that dominate a large-segment rescan. |
// readRawRecordBuffered 从只向前的缓冲读取器读取一条记录。恢复扫描严格顺序，
// 一个缓冲流即可替代每条记录两次位置读——后者是大分段重扫的主要成本。
func (w *WAL) readRawRecordBuffered(br *bufio.Reader, off, limit int64, buf []byte) (recordHeader, [recordHeaderSizeEncrypted]byte, []byte, []byte, error) {
	var raw [recordHeaderSizeEncrypted]byte
	if _, err := io.ReadFull(br, raw[:recordHeaderSize]); err != nil {
		return recordHeader{}, raw, nil, buf, classifyRecordReadError(err)
	}
	hdr, err := parseRecordHeader(raw[:recordHeaderSize])
	if err != nil {
		return recordHeader{}, raw, nil, buf, err
	}
	if hdr.headerLen == recordHeaderSizeEncrypted {
		if _, err := io.ReadFull(br, raw[recordHeaderSize:recordHeaderSizeEncrypted]); err != nil {
			return recordHeader{}, raw, nil, buf, classifyRecordReadError(err)
		}
	}
	if off < 0 || int64(hdr.size) > limit-off {
		return recordHeader{}, raw, nil, buf, errs.Detail(ErrCorrupt, "record at %[1]d exceeds limit | 偏移 %[1]d 的记录超出上限", off)
	}
	if err := validateRecordHeader(hdr); err != nil {
		return recordHeader{}, raw, nil, buf, err
	}
	if err := validatePayloadLength(hdr); err != nil {
		return recordHeader{}, raw, nil, buf, err
	}
	if err := w.checkDecodedRecordLimit(hdr); err != nil {
		return recordHeader{}, raw, nil, buf, err
	}
	payloadLen := int(hdr.size) - hdr.headerLen
	buf = ensureCap(buf, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(br, buf[:payloadLen]); err != nil {
			return recordHeader{}, raw, nil, buf, classifyRecordReadError(err)
		}
	}
	crc := checksum(raw[recOffSize:hdr.headerLen])
	crc = appendCRC(crc, buf[:payloadLen])
	if got := binary.LittleEndian.Uint32(raw[recOffCRC:]); got != crc {
		return recordHeader{}, raw, nil, buf, errs.Detail(ErrCorrupt, "record CRC mismatch at %[1]d | 偏移 %[1]d 的记录 CRC 不匹配", off)
	}
	return hdr, raw, buf[:payloadLen], buf, nil
}

// readRecordHeaderBuffered reads one record header from a forward-only stream
// and discards its payload. Header-only scans (for example finding the last
// encrypted key ID) then run at buffered sequential speed instead of one
// positional read per record. | readRecordHeaderBuffered 从只向前的流读取一条
// 记录头并丢弃负载。只扫描头部的路径（例如查找最后一个加密密钥 ID）因此按缓冲
// 顺序读速度运行，而不是每条记录一次位置读。
func (w *WAL) readRecordHeaderBuffered(br *bufio.Reader, off, limit int64) (recordHeader, error) {
	var raw [recordHeaderSizeEncrypted]byte
	if _, err := io.ReadFull(br, raw[:recordHeaderSize]); err != nil {
		return recordHeader{}, classifyRecordReadError(err)
	}
	hdr, err := parseRecordHeader(raw[:recordHeaderSize])
	if err != nil {
		return recordHeader{}, err
	}
	if hdr.headerLen == recordHeaderSizeEncrypted {
		if _, err := io.ReadFull(br, raw[recordHeaderSize:recordHeaderSizeEncrypted]); err != nil {
			return recordHeader{}, classifyRecordReadError(err)
		}
	}
	if off < 0 || int64(hdr.size) > limit-off {
		return recordHeader{}, errs.Detail(ErrCorrupt, "record at %[1]d exceeds limit | 偏移 %[1]d 的记录超出上限", off)
	}
	if err := validateRecordHeader(hdr); err != nil {
		return recordHeader{}, err
	}
	if err := validatePayloadLength(hdr); err != nil {
		return recordHeader{}, err
	}
	if payloadLen := int(hdr.size) - hdr.headerLen; payloadLen > 0 {
		if _, err := br.Discard(payloadLen); err != nil {
			return recordHeader{}, classifyRecordReadError(err)
		}
	}
	return hdr, nil
}

// validateSegmentBases bounds an authenticated META/anchor nextLSN against
// segment headers. A header is CRC-only, so an empty header must not be able to
// raise the high water by itself. A legitimate rotation creates an empty last
// segment whose baseLSN is exactly the previous segment's lastLSN+1 while META
// may still hold the nextLSN from before the rotation; that contiguous empty
// tail is accepted. A non-empty segment proves its range with records and is
// accepted even when META lags, because recovery will validate every record.
// Any other excess baseLSN is corruption. |
// validateSegmentBases 用段头约束已认证 META/锚点中的 nextLSN。段头仅含 CRC，
// 空段头不能单独抬高水位。正常轮转会在 META 仍保留轮转前 nextLSN 时创建
// baseLSN 恰好等于前一段 lastLSN+1 的空尾段；这种连续空尾被接受。非空段用记录
// 证明其区间，即使 META 滞后也接受，因为恢复会校验每条记录。其它超出的 baseLSN
// 属于损坏。
func validateSegmentBases(segs map[uint64]*segment, nextLSN uint64) error {
	var maxSeq uint64
	for seq := range segs {
		if seq > maxSeq {
			maxSeq = seq
		}
	}
	for seq, seg := range segs {
		seg.metaMu.RLock()
		base := seg.baseLSN
		count, size := seg.recordCount, seg.size
		seg.metaMu.RUnlock()
		if base <= nextLSN {
			continue
		}
		empty := count == 0 && size <= int64(segmentHeaderSize)
		if !empty {
			// Records will be validated by the scan; their presence proves the
			// segment's LSN range without trusting a CRC-only header alone. |
			// 记录会由扫描校验；记录的存在证明该段 LSN 区间，而不是只信任 CRC 段头。
			continue
		}
		if seq != maxSeq {
			return errs.Detail(ErrCorrupt,
				"empty segment %[1]d baseLSN %[2]d exceeds recovered nextLSN %[3]d | 空分段 %[1]d 的 baseLSN %[2]d 超过恢复出的 nextLSN %[3]d",
				seq, base, nextLSN)
		}
		prev := segs[seq-1]
		if prev == nil {
			return errs.Detail(ErrCorrupt,
				"empty segment %[1]d baseLSN %[2]d exceeds recovered nextLSN %[3]d without a predecessor | 空分段 %[1]d 的 baseLSN %[2]d 超过恢复出的 nextLSN %[3]d 且没有前驱段",
				seq, base, nextLSN)
		}
		prev.metaMu.RLock()
		prevLast := prev.lastLSN
		prev.metaMu.RUnlock()
		if prevLast+1 != base {
			return errs.Detail(ErrCorrupt,
				"empty segment %[1]d baseLSN %[2]d is not contiguous with predecessor lastLSN %[3]d | 空分段 %[1]d 的 baseLSN %[2]d 与前驱 lastLSN %[3]d 不连续",
				seq, base, prevLast)
		}
	}
	return nil
}

// scanSegment verifies records and markers from start to limit. base carries a
// trusted prefix when start is a checkpoint rather than the segment header.
// ctx is checked per record; a canceled scan returns promptly. |
// scanSegment 从 start 到 limit 校验记录与提交标记；start 为检查点而非段头时，
// base 携带可信前缀。ctx 按记录检查，取消后立即返回。
func (w *WAL) scanSegment(ctx context.Context, seg *segment, f *os.File, start, limit int64, base scanBase, allowTruncate bool) (scanOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	out := scanOutcome{
		lastLSN: base.lastLSN, recordCount: base.recordCount, size: limit,
		minTime: base.minTime, maxTime: base.maxTime, crc: base.crc,
		commitSeq: base.commitSeq, verifiedEnd: start, truncateTo: start,
		sparseComplete:   base.atHeader || (len(base.sparse) > 0 && base.sparse[0].lsn == seg.baseLSN),
		offsetsComplete:  base.atHeader,
		keyIndexComplete: base.atHeader || base.keyIndexComplete,
	}
	if len(base.sparse) > 0 {
		out.sparse = append([]sparseEntry(nil), base.sparse...)
	}
	if base.keyIndex != nil {
		out.keyIndex = make(map[string][]uint64, len(base.keyIndex))
		for k, lsns := range base.keyIndex {
			out.keyIndex[k] = append([]uint64(nil), lsns...)
		}
	}
	out.keyIndexOverflow = base.keyIndexOverflow
	committed := scanCommit{
		lastLSN: out.lastLSN, recordCount: out.recordCount, committedEnd: uint64(start), crc: out.crc,
		commitSeq: out.commitSeq, minTime: out.minTime, maxTime: out.maxTime,
		sparseLen: len(out.sparse), offsetsLen: len(out.offsets),
		keyIndexLimit: out.lastLSN,
	}
	var buf []byte
	var pending txnPending
	var corruptOff, corruptEnd int64
	firstUser := base.recordCount == 0
	// The scan is forward-only; a 256 KiB read-ahead turns two positional reads
	// per record into one buffered stream per segment. | 扫描只向前；256 KiB 预读
	// 把每条记录两次位置读变成每个分段一个缓冲流。
	br := bufio.NewReaderSize(io.NewSectionReader(segmentReaderAt{w: w, f: f}, start, limit-start), 256<<10)
	for off := start; off < limit; {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		hdr, raw, payload, newBuf, err := w.readRawRecordBuffered(br, off, limit, buf)
		buf = newBuf
		if err != nil {
			// A storage failure is not evidence about the file's contents. Abort
			// recovery instead of treating it as a torn or corrupt tail: the
			// caller may truncate on that path, which would discard confirmed
			// records after a transient read error. | 存储故障不是关于文件内容的
			// 证据。中止恢复而不是当作撕裂/损坏尾：调用方可能在该路径截断，从而
			// 在瞬时读错误后丢弃已确认记录。
			if errors.Is(err, ErrStorage) {
				return out, err
			}
			// Unsupported means a newer writer produced a valid record with an
			// unknown cipher or codec. It is not a torn tail: truncating would
			// discard a durable batch and let an older binary reuse its LSNs. |
			// ErrUnsupported 表示更新写入方产生了带未知 cipher 或 codec 的合法记录。
			// 它不是撕裂尾：截断会丢弃持久批次，并让旧二进制复用其 LSN。
			if errors.Is(err, ErrUnsupported) {
				return out, err
			}
			// A corrupt record followed by a self-CRC-valid commit marker means
			// an acknowledged batch sits after the damage. Truncating would
			// silently discard confirmed data; report corruption instead. A
			// checkpoint-prefix scan first proves the prefix itself is intact so
			// a damaged prefix can never masquerade as a torn tail. |
			// 损坏记录之后若存在自身 CRC 有效的提交标记，说明后面还有已确认批次；
			// 截断会静默丢弃已确认数据，必须报告损坏。检查点前缀扫描会先证明前缀
			// 自身完好，避免损坏前缀被当成撕裂尾。
			if allowTruncate {
				if !base.atHeader {
					if verr := w.verifyCheckpointPrefix(ctx, seg, f, start, base); verr != nil {
						return out, verr
					}
				}
				after, scanErr := w.hasValidCommitMarkerAfter(ctx, seg, f, off, limit, committed, base)
				if scanErr != nil {
					return out, scanErr
				}
				if after {
					return out, errs.Detail(ErrCorrupt, "corrupt record at offset %[1]d precedes a valid commit marker | 偏移 %[1]d 的损坏记录之后存在有效提交标记", off)
				}
			}
			out.corrupt = true
			break
		}
		crcBefore := out.crc
		out.crc = appendCRC(out.crc, raw[:hdr.headerLen])
		out.crc = appendCRC(out.crc, payload)
		if hdr.cipher == cipherNone {
			out.sawPlain = true
		} else {
			out.sawEncrypted = true
			out.lastKeyID = hdr.keyID
		}
		switch {
		case hdr.flags&recordFlagCommitMark != 0:
			plain, err := w.plainControl(seg, off, hdr, raw[:hdr.headerLen], payload)
			if err != nil {
				return out, err
			}
			m, err := parseCommitMarkerPayload(plain)
			if err != nil {
				out.corrupt, corruptOff, corruptEnd = true, off, off+int64(hdr.size)
				break
			}
			if pending.active && pending.startOff < out.verifiedEnd {
				return out, errs.Detail(ErrCorrupt, "transaction block missing its control record | 事务块缺少控制记录")
			}
			if m.committedEnd != uint64(off) || m.lastLSN != out.lastLSN || m.recordCount != out.recordCount || m.segmentCRC != crcBefore {
				out.corrupt, corruptOff, corruptEnd = true, off, off+int64(hdr.size)
				break
			}
			if m.committedEnd <= uint64(out.verifiedEnd) || m.lastLSN < base.lastLSN || m.recordCount < base.recordCount {
				out.corrupt, corruptOff, corruptEnd = true, off, off+int64(hdr.size)
				break
			}
			out.verifiedEnd = off + int64(hdr.size)
			out.truncateTo = out.verifiedEnd
			pending = txnPending{}
			// Everything before this marker is committed; remember the exact
			// state to roll back to if the tail is torn. | 此标记之前均已提交；
			// 记录状态，以便尾部撕裂时精确回滚。
			committed = scanCommit{
				lastLSN: out.lastLSN, recordCount: out.recordCount, committedEnd: m.committedEnd, crc: out.crc,
				commitSeq: out.commitSeq, minTime: out.minTime, maxTime: out.maxTime,
				sparseLen: len(out.sparse), offsetsLen: len(out.offsets),
				keyIndexLimit: out.lastLSN,
				sawPlain:      out.sawPlain, sawEncrypted: out.sawEncrypted, lastKeyID: out.lastKeyID,
			}
		case hdr.codec == codecTxnControl:
			plain, err := w.plainControl(seg, off, hdr, raw[:hdr.headerLen], payload)
			if err != nil {
				return out, err
			}
			tc, err := parseTxnControlPayload(plain)
			if err != nil {
				return out, err
			}
			if pending.active {
				if hdr.txnID != pending.txnID || tc.commitSeq != pending.txnID ||
					tc.firstLSN != pending.first || tc.lastLSN != pending.last ||
					tc.recordCount != pending.count || tc.bytes != pending.bytes {
					return out, errs.Detail(ErrCorrupt, "transaction control does not match its data block | 事务控制与数据块不匹配")
				}
				pending = txnPending{}
			} else {
				// The record header TxnID must equal the control payload
				// CommitSeq even for an empty transaction. | 即使是空事务，记录头
				// TxnID 也必须等于控制记录 payload 的 CommitSeq。
				if hdr.txnID != tc.commitSeq {
					return out, errs.Detail(ErrCorrupt, "transaction control header does not match its commit sequence | 事务控制记录头与提交序号不匹配")
				}
				if tc.recordCount != 0 || tc.firstLSN != 0 || tc.lastLSN != 0 || tc.bytes != 0 {
					return out, errs.Detail(ErrCorrupt, "transaction control has no data block | 事务控制缺少数据块")
				}
			}
			if tc.commitSeq > out.commitSeq {
				out.commitSeq = tc.commitSeq
			}
		default:
			if hdr.lsn != out.lastLSN+1 {
				return out, errs.Detail(ErrCorrupt, "LSN %[1]d follows %[2]d | LSN %[1]d 跟在 %[2]d 之后", hdr.lsn, out.lastLSN)
			}
			if hdr.txnID != 0 {
				if !pending.active {
					pending = txnPending{active: true, txnID: hdr.txnID, first: hdr.lsn, startOff: off}
				} else if pending.txnID != hdr.txnID {
					return out, errs.Detail(ErrCorrupt, "transaction IDs interleave | 事务 ID 交错")
				}
				pending.last = hdr.lsn
				pending.count++
				pending.bytes += uint64(hdr.keyLen) + uint64(hdr.dataLen)
			} else if pending.active {
				return out, errs.Detail(ErrCorrupt, "non-transaction record inside a transaction block | 事务块中出现非事务记录")
			}
			out.lastLSN = hdr.lsn
			out.recordCount++
			if firstUser || hdr.timestamp < out.minTime {
				out.minTime = hdr.timestamp
			}
			if firstUser || hdr.timestamp > out.maxTime {
				out.maxTime = hdr.timestamp
			}
			firstUser = false
			if len(out.sparse) == 0 || off-out.sparse[len(out.sparse)-1].offset >= int64(w.opts.indexIntervalBytes) ||
				hdr.lsn-out.sparse[len(out.sparse)-1].lsn >= defaultIndexRecordsPerEntry {
				out.sparse = append(out.sparse, sparseEntry{lsn: hdr.lsn, offset: off, timestamp: hdr.timestamp})
			}
			if len(out.offsets) < maxDenseRecords {
				out.offsets = append(out.offsets, uint64(off))
			}
			if w.opts.keyIndex {
				key, err := w.userKey(hdr, raw[:hdr.headerLen], payload, seg.seq, off)
				if err != nil {
					return out, err
				}
				if len(key) != int(hdr.keyLen) {
					return out, errs.Detail(ErrCorrupt, "record key length mismatch | 记录 Key 长度不匹配")
				}
				if len(key) > w.opts.keyIndexMaxKeyBytes || len(out.keyIndex) >= w.opts.keyIndexMaxEntries {
					// The index is incomplete; never present it as complete. | 索引
					// 不完整，绝不能当作完整索引持久化。
					out.keyIndexOverflow = true
					out.keyIndexComplete = false
				} else {
					if out.keyIndex == nil {
						out.keyIndex = make(map[string][]uint64)
					}
					out.keyIndex[string(key)] = append(out.keyIndex[string(key)], hdr.lsn)
				}
			}
		}
		off += int64(hdr.size)
		if out.corrupt {
			break
		}
	}
	if pending.active && pending.startOff < out.verifiedEnd {
		return out, errs.Detail(ErrCorrupt, "transaction block has no control record | 事务块没有控制记录")
	}
	if out.corrupt && allowTruncate && base.durable && corruptOff < base.confirmedEnd {
		// The damage starts inside a range that persisted evidence proves was
		// synchronized. Truncating here would silently discard acknowledged
		// data; report corruption instead. | 损坏起点位于持久证据证明已同步的区间
		// 内。在此截断会静默丢弃已确认数据；应报告损坏。
		return out, errs.Detail(ErrCorrupt,
			"corrupt record at offset %[1]d lies inside durable evidence (through offset %[2]d) | 偏移 %[1]d 的损坏记录位于持久证据区间内（截至偏移 %[2]d）",
			corruptOff, base.confirmedEnd)
	}
	if out.corrupt && allowTruncate && corruptEnd > corruptOff {
		// A structurally valid but inconsistent commit marker is still damage.
		// If another valid, provably committed marker follows it, acknowledged
		// batches exist after the damage and truncation would discard them. |
		// 结构合法但内容不一致的提交标记仍是损坏；若其后还有可证明已提交的有效标记，
		// 说明损坏之后存在已确认批次，截断会丢弃这些数据。
		if !base.atHeader {
			if verr := w.verifyCheckpointPrefix(ctx, seg, f, start, base); verr != nil {
				return out, verr
			}
		}
		after, scanErr := w.hasValidCommitMarkerAfter(ctx, seg, f, corruptEnd, limit, committed, base)
		if scanErr != nil {
			return out, scanErr
		}
		if after {
			return out, errs.Detail(ErrCorrupt, "corrupt commit marker at offset %[1]d precedes a valid commit marker | 偏移 %[1]d 的损坏提交标记之后存在有效提交标记", corruptOff)
		}
	}
	if out.truncateTo < start {
		out.truncateTo = start
	}
	if out.truncateTo < limit {
		if !allowTruncate {
			return out, errs.Detail(ErrCorrupt, "sealed segment has an unconfirmed tail | 封段存在未确认尾部")
		}
		out.truncated = true
		// The bytes after the last marker were never acknowledged. Restore the
		// committed state and indices; otherwise LastLSN/nextLSN would advance
		// past records that do not exist in the truncated file. | 标记之后的字节
		// 从未确认；恢复已提交状态与索引，否则 LastLSN/nextLSN 会越过截断文件中
		// 不存在的记录。
		out.lastLSN = committed.lastLSN
		out.recordCount = committed.recordCount
		out.crc = committed.crc
		out.commitSeq = committed.commitSeq
		out.minTime, out.maxTime = committed.minTime, committed.maxTime
		out.sawPlain, out.sawEncrypted, out.lastKeyID = committed.sawPlain, committed.sawEncrypted, committed.lastKeyID
		if len(out.sparse) > committed.sparseLen {
			out.sparse = out.sparse[:committed.sparseLen]
		}
		if len(out.offsets) > committed.offsetsLen {
			out.offsets = out.offsets[:committed.offsetsLen]
		}
		trimKeyIndex(out.keyIndex, committed.keyIndexLimit)
	}
	out.size = out.truncateTo
	if out.lastLSN < seg.baseLSN-1 {
		out.lastLSN = seg.baseLSN - 1
	}
	return out, nil
}

// verifyCheckpointPrefix rescans [segment header, start) and proves it matches
// the trusted checkpoint state. A damaged prefix means the checkpoint metadata
// no longer describes the file, so the caller must report corruption instead of
// truncating acknowledged tail records at the checkpoint. |
// verifyCheckpointPrefix 重扫 [段头, start) 并证明其与可信检查点状态一致。前缀
// 损坏说明检查点元数据已不再描述该文件，调用方必须报告损坏，而不是在检查点处
// 截断已确认的尾部记录。
func (w *WAL) verifyCheckpointPrefix(ctx context.Context, seg *segment, f *os.File, start int64, base scanBase) error {
	out, err := w.scanSegment(ctx, seg, f, int64(segmentHeaderSize), start,
		scanBase{lastLSN: seg.baseLSN - 1, atHeader: true}, false)
	if err != nil {
		if errors.Is(err, ErrStorage) {
			return err
		}
		return errs.WrapDetail(err, ErrCorrupt, "trusted checkpoint prefix is unreadable | 可信检查点前缀不可读")
	}
	if out.corrupt || out.truncated || out.truncateTo != start ||
		out.lastLSN != base.lastLSN || out.recordCount != base.recordCount || out.crc != base.crc {
		return errs.Detail(ErrCorrupt, "trusted checkpoint prefix disagrees with its metadata | 可信检查点前缀与其元数据不一致")
	}
	return nil
}

// hasValidCommitMarkerAfter scans the tail after a bad record for a commit
// marker whose own CRC is valid and whose batch coverage is corroborated by
// durable evidence. A marker alone is not proof: a marker embedded in user
// payload bytes or one from the same torn batch must not turn a recoverable torn
// tail into permanent corruption. Only markers wholly covered by confirmedLast
// and confirmedEnd (META/anchor/sealed summary evidence) escalate. |
// hasValidCommitMarkerAfter 在坏记录之后扫描自身 CRC 有效、且批次覆盖已被持久证据
// 佐证的提交标记。仅凭标记本身不足以证明：位于用户负载中的标记或同一撕裂批次中的
// 标记，不得把可恢复的撕裂尾变成永久损坏。只有完全落在 confirmedLast 与
// confirmedEnd 证据范围内的标记才会升级。
func (w *WAL) hasValidCommitMarkerAfter(ctx context.Context, seg *segment, f *os.File, off, limit int64, committed scanCommit, base scanBase) (bool, error) {
	if base.confirmedLast == 0 || base.confirmedEnd <= 0 {
		// No durable coverage: the tail is not provably acknowledged. | 没有
		// 持久覆盖证据：尾部无法证明已确认。
		return false, nil
	}
	const chunk = 1 << 20
	overlap := int64(recordHeaderSizeEncrypted - 1)
	buf := make([]byte, chunk+recordHeaderSizeEncrypted)
	for pos := off; pos < limit; {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		n := limit - pos
		if n > int64(len(buf)) {
			n = int64(len(buf))
		}
		if err := w.readAtFull(f, buf[:n], pos); err != nil {
			return false, wrapStorage("scan after corrupt record", err)
		}
		for i := recOffFlags; i < int(n); i++ {
			if buf[i]&byte(recordFlagCommitMark) == 0 {
				continue
			}
			start := pos + int64(i-recOffFlags)
			if start < off || start+int64(recordHeaderSize) > limit {
				continue
			}
			hdrOff := i - recOffFlags
			if hdrOff < 0 || hdrOff+recordHeaderSize > int(n) {
				// The next overlapping chunk re-examines headers that cross this
				// chunk's end (the overlap is at least one maximal header). A
				// header that cannot extend past limit is rejected above. |
				// 跨块头由下一重叠块重新检查（重叠长度不小于最大头长）；越界头
				// 已在上方拒绝。
				continue
			}
			if !plausibleCommitMarkerHeader(buf[hdrOff:]) {
				continue
			}
			size := int64(binary.LittleEndian.Uint32(buf[hdrOff+recOffSize:]))
			if size > limit-start {
				continue
			}
			hdr, raw, payload, _, err := w.readRawRecord(f, start, limit, nil)
			if err != nil {
				// A read failure says nothing about whether a marker exists; do not
				// let it turn into "no marker" and authorize truncation. | 读失败
				// 无法证明标记是否存在；不得让它变成“没有标记”而授权截断。
				if errors.Is(err, ErrStorage) {
					return false, err
				}
				continue
			}
			if hdr.flags&recordFlagCommitMark == 0 {
				continue
			}
			plain, err := w.plainControl(seg, start, hdr, raw[:hdr.headerLen], payload)
			if err != nil {
				continue
			}
			m, err := parseCommitMarkerPayload(plain)
			if err != nil {
				continue
			}
			if m.committedEnd != uint64(start) || m.committedEnd <= committed.committedEnd ||
				m.lastLSN < committed.lastLSN || m.recordCount < committed.recordCount {
				continue
			}
			if m.lastLSN >= base.confirmedLast || int64(m.committedEnd) > base.confirmedEnd {
				// Not covered by durable evidence: an unconfirmed torn tail. |
				// 未被持久证据覆盖：属于未确认的撕裂尾。
				continue
			}
			return true, nil
		}
		if n <= overlap {
			break
		}
		pos += n - overlap
	}
	return false, nil
}

// plausibleCommitMarkerHeader performs cheap structural checks on a candidate
// header inside the scan buffer. It lets recovery reject repetitive garbage
// (for example all 0xFF bytes) without one positional read per candidate. |
// plausibleCommitMarkerHeader 对扫描缓冲中的候选头做廉价结构校验，使恢复无需
// 为每个候选做一次位置读取即可排除重复垃圾字节（例如全 0xFF）。
func plausibleCommitMarkerHeader(h []byte) bool {
	if len(h) < recordHeaderSize {
		return false
	}
	flags := binary.LittleEndian.Uint16(h[recOffFlags:])
	if flags&recordFlagCommitMark == 0 ||
		flags&(recordFlagCompressed|recordFlagDedupRef) != 0 ||
		flags>>recordUserFlagShift != 0 {
		return false
	}
	if h[recOffCipher] > cipherSM4GCM || h[recOffCodec] != codecNone {
		return false
	}
	if binary.LittleEndian.Uint64(h[recOffLSN:]) != 0 ||
		binary.LittleEndian.Uint64(h[recOffTxnID:]) != 0 ||
		binary.LittleEndian.Uint32(h[recOffKeyLen:]) != 0 ||
		binary.LittleEndian.Uint32(h[recOffDataLen:]) != 0 {
		return false
	}
	size := binary.LittleEndian.Uint32(h[recOffSize:])
	return size >= recordHeaderSize && size <= formatHardLimit
}

// trimKeyIndex drops LSNs above limit from a partially built key index. | trimKeyIndex
// 从部分构建的 Key 索引中删除大于 limit 的 LSN。
func trimKeyIndex(idx map[string][]uint64, limit uint64) {
	for k, lsns := range idx {
		n := sort.Search(len(lsns), func(i int) bool { return lsns[i] > limit })
		switch {
		case n == 0:
			delete(idx, k)
		case n < len(lsns):
			idx[k] = lsns[:n]
		}
	}
}

// userKey returns a user record's key for the Key index. | userKey 返回用户记录的 Key 供索引使用。
func (w *WAL) userKey(hdr recordHeader, rawHeader, payload []byte, seq uint64, off int64) ([]byte, error) {
	plain := payload
	if hdr.cipher != cipherNone {
		if w.bound == nil {
			return nil, ErrKeyNotFound
		}
		bk, err := w.bound.key(hdr.keyID)
		if err != nil {
			return nil, err
		}
		var nonce [nonceSize]byte
		copy(nonce[:], rawHeader[recOffNonce:recordHeaderSizeEncrypted])
		var aadBuf [32 + recordHeaderSizeEncrypted]byte
		aad := buildAAD(aadBuf[:0], w.walID, seq, off, rawHeader[recOffSize:recordHeaderSizeEncrypted])
		plain, err = bk.aead.Open(nil, nonce[:], payload, aad)
		if err != nil {
			return nil, errs.Wrap(err, ErrAuth)
		}
	}
	if hdr.flags&recordFlagCompressed != 0 {
		codec, err := w.opts.compression.lookup(hdr.codec)
		if err != nil {
			return nil, err
		}
		if codec == nil {
			return nil, errs.Detail(ErrCodecMismatch, "codec %[1]d is not registered | codec %[1]d 未注册", hdr.codec)
		}
		expected := int(hdr.keyLen) + int(hdr.dataLen)
		out := make([]byte, 0, expected)
		out, err = safeDecompress(codec, out, plain)
		if err != nil {
			return nil, err
		}
		if len(out) != expected {
			return nil, errs.Detail(ErrCorrupt, "decompressed length %[1]d, want %[2]d | 解压长度 %[1]d，期望 %[2]d", len(out), expected)
		}
		plain = out
	}
	if len(plain) < int(hdr.keyLen) {
		return nil, errs.Detail(ErrCorrupt, "record shorter than key length | 记录短于 Key 长度")
	}
	return plain[:hdr.keyLen], nil
}

// scanError annotates a scan failure. | scanError 注解扫描失败。
func scanError(err error) error {
	if err == nil {
		return nil
	}
	return errs.Wrap(err, ErrCorrupt)
}

// recoverySummary is used for diagnostics. | recoverySummary 用于诊断。
func recoverySummary(live []*segment) string {
	return fmt.Sprintf("%d segments", len(live))
}

var _ = binary.LittleEndian
var _ = scanError
var _ = recoverySummary
