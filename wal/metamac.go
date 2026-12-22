package wal

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"sort"

	"github.com/shibingli/ydx/errs"
)

// Metadata authentication layout. Metadata MACs are HMAC-SHA256 tags truncated
// to 24 bytes. The truncation keeps the tag inside the existing reserved META
// slot bytes so the on-disk layout and every published field offset stay
// unchanged, while retaining 192 bits of forgery resistance. | 元数据认证布局。
// 元数据 MAC 是截断到 24 字节的 HMAC-SHA256。截断使标签能放进 META 槽既有的保留
// 字节，磁盘布局与全部已发布字段偏移保持不变，同时保留 192 位抗伪造强度。
const (
	// metadataMACSize is the stored tag length. | metadataMACSize 是存储的标签长度。
	metadataMACSize = 24
	// metadataMACInfo is the HKDF info used to derive a metadata key from a
	// master key. | metadataMACInfo 是从主密钥派生元数据密钥使用的 HKDF info。
	metadataMACInfo = "ydx/wal/metadata"
	// metadataMACMinKeyBytes is the minimum explicit key length. | metadataMACMinKeyBytes
	// 是显式密钥的最小长度。
	metadataMACMinKeyBytes = 16
)

// Domain separation strings. A tag computed for one artifact must never verify
// as a tag for another artifact. | 域分离字符串。为一种产物计算的标签绝不能作为
// 另一种产物的标签通过校验。
const (
	metadataMACDomainMeta    = "ydx/wal/meta/v3"
	metadataMACDomainAnchor  = "ydx/wal/anchor/v2"
	metadataMACDomainTail    = "ydx/wal/tail/v1"
	metadataMACDomainBackup  = "ydx/wal/backup/v2"
	metadataMACDomainSidecar = "ydx/wal/sidecar/v3"
	// metadataMACDomainBackupMarker authenticates a segment's .bak marker, which
	// authorizes skipping a re-upload after target verification. |
	// metadataMACDomainBackupMarker 认证分段的 .bak 标记，该标记授权在目标校验
	// 通过后跳过重新上传。
	metadataMACDomainBackupMarker = "ydx/wal/bak/v2"
)

// metadataMAC owns the keys used to authenticate WAL metadata. An explicit key
// takes precedence over keys derived from the encryption key ring; when no
// explicit key is configured, every ring key is derived with HKDF-SHA256 and
// verification accepts any of them so a META generation written before a key
// rotation stays verifiable while its key remains in the ring. | metadataMAC
// 管理用于认证 WAL 元数据的密钥。显式密钥优先于从加密密钥环派生的密钥；未配置
// 显式密钥时，每个密钥环条目都经 HKDF-SHA256 派生，校验接受其中任意一个，使轮换
// 前写入的 META 代次在其密钥仍在环中时保持可校验。
type metadataMAC struct {
	// explicit is the caller-supplied key; nil means derive from derived. |
	// explicit 是调用方提供的密钥；nil 表示使用派生密钥。
	explicit []byte
	// derived maps a master key ID to its metadata key. | derived 把主密钥 ID 映射到元数据密钥。
	derived map[uint32][]byte
	// candidates is the verification key list in deterministic order. |
	// candidates 是按确定顺序排列的校验密钥列表。
	candidates [][]byte
	// enabled reports whether metadata MACs are active. | enabled 返回元数据 MAC 是否启用。
	enabled bool
}

// deriveMetadataKey expands a caller-supplied metadata secret into the 32-byte
// HMAC key with HKDF-SHA256. The explicit-key and encryption-ring paths use the
// same info string, so an explicit key never doubles as a raw HMAC key. |
// deriveMetadataKey 用 HKDF-SHA256 把调用方提供的元数据秘密扩展为 32 字节 HMAC
// 密钥。显式密钥与加密密钥环路径使用同一 info 字符串，显式密钥绝不直接充当原始
// HMAC 密钥。
func deriveMetadataKey(secret []byte) ([]byte, error) {
	if len(secret) < metadataMACMinKeyBytes {
		return nil, errs.Detail(ErrInvalidKey, "metadata key has %[1]d bytes, minimum %[2]d | 元数据密钥 %[1]d 字节，至少需要 %[2]d 字节",
			len(secret), metadataMACMinKeyBytes)
	}
	key, err := hkdf.Key(sha256.New, secret, nil, metadataMACInfo, 32)
	if err != nil {
		return nil, errs.WrapDetail(err, ErrInvalidKey, "derive metadata key | 派生元数据密钥失败")
	}
	return key, nil
}

// newMetadataMAC builds the metadata key set for one Open. An explicit key
// enables MACs on its own; otherwise WithMetadataMAC(true) together with an
// encryption key ring enables the derived path. | newMetadataMAC 为一次 Open 构建
// 元数据密钥集。显式密钥自行启用 MAC；否则 WithMetadataMAC(true) 与加密密钥环
// 同时存在时启用派生路径。
func newMetadataMAC(o *options) (*metadataMAC, error) {
	m := &metadataMAC{}
	if len(o.metadataKey) > 0 {
		key, err := deriveMetadataKey(o.metadataKey)
		if err != nil {
			return nil, err
		}
		m.explicit = key
		// The caller-supplied copy is no longer needed; only the derived key is
		// retained. | 调用方提供的副本不再需要，仅保留派生密钥。
		zero(o.metadataKey)
		o.metadataKey = nil
	}
	// Derive only when the caller asked for MACs (or an explicit key was not
	// supplied); a plaintext WAL must not pay HKDF for unused key material. |
	// 仅在调用方要求 MAC（且未提供显式密钥）时派生；明文 WAL 不得为未使用的密钥
	// 材料付出 HKDF 成本。
	if o.metadataMAC && len(o.metadataKey) == 0 && o.keyRing != nil {
		m.derived = make(map[uint32][]byte, len(o.keyRing.keys))
		for id, km := range o.keyRing.keys {
			key, err := hkdf.Key(sha256.New, km.master, nil, metadataMACInfo, 32)
			if err != nil {
				m.close()
				return nil, errs.WrapDetail(err, ErrInvalidKey, "derive metadata key %d | 派生元数据密钥 %d 失败", id, id)
			}
			m.derived[id] = key
		}
		ids := make([]uint32, 0, len(m.derived))
		for id := range m.derived {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for _, id := range ids {
			m.candidates = append(m.candidates, m.derived[id])
		}
	}
	if m.explicit != nil {
		m.candidates = [][]byte{m.explicit}
		m.enabled = true
	} else if o.metadataMAC && len(m.derived) > 0 {
		m.enabled = true
	}
	return m, nil
}

// close zeroes derived key material. | close 清零派生密钥材料。
func (m *metadataMAC) close() {
	if m == nil {
		return
	}
	for _, key := range m.derived {
		zero(key)
	}
	m.derived = nil
	m.candidates = nil
	zero(m.explicit)
	m.explicit = nil
	m.enabled = false
}

// signingKey returns the key used for new tags. An explicit key always wins;
// otherwise the key derived from activeKeyID is used. | signingKey 返回用于新标签
// 的密钥。显式密钥始终优先；否则使用由 activeKeyID 派生的密钥。
func (m *metadataMAC) signingKey(activeKeyID uint32) ([]byte, error) {
	if m == nil || !m.enabled {
		return nil, nil
	}
	if m.explicit != nil {
		return m.explicit, nil
	}
	key, ok := m.derived[activeKeyID]
	if !ok {
		return nil, errs.Detail(ErrKeyNotFound, "no metadata key derived from active key %[1]d | 没有由活动密钥 %[1]d 派生的元数据密钥", activeKeyID)
	}
	return key, nil
}

// sign computes the full HMAC-SHA256 tag over domain and data. | sign 计算 domain
// 与 data 上的完整 HMAC-SHA256 标签。
func (m *metadataMAC) sign(domain string, data []byte, activeKeyID uint32) ([]byte, error) {
	key, err := m.signingKey(activeKeyID)
	if err != nil {
		return nil, err
	}
	if len(key) == 0 {
		return nil, nil
	}
	return hmacSHA256(key, domain, data), nil
}

// verify accepts tag when any configured verification key authenticates data.
// A nil or disabled key set never verifies. | verify 在任意已配置校验密钥能认证
// data 时接受 tag；nil 或未启用的密钥集绝不通过。
func (m *metadataMAC) verify(domain string, data, tag []byte) bool {
	if m == nil || !m.enabled || len(tag) != metadataMACSize {
		return false
	}
	for _, key := range m.candidates {
		want := hmacSHA256(key, domain, data)
		if hmac.Equal(want[:metadataMACSize], tag) {
			return true
		}
	}
	return false
}

// hmacSHA256 returns HMAC-SHA256(key, domain || 0x00 || data). The zero byte
// keeps a domain prefix from being reinterpreted as the start of data. |
// hmacSHA256 返回 HMAC-SHA256(key, domain || 0x00 || data)。零字节防止域前缀被
// 重新解释为数据的开头。
func hmacSHA256(key []byte, domain string, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(data)
	return h.Sum(nil)
}

// currentMetadataKey returns the key new tags must use, or nil when metadata
// MACs are disabled. | currentMetadataKey 返回新标签必须使用的密钥；元数据 MAC
// 未启用时返回 nil。
func (w *WAL) currentMetadataKey() ([]byte, error) {
	if w.metaMAC == nil || !w.metaMAC.enabled {
		return nil, nil
	}
	return w.metaMAC.signingKey(w.activeKeyID)
}

// metadataMACForOptions builds the full key identity, including the active key
// ID needed to sign a restored directory with the key that protects its data. |
// metadataMACForOptions 构建完整密钥身份，包括用保护数据的活动密钥签署恢复目录
// 所需的 ID。
func metadataMACForOptions(opts []Option) (*metadataMAC, error) {
	o := defaultOptions()
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	if err := o.normalize(); err != nil {
		return nil, err
	}
	return newMetadataMAC(&o)
}
