package raft

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"strconv"
	"sync"
	"time"

	"github.com/shibingli/ydx/errs"
)

// defaultFrameMaxAge is the freshness window applied when a transport has a
// secret but no explicit FrameMaxAge. Secure by default: a captured frame stops
// being replayable after this window. A negative FrameMaxAge disables the check
// explicitly. Every peer must understand the authenticated frame header, so
// enable mixed-version-friendly explicit values only after upgrading all
// members. | defaultFrameMaxAge 是传输层配置了密钥但未显式设置 FrameMaxAge 时使用的
// 新鲜度窗口。默认安全：抓到的帧在该窗口后不可重放。负值显式关闭检查。所有对端都必须
// 理解认证帧头，因此只有在全集群升级后才应显式使用兼容混合版本的值。
const defaultFrameMaxAge = 5 * time.Minute

// resolveFrameMaxAge normalizes the FrameMaxAge option. Zero selects the secure
// default when a secret is configured; a negative value disables freshness and
// replay checks; a positive value without any secret is rejected. |
// resolveFrameMaxAge 归一化 FrameMaxAge 选项。配置密钥时零值选择安全默认；负值关闭
// 新鲜度与重放检查；正值但没有任何密钥则拒绝。
func resolveFrameMaxAge(v time.Duration, hasKeys bool) (time.Duration, error) {
	if v < 0 {
		return 0, nil
	}
	if v == 0 {
		if !hasKeys {
			return 0, nil
		}
		return defaultFrameMaxAge, nil
	}
	if !hasKeys {
		return 0, errs.Detail(ErrInvalidConfig, "FrameMaxAge requires SharedSecret or GroupSecrets | FrameMaxAge 需要 SharedSecret 或 GroupSecrets")
	}
	return v, nil
}

// Frame freshness metadata is optional and HMAC-covered. A frame carries a
// wall-clock timestamp, a sender-wide monotonic counter and a random
// incarnation ID. The timestamp is clamped forward by the sender so a backward
// clock step does not stall a connection; the receiver uses the timestamp only
// for the freshness window and ordered counter per incarnation for replay
// rejection. Enabling it requires every peer to understand the auth flag; the
// default is off for wire compatibility. | 帧新鲜度元数据可选且由 HMAC 覆盖。帧携带
// 墙钟时间戳、发送方全局单调计数器与随机 incarnation ID。发送方将时间戳钳制向前，
// 避免时钟回拨卡住连接；接收方只用时间戳判断新鲜度，并用同一 incarnation 内的计数器
// 顺序拒绝重放。启用要求所有对端理解 auth 标志；为线格式兼容默认关闭。
type frameAuth struct {
	timestamp   int64
	counter     uint64
	incarnation uint64
}

// Inner frame versions. Version 1 is the original header without group
// binding; version 2 adds an eight-byte group ID that is covered by both the
// CRC and the transport HMAC. Version 2 is only produced and accepted when a
// transport opts into DerivePerGroupKeys, so the default wire format stays
// byte-for-byte compatible. | 内层帧版本。版本 1 是无组绑定的原始帧头；版本 2 增加
// 八字节组 ID，并由 CRC 与传输层 HMAC 双重覆盖。只有传输显式启用
// DerivePerGroupKeys 时才会生成或接受版本 2，因此默认线格式保持逐字节兼容。
const (
	// httpFrameVersionLegacy is the original frame header: magic, version,
	// flags, CRC and payload. | httpFrameVersionLegacy 是原始帧头：magic、版本、
	// 标志、CRC 与负载。
	httpFrameVersionLegacy = byte(1)
	// httpFrameVersionGroupKey binds the group ID into the authenticated header.
	// | httpFrameVersionGroupKey 将组 ID 绑定到被认证的帧头中。
	httpFrameVersionGroupKey = byte(2)
	// httpFrameVersionPeerKey binds sender, destination and key epoch into the
	// authenticated header and selects a pairwise X25519-derived key. It is
	// produced only when PeerIdentity is configured. | httpFrameVersionPeerKey
	// 把发送方、目的方与密钥 epoch 绑定进被认证的帧头，并选择 X25519 成对派生密钥；
	// 只有配置 PeerIdentity 时才会生成。
	httpFrameVersionPeerKey = byte(3)
	// httpFlagGroupKey marks a version 2 frame carrying a group ID. |
	// httpFlagGroupKey 标记携带组 ID 的版本 2 帧。
	httpFlagGroupKey = byte(1 << 2)
	// httpFlagPeerKey marks a version 3 frame carrying sender/destination/epoch.
	// | httpFlagPeerKey 标记携带发送方/目的方/epoch 的版本 3 帧。
	httpFlagPeerKey = byte(1 << 3)
	// groupKeyInfoPrefix is the HKDF info prefix for one group subkey. |
	// groupKeyInfoPrefix 是单组子密钥的 HKDF info 前缀。
	groupKeyInfoPrefix = "raft/group/"
	// maxDerivedGroupKeys bounds the per-transport subkey cache. Only shared
	// secret holders can reach derivation, but an authenticated peer could name
	// arbitrary groups; the bound keeps memory flat. | maxDerivedGroupKeys 限制
	// 每个传输的子密钥缓存。只有共享密钥持有者能到达派生路径，但已认证对端可以声明任意
	// 组；该上限保持内存恒定。
	maxDerivedGroupKeys = 1024
)

const (
	// flagFrameAuth marks a frame whose payload starts with timestamp, counter
	// and incarnation fields. | flagFrameAuth 标记负载以时间戳、计数器与
	// incarnation 开头的帧。
	flagFrameAuth = 1 << 1
	// frameAuthLen is the encoded size of timestamp, counter and incarnation. |
	// frameAuthLen 是时间戳、计数器与 incarnation 的编码长度。
	frameAuthLen = 24
	// maxReplayPeers bounds guard state created by frames that spoofed sender
	// IDs. Only shared-secret holders can reach this path, but the bound keeps a
	// compromised peer from growing the map without limit. | maxReplayPeers 限制
	// 伪造发送方 ID 创建的守卫状态。只有共享密钥持有者能到达该路径，但上限可避免
	// 失陷对端无界增长 map。
	maxReplayPeers = 4096
	// maxRetiredInvocations bounds remembered old incarnation IDs per sender. |
	// maxRetiredInvocations 限制每个发送方记住的旧 incarnation 数。
	maxRetiredInvocations = 32
)

// frameKeyring selects the HMAC key for one frame. Without per-group keys every
// frame uses the shared secret directly and the wire format is the original
// version 1. With DerivePerGroupKeys each Raft group without an explicit secret
// gets an independent HKDF-SHA256 subkey derived from the shared secret and the
// info string "raft/group/<group>"; the group ID is carried in the
// authenticated version 2 header. Groups listed in GroupSecrets use their own
// secret directly, which is true isolation: a peer that holds only group A's
// secret cannot derive or forge group B's key. A receiver reads the claimed
// group, selects that group's key and verifies the HMAC over the header and
// payload. Because the group ID is inside the MAC, a frame signed for one group
// cannot be relabelled for another group.
//
// DerivePerGroupKeys and GroupSecrets are wire-format changes and must be
// enabled on every peer serving the affected groups at once: a version 1 frame
// received by a group-bound transport, or a version 2 frame received by a
// legacy transport, is rejected with a corrupt-frame error instead of being
// reinterpreted. With GroupSecrets, listed groups use the explicit secret,
// unlisted groups fall back to HKDF(SharedSecret), and a group with neither
// fails closed with ErrKeyNotFound. | frameKeyring 为单个帧选择 HMAC 密钥。未启用
// 按组密钥时所有帧直接使用共享密钥，线格式保持原始版本 1。启用 DerivePerGroupKeys 后，
// 没有显式密钥的组使用由共享密钥与 info 字符串 "raft/group/<group>" 经 HKDF-SHA256
// 派生的独立子密钥；组 ID 位于被认证的版本 2 帧头中。GroupSecrets 中列出的组直接使用
// 自己的密钥，这是真正的隔离：只持有 A 组密钥的对端无法派生或伪造 B 组的密钥。接收方
// 读取声明的组、选择该组密钥并校验覆盖帧头与负载的 HMAC。由于组 ID 在 MAC 覆盖范围内，
// 为某个组签发的帧无法改标为另一个组。
//
// DerivePerGroupKeys 与 GroupSecrets 是线格式变更，必须对所有服务这些组的对端同时
// 启用：组绑定传输收到版本 1 帧，或旧传输收到版本 2 帧，都会以帧损坏错误拒绝，而不会
// 重新解释。启用 GroupSecrets 后，列出的组使用显式密钥，未列出的组回退到
// HKDF(SharedSecret)，两者都没有的组以 ErrKeyNotFound 直接拒绝。
type frameKeyring struct {
	master       []byte
	perGroup     bool
	groupSecrets map[GroupID][]byte
	// identity enables pairwise X25519 sender authentication (wire version 3).
	// A member that holds only the shared cluster secret cannot derive another
	// pair's key, so it cannot forge a frame claiming a different sender. |
	// identity 启用 X25519 成对发送方认证（线格式版本 3）。只持有集群共享密钥的成员
	// 无法派生其它节点对的密钥，因此不能伪造声称其它发送方的帧。
	identity *peerIdentity
	// wiped marks a keyring whose material was zeroed at transport shutdown.
	// Every key lookup then fails closed instead of degrading to an unsigned
	// legacy frame. | wiped 标记传输停止时已清零材料的密钥环。此后所有密钥查询都
	// 直接拒绝，而不会退化为无签名的旧格式帧。
	wiped bool

	mu      sync.Mutex
	derived map[GroupID][]byte
}

// PeerIdentity configures per-node X25519 identity authentication. Every peer
// is identified by its public key; a pairwise HMAC key is derived from the
// static ECDH secret plus a key epoch and, when group-bound, the group ID. A
// member that holds the cluster shared secret but not a peer's private key
// cannot forge a frame that claims that peer as sender. | PeerIdentity 配置
// 每节点 X25519 身份认证。每个对端由公钥标识；成对 HMAC 密钥由静态 ECDH 秘密、
// 密钥 epoch 以及按组模式下的组 ID 派生。只持有集群共享密钥、没有对端私钥的成员
// 无法伪造声称该对端为发送方的帧。
type PeerIdentity struct {
	// LocalID is this node's Raft ID and must be non-zero. | LocalID 是本节点
	// Raft ID，必须非零。
	LocalID NodeID
	// PrivateKey is the 32-byte X25519 private key. | PrivateKey 是 32 字节
	// X25519 私钥。
	PrivateKey []byte
	// Peers maps every expected peer to its 32-byte X25519 public key. |
	// Peers 把每个预期对端映射到其 32 字节 X25519 公钥。
	Peers map[NodeID][]byte
	// Epoch separates key generations. Peers must use the same epoch; the
	// receiver derives with the epoch carried in the authenticated frame header.
	// | Epoch 区分密钥代次。对端必须使用相同 epoch；接收方使用被认证帧头中携带的
	// epoch 派生。
	Epoch uint64
}

// peerIdentity holds validated identity material and a bounded pairwise-key
// cache. | peerIdentity 保存已校验的身份材料与有界成对密钥缓存。
type peerIdentity struct {
	local NodeID
	epoch uint64
	priv  *ecdh.PrivateKey
	peers map[NodeID]*ecdh.PublicKey
	mu    sync.Mutex
	cache map[peerKey][]byte
}

// peerKey identifies one cached pairwise subkey. | peerKey 标识一个缓存的成对子密钥。
type peerKey struct {
	peer  NodeID
	group GroupID
	epoch uint64
}

// peerIdentityInfo is the HKDF info string for pairwise keys. | peerIdentityInfo
// 是成对密钥的 HKDF info 字符串。
const peerIdentityInfo = "raft/peer/v1"

// maxPeerKeyCache bounds the pairwise-key cache. | maxPeerKeyCache 限制成对密钥缓存。
const maxPeerKeyCache = 4096

// newPeerIdentity validates and copies identity material. | newPeerIdentity 校验
// 并复制身份材料。
func newPeerIdentity(cfg *PeerIdentity) (*peerIdentity, error) {
	if cfg == nil {
		return nil, nil
	}
	if cfg.LocalID == 0 {
		return nil, errs.Detail(ErrInvalidConfig, "PeerIdentity.LocalID must be non-zero")
	}
	if len(cfg.PrivateKey) != 32 {
		return nil, errs.Detail(ErrInvalidConfig, "PeerIdentity.PrivateKey must be 32 bytes")
	}
	priv, err := ecdh.X25519().NewPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidConfig)
	}
	p := &peerIdentity{
		local: cfg.LocalID,
		epoch: cfg.Epoch,
		priv:  priv,
		peers: make(map[NodeID]*ecdh.PublicKey, len(cfg.Peers)),
		cache: make(map[peerKey][]byte, 8),
	}
	for id, raw := range cfg.Peers {
		if id == 0 || id == cfg.LocalID {
			return nil, errs.Detail(ErrInvalidConfig, "PeerIdentity peer %d is invalid", uint64(id))
		}
		if len(raw) != 32 {
			return nil, errs.Detail(ErrInvalidConfig, "PeerIdentity peer %d public key must be 32 bytes", uint64(id))
		}
		pub, perr := ecdh.X25519().NewPublicKey(raw)
		if perr != nil {
			return nil, errs.Wrap(perr, ErrInvalidConfig)
		}
		p.peers[id] = pub
	}
	return p, nil
}

// key returns the pairwise HMAC key for one peer, group and epoch. The same
// secret is used in both directions because X25519 ECDH is symmetric. |
// key 返回某个对端、组与 epoch 的成对 HMAC 密钥。X25519 ECDH 对称，因此两个方向
// 使用同一秘密。
func (p *peerIdentity) key(peer NodeID, group GroupID, epoch uint64) ([]byte, error) {
	if p == nil {
		return nil, errs.Detail(ErrKeyNotFound, "peer identity is not configured")
	}
	pub, ok := p.peers[peer]
	if !ok {
		return nil, errs.Detail(ErrKeyNotFound, "no identity public key for peer %d | 对端 %d 没有身份公钥", uint64(peer), uint64(peer))
	}
	ck := peerKey{peer: peer, group: group, epoch: epoch}
	p.mu.Lock()
	if key, ok := p.cache[ck]; ok {
		p.mu.Unlock()
		return key, nil
	}
	p.mu.Unlock()
	shared, err := p.priv.ECDH(pub)
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidConfig)
	}
	defer zero(shared)
	var salt [8]byte
	binary.LittleEndian.PutUint64(salt[:], epoch)
	info := peerIdentityInfo + "/group/" + strconv.FormatUint(uint64(group), 10)
	key, err := hkdf.Key(sha256.New, shared, salt[:], info, sha256.Size)
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidConfig)
	}
	p.mu.Lock()
	if len(p.cache) >= maxPeerKeyCache {
		p.cache = make(map[peerKey][]byte, 8)
	}
	p.cache[ck] = key
	p.mu.Unlock()
	return key, nil
}

// wipe zeroes the private key and cached pairwise keys. | wipe 清零私钥与缓存的
// 成对密钥。
func (p *peerIdentity) wipe() {
	if p == nil {
		return
	}
	p.mu.Lock()
	for _, key := range p.cache {
		zero(key)
	}
	p.cache = nil
	p.mu.Unlock()
	p.priv = nil
	p.peers = nil
}

// newFrameKeyring copies one shared secret and optionally enables HKDF
// per-group subkeys. | newFrameKeyring 复制共享密钥，并可选启用 HKDF 按组子密钥。
func newFrameKeyring(secret []byte, perGroup bool) *frameKeyring {
	kr := &frameKeyring{perGroup: perGroup}
	if len(secret) > 0 {
		kr.master = append([]byte(nil), secret...)
	}
	if perGroup {
		kr.derived = make(map[GroupID][]byte, 8)
	}
	return kr
}

// newFrameKeyringSecrets copies one shared secret and an explicit per-group
// secret map. Every group secret must be non-empty and at least 16 bytes;
// GroupSecrets implies the version 2 group-bound wire format. The caller's map
// and slices are copied, so later caller mutations cannot change frame keys. |
// newFrameKeyringSecrets 复制共享密钥与显式的按组密钥表。每个组密钥必须非空且至少
// 16 字节；GroupSecrets 隐含版本 2 组绑定线格式。调用方的 map 与切片都会被复制，
// 之后的修改不会改变帧密钥。
func newFrameKeyringSecrets(secret []byte, derive bool, groupSecrets map[GroupID][]byte) (*frameKeyring, error) {
	return newFrameKeyringIdentity(secret, derive, groupSecrets, nil)
}

// newFrameKeyringIdentity builds a keyring with optional per-node X25519
// identity. Identity mode is a wire-format change (version 3) and must be
// enabled on every peer serving the transport. | newFrameKeyringIdentity 构建
// 带可选每节点 X25519 身份的密钥环。身份模式属于线格式变更（版本 3），必须对服务该
// 传输的每个对端同时启用。
func newFrameKeyringIdentity(secret []byte, derive bool, groupSecrets map[GroupID][]byte, id *PeerIdentity) (*frameKeyring, error) {
	kr := newFrameKeyring(secret, derive)
	if id != nil {
		identity, err := newPeerIdentity(id)
		if err != nil {
			return nil, err
		}
		kr.identity = identity
	}
	if len(groupSecrets) == 0 {
		return kr, nil
	}
	kr.groupSecrets = make(map[GroupID][]byte, len(groupSecrets))
	for group, groupSecret := range groupSecrets {
		if len(groupSecret) == 0 {
			return nil, errs.Detail(ErrInvalidConfig, "group %d secret is empty", group)
		}
		if len(groupSecret) < 16 {
			return nil, errs.Detail(ErrInvalidConfig, "group %d secret must be at least 16 bytes", group)
		}
		kr.groupSecrets[group] = append([]byte(nil), groupSecret...)
	}
	// GroupSecrets always selects the authenticated version 2 header, even when
	// DerivePerGroupKeys is off. | GroupSecrets 始终选择被认证的版本 2 帧头，即使
	// DerivePerGroupKeys 未启用。
	kr.perGroup = true
	if kr.derived == nil {
		kr.derived = make(map[GroupID][]byte, 8)
	}
	return kr, nil
}

// secured reports whether frames carry a MAC. A wiped keyring reports true so
// every later lookup fails closed rather than silently accepting unsigned
// frames. | secured 报告帧是否携带 MAC。已擦除的密钥环报告 true，使后续每次查询
// 都直接失败，而不是静默接受无签名帧。
func (k *frameKeyring) secured() bool {
	return k != nil && (k.wiped || len(k.master) > 0 || len(k.groupSecrets) > 0 || k.identity != nil)
}

// peerBound reports whether frames must use the version 3 sender-bound header.
// | peerBound 报告帧是否必须使用版本 3 的发送方绑定帧头。
func (k *frameKeyring) peerBound() bool { return k != nil && k.identity != nil && !k.wiped }

// frameKey selects the MAC key for an outgoing frame. With peer identity the
// key is pairwise and depends on the destination; without it the group key is
// used. | frameKey 为出站帧选择 MAC 密钥。启用对等身份时密钥是成对的并依赖目的方；
// 否则使用组密钥。
func (k *frameKeyring) frameKey(dest NodeID, group GroupID, epoch uint64) ([]byte, error) {
	if k.peerBound() {
		return k.identity.key(dest, group, epoch)
	}
	return k.key(group)
}

// groupBound reports whether frames must use the version 2 group header. |
// groupBound 报告帧是否必须使用版本 2 组头。
func (k *frameKeyring) groupBound() bool { return k != nil && k.perGroup && !k.wiped }

// wipe zeroes the shared secret, every explicit group secret and every cached
// derived subkey. The caller must guarantee that no goroutine is using the
// keyring concurrently; transports call it after their read and write loops
// have stopped and under their key lock. | wipe 清零共享密钥、每个显式组密钥与所有
// 缓存的派生子密钥。调用方必须保证没有协程并发使用该密钥环；传输层在读写协程停止
// 后、持有密钥锁时调用。
func (k *frameKeyring) wipe() {
	if k == nil {
		return
	}
	zero(k.master)
	k.master = nil
	for group, secret := range k.groupSecrets {
		zero(secret)
		delete(k.groupSecrets, group)
	}
	k.groupSecrets = nil
	k.mu.Lock()
	for group, key := range k.derived {
		zero(key)
		delete(k.derived, group)
	}
	k.derived = nil
	k.mu.Unlock()
	k.identity.wipe()
	k.identity = nil
	k.perGroup = false
	k.wiped = true
}

// key returns the MAC key for one group. An explicit group secret wins; an
// unlisted group uses the shared secret directly in legacy mode or its HKDF
// subkey in group-bound mode. A group with neither fails closed with
// ErrKeyNotFound. | key 返回某个组的 MAC 密钥。显式组密钥优先；未列出的组在旧模式
// 直接使用共享密钥，在组绑定模式使用其 HKDF 子密钥。两者都没有的组以
// ErrKeyNotFound 直接拒绝。
func (k *frameKeyring) key(group GroupID) ([]byte, error) {
	if k == nil {
		return nil, nil
	}
	if k.wiped {
		return nil, errs.Detail(ErrKeyNotFound,
			"frame keyring is wiped | 帧密钥环已擦除")
	}
	if k.peerBound() {
		// A destination-free lookup cannot select a pairwise key. Failing closed
		// prevents an identity-enabled transport from silently using a shared key.
		// | 无目的方的查询无法选择成对密钥；失败关闭可防止启用身份的传输静默使用
		// 共享密钥。
		return nil, errs.Detail(ErrInvalidConfig,
			"peer identity requires a destination key | 对等身份需要目的方才能选择密钥")
	}
	if secret, ok := k.groupSecrets[group]; ok {
		return secret, nil
	}
	if len(k.master) == 0 {
		if !k.secured() {
			return nil, nil
		}
		return nil, errs.Detail(ErrKeyNotFound,
			"no frame key for group %d | 组 %d 没有帧密钥", group, group)
	}
	if !k.perGroup {
		return k.master, nil
	}
	return k.derive(group)
}

// checkGroup reports whether a frame for group can be authenticated before any
// queueing happens. Insecure and peer-bound transports allow every group
// because peer identity selects a pairwise key rather than a group key.
// Group-bound transports without a key for the group fail closed with
// ErrKeyNotFound. | checkGroup 在入队前报告某个组的帧能否被认证。不加密传输与对等
// 绑定传输允许所有组，因为对等身份按对端选择成对密钥而非组密钥。组绑定传输缺少该组
// 密钥时以 ErrKeyNotFound 直接拒绝。
func (k *frameKeyring) checkGroup(group GroupID) error {
	if k == nil {
		return nil
	}
	if k.wiped {
		return errs.Detail(ErrKeyNotFound,
			"frame keyring is wiped | 帧密钥环已擦除")
	}
	if !k.secured() {
		return nil
	}
	if k.peerBound() {
		// Peer identity selects a pairwise key for any group, so no group
		// secret or shared secret is required for queueing. | 对等身份可为任意组选择
		// 成对密钥，因此入队不需要组密钥或共享密钥。
		return nil
	}
	if _, ok := k.groupSecrets[group]; ok {
		return nil
	}
	if len(k.master) > 0 {
		return nil
	}
	return errs.Detail(ErrKeyNotFound,
		"no frame key for group %d | 组 %d 没有帧密钥", group, group)
}

// derive returns the cached HKDF-SHA256 subkey for one group. |
// derive 返回某个组缓存的 HKDF-SHA256 子密钥。
func (k *frameKeyring) derive(group GroupID) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if key, ok := k.derived[group]; ok {
		return key, nil
	}
	info := groupKeyInfoPrefix + strconv.FormatUint(uint64(group), 10)
	key, err := hkdf.Key(sha256.New, k.master, nil, info, sha256.Size)
	if err != nil {
		return nil, errs.Wrap(err, ErrInvalidConfig)
	}
	if len(k.derived) >= maxDerivedGroupKeys {
		// Reset instead of evicting one entry: the map stays bounded and a
		// legitimate cluster has far fewer groups than the bound. | 直接重置而非
		// 逐项淘汰：map 保持有界，而真实集群的组数远低于该上限。
		k.derived = make(map[GroupID][]byte, 8)
	}
	k.derived[group] = key
	return key, nil
}

// keyForFrame selects the MAC key for an encoded frame. The group ID used for
// version 2 frames is read from the unauthenticated header and is only trusted
// after the HMAC over the whole header and payload verifies. The function
// rejects mixed configurations explicitly so a legacy and a per-group peer can
// never silently reinterpret each other's frames. | keyForFrame 为已编码帧选择
// MAC 密钥。版本 2 帧的组 ID 来自尚未认证的帧头，只有在覆盖整个帧头与负载的 HMAC
// 校验通过后才可信。该函数显式拒绝混合配置，使旧对端与按组对端永远不会静默地重新
// 解释彼此的帧。
func (k *frameKeyring) keyForFrame(frame []byte) ([]byte, error) {
	meta, err := parseFrameMeta(frame)
	if err != nil {
		return nil, err
	}
	if k != nil && k.wiped {
		return nil, errs.Detail(ErrKeyNotFound,
			"frame keyring is wiped | 帧密钥环已擦除")
	}
	if k.peerBound() {
		if meta.version != httpFrameVersionPeerKey {
			return nil, errs.Detail(ErrCorrupt,
				"peer identity requires frame version %d, got %d",
				httpFrameVersionPeerKey, meta.version)
		}
		if meta.dest != k.identity.local {
			return nil, errs.Detail(ErrCorrupt,
				"frame destination %d is not local node %d | 帧目的方 %d 不是本地节点 %d",
				uint64(meta.dest), uint64(k.identity.local), uint64(meta.dest), uint64(k.identity.local))
		}
		return k.identity.key(meta.sender, meta.group, meta.epoch)
	}
	if meta.version == httpFrameVersionPeerKey {
		return nil, errs.Detail(ErrUnsupported,
			"frame version %d requires PeerIdentity | 帧版本 %d 需要 PeerIdentity",
			httpFrameVersionPeerKey, httpFrameVersionPeerKey)
	}
	if k.groupBound() && !k.secured() {
		return nil, errs.Detail(ErrInvalidConfig, "per-group frame keys require a shared secret")
	}
	if !k.secured() {
		if meta.version != httpFrameVersionLegacy {
			return nil, errs.Detail(ErrCorrupt, "frame version %d requires per-group keys", meta.version)
		}
		return nil, nil
	}
	if k.perGroup {
		if meta.version != httpFrameVersionGroupKey {
			return nil, errs.Detail(ErrCorrupt,
				"per-group keys require frame version %d, got %d",
				httpFrameVersionGroupKey, meta.version)
		}
		return k.key(meta.group)
	}
	if meta.version != httpFrameVersionLegacy {
		return nil, errs.Detail(ErrCorrupt,
			"frame version %d requires DerivePerGroupKeys", meta.version)
	}
	return k.master, nil
}

// keyForOutboundFrame selects the MAC key for a frame this transport is about
// to send. With peer identity it requires the authenticated sender to be the
// local node and derives the pairwise key for the destination; inbound key
// selection (keyForFrame) requires the destination to be local instead. |
// keyForOutboundFrame 为本传输即将发送的帧选择 MAC 密钥。启用对等身份时要求被认证
// 发送方是本地节点，并按目的方派生密钥；入站选键（keyForFrame）则要求目的方是本地。
func (k *frameKeyring) keyForOutboundFrame(frame []byte) ([]byte, error) {
	if k == nil || !k.peerBound() {
		return k.keyForFrame(frame)
	}
	meta, err := parseFrameMeta(frame)
	if err != nil {
		return nil, err
	}
	if k.wiped {
		return nil, errs.Detail(ErrKeyNotFound, "frame keyring is wiped | 帧密钥环已擦除")
	}
	if meta.version != httpFrameVersionPeerKey {
		return nil, errs.Detail(ErrCorrupt,
			"peer identity requires frame version %d, got %d",
			httpFrameVersionPeerKey, meta.version)
	}
	if meta.sender != k.identity.local {
		return nil, errs.Detail(ErrCorrupt,
			"outbound frame sender %d is not local node %d | 出站帧发送方 %d 不是本地节点 %d",
			uint64(meta.sender), uint64(k.identity.local), uint64(meta.sender), uint64(k.identity.local))
	}
	return k.identity.key(meta.dest, meta.group, meta.epoch)
}

// frameWatermark is the highest accepted counter for one sender incarnation. |
// frameWatermark 是一个发送方 incarnation 已接受的最高计数器。
type frameWatermark struct {
	timestamp   int64
	counter     uint64
	incarnation uint64
	set         bool
}

// replayGuard enforces the freshness window and counter monotonicity per
// sender incarnation. State is O(1) per sender plus a small retired-incarnation
// ring, so a sender restart cannot be confused with a replay and a clock step
// can never lower the ordering watermark.
//
// State is per transport instance and keyed by the claimed sender ID. A member
// that runs one TCP, HTTP and RDMA transport keeps three independent guards and
// three independent counter sequences, which is correct because each transport
// is a separate receive path. Two different processes must not send on the same
// transport under one NodeID with FrameMaxAge enabled: their incarnation IDs
// would retire each other's watermarks. A stream connection additionally binds
// the first frame's sender (see streamTransport.readLoop), so a single
// connection cannot switch identities. | replayGuard 按发送方 incarnation 强制
// 新鲜度窗口与计数器单调性。每个发送方 O(1) 状态加一个小的旧 incarnation 环，使
// 发送方重启不会被误判为重放，时钟回拨也不会降低顺序水位。
//
// 状态按传输实例隔离并以声明的发送方 ID 为键。同一成员运行 TCP、HTTP 与 RDMA
// 三个传输时各有独立守卫与独立计数器序列，这是正确的，因为每条传输是独立的接收
// 路径。启用 FrameMaxAge 时，不得有两个不同进程在同一传输上使用同一 NodeID 发送：
// 它们的 incarnation 会互相淘汰对方的水位。流式连接还会把首帧的发送方绑定到连接
// （见 streamTransport.readLoop），因此单条连接不能在帧之间切换身份。
type replayGuard struct {
	mu      sync.Mutex
	maxAge  time.Duration
	now     func() time.Time
	peers   map[NodeID]frameWatermark
	retired map[NodeID][]uint64
}

// newIncarnation returns a non-zero incarnation ID for a transport process. |
// newIncarnation 为传输进程返回非零 incarnation ID。
func newIncarnation() uint64 {
	v := fastrand()
	if v == 0 {
		v = 1
	}
	return v
}

// newReplayGuard returns a guard for a positive acceptance window. |
// newReplayGuard 为正值接受窗口返回守卫。
func newReplayGuard(maxAge time.Duration) *replayGuard {
	return &replayGuard{
		maxAge:  maxAge,
		now:     time.Now,
		peers:   make(map[NodeID]frameWatermark),
		retired: make(map[NodeID][]uint64),
	}
}

// accept reports whether a frame is fresh and newer than the sender's current
// incarnation watermark. | accept 报告帧是否新鲜且比发送方当前 incarnation 的水位
// 更新。
func (g *replayGuard) accept(id NodeID, auth *frameAuth) bool {
	if g == nil || g.maxAge <= 0 || auth == nil || id == 0 ||
		auth.timestamp <= 0 || auth.counter == 0 || auth.incarnation == 0 {
		return false
	}
	now := g.now().UnixNano()
	window := int64(g.maxAge)
	if auth.timestamp > now+window || auth.timestamp < now-window {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	last, exists := g.peers[id]
	if !exists {
		g.insertLocked(id, frameWatermark{
			timestamp: auth.timestamp, counter: auth.counter,
			incarnation: auth.incarnation, set: true,
		})
		return true
	}
	if auth.incarnation == last.incarnation {
		if auth.counter <= last.counter {
			return false
		}
		last.counter = auth.counter
		if auth.timestamp > last.timestamp {
			last.timestamp = auth.timestamp
		}
		g.peers[id] = last
		return true
	}
	if g.retiredLocked(id, auth.incarnation) {
		return false
	}
	g.rememberLocked(id, last.incarnation)
	g.peers[id] = frameWatermark{
		timestamp: auth.timestamp, counter: auth.counter,
		incarnation: auth.incarnation, set: true,
	}
	return true
}

// retiredLocked reports whether an incarnation was already superseded. |
// retiredLocked 报告 incarnation 是否已被取代。
func (g *replayGuard) retiredLocked(id NodeID, incarnation uint64) bool {
	for _, old := range g.retired[id] {
		if old == incarnation {
			return true
		}
	}
	return false
}

// rememberLocked records a superseded incarnation with a bounded ring. |
// rememberLocked 用有界环记录被取代的 incarnation。
func (g *replayGuard) rememberLocked(id NodeID, incarnation uint64) {
	old := g.retired[id]
	old = append(old, incarnation)
	if len(old) > maxRetiredInvocations {
		old = old[len(old)-maxRetiredInvocations:]
	}
	g.retired[id] = old
}

// insertLocked inserts a new sender and evicts one entry when the bound is
// reached. | insertLocked 插入新发送方，达到上限时淘汰一个条目。
func (g *replayGuard) insertLocked(id NodeID, mark frameWatermark) {
	if len(g.peers) >= maxReplayPeers {
		for key := range g.peers {
			delete(g.peers, key)
			delete(g.retired, key)
			break
		}
	}
	g.peers[id] = mark
}
