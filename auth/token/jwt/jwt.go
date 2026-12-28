package jwt

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/shibingli/ydx/errs"
)

// Alg is a JWS algorithm name as it appears in the "alg" header parameter. | Alg 是出现在 "alg" 头部参数中的 JWS 算法名。
type Alg string

// The supported JWS algorithms; "none" is deliberately absent. | 受支持的 JWS 算法；有意不包含 "none"。
const (
	HS256 Alg = "HS256" // HMAC using SHA-256 | 使用 SHA-256 的 HMAC
	HS384 Alg = "HS384" // HMAC using SHA-384 | 使用 SHA-384 的 HMAC
	HS512 Alg = "HS512" // HMAC using SHA-512 | 使用 SHA-512 的 HMAC

	RS256 Alg = "RS256" // RSASSA-PKCS1-v1_5 using SHA-256 | 使用 SHA-256 的 RSASSA-PKCS1-v1_5
	RS384 Alg = "RS384" // RSASSA-PKCS1-v1_5 using SHA-384 | 使用 SHA-384 的 RSASSA-PKCS1-v1_5
	RS512 Alg = "RS512" // RSASSA-PKCS1-v1_5 using SHA-512 | 使用 SHA-512 的 RSASSA-PKCS1-v1_5

	PS256 Alg = "PS256" // RSASSA-PSS using SHA-256 | 使用 SHA-256 的 RSASSA-PSS
	PS384 Alg = "PS384" // RSASSA-PSS using SHA-384 | 使用 SHA-384 的 RSASSA-PSS
	PS512 Alg = "PS512" // RSASSA-PSS using SHA-512 | 使用 SHA-512 的 RSASSA-PSS

	ES256 Alg = "ES256" // ECDSA using P-256 and SHA-256 | 使用 P-256 与 SHA-256 的 ECDSA
	ES384 Alg = "ES384" // ECDSA using P-384 and SHA-384 | 使用 P-384 与 SHA-384 的 ECDSA
	ES512 Alg = "ES512" // ECDSA using P-521 and SHA-512 | 使用 P-521 与 SHA-512 的 ECDSA

	EdDSA Alg = "EdDSA" // Ed25519 | Ed25519
)

// The declared sentinels of this package. | 本包的哨兵错误声明。
//
// Every failure path returns one of them, either directly or through errs.Detail / errs.Wrap, so callers can
// classify failures with errors.Is instead of matching message text. | 所有失败路径都返回其中之一，
// 直接返回或经由 errs.Detail / errs.Wrap 包装，因此调用方可用 errors.Is 分类失败，而无需匹配文案。
var (
	// ErrMalformed reports a token that is not a well-formed compact JWS, or whose JSON is not well formed. | ErrMalformed 表示 token 不是结构良好的紧凑 JWS，或其 JSON 结构非法。
	ErrMalformed = errs.New("jwt: malformed token | jwt：令牌格式非法")
	// ErrSignatureInvalid reports that the signature did not verify, or that the key family does not match the algorithm. | ErrSignatureInvalid 表示签名校验未通过，或密钥族与算法不匹配。
	ErrSignatureInvalid = errs.New("jwt: invalid signature | jwt：签名校验失败")
	// ErrWeakKey reports an HMAC secret shorter than the algorithm's hash output (RFC 7518 §3.2) or
	// an RSA key whose modulus is smaller than 2048 bits (RFC 7518 §3.3 and §4.3). | ErrWeakKey
	// 表示 HMAC 密钥短于算法哈希输出（RFC 7518 §3.2），或 RSA 密钥模数小于 2048 位
	// （RFC 7518 §3.3 与 §4.3）。
	ErrWeakKey = errs.New("jwt: HMAC key is too short | jwt：HMAC 密钥过短")
	// ErrTokenExpired reports an exp claim in the past, beyond the leeway. | ErrTokenExpired 表示 exp 声明位于过去，且超出容差。
	ErrTokenExpired = errs.New("jwt: token expired | jwt：令牌已过期")
	// ErrTokenNotValidYet reports an nbf claim in the future, beyond the leeway. | ErrTokenNotValidYet 表示 nbf 声明位于未来，且超出容差。
	ErrTokenNotValidYet = errs.New("jwt: token not valid yet | jwt：令牌尚未生效")
	// ErrTokenUsedBeforeIssued reports an iat claim in the future, beyond the leeway. | ErrTokenUsedBeforeIssued 表示 iat 声明位于未来，且超出容差。
	ErrTokenUsedBeforeIssued = errs.New("jwt: token used before issued | jwt：令牌在签发时间之前被使用")
	// ErrAlgNotAllowed reports an alg header that is unsupported, unknown, or outside the allow list. | ErrAlgNotAllowed 表示 alg 头部不受支持、未知，或不在白名单内。
	ErrAlgNotAllowed = errs.New("jwt: algorithm not allowed | jwt：算法不被允许")
	// ErrIssuerMismatch reports an iss claim that differs from the expected issuer. | ErrIssuerMismatch 表示 iss 声明与期望的签发方不一致。
	ErrIssuerMismatch = errs.New("jwt: issuer mismatch | jwt：签发方不匹配")
	// ErrAudienceMismatch reports an aud claim that does not contain the expected audience. | ErrAudienceMismatch 表示 aud 声明不包含期望的受众。
	ErrAudienceMismatch = errs.New("jwt: audience mismatch | jwt：受众不匹配")
	// ErrMissingExp reports a token without an exp claim while ParseOptions.RequireExp is set. | ErrMissingExp 表示已开启 ParseOptions.RequireExp 但 token 缺少 exp 声明。
	ErrMissingExp = errs.New("jwt: missing exp claim | jwt：缺少 exp 声明")
	// ErrMissingIssuedAt reports a token without an iat claim while ParseOptions.RequireIssuedAt is set. | ErrMissingIssuedAt 表示已开启 ParseOptions.RequireIssuedAt 但 token 缺少 iat 声明。
	ErrMissingIssuedAt = errs.New("jwt: missing iat claim | jwt：缺少 iat 声明")
	// ErrClaimNotFound reports a claim that an accessor could not find. | ErrClaimNotFound 表示访问器找不到该声明。
	ErrClaimNotFound = errs.New("jwt: claim not found | jwt：声明不存在")
	// ErrInvalidClaims reports claims that jsonx cannot serialize. | ErrInvalidClaims 表示 jsonx 无法序列化的声明。
	ErrInvalidClaims = errs.New("jwt: claims cannot be encoded | jwt：声明无法编码")
	// ErrInvalidHeader reports SignOptions.Header entries that would produce a header Parse rejects,
	// currently the unsupported crit and b64 extensions. | ErrInvalidHeader 表示 SignOptions.Header
	// 会产生 Parse 拒绝的头部，目前是尚未支持的 crit 与 b64 扩展。
	ErrInvalidHeader = errs.New("jwt: invalid header | jwt：头部无效")
	// ErrTokenNotFound reports that the middleware found no token at the configured lookup location. | ErrTokenNotFound 表示中间件在配置的提取位置没有找到 token。
	ErrTokenNotFound = errs.New("jwt: token not found | jwt：未找到令牌")
	// ErrNoKeyFunc reports a nil KeyFunc. | ErrNoKeyFunc 表示 KeyFunc 为空。
	ErrNoKeyFunc = errs.New("jwt: nil key function | jwt：密钥函数为空")
	// ErrBadTokenLookup reports a malformed TokenLookup specification. | ErrBadTokenLookup 表示 TokenLookup 配置非法。
	ErrBadTokenLookup = errs.New("jwt: invalid token lookup | jwt：令牌提取配置非法")
	// ErrTokenTooLarge reports a compact token longer than ParseOptions.MaxTokenSize. | ErrTokenTooLarge
	// 表示紧凑 token 超过 ParseOptions.MaxTokenSize。
	ErrTokenTooLarge = errs.New("jwt: token is too large | jwt：令牌过大")
)

// DefaultMaxTokenSize is the default ParseOptions.MaxTokenSize: one mebibyte. Real-world compact
// tokens are a few kibibytes at most, so this bound rejects hostile input before it drives large
// base64url decodes and JSON scans without constraining legitimate tokens. | DefaultMaxTokenSize 是
// ParseOptions.MaxTokenSize 的默认值：1 MiB。真实紧凑 token 至多几 KiB，因此该上限能在恶意输入
// 触发大量 base64url 解码与 JSON 扫描之前将其拒绝，同时不限制合法 token。
const DefaultMaxTokenSize = 1 << 20

// supported reports whether a is one of the algorithms this package implements. | supported 报告 a 是否为本包实现的算法之一。
func supported(a Alg) bool {
	switch a {
	case HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA:
		return true
	}
	return false
}

// Header is the decoded JOSE header of a token. | Header 是 token 解码后的 JOSE 头部。
type Header struct {
	// Extra holds the string-valued header parameters other than alg, typ and kid; it is nil when there is none. | Extra 保存 alg、typ、kid 之外取值为字符串的头部参数；没有时该字段为 nil。
	Extra map[string]string
	// Alg is the "alg" parameter. | Alg 是 "alg" 参数。
	Alg Alg
	// Typ is the "typ" parameter; it is informational and never validated. | Typ 是 "typ" 参数；它仅供参考，从不参与校验。
	Typ string
	// Kid is the "kid" parameter, handed to KeyFunc so that keys can rotate. | Kid 是 "kid" 参数，会交给 KeyFunc 以支持密钥轮换。
	Kid string
}

// KeyFunc resolves the verification key of a token from its header. | KeyFunc 依据 token 头部为其解析出校验密钥。
//
// The returned key must be []byte or string for HSxxx, *rsa.PublicKey for RSxxx and PSxxx, *ecdsa.PublicKey
// for ESxxx, and ed25519.PublicKey for EdDSA; any other type is refused with ErrSignatureInvalid.
// A private key of the matching family (*rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey) is also
// accepted and only its public half is used, so one key value can serve both Sign and Parse. | HSxxx 必须返回
// []byte 或 string，RSxxx 与 PSxxx 必须返回 *rsa.PublicKey，ESxxx 必须返回 *ecdsa.PublicKey，
// EdDSA 必须返回 ed25519.PublicKey；其它类型一律以 ErrSignatureInvalid 拒绝。匹配族的私钥
// （*rsa.PrivateKey、*ecdsa.PrivateKey、ed25519.PrivateKey）同样被接受，且只使用其公钥部分，因此同一个
// 密钥取值可同时服务 Sign 与 Parse。
//
// An error returned here is propagated unchanged by Parse, so a caller keeps errors.Is on its own sentinels. | 此处返回的错误会被 Parse 原样透出，调用方仍可用 errors.Is 判定自己的哨兵。
//
// Performance note: returning a []byte or string literal from a closure boxes it into a fresh interface
// value on every call, which adds one allocation to every verification. Store the key in an `any` field
// (or return a pointer) and hand that value back unchanged. | 性能提示：在闭包里返回 []byte 或字符串字面量
// 会在每次调用时把它装箱成新的接口值，从而给每次验签增加一次分配。应把密钥存放在 `any` 字段中
// （或返回指针），并原样交回该值。
type KeyFunc func(header Header) (any, error)

// ParseOptions controls verification. | ParseOptions 控制校验行为。
type ParseOptions struct {
	// Now overrides the clock; it lets tests run deterministically. | Now 用于替换时钟，便于实现确定性测试。
	Now func() time.Time
	// Issuer, when non-empty, must equal the iss claim. | Issuer 非空时必须与 iss 声明相等。
	//
	// Issuer and Issuers are combined: when either yields a non-empty expected issuer, iss must
	// equal Issuer or one of the non-empty entries of Issuers. | Issuer 与 Issuers 会合并：只要两者
	// 之一给出非空的期望签发方，iss 就必须等于 Issuer 或 Issuers 中的某个非空条目。
	Issuer string
	// Issuers, when it contains a non-empty entry, must contain the iss claim; the token passes
	// when iss equals any one entry. Empty entries are ignored. | Issuers 含非空条目时必须包含
	// iss 声明；iss 等于任意一个条目即通过。空条目会被忽略。
	Issuers []string
	// Audience, when non-empty, must be contained in the aud claim. | Audience 非空时必须包含于 aud 声明。
	//
	// Audience and Audiences are combined: when either yields a non-empty expected audience, the
	// token aud must contain Audience or at least one non-empty entry of Audiences. | Audience 与
	// Audiences 会合并：只要两者之一给出非空的期望受众，token 的 aud 就必须包含 Audience 或
	// Audiences 中的至少一个非空条目。
	Audience string
	// Audiences, when it contains a non-empty entry, must have at least one entry contained in
	// the token aud claim. Empty entries are ignored. | Audiences 含非空条目时，其中至少一个条目
	// 必须包含于 token 的 aud 声明。空条目会被忽略。
	Audiences []string
	// ValidAlgs restricts the accepted algorithms; nil means every supported algorithm. | ValidAlgs 限定可接受的算法；nil 表示全部受支持的算法。
	//
	// Setting it is recommended: the allow list is the first line of defence against algorithm confusion. | 建议显式设置：
	// 白名单是抵御算法混淆攻击的第一道防线。
	ValidAlgs []Alg
	// Leeway is the tolerance applied to exp, nbf and iat to absorb clock skew. | Leeway 是施加于
	// exp、nbf 与 iat 的容差，用于吸收时钟漂移。
	Leeway time.Duration
	// RequireExp rejects a token without an exp claim. | RequireExp 拒绝缺少 exp 声明的 token。
	RequireExp bool
	// ValidateIssuedAt rejects an iat claim later than Now plus Leeway. A token without iat
	// passes this check; combine it with RequireIssuedAt to demand the claim. | ValidateIssuedAt
	// 拒绝晚于 Now 加 Leeway 的 iat 声明。缺少 iat 的 token 通过该检查；如需强制该声明，请同时
	// 设置 RequireIssuedAt。
	ValidateIssuedAt bool
	// RequireIssuedAt rejects a token without a valid iat claim and implies ValidateIssuedAt, so
	// a future iat is rejected as well. | RequireIssuedAt 拒绝缺少合法 iat 声明的 token，并隐含
	// ValidateIssuedAt，因此未来的 iat 同样会被拒绝。
	RequireIssuedAt bool
	// RequireLowS rejects ECDSA signatures whose s half exceeds half the curve order, the
	// non-canonical high-S form. It applies to ES256, ES384 and ES512 only. | RequireLowS 拒绝
	// s 半值超过曲线阶一半的 ECDSA 签名，即非规范的高 S 形式。仅对 ES256、ES384 与 ES512 生效。
	RequireLowS bool
	// MaxTokenSize caps the compact token length in bytes; zero uses DefaultMaxTokenSize. A negative
	// value is also treated as the default. | MaxTokenSize 限制紧凑 token 的字节长度；零值使用
	// DefaultMaxTokenSize，负值同样按默认值处理。
	MaxTokenSize int
}

// Token is a verified token. | Token 是一个已通过校验的 token。
//
// Callers that do not call Release may retain a Token indefinitely. Release is an opt-in fast path:
// it returns the Token to an internal pool so the next Parse on the same P can reuse its storage,
// which keeps the per-request path allocation-free under high concurrency. | 不调用 Release 的调用方
// 可以无限期持有 Token。Release 是可选的快速路径：它把 Token 归还内部池，使同一 P 上的下一次
// Parse 复用其存储，从而让高并发下的每请求路径保持零分配。
type Token struct {
	// Header is the decoded JOSE header. | Header 是解码后的 JOSE 头部。
	Header Header
	// Claims is the read-only view over the payload. | Claims 是载荷的只读视图。
	Claims Claims
	// Signature is the raw signature bytes. | Signature 是原始签名字节。
	Signature []byte

	// data owns the payload, signature, kid and typ bytes referenced above; it survives pool reuse. | data
	// 持有上面引用的载荷、签名、kid 与 typ 字节，并在池复用间保留。
	data []byte
	// released is 1 once the token has been returned to the pool. | released 在 token 归还池后置 1。
	released uint32
}

// tokenPool recycles Tokens for callers that use Release. | tokenPool 为使用 Release 的调用方回收 Token。
var tokenPool = sync.Pool{New: func() any { return new(Token) }}

// tokenDataRetainLimit bounds the storage a released Token may keep for reuse; a one-off huge
// token does not pin its buffer in the pool. | tokenDataRetainLimit 限制已释放 Token 为复用而保留的
// 存储；一次性的超大 token 不会把缓冲长期钉在池中。
const tokenDataRetainLimit = 64 << 10

// Release returns the Token to the internal pool, if the caller opted into reuse. | Release 把 Token
// 归还内部池（前提是调用方选择复用）。
//
// After Release the Token and every string or slice obtained from it must not be used again: a later
// Parse may overwrite its storage. A caller that retains the Token (or its Header.Kid, Header.Typ,
// Claims.Raw or Signature) beyond the current request must not call Release. Release is idempotent
// and nil-safe. | 调用 Release 后，不得再使用该 Token 及其派生的任何字符串或切片：后续 Parse 可能
// 覆盖其存储。若调用方需要在当前请求结束后继续持有 Token（或其 Header.Kid、Header.Typ、
// Claims.Raw、Signature），则不得调用 Release。Release 幂等且对 nil 安全。
func (t *Token) Release() {
	if t == nil || !atomic.CompareAndSwapUint32(&t.released, 0, 1) {
		return
	}
	t.Header = Header{}
	t.Claims = Claims{}
	t.Signature = nil
	if cap(t.data) > tokenDataRetainLimit {
		t.data = nil
	}
	tokenPool.Put(t)
}

// unsafeString returns s as a string backed by b without copying. b must never be mutated while the
// string is reachable; Token.data is only rewritten after Release, which invalidates all such strings. | unsafeString
// 返回由 b 支撑、不复制内容的字符串。字符串可达期间绝不能修改 b；Token.data 只在 Release 之后
// 重写，而 Release 会使所有这类字符串失效。
func unsafeString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// Parse verifies token and validates its registered claims. | Parse 校验 token 并验证其登记声明。
//
// The compact serialization is split on its two dots; the JOSE header is decoded into a pooled buffer and
// scanned for alg / typ / kid, and the payload is scanned for the registered claims without ever becoming a
// map. The signature is verified on the raw signing input, that is the exact "header.payload" bytes of the
// token. | 紧凑序列化按其两个点号切分；头部解码进池化缓冲并扫描出 alg / typ / kid，
// 载荷直接扫描登记声明而绝不构造 map；签名则在原始 signing input（即 token 中 "header.payload" 的原始字节）上校验。
//
// The order of the checks is deliberate | 各项检查的顺序是刻意安排的：
//
//  1. the header must be well formed and its alg must be supported and allowed, | 头部必须结构良好，且 alg 必须受支持并落在白名单内；
//  2. the payload must be a well-formed JSON object, | 载荷必须是结构良好的 JSON 对象；
//  3. only then is the key requested and the signature verified, | 此后才索取密钥并校验签名；
//  4. only then are exp / nbf / iat / iss / aud validated, because an unverified claim must never influence a
//     decision. | 最后才校验 exp / nbf / iat / iss / aud，因为未经校验的声明绝不应影响任何判定。
func Parse(token string, keyFn KeyFunc, o ParseOptions) (*Token, error) {
	if keyFn == nil {
		return nil, ErrNoKeyFunc
	}
	token = strings.TrimSpace(token)
	// Bound the input before any base64url decoding or JSON scanning. | 在基 64url 解码或 JSON 扫描
	// 之前先限制输入长度。
	maxSize := o.MaxTokenSize
	if maxSize <= 0 {
		maxSize = DefaultMaxTokenSize
	}
	if len(token) > maxSize {
		return nil, errs.Detail(ErrTokenTooLarge, "token is %[1]d bytes, limit is %[2]d | token 为 %[1]d 字节，上限为 %[2]d", len(token), maxSize)
	}

	first := strings.IndexByte(token, '.')
	if first < 0 {
		return nil, errs.Detail(ErrMalformed, "missing payload separator | 缺少载荷段分隔符")
	}
	rest := token[first+1:]
	second := strings.IndexByte(rest, '.')
	if second < 0 {
		return nil, errs.Detail(ErrMalformed, "missing signature separator | 缺少签名段分隔符")
	}
	if strings.IndexByte(rest[second+1:], '.') >= 0 {
		return nil, errs.Detail(ErrMalformed, "too many segments | 段数过多")
	}
	payloadSeg, sigSeg := rest[:second], rest[second+1:]

	s := getScratch()
	defer putScratch(s)

	// Step 1: header structure and algorithm. | 第一步：头部结构与算法。
	if !decodeSegment(s, &s.header, token[:first]) {
		return nil, errs.Detail(ErrMalformed, "header is not base64url | 头部不是 base64url")
	}
	var hf headerFields
	if err := scanHeader(s.header, &hf); err != nil {
		return nil, err
	}
	// A hostile token must not be able to pick its own algorithm, so the allow list is enforced before any
	// key material is requested. | 恶意 token 不得自行选择算法，因此白名单在任何密钥材料被索取之前强制执行。
	if !algAllowed(o.ValidAlgs, hf.alg) {
		return nil, errs.Detail(ErrAlgNotAllowed, "alg=%[1]q | 算法=%[1]q", string(hf.alg))
	}
	if payloadSeg == "" {
		return nil, errs.Detail(ErrMalformed, "empty payload segment | 载荷段为空")
	}
	if sigSeg == "" {
		return nil, errs.Detail(ErrMalformed, "empty signature segment | 签名段为空")
	}

	// Step 2: payload structure. | 第二步：载荷结构。
	if !decodeSegment(s, &s.payload, payloadSeg) {
		return nil, errs.Detail(ErrMalformed, "payload is not base64url | 载荷不是 base64url")
	}
	var fields claimFields
	if !scanRegistered(s.payload, &fields) {
		return nil, errs.Detail(ErrMalformed, "payload is not a JSON object | 载荷不是 JSON 对象")
	}
	if !decodeSegment(s, &s.sig, sigSeg) {
		return nil, errs.Detail(ErrMalformed, "signature is not base64url | 签名不是 base64url")
	}

	// Acquire the Token before KeyFunc so Header.Kid and Header.Typ can point at token-owned storage
	// instead of allocating. One capacity calculation keeps a fresh token at a single data allocation;
	// a released token reuses its buffer and allocates nothing. A failed Parse drops the Token rather
	// than pooling it, so a KeyFunc that retains the header strings can never observe another request's
	// bytes. | 在 KeyFunc 之前取得 Token，使 Header.Kid 与 Header.Typ 指向 token 自有存储而不是另行
	// 分配。一次容量计算使新 token 只产生一次数据分配；已释放的 token 复用缓冲，零分配。失败的
	// Parse 会丢弃 Token 而不归还池，因此即使 KeyFunc 保留了头部字符串，也绝不会看到其他请求的字节。
	t := tokenPool.Get().(*Token)
	t.Header, t.Claims, t.Signature = Header{}, Claims{}, nil
	need := len(s.payload) + len(s.sig) + len(hf.kidRaw) + len(hf.typRaw)
	if cap(t.data) < need {
		t.data = make([]byte, 0, need)
	}
	data := t.data[:0]
	kidStart := len(data)
	data, _ = appendJSONString(data, hf.kidRaw)
	kidEnd := len(data)
	typStart := len(data)
	data, _ = appendJSONString(data, hf.typRaw)
	typEnd := len(data)
	hdr := Header{
		Alg:   hf.alg,
		Typ:   unsafeString(data[typStart:typEnd]),
		Kid:   unsafeString(data[kidStart:kidEnd]),
		Extra: hf.extra,
	}

	// Step 3: key resolution and signature. | 第三步：密钥解析与签名校验。
	key, err := keyFn(hdr)
	if err != nil {
		return nil, err
	}
	// The signing input is copied into a pooled buffer with append(dst, string...) so that no intermediate
	// []byte conversion happens; the bytes are the ones from the token, unchanged. | 签名输入通过
	// append(dst, string...) 拷入池化缓冲，不产生中间的 []byte 转换；其字节与 token 中的完全一致。
	s.input = append(s.input[:0], token[:first+1+second]...)
	if !verify(hdr.Alg, key, s.input, s.sig, s, o.RequireLowS) {
		return nil, ErrSignatureInvalid
	}

	// Step 4: registered claims. | 第四步：登记声明。
	if err := checkRegistered(&fields, o); err != nil {
		return nil, err
	}

	// Everything verified: append the payload and signature after the header strings. Both views are
	// capped so that append by a caller can never reach into another region. | 全部校验通过：把载荷与
	// 签名追加到头部字符串之后。两个视图都做了容量限制，调用方 append 时绝不会写进其它区域。
	payloadStart := len(data)
	data = append(data, s.payload...)
	sigStart := len(data)
	data = append(data, s.sig...)
	t.data = data
	t.Header = hdr
	t.Claims = Claims{raw: data[payloadStart:sigStart:sigStart]}
	t.Signature = data[sigStart:]
	atomic.StoreUint32(&t.released, 0)
	return t, nil
}

// algAllowed reports whether alg passes the allow list; an empty list allows every supported algorithm. | algAllowed 报告 alg 是否通过白名单；空列表表示允许全部受支持的算法。
func algAllowed(valid []Alg, alg Alg) bool {
	if len(valid) == 0 {
		return true
	}
	for _, a := range valid {
		if a == alg {
			return true
		}
	}
	return false
}
