package wsfed

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/saml"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/xml"
)

// Default STS paths and lifetimes. | 默认 STS 路径与生命周期。
const (
	defaultSignInPath   = "/wsfed/signin"
	defaultSignOutPath  = "/wsfed/signout"
	defaultMetadataPath = "/wsfed/metadata"
)

// Authenticator resolves the browser user for a sign-in request. request is nil during sign-out. |
// Authenticator 为登录请求解析浏览器用户。登出期间 request 为 nil。
//
// The interface is transport-agnostic. HTTP adapters in auth/router/protocol/wsfed supply the
// request and response to authenticators that need them. | 该接口与传输无关。需要请求与响应的认证器由
// auth/router/protocol/wsfed 中的 HTTP 适配器提供。
type Authenticator interface {
	// Authenticate returns the current principal or ErrLoginRequired. | Authenticate 返回当前主体或
	// ErrLoginRequired。
	Authenticate(ctx context.Context, request *SignInRequest) (*auth.Principal, error)
}

// AuthenticatorFunc adapts a function to Authenticator. | AuthenticatorFunc 把函数适配为 Authenticator。
type AuthenticatorFunc func(ctx context.Context, request *SignInRequest) (*auth.Principal, error)

// Authenticate calls f. | Authenticate 调用 f。
func (f AuthenticatorFunc) Authenticate(ctx context.Context, request *SignInRequest) (*auth.Principal, error) {
	if f == nil {
		return nil, ErrLoginRequired
	}
	return f(ctx, request)
}

// RealmResolver validates a relying party realm and may return a canonical reply URL. | RealmResolver
// 校验依赖方领域，并可返回规范回复 URL。
type RealmResolver interface {
	// ResolveRealm validates realm and replyURL and returns the reply URL to use. | ResolveRealm 校验
	// realm 与 replyURL 并返回使用的回复 URL。
	ResolveRealm(ctx context.Context, realm, replyURL string) (string, error)
}

// RealmResolverFunc adapts a function to RealmResolver. | RealmResolverFunc 把函数适配为 RealmResolver。
type RealmResolverFunc func(ctx context.Context, realm, replyURL string) (string, error)

// ResolveRealm calls f. | ResolveRealm 调用 f。
func (f RealmResolverFunc) ResolveRealm(ctx context.Context, realm, replyURL string) (string, error) {
	if f == nil {
		return replyURL, nil
	}
	return f(ctx, realm, replyURL)
}

// JWTIssuer issues JWT tokens for a principal. | JWTIssuer 为主体签发 JWT 令牌。
type JWTIssuer interface {
	// IssueJWT returns a signed JWT and its expiry. | IssueJWT 返回已签名 JWT 及其过期时间。
	IssueJWT(ctx context.Context, principal *auth.Principal, audience string, ttl time.Duration) (string, time.Time, error)
}

// JWTIssuerFunc adapts a function to JWTIssuer. | JWTIssuerFunc 把函数适配为 JWTIssuer。
type JWTIssuerFunc func(ctx context.Context, principal *auth.Principal, audience string, ttl time.Duration) (string, time.Time, error)

// IssueJWT calls f. | IssueJWT 调用 f。
func (f JWTIssuerFunc) IssueJWT(ctx context.Context, principal *auth.Principal, audience string, ttl time.Duration) (string, time.Time, error) {
	if f == nil {
		return "", time.Time{}, errs.Detail(ErrUnsupported, "JWT issuer is not configured | 未配置 JWT 签发器")
	}
	return f(ctx, principal, audience, ttl)
}

// STSConfig configures a WS-Federation security token service. | STSConfig 配置 WS-Federation 安全令牌服务。
type STSConfig struct {
	// Authenticator resolves the current browser user. | Authenticator 解析当前浏览器用户。
	Authenticator Authenticator
	// AttributeMapper maps the principal to assertion attributes. | AttributeMapper 把主体映射为断言属性。
	AttributeMapper saml.AttributeMapper
	// Signer signs assertions and optionally responses. | Signer 签名断言并可选签名响应。
	Signer saml.XMLSigner
	// Store persists sessions and optionally incoming signed tokens. | Store 持久化会话，并可保存传入的
	// 已签名令牌。
	Store saml.Store
	// SignatureVerifier verifies signed wresult values supplied to the STS. | SignatureVerifier 校验
	// 提供给 STS 的已签名 wresult 取值。
	SignatureVerifier saml.SignatureVerifier
	// RealmResolver provides dynamic realm validation and reply URL resolution. | RealmResolver 提供
	// 动态领域校验与回复 URL 解析。
	RealmResolver RealmResolver
	// JWTIssuer issues JWT tokens when TokenType is JWT. | TokenType 为 JWT 时 JWTIssuer 签发 JWT 令牌。
	JWTIssuer JWTIssuer
	// Now overrides the clock. | Now 替换时钟。
	Now func() time.Time
	// Issuer is the token service entity ID and issuer. | Issuer 是令牌服务实体标识与签发方。
	Issuer string
	// SignInPath is the sign-in endpoint path or absolute URL. | SignInPath 是登录端点路径或绝对 URL。
	SignInPath string
	// SignOutPath is the sign-out endpoint path or absolute URL. | SignOutPath 是登出端点路径或绝对 URL。
	SignOutPath string
	// MetadataPath is the metadata endpoint path or absolute URL. | MetadataPath 是元数据端点路径或绝对 URL。
	MetadataPath string
	// TokenType is the issued token type; zero means SAML 2.0. | TokenType 是已签发令牌类型；零值表示
	// SAML 2.0。
	TokenType string
	// NameIDFormat is the issued NameID format. | NameIDFormat 是已签发 NameID 格式。
	NameIDFormat string
	// AllowedRealms is the relying party realm allow-list; empty allows every realm. | AllowedRealms 是
	// 依赖方领域允许列表；为空时允许所有领域。
	AllowedRealms []string
	// TokenTTL is the assertion lifetime. | TokenTTL 是断言寿命。
	TokenTTL time.Duration
	// SessionTTL is the IdP session lifetime. | SessionTTL 是 IdP 会话寿命。
	SessionTTL time.Duration
	// ClockSkew is the tolerated clock difference. | ClockSkew 是容忍的时钟差。
	ClockSkew time.Duration
	// SignResponse signs the WS-Trust response collection in addition to the assertion. | SignResponse
	// 除断言外还签名 WS-Trust 响应集合。
	SignResponse bool
}

// SecurityTokenService is a WS-Federation passive security token service. | SecurityTokenService 是
// WS-Federation 被动安全令牌服务。
type SecurityTokenService struct {
	store       saml.Store
	now         func() time.Time
	signInURL   string
	signOutURL  string
	metadataURL string
	config      STSConfig
}

// NewSecurityTokenService returns a security token service. | NewSecurityTokenService 返回安全令牌服务。
func NewSecurityTokenService(config STSConfig) (*SecurityTokenService, error) {
	config.Issuer = strings.TrimSpace(config.Issuer)
	if config.Issuer == "" {
		return nil, errs.Detail(ErrInvalidConfig, "issuer is required | 需要 issuer")
	}
	if config.Authenticator == nil {
		return nil, errs.Detail(ErrInvalidConfig, "authenticator is required | 需要认证器")
	}
	switch config.TokenType {
	case "":
		config.TokenType = TokenTypeSAML20
	case TokenTypeSAML20, TokenTypeSAML11:
	case TokenTypeJWT:
		if config.JWTIssuer == nil {
			return nil, errs.Detail(ErrInvalidConfig, "JWT token type requires a JWT issuer | JWT 令牌类型需要 JWT 签发器")
		}
	default:
		return nil, errs.Detail(ErrInvalidConfig, "unsupported token type %[1]q | 不支持的令牌类型 %[1]q", config.TokenType)
	}
	if config.SignResponse && config.Signer == nil {
		return nil, errs.Detail(ErrInvalidConfig, "SignResponse needs a signer | SignResponse 需要签名器")
	}
	if config.AttributeMapper == nil {
		config.AttributeMapper = saml.DefaultAttributeMapper{}
	}
	if config.TokenTTL <= 0 {
		config.TokenTTL = 5 * time.Minute
	}
	if config.SessionTTL <= 0 {
		config.SessionTTL = 8 * time.Hour
	}
	if config.ClockSkew <= 0 {
		config.ClockSkew = defaultClockSkew
	}
	if config.NameIDFormat == "" {
		config.NameIDFormat = saml.NameIDUnspecified
	}
	store := config.Store
	if store == nil {
		store = saml.NewMemoryStore()
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	signInURL := endpointURL(config.Issuer, config.SignInPath, defaultSignInPath)
	signOutURL := endpointURL(config.Issuer, config.SignOutPath, defaultSignOutPath)
	metadataURL := endpointURL(config.Issuer, config.MetadataPath, defaultMetadataPath)
	config.SignInPath = localPath(config.SignInPath, defaultSignInPath)
	config.SignOutPath = localPath(config.SignOutPath, defaultSignOutPath)
	config.MetadataPath = localPath(config.MetadataPath, defaultMetadataPath)
	return &SecurityTokenService{
		config:      config,
		store:       store,
		now:         now,
		signInURL:   signInURL,
		signOutURL:  signOutURL,
		metadataURL: metadataURL,
	}, nil
}

// Config returns the configuration. | Config 返回配置。
func (sts *SecurityTokenService) Config() STSConfig { return sts.config }

// Store returns the session store. | Store 返回会话存储。
func (sts *SecurityTokenService) Store() saml.Store { return sts.store }

// SignInURL returns the public sign-in endpoint URL. | SignInURL 返回公开登录端点 URL。
func (sts *SecurityTokenService) SignInURL() string { return sts.signInURL }

// SignOutURL returns the public sign-out endpoint URL. | SignOutURL 返回公开登出端点 URL。
func (sts *SecurityTokenService) SignOutURL() string { return sts.signOutURL }

// MetadataURL returns the public metadata endpoint URL. | MetadataURL 返回公开元数据端点 URL。
func (sts *SecurityTokenService) MetadataURL() string { return sts.metadataURL }

// SignInOutcome is the transport-neutral result of a sign-in request: the adapter posts Fields to
// ReplyURL. | SignInOutcome 是登录请求的传输无关结果：适配器把 Fields POST 到 ReplyURL。
type SignInOutcome struct {
	// ReplyURL receives the WS-Trust response. | ReplyURL 接收 WS-Trust 响应。
	ReplyURL string
	// Fields are the form fields of the auto-submitting response. | Fields 是自动提交响应的表单字段。
	Fields [][2]string
}

// SignIn processes wa=wsignin1.0 from already-decoded protocol values. It returns ErrLoginRequired
// when the browser must authenticate first. | SignIn 从已解码的协议值处理 wa=wsignin1.0。浏览器需要
// 先认证时返回 ErrLoginRequired。
func (sts *SecurityTokenService) SignIn(ctx context.Context, values url.Values) (*SignInOutcome, error) {
	if sts == nil {
		return nil, errs.Detail(ErrInvalidConfig, "token service is nil | 令牌服务为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	request, err := signInRequestFromValues(values)
	if err != nil {
		return nil, err
	}
	if err := sts.verifyIncomingToken(ctx, values); err != nil {
		return nil, err
	}
	replyURL, err := sts.resolveRealm(ctx, request.Wtrealm, request.Wreply)
	if err != nil {
		return nil, err
	}
	if replyURL == "" {
		return nil, errs.Detail(ErrInvalidRequest, "wreply is missing | 缺少 wreply")
	}
	principal, err := sts.config.Authenticator.Authenticate(ctx, request)
	if err != nil {
		if errors.Is(err, ErrLoginRequired) || errors.Is(err, saml.ErrLoginRequired) {
			return nil, ErrLoginRequired
		}
		return nil, err
	}
	if principal == nil {
		return nil, ErrLoginRequired
	}
	now := sts.now().UTC()
	expiresAt := now.Add(sts.config.TokenTTL)
	assertionID, tokenXML, sessionID, sessionNameID, attributes, tokenExpiry, err := sts.issueToken(ctx, principal, request, replyURL, now, expiresAt)
	if err != nil {
		return nil, err
	}
	if err := sts.saveSession(ctx, request.Wtrealm, sessionID, sessionNameID, attributes, now); err != nil {
		return nil, err
	}
	response := sts.tokenResponse(request, replyURL, assertionID, tokenXML, now, tokenExpiry)
	data, err := sts.marshalCollection(response)
	if err != nil {
		return nil, err
	}
	fields := [][2]string{{ParamWresult, string(data)}}
	if request.Wctx != "" {
		fields = append(fields, [2]string{ParamWctx, request.Wctx})
	}
	return &SignInOutcome{ReplyURL: replyURL, Fields: fields}, nil
}

// issueToken builds the issued token, returning its reference ID, XML, session index, attributes and
// the actual token expiry. The expiry can differ from expiresAt when a JWT issuer picks its own. |
// issueToken 构建已签发令牌，返回其引用 ID、XML、会话索引、属性与实际令牌过期时间。JWT 签发器自行
// 选择过期时间时，该值可能与 expiresAt 不同。
func (sts *SecurityTokenService) issueToken(ctx context.Context, principal *auth.Principal, request *SignInRequest, replyURL string, now, expiresAt time.Time) (string, string, string, string, map[string][]string, time.Time, error) {
	attributes, err := sts.config.AttributeMapper.MapAttributes(ctx, principal)
	if err != nil {
		return "", "", "", "", nil, time.Time{}, errs.Wrap(err, ErrInvalidResponse)
	}
	attributeMap := saml.AttributeMap([]saml.AttributeStatement{{Attribute: attributes}})
	if sts.config.TokenType == TokenTypeJWT {
		raw, jwtExpiry, err := sts.config.JWTIssuer.IssueJWT(ctx, principal, request.Wtrealm, sts.config.TokenTTL)
		if err != nil {
			return "", "", "", "", nil, time.Time{}, errs.Wrap(err, ErrUnsupported)
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "", "", "", "", nil, time.Time{}, errs.Detail(ErrNoToken, "JWT issuer returned an empty token | JWT 签发器返回空令牌")
		}
		if !jwtExpiry.IsZero() {
			expiresAt = jwtExpiry
		}
		return "", raw, "", "", attributeMap, expiresAt, nil
	}
	nameID, err := saml.NameIDForPrincipal(principal, sts.config.NameIDFormat)
	if err != nil {
		return "", "", "", "", nil, time.Time{}, errs.Wrap(err, ErrInvalidRequest)
	}
	sessionID := auth.NewID("sess")
	notBefore := now.Add(-sts.config.ClockSkew)
	switch sts.config.TokenType {
	case TokenTypeSAML11:
		assertion := buildSAML11Assertion(sts.config.Issuer, nameID, principal, sessionID, request.Wtrealm, now, notBefore, expiresAt, attributes)
		data, err := xml.Marshal(assertion)
		if err != nil {
			return "", "", "", "", nil, time.Time{}, errs.Wrap(err, ErrInvalidResponse)
		}
		if sts.config.Signer != nil {
			data, err = sts.config.Signer.SignElement(data, assertion.AssertionID)
			if err != nil {
				return "", "", "", "", nil, time.Time{}, errs.Wrap(err, ErrInvalidSignature)
			}
		}
		return assertion.AssertionID, string(data), sessionID, nameID.Value, attributeMap, expiresAt, nil
	default:
		assertion := buildSAML20Assertion(sts.config.Issuer, nameID, principal, sessionID, request.Wtrealm, replyURL, now, notBefore, expiresAt, sts.config.SessionTTL, attributes)
		data, err := xml.Marshal(assertion)
		if err != nil {
			return "", "", "", "", nil, time.Time{}, errs.Wrap(err, ErrInvalidResponse)
		}
		if sts.config.Signer != nil {
			data, err = sts.config.Signer.SignElement(data, assertion.ID)
			if err != nil {
				return "", "", "", "", nil, time.Time{}, errs.Wrap(err, ErrInvalidSignature)
			}
		}
		return assertion.ID, string(data), sessionID, nameID.Value, attributeMap, expiresAt, nil
	}
}

// buildSAML20Assertion builds a SAML 2.0 bearer assertion. | buildSAML20Assertion 构建 SAML 2.0
// 承载断言。
func buildSAML20Assertion(issuer string, nameID *saml.NameID, principal *auth.Principal, sessionID, realm, replyURL string, now, notBefore, expiresAt time.Time, sessionTTL time.Duration, attributes []saml.Attribute) *saml.Assertion {
	authnInstant := principal.AuthTime
	if authnInstant.IsZero() {
		authnInstant = now
	}
	contextClass := principal.ACR
	if contextClass == "" {
		contextClass = saml.AuthnContextUnspecified
	}
	assertion := &saml.Assertion{
		ID:           auth.NewID("assertion"),
		IssueInstant: saml.FormatTime(now),
		Version:      saml.Version,
		Issuer:       &saml.Issuer{Value: issuer},
		Subject: &saml.Subject{
			NameID: nameID,
			SubjectConfirmation: []saml.SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{
					NotOnOrAfter: saml.FormatTime(expiresAt),
					Recipient:    replyURL,
				},
			}},
		},
		Conditions: &saml.Conditions{
			NotBefore:           saml.FormatTime(notBefore),
			NotOnOrAfter:        saml.FormatTime(expiresAt),
			AudienceRestriction: []saml.AudienceRestriction{{Audience: []string{realm}}},
		},
		AuthnStatement: []saml.AuthnStatement{{
			AuthnInstant:        saml.FormatTime(authnInstant),
			SessionIndex:        sessionID,
			SessionNotOnOrAfter: saml.FormatTime(now.Add(sessionTTL)),
			AuthnContext:        &saml.AuthnContext{AuthnContextClassRef: contextClass},
		}},
	}
	if len(attributes) > 0 {
		assertion.AttributeStatement = []saml.AttributeStatement{{Attribute: attributes}}
	}
	return assertion
}

// buildSAML11Assertion builds a SAML 1.1 bearer assertion. | buildSAML11Assertion 构建 SAML 1.1
// 承载断言。
func buildSAML11Assertion(issuer string, nameID *saml.NameID, principal *auth.Principal, sessionID, realm string, now, notBefore, expiresAt time.Time, attributes []saml.Attribute) *SAML11Assertion {
	authnInstant := principal.AuthTime
	if authnInstant.IsZero() {
		authnInstant = now
	}
	contextClass := principal.ACR
	if contextClass == "" {
		contextClass = saml.AuthnContextUnspecified
	}
	subject := &SAML11Subject{
		NameIdentifier: &SAML11NameIdentifier{
			Format: nameID.Format,
			Value:  nameID.Value,
		},
		SubjectConfirmation: []SAML11SubjectConfirmation{{
			ConfirmationMethod: []string{saml11BearerMethod},
		}},
	}
	assertion := &SAML11Assertion{
		AssertionID:  auth.NewID("assertion"),
		Issuer:       issuer,
		IssueInstant: saml.FormatTime(now),
		MajorVersion: "1",
		MinorVersion: "1",
		Conditions: &SAML11Conditions{
			NotBefore:                    saml.FormatTime(notBefore),
			NotOnOrAfter:                 saml.FormatTime(expiresAt),
			AudienceRestrictionCondition: []SAML11AudienceRestriction{{Audience: []string{realm}}},
		},
		AuthenticationStatement: []SAML11AuthenticationStatement{{
			AuthenticationInstant: saml.FormatTime(authnInstant),
			AuthenticationMethod:  contextClass,
			Subject:               subject,
		}},
	}
	if len(attributes) > 0 {
		statement := SAML11AttributeStatement{Subject: subject}
		for _, attribute := range attributes {
			statement.Attribute = append(statement.Attribute, SAML11Attribute{
				AttributeName:      attribute.Name,
				AttributeNamespace: attribute.NameFormat,
				AttributeValue:     saml.AttributeValues(attribute),
			})
		}
		assertion.AttributeStatement = []SAML11AttributeStatement{statement}
	}
	return assertion
}

// tokenResponse wraps tokenXML in a WS-Trust response collection. | tokenResponse 把 tokenXML 包装进
// WS-Trust 响应集合。
func (sts *SecurityTokenService) tokenResponse(request *SignInRequest, replyURL, tokenID, tokenXML string, now, expiresAt time.Time) *RequestSecurityTokenResponseCollection {
	referenceValueType := ""
	switch sts.config.TokenType {
	case TokenTypeSAML20:
		referenceValueType = ValueTypeSAMLV20
	case TokenTypeSAML11:
		referenceValueType = ValueTypeSAMLV11
	}
	response := RequestSecurityTokenResponse{
		ID:          auth.NewID("rstr"),
		Context:     request.Wctx,
		TokenType:   sts.config.TokenType,
		RequestType: RequestTypeIssue,
		AppliesTo: &AppliesTo{
			EndpointReference: EndpointReference{Address: request.Wtrealm},
		},
		Lifetime: &Lifetime{
			Created: saml.FormatTime(now),
			Expires: saml.FormatTime(expiresAt),
		},
		RequestedSecurityToken: &RequestedSecurityToken{InnerXML: tokenXML},
	}
	if tokenID != "" && referenceValueType != "" {
		response.RequestedAttachedReference = NewAttachedReference(tokenID, referenceValueType)
		response.RequestedUnattachedReference = NewUnattachedReference(tokenID, referenceValueType)
	}
	return &RequestSecurityTokenResponseCollection{
		ID:        auth.NewID("rstrc"),
		Responses: []RequestSecurityTokenResponse{response},
	}
}

// marshalCollection serializes and optionally signs a response collection. | marshalCollection 序列化
// 并可选签名响应集合。
func (sts *SecurityTokenService) marshalCollection(collection *RequestSecurityTokenResponseCollection) ([]byte, error) {
	data, err := collection.Marshal()
	if err != nil {
		return nil, err
	}
	if sts.config.SignResponse && sts.config.Signer != nil && collection.ID != "" {
		signed, err := sts.config.Signer.SignElement(data, collection.ID)
		if err != nil {
			return nil, errs.Wrap(err, ErrInvalidSignature)
		}
		data = signed
	}
	return data, nil
}

// saveSession stores an IdP session for sign-out. | saveSession 保存用于登出的 IdP 会话。
func (sts *SecurityTokenService) saveSession(ctx context.Context, realm, sessionID, nameID string, attributes map[string][]string, now time.Time) error {
	if sessionID == "" || nameID == "" {
		return nil
	}
	session := &saml.Session{
		ID:          sessionID,
		NameID:      nameID,
		SPEntityID:  realm,
		IDPEntityID: sts.config.Issuer,
		CreatedAt:   now,
		ExpiresAt:   now.Add(sts.config.SessionTTL),
		Attributes:  attributes,
	}
	if err := sts.store.SaveSession(ctx, session); err != nil {
		return errs.Wrap(err, ErrInvalidResponse)
	}
	return nil
}

// SignOutOutcome is the transport-neutral result of a sign-out request. Completed reports that the
// endpoint answered without a body; otherwise the adapter posts Fields to ReplyURL. | SignOutOutcome
// 是登出请求的传输无关结果。Completed 表示端点无正文应答；否则适配器把 Fields POST 到 ReplyURL。
type SignOutOutcome struct {
	// ReplyURL receives the WS-Trust response. | ReplyURL 接收 WS-Trust 响应。
	ReplyURL string
	// Fields are the form fields of the auto-submitting response. | Fields 是自动提交响应的表单字段。
	Fields [][2]string
	// Completed reports a cleanup or wreply-less sign-out. | Completed 表示清理型或无 wreply 的登出。
	Completed bool
}

// SignOut processes wa=wsignout1.0 and wa=wsignoutcleanup1.0 from already-decoded protocol values. |
// SignOut 从已解码的协议值处理 wa=wsignout1.0 与 wa=wsignoutcleanup1.0。
func (sts *SecurityTokenService) SignOut(ctx context.Context, values url.Values) (*SignOutOutcome, error) {
	if sts == nil {
		return nil, errs.Detail(ErrInvalidConfig, "token service is nil | 令牌服务为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	request, err := signOutRequestFromValues(values)
	if err != nil {
		return nil, err
	}
	if err := sts.verifyIncomingToken(ctx, values); err != nil {
		return nil, err
	}
	replyURL := request.Wreply
	if request.Wtrealm != "" {
		resolved, err := sts.resolveRealm(ctx, request.Wtrealm, request.Wreply)
		if err != nil {
			return nil, err
		}
		replyURL = resolved
	} else if request.Wreply != "" {
		// Sign-out without a realm has no binding to validate the reply URL against. |
		// 没有领域的登出无法校验回复 URL 的绑定关系。
		return nil, errs.Detail(ErrInvalidRealm, "wtrealm is required with wreply | wtreply 存在时需要 wtrealm")
	}
	if principal, authErr := sts.config.Authenticator.Authenticate(ctx, nil); authErr == nil && principal != nil {
		sts.deleteSessions(ctx, principal)
	}
	if request.WA == ActionSignOutCleanup || request.Wreply == "" {
		return &SignOutOutcome{Completed: true}, nil
	}
	collection := NewSignOutCollection(request.Wctx)
	collection.ID = auth.NewID("rstrc")
	data, err := sts.marshalCollection(collection)
	if err != nil {
		return nil, err
	}
	fields := [][2]string{{ParamWresult, string(data)}}
	if request.Wctx != "" {
		fields = append(fields, [2]string{ParamWctx, request.Wctx})
	}
	return &SignOutOutcome{ReplyURL: replyURL, Fields: fields}, nil
}

// deleteSessions removes every known session of principal. | deleteSessions 删除 principal 的所有已知会话。
func (sts *SecurityTokenService) deleteSessions(ctx context.Context, principal *auth.Principal) {
	if principal == nil {
		return
	}
	if principal.SessionID != "" {
		_ = sts.store.DeleteSession(ctx, principal.SessionID)
	}
	names := []string{principal.Subject, principal.Email, principal.Username}
	seen := make(map[string]struct{})
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		sessions, err := sts.store.ListSessions(ctx, name)
		if err != nil {
			continue
		}
		for _, session := range sessions {
			if session == nil || session.ID == "" {
				continue
			}
			_ = sts.store.DeleteSession(ctx, session.ID)
		}
	}
}

// verifyIncomingToken verifies a signed wresult supplied to the STS when a verifier is configured. |
// verifyIncomingToken 在配置校验器时校验提供给 STS 的已签名 wresult。
func (sts *SecurityTokenService) verifyIncomingToken(ctx context.Context, values url.Values) error {
	if sts.config.SignatureVerifier == nil {
		return nil
	}
	wresult := strings.TrimSpace(values.Get(ParamWresult))
	if wresult == "" {
		return nil
	}
	collection, err := ParseWResultString(wresult)
	if err != nil {
		return err
	}
	response := collection.TokenResponse()
	if response == nil {
		return errs.Detail(ErrInvalidSignature, "signed request carries no token | 签名请求未携带令牌")
	}
	assertion, err := response.RequestedSecurityToken.Assertion()
	if err != nil {
		return err
	}
	if err := sts.config.SignatureVerifier.VerifySignature(ctx, []byte(response.RequestedSecurityToken.Raw()), assertion.ID); err != nil {
		return errs.Wrap(err, ErrInvalidSignature)
	}
	return nil
}

// resolveRealm validates the realm and resolves the reply URL. | resolveRealm 校验领域并解析回复 URL。
func (sts *SecurityTokenService) resolveRealm(ctx context.Context, realm, replyURL string) (string, error) {
	realm = strings.TrimSpace(realm)
	if realm == "" {
		return "", errs.Detail(ErrInvalidRequest, "wtrealm is missing | 缺少 wtrealm")
	}
	if len(sts.config.AllowedRealms) > 0 {
		allowed := false
		for _, candidate := range sts.config.AllowedRealms {
			if secureEqual(strings.TrimSpace(candidate), realm) {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", errs.Detail(ErrInvalidRealm, "realm %[1]q is not allowed | 领域 %[1]q 不被允许", realm)
		}
	}
	resolved := strings.TrimSpace(replyURL)
	if sts.config.RealmResolver != nil {
		value, err := sts.config.RealmResolver.ResolveRealm(ctx, realm, resolved)
		if err != nil {
			return "", errs.WrapDetail(err, ErrInvalidRealm, "realm %[1]q | 领域 %[1]q", realm)
		}
		value = strings.TrimSpace(value)
		if value == "" {
			if resolved == "" {
				// A cleanup message has no reply target; only the realm allow list applies. |
				// 清理消息没有回复目标，只需通过领域白名单。
				return "", nil
			}
			// A resolver is authoritative: when it cannot validate the requested reply URL, the
			// request fails closed instead of falling back to an attacker-supplied value. |
			// 解析器具有权威性：无法验证请求的回复 URL 时失败关闭，而不是回退到攻击者提供的值。
			return "", errs.Detail(ErrInvalidRealm, "realm %[1]q did not resolve a reply URL | 领域 %[1]q 未解析出回复 URL", realm)
		}
		resolved = value
	} else {
		if resolved == "" {
			return "", nil
		}
		// Without a resolver, bind the reply URL to the realm's origin. A realm that is not an
		// absolute URL cannot be bound safely and is rejected. | 没有解析器时，把回复 URL 绑定到
		// 领域的源。领域不是绝对 URL 时无法安全绑定，直接拒绝。
		if !sameOriginURL(realm, resolved) {
			return "", errs.Detail(ErrInvalidRealm, "reply URL %[1]q is outside realm %[2]q | 回复 URL %[1]q 不在领域 %[2]q 内", resolved, realm)
		}
	}
	if resolved != "" {
		if err := validateEndpointURL("reply URL", resolved); err != nil {
			return "", errs.WrapDetail(err, ErrInvalidRequest, "reply URL %[1]q | 回复 URL %[1]q", resolved)
		}
	}
	return resolved, nil
}

// sameOriginURL reports whether raw and reply are absolute URLs with the same scheme, host and
// port. | sameOriginURL 报告 raw 与 reply 是否为协议、主机和端口完全相同的绝对 URL。
func sameOriginURL(raw, reply string) bool {
	realmURL, err := url.Parse(raw)
	if err != nil || realmURL.Scheme == "" || realmURL.Host == "" {
		return false
	}
	replyURL, err := url.Parse(reply)
	if err != nil || replyURL.Scheme == "" || replyURL.Host == "" {
		return false
	}
	return strings.EqualFold(realmURL.Scheme, replyURL.Scheme) &&
		strings.EqualFold(realmURL.Host, replyURL.Host)
}

// endpointURL resolves an endpoint path against issuer. | endpointURL 相对 issuer 解析端点路径。
func endpointURL(issuer, configured, fallback string) string {
	value := strings.TrimSpace(configured)
	if value == "" {
		value = fallback
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		return value
	}
	base := strings.TrimRight(strings.TrimSpace(issuer), "/")
	if base == "" {
		return value
	}
	return base + "/" + strings.TrimLeft(value, "/")
}

// localPath returns the local mount path for an endpoint. | localPath 返回端点的本地挂载路径。
func localPath(configured, fallback string) string {
	value := strings.TrimSpace(configured)
	if value == "" {
		value = fallback
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" && parsed.Host != "" {
		if parsed.Path != "" {
			return parsed.Path
		}
		return "/"
	}
	if !strings.HasPrefix(value, "/") {
		return "/" + value
	}
	return value
}
