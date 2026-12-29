package wsfed

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/saml"
)

// signInValues builds decoded sign-in protocol values. | signInValues 构建已解码登录协议值。
func signInValues(realm, reply, wctx string) url.Values {
	values := url.Values{}
	values.Set(ParamWA, ActionSignIn)
	values.Set(ParamWtrealm, realm)
	if reply != "" {
		values.Set(ParamWreply, reply)
	}
	if wctx != "" {
		values.Set(ParamWctx, wctx)
	}
	return values
}

// signOutValues builds decoded sign-out protocol values. | signOutValues 构建已解码登出协议值。
func signOutValues(action, realm, reply, wctx string) url.Values {
	values := url.Values{}
	values.Set(ParamWA, action)
	if realm != "" {
		values.Set(ParamWtrealm, realm)
	}
	if reply != "" {
		values.Set(ParamWreply, reply)
	}
	if wctx != "" {
		values.Set(ParamWctx, wctx)
	}
	return values
}

// fieldValue returns the value of a form field. | fieldValue 返回表单字段的取值。
func fieldValue(fields [][2]string, name string) string {
	for _, field := range fields {
		if field[0] == name {
			return field[1]
		}
	}
	return ""
}

// TestSignInPublishesToken verifies sign-in token publication. | TestSignInPublishesToken 验证登录令牌发布。
func TestSignInPublishesToken(t *testing.T) {
	authenticator := &stubAuthenticator{principal: testPrincipal()}
	sts := newTestSTS(t, authenticator, nil)
	outcome, err := sts.SignIn(context.Background(), signInValues(testRealm, testReply, "ctx-1"))
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	if outcome.ReplyURL != testReply {
		t.Fatalf("reply URL = %q", outcome.ReplyURL)
	}
	if fieldValue(outcome.Fields, ParamWctx) != "ctx-1" {
		t.Fatalf("form fields missing wctx: %+v", outcome.Fields)
	}
	wresult := fieldValue(outcome.Fields, ParamWresult)
	if wresult == "" || !strings.Contains(wresult, "RequestSecurityTokenResponseCollection") {
		t.Fatalf("token response missing: %s", wresult)
	}
	if authenticator.request == nil || authenticator.request.Wctx != "ctx-1" || authenticator.request.Wtrealm != testRealm {
		t.Fatalf("authenticator request = %+v", authenticator.request)
	}
	sessions, err := sts.Store().ListSessions(context.Background(), testPrincipal().Subject)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
}

// TestSignInRejectsRealm rejects an unknown realm. | TestSignInRejectsRealm 拒绝未知领域。
func TestSignInRejectsRealm(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	_, err := sts.SignIn(context.Background(), signInValues("https://evil.example.com/", testReply, "c"))
	if !errors.Is(err, ErrInvalidRealm) {
		t.Fatalf("err = %v, want ErrInvalidRealm", err)
	}
}

// TestSignInRequiresReply rejects a sign-in without wreply. | TestSignInRequiresReply 拒绝没有 wreply 的登录。
func TestSignInRequiresReply(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	_, err := sts.SignIn(context.Background(), signInValues(testRealm, "", ""))
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("err = %v, want ErrInvalidRequest", err)
	}
}

// TestSignInLoginRequired reports unauthenticated browsers. | TestSignInLoginRequired 报告未认证浏览器。
func TestSignInLoginRequired(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{err: ErrLoginRequired}, nil)
	_, err := sts.SignIn(context.Background(), signInValues(testRealm, testReply, "ctx"))
	if !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("err = %v, want ErrLoginRequired", err)
	}
}

// TestSignInAuthenticatorError returns the backend error. | TestSignInAuthenticatorError 返回后端错误。
func TestSignInAuthenticatorError(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{err: errors.New("backend down")}, nil)
	_, err := sts.SignIn(context.Background(), signInValues(testRealm, testReply, "ctx"))
	if err == nil || err.Error() != "backend down" {
		t.Fatalf("err = %v", err)
	}
}

// TestSignInRealmResolver uses a dynamic realm resolver. | TestSignInRealmResolver 使用动态领域解析器。
func TestSignInRealmResolver(t *testing.T) {
	resolvedReply := "https://rp.example.com/resolved"
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, func(config *STSConfig) {
		config.AllowedRealms = nil
		config.RealmResolver = RealmResolverFunc(func(_ context.Context, realm, replyURL string) (string, error) {
			if realm != testRealm {
				return "", ErrInvalidRealm
			}
			return resolvedReply, nil
		})
	})
	outcome, err := sts.SignIn(context.Background(), signInValues(testRealm, "", "ctx"))
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	if outcome.ReplyURL != resolvedReply {
		t.Fatalf("reply URL = %q", outcome.ReplyURL)
	}
	if _, err := sts.SignIn(context.Background(), signInValues("https://evil.example.com/", testReply, "ctx")); !errors.Is(err, ErrInvalidRealm) {
		t.Fatalf("reject err = %v, want ErrInvalidRealm", err)
	}
}

// TestSignInUsesJWTIssuerExpiry verifies that the published WS-Federation response lifetime
// matches the JWT exp chosen by the issuer instead of the configured token TTL. |
// TestSignInUsesJWTIssuerExpiry 验证发布的 WS-Federation 响应寿命与签发方选择的 JWT exp 一致，
// 而不是配置的令牌 TTL。
func TestSignInUsesJWTIssuerExpiry(t *testing.T) {
	jwtExpiry := testNow.Add(17 * time.Minute)
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, func(config *STSConfig) {
		config.TokenType = TokenTypeJWT
		config.JWTIssuer = JWTIssuerFunc(func(context.Context, *auth.Principal, string, time.Duration) (string, time.Time, error) {
			return "header.payload.signature", jwtExpiry, nil
		})
	})
	outcome, err := sts.SignIn(context.Background(), signInValues(testRealm, testReply, "ctx"))
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	wresult := fieldValue(outcome.Fields, ParamWresult)
	if wresult == "" {
		t.Fatalf("wresult field missing: %+v", outcome.Fields)
	}
	collection, err := ParseWResultString(wresult)
	if err != nil {
		t.Fatalf("ParseWResultString: %v", err)
	}
	response := collection.TokenResponse()
	if response == nil || response.Lifetime == nil {
		t.Fatalf("token response or lifetime missing: %+v", collection)
	}
	if response.Lifetime.Expires != saml.FormatTime(jwtExpiry) {
		t.Fatalf("lifetime expires = %q, want %q", response.Lifetime.Expires, saml.FormatTime(jwtExpiry))
	}
}

// TestSignOutDeletesSessions deletes IdP sessions on sign-out. | TestSignOutDeletesSessions 在登出时
// 删除 IdP 会话。
func TestSignOutDeletesSessions(t *testing.T) {
	authenticator := &stubAuthenticator{principal: testPrincipal()}
	sts := newTestSTS(t, authenticator, nil)
	if _, err := sts.SignIn(context.Background(), signInValues(testRealm, testReply, "ctx")); err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	sessions, err := sts.Store().ListSessions(context.Background(), "user-1")
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions before sign-out = %d, err = %v", len(sessions), err)
	}
	outcome, err := sts.SignOut(context.Background(), signOutValues(ActionSignOutCleanup, testRealm, "", "ctx"))
	if err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if !outcome.Completed {
		t.Fatalf("cleanup sign-out did not complete: %+v", outcome)
	}
	sessions, err = sts.Store().ListSessions(context.Background(), "user-1")
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("sessions after sign-out = %d", len(sessions))
	}
	if !authenticator.signOut {
		t.Fatalf("authenticator was not called for sign-out")
	}
}

// TestSignOutPostsResult returns sign-out result fields for wreply. | TestSignOutPostsResult 为 wreply
// 返回登出结果字段。
func TestSignOutPostsResult(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	outcome, err := sts.SignOut(context.Background(), signOutValues(ActionSignOut, testRealm, testReply, "ctx"))
	if err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	if outcome.Completed || outcome.ReplyURL != testReply {
		t.Fatalf("outcome = %+v", outcome)
	}
	if fieldValue(outcome.Fields, ParamWctx) != "ctx" {
		t.Fatalf("sign-out fields missing wctx: %+v", outcome.Fields)
	}
	wresult := fieldValue(outcome.Fields, ParamWresult)
	if wresult == "" || (!strings.Contains(wresult, "Cancel") && !strings.Contains(wresult, "RequestSecurityTokenResponseCollection")) {
		t.Fatalf("sign-out result missing: %s", wresult)
	}
}

// TestSignOutRejectsRealm rejects an unknown realm during sign-out. | TestSignOutRejectsRealm 在登出
// 期间拒绝未知领域。
func TestSignOutRejectsRealm(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	_, err := sts.SignOut(context.Background(), signOutValues(ActionSignOut, "https://evil.example.com/", "", ""))
	if !errors.Is(err, ErrInvalidRealm) {
		t.Fatalf("err = %v, want ErrInvalidRealm", err)
	}
}

// TestSTSConfigValidation rejects invalid configurations. | TestSTSConfigValidation 拒绝非法配置。
func TestSTSConfigValidation(t *testing.T) {
	authenticator := &stubAuthenticator{principal: testPrincipal()}
	cases := []STSConfig{
		{},
		{Issuer: testIssuer},
		{Issuer: testIssuer, Authenticator: authenticator, TokenType: "urn:unknown"},
		{Issuer: testIssuer, Authenticator: authenticator, TokenType: TokenTypeJWT},
		{Issuer: testIssuer, Authenticator: authenticator, SignResponse: true},
	}
	for index, config := range cases {
		if _, err := NewSecurityTokenService(config); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("case %d err = %v, want ErrInvalidConfig", index, err)
		}
	}
}

// TestMetadataDocument builds and validates the metadata document. | TestMetadataDocument 构建并校验
// 元数据文档。
func TestMetadataDocument(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	data, err := sts.MetadataXML()
	if err != nil {
		t.Fatalf("MetadataXML: %v", err)
	}
	text := string(data)
	for _, want := range []string{"EntityDescriptor", `entityID="` + testIssuer + `"`, "SecurityTokenServiceType",
		testIssuer + "wsfed/signin", testIssuer + "wsfed/signout", TokenTypeSAML20, TokenTypeSAML11} {
		if !strings.Contains(text, want) {
			t.Fatalf("metadata missing %q: %s", want, text)
		}
	}
	if sts.SignInURL() != testIssuer+"wsfed/signin" || sts.SignOutURL() != testIssuer+"wsfed/signout" {
		t.Fatalf("endpoint URLs = %q %q", sts.SignInURL(), sts.SignOutURL())
	}
}

// TestConcurrentSignInAndSignOut exercises shared stores under concurrency. | TestConcurrentSignInAndSignOut
// 在并发下测试共享存储。
func TestConcurrentSignInAndSignOut(t *testing.T) {
	signer := &fakeSigner{}
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, func(config *STSConfig) {
		config.Signer = signer
	})
	const workers = 16
	var wait sync.WaitGroup
	errs := make(chan error, workers*2)
	for index := 0; index < workers; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := sts.SignIn(context.Background(), signInValues(testRealm, testReply, "ctx")); err != nil {
				errs <- err
			}
			if _, err := sts.SignOut(context.Background(), signOutValues(ActionSignOutCleanup, "", "", "")); err != nil {
				errs <- err
			}
		}()
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent operation: %v", err)
	}
}

// TestIssueTokenUnsignedAndSigned checks assertion signing. | TestIssueTokenUnsignedAndSigned 检查
// 断言签名。
func TestIssueTokenUnsignedAndSigned(t *testing.T) {
	t.Run("unsigned", func(t *testing.T) {
		sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
		_, assertion := issueTestToken(t, sts, testPrincipal(), testRealm, testReply, "ctx", testNow, testNow.Add(time.Minute))
		if assertion.Signature != nil {
			t.Fatalf("unsigned assertion carries a signature")
		}
	})
	t.Run("signed", func(t *testing.T) {
		signer := &fakeSigner{}
		sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, func(config *STSConfig) {
			config.Signer = signer
		})
		collection, assertion := issueTestToken(t, sts, testPrincipal(), testRealm, testReply, "ctx", testNow, testNow.Add(time.Minute))
		if assertion.Signature == nil {
			t.Fatalf("signed assertion has no signature marker")
		}
		if assertion.ID == "" {
			t.Fatalf("assertion ID is empty")
		}
		ids := signer.signedIDs()
		if len(ids) != 1 || ids[0] != assertion.ID {
			t.Fatalf("signed IDs = %v, assertion ID = %q", ids, assertion.ID)
		}
		if collection.Responses[0].RequestedSecurityToken == nil {
			t.Fatalf("token missing")
		}
	})
}

// TestIssueTokenSAML11 issues a SAML 1.1 assertion. | TestIssueTokenSAML11 签发 SAML 1.1 断言。
func TestIssueTokenSAML11(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, func(config *STSConfig) {
		config.TokenType = TokenTypeSAML11
	})
	request := &SignInRequest{WA: ActionSignIn, Wtrealm: testRealm, Wreply: testReply, Wctx: "ctx"}
	tokenID, tokenXML, sessionID, nameID, attributes, _, err := sts.issueToken(context.Background(), testPrincipal(), request, testReply, testNow, testNow.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("issueToken: %v", err)
	}
	if tokenID == "" || sessionID == "" || nameID == "" {
		t.Fatalf("tokenID=%q sessionID=%q nameID=%q", tokenID, sessionID, nameID)
	}
	if len(attributes["email"]) != 1 || attributes["email"][0] != "alice@example.com" {
		t.Fatalf("attributes = %+v", attributes)
	}
	token := &RequestedSecurityToken{InnerXML: tokenXML}
	if token.TokenType() != TokenTypeSAML11 {
		t.Fatalf("token type = %q", token.TokenType())
	}
	assertion, err := token.Assertion()
	if err != nil {
		t.Fatalf("Assertion: %v", err)
	}
	if assertion.ID != tokenID || assertion.Subject.NameID.Value != nameID {
		t.Fatalf("unexpected assertion: %+v", assertion)
	}
}

// TestIssueTokenJWT issues a JWT token. | TestIssueTokenJWT 签发 JWT 令牌。
func TestIssueTokenJWT(t *testing.T) {
	jwtExpiry := testNow.Add(10 * time.Minute)
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, func(config *STSConfig) {
		config.TokenType = TokenTypeJWT
		config.JWTIssuer = JWTIssuerFunc(func(_ context.Context, principal *auth.Principal, audience string, ttl time.Duration) (string, time.Time, error) {
			if principal.Subject != "user-1" || audience != testRealm || ttl != 5*time.Minute {
				return "", time.Time{}, errors.New("unexpected JWT arguments")
			}
			return "header.payload.signature", jwtExpiry, nil
		})
	})
	request := &SignInRequest{WA: ActionSignIn, Wtrealm: testRealm, Wreply: testReply, Wctx: "ctx"}
	tokenID, tokenXML, sessionID, nameID, attributes, actualExpiry, err := sts.issueToken(context.Background(), testPrincipal(), request, testReply, testNow, testNow.Add(time.Minute))
	if err != nil {
		t.Fatalf("issueToken: %v", err)
	}
	if !actualExpiry.Equal(jwtExpiry) {
		t.Fatalf("token expiry = %v, want the JWT issuer expiry %v", actualExpiry, jwtExpiry)
	}
	if tokenID != "" || sessionID != "" || nameID != "" {
		t.Fatalf("unexpected SAML identifiers: %q %q %q", tokenID, sessionID, nameID)
	}
	if tokenXML != "header.payload.signature" {
		t.Fatalf("token = %q", tokenXML)
	}
	if len(attributes) == 0 {
		t.Fatalf("attributes are empty")
	}
	collection := sts.tokenResponse(request, testReply, tokenID, tokenXML, testNow, actualExpiry)
	if collection.Responses[0].TokenType != TokenTypeJWT {
		t.Fatalf("token type = %q", collection.Responses[0].TokenType)
	}
	if collection.Responses[0].Lifetime.Expires != saml.FormatTime(jwtExpiry) {
		t.Fatalf("lifetime = %+v", collection.Responses[0].Lifetime)
	}
}
