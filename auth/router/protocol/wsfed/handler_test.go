package wsfed

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
	"github.com/shibingli/ydx/auth/protocol/saml"
	corewsfed "github.com/shibingli/ydx/auth/protocol/wsfed"
	ydxrouter "github.com/shibingli/ydx/router"
)

const (
	testRealm  = "https://rp.example.com/"
	testReply  = "https://rp.example.com/wsfed/reply"
	testIssuer = "https://sts.example.com/"
)

var testNow = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

// testPrincipal returns a principal with the common mapped attributes. | testPrincipal 返回带有常见
// 映射属性的主体。
func testPrincipal() *auth.Principal {
	return &auth.Principal{
		Subject:     "user-1",
		Username:    "alice",
		Email:       "alice@example.com",
		DisplayName: "Alice",
		Groups:      []string{"admins", "users"},
		ACR:         saml.AuthnContextPassword,
		AuthTime:    testNow.Add(-time.Minute),
	}
}

// stubAuthenticator is a configurable test Authenticator. | stubAuthenticator 是可配置的测试认证器。
type stubAuthenticator struct {
	mu        sync.Mutex
	principal *auth.Principal
	err       error
	request   *corewsfed.SignInRequest
	signOut   bool
}

// Authenticate records the request and returns the configured result. | Authenticate 记录请求并返回
// 配置结果。
func (a *stubAuthenticator) Authenticate(_ context.Context, request *corewsfed.SignInRequest) (*auth.Principal, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.request = request
	if request == nil {
		a.signOut = true
	}
	return a.principal, a.err
}

// newTestSTS returns a core STS with test defaults. | newTestSTS 返回带测试默认值的核心 STS。
func newTestSTS(t *testing.T, authenticator corewsfed.Authenticator, mutate func(*corewsfed.STSConfig)) *corewsfed.SecurityTokenService {
	t.Helper()
	config := corewsfed.STSConfig{
		Issuer:        testIssuer,
		Authenticator: authenticator,
		AllowedRealms: []string{testRealm},
		TokenTTL:      5 * time.Minute,
		Now:           func() time.Time { return testNow },
	}
	if mutate != nil {
		mutate(&config)
	}
	sts, err := corewsfed.NewSecurityTokenService(config)
	if err != nil {
		t.Fatalf("NewSecurityTokenService: %v", err)
	}
	return sts
}

// newTestRP returns a core relying party with test defaults. | newTestRP 返回带测试默认值的核心依赖方。
func newTestRP(t *testing.T, mutate func(*corewsfed.RelyingPartyConfig)) *corewsfed.RelyingParty {
	t.Helper()
	config := corewsfed.RelyingPartyConfig{
		Realm:            testRealm,
		ReplyURL:         testReply,
		IDPURL:           testIssuer + "wsfed/signin",
		SignOutURL:       testIssuer + "wsfed/signout",
		AllowUnsolicited: true,
		AllowUnsigned:    true,
		Now:              func() time.Time { return testNow },
	}
	if mutate != nil {
		mutate(&config)
	}
	rp, err := corewsfed.NewRelyingParty(config)
	if err != nil {
		t.Fatalf("NewRelyingParty: %v", err)
	}
	return rp
}

// signInValues builds decoded sign-in protocol values. | signInValues 构建已解码登录协议值。
func signInValues(realm, reply, wctx string) url.Values {
	values := url.Values{}
	values.Set(corewsfed.ParamWA, corewsfed.ActionSignIn)
	values.Set(corewsfed.ParamWtrealm, realm)
	if reply != "" {
		values.Set(corewsfed.ParamWreply, reply)
	}
	if wctx != "" {
		values.Set(corewsfed.ParamWctx, wctx)
	}
	return values
}

// signInTarget builds a sign-in handler target. | signInTarget 构建登录处理器目标。
func signInTarget(realm, reply, wctx string) string {
	return "/wsfed/signin?" + signInValues(realm, reply, wctx).Encode()
}

// issueWResult returns the wresult produced by a core sign-in. | issueWResult 返回核心登录产生的 wresult。
func issueWResult(t *testing.T, sts *corewsfed.SecurityTokenService, wctx string) string {
	t.Helper()
	outcome, err := sts.SignIn(context.Background(), signInValues(testRealm, testReply, wctx))
	if err != nil {
		t.Fatalf("SignIn: %v", err)
	}
	for _, field := range outcome.Fields {
		if field[0] == corewsfed.ParamWresult {
			return field[1]
		}
	}
	t.Fatalf("wresult missing: %+v", outcome.Fields)
	return ""
}

// hiddenFormValue returns the unescaped value of a hidden input in the auto-submitting form. |
// hiddenFormValue 返回自动提交表单中隐藏输入的去转义值。
func hiddenFormValue(body, name string) string {
	marker := `name="` + name + `" value="`
	start := strings.Index(body, marker)
	if start < 0 {
		return ""
	}
	start += len(marker)
	end := strings.Index(body[start:], `">`)
	if end < 0 {
		return ""
	}
	return htmlUnescape(body[start : start+end])
}

// htmlUnescape unescapes the HTML entities emitted by escapeHTML. | htmlUnescape 反转义 escapeHTML
// 写出的 HTML 实体。
func htmlUnescape(value string) string {
	replacer := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&#34;", `"`, "&#39;", "'")
	return replacer.Replace(value)
}

// TestHandleSignInPublishesForm verifies sign-in token publication. | TestHandleSignInPublishesForm
// 验证登录令牌发布。
func TestHandleSignInPublishesForm(t *testing.T) {
	authenticator := &stubAuthenticator{principal: testPrincipal()}
	sts := newTestSTS(t, authenticator, nil)
	handler := NewHandler(sts, HandlerOptions{})
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodGet, signInTarget(testRealm, testReply, "ctx-1"), nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if contentType := recorder.Header().Get("Content-Type"); !strings.Contains(contentType, "text/html") {
		t.Fatalf("content type = %q", contentType)
	}
	body := recorder.Body.String()
	if !strings.Contains(body, `name="wresult"`) || !strings.Contains(body, `name="wctx"`) {
		t.Fatalf("form fields missing: %s", body)
	}
	if !strings.Contains(body, `action="`+escapeHTML(testReply)+`"`) {
		t.Fatalf("reply action missing: %s", body)
	}
	if !strings.Contains(body, "RequestSecurityTokenResponseCollection") {
		t.Fatalf("token response missing: %s", body)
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

// TestHandleSignInRejectsRealm rejects an unknown realm. | TestHandleSignInRejectsRealm 拒绝未知领域。
func TestHandleSignInRejectsRealm(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodGet, signInTarget("https://evil.example.com/", testReply, "c"), nil))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), corewsfed.FaultCodeAccessDenied) {
		t.Fatalf("fault code missing: %s", recorder.Body.String())
	}
}

// TestHandleSignInRequiresReply rejects a sign-in without wreply. | TestHandleSignInRequiresReply
// 拒绝没有 wreply 的登录。
func TestHandleSignInRequiresReply(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	target := "/wsfed/signin?wa=" + corewsfed.ActionSignIn + "&wtrealm=" + url.QueryEscape(testRealm)
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodGet, target, nil))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), corewsfed.FaultCodeInvalidRequest) {
		t.Fatalf("fault code missing: %s", recorder.Body.String())
	}
}

// TestHandleSignInLoginRedirect redirects when authentication is required. |
// TestHandleSignInLoginRedirect 在需要认证时重定向。
func TestHandleSignInLoginRedirect(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{err: corewsfed.ErrLoginRequired}, nil)
	handler := NewHandler(sts, HandlerOptions{LoginURL: "https://sts.example.com/login"})
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodGet, signInTarget(testRealm, testReply, "ctx"), nil))
	if recorder.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	location := recorder.Header().Get("Location")
	if !strings.HasPrefix(location, "https://sts.example.com/login?return_to=") {
		t.Fatalf("location = %q", location)
	}
}

// TestHandleSignInLoginHandler uses a login handler. | TestHandleSignInLoginHandler 使用登录处理器。
func TestHandleSignInLoginHandler(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: nil}, nil)
	handler := NewHandler(sts, HandlerOptions{
		LoginHandler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
	})
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodGet, signInTarget(testRealm, testReply, "ctx"), nil))
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d", recorder.Code)
	}
}

// TestHandleSignInAuthenticatorError renders a server fault. | TestHandleSignInAuthenticatorError
// 渲染服务端故障。
func TestHandleSignInAuthenticatorError(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{err: errors.New("backend down")}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodGet, signInTarget(testRealm, testReply, "ctx"), nil))
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), corewsfed.FaultCodeServerError) {
		t.Fatalf("fault missing: %s", recorder.Body.String())
	}
}

// TestHandleSignInRealmResolver uses a dynamic realm resolver. | TestHandleSignInRealmResolver 使用
// 动态领域解析器。
func TestHandleSignInRealmResolver(t *testing.T) {
	resolvedReply := "https://rp.example.com/resolved"
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, func(config *corewsfed.STSConfig) {
		config.AllowedRealms = nil
		config.RealmResolver = corewsfed.RealmResolverFunc(func(_ context.Context, realm, replyURL string) (string, error) {
			if realm != testRealm {
				return "", corewsfed.ErrInvalidRealm
			}
			return resolvedReply, nil
		})
	})
	handler := NewHandler(sts, HandlerOptions{})
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodGet, signInTarget(testRealm, "", "ctx"), nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), resolvedReply) {
		t.Fatalf("resolved reply missing: %s", recorder.Body.String())
	}
	rejected := httptest.NewRecorder()
	handler.HandleSignIn(rejected, httptest.NewRequest(http.MethodGet, signInTarget("https://evil.example.com/", testReply, "ctx"), nil))
	if rejected.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rejected.Code)
	}
}

// TestHandleSignInInvalidMethod rejects unsupported methods. | TestHandleSignInInvalidMethod 拒绝
// 不支持的方法。
func TestHandleSignInInvalidMethod(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodDelete, "/wsfed/signin", nil))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", recorder.Code)
	}
}

// TestHandleSignOutDeletesSessions deletes IdP sessions on sign-out. | TestHandleSignOutDeletesSessions
// 在登出时删除 IdP 会话。
func TestHandleSignOutDeletesSessions(t *testing.T) {
	authenticator := &stubAuthenticator{principal: testPrincipal()}
	sts := newTestSTS(t, authenticator, nil)
	handler := NewHandler(sts, HandlerOptions{})
	signInRecorder := httptest.NewRecorder()
	handler.HandleSignIn(signInRecorder, httptest.NewRequest(http.MethodGet, signInTarget(testRealm, testReply, "ctx"), nil))
	if signInRecorder.Code != http.StatusOK {
		t.Fatalf("sign-in status = %d", signInRecorder.Code)
	}
	sessions, err := sts.Store().ListSessions(context.Background(), "user-1")
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions before sign-out = %d, err = %v", len(sessions), err)
	}
	target := "/wsfed/signout?wa=" + corewsfed.ActionSignOutCleanup + "&wtrealm=" + url.QueryEscape(testRealm) + "&wctx=ctx"
	recorder := httptest.NewRecorder()
	handler.HandleSignOut(recorder, httptest.NewRequest(http.MethodGet, target, nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("sign-out status = %d, body = %s", recorder.Code, recorder.Body.String())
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

// TestHandleSignOutPostsResult posts a sign-out result to wreply. | TestHandleSignOutPostsResult
// 把登出结果 POST 到 wreply。
func TestHandleSignOutPostsResult(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	target := "/wsfed/signout?wa=" + corewsfed.ActionSignOut + "&wtrealm=" + url.QueryEscape(testRealm) +
		"&wreply=" + url.QueryEscape(testReply) + "&wctx=ctx"
	recorder := httptest.NewRecorder()
	handler.HandleSignOut(recorder, httptest.NewRequest(http.MethodGet, target, nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	if !strings.Contains(body, `name="wresult"`) || !strings.Contains(body, `name="wctx"`) {
		t.Fatalf("sign-out fields missing: %s", body)
	}
	if !strings.Contains(body, "Cancel") && !strings.Contains(body, "RequestSecurityTokenResponseCollection") {
		t.Fatalf("sign-out result missing: %s", body)
	}
}

// TestHandleSignOutRejectsRealm rejects an unknown realm during sign-out. |
// TestHandleSignOutRejectsRealm 在登出期间拒绝未知领域。
func TestHandleSignOutRejectsRealm(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	target := "/wsfed/signout?wa=" + corewsfed.ActionSignOut + "&wtrealm=" + url.QueryEscape("https://evil.example.com/")
	recorder := httptest.NewRecorder()
	handler.HandleSignOut(recorder, httptest.NewRequest(http.MethodGet, target, nil))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
}

// TestHTTPAuthenticatorReceivesExchange passes the HTTP request to authenticators. |
// TestHTTPAuthenticatorReceivesExchange 把 HTTP 请求传给认证器。
func TestHTTPAuthenticatorReceivesExchange(t *testing.T) {
	var deviceHeader string
	authenticator := HTTPAuthenticatorFunc(func(_ context.Context, _ http.ResponseWriter, r *http.Request, request *corewsfed.SignInRequest) (*auth.Principal, error) {
		deviceHeader = r.Header.Get("X-Device-ID")
		if request == nil || request.Wtrealm != testRealm {
			return nil, errors.New("unexpected request")
		}
		return testPrincipal(), nil
	})
	sts := newTestSTS(t, authenticator, nil)
	handler := NewHandler(sts, HandlerOptions{})
	request := httptest.NewRequest(http.MethodGet, signInTarget(testRealm, testReply, "ctx"), nil)
	request.Header.Set("X-Device-ID", "device-7")
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if deviceHeader != "device-7" {
		t.Fatalf("device header = %q", deviceHeader)
	}
}

// TestAdaptAuthenticator adapts a saml.Authenticator. | TestAdaptAuthenticator 适配 saml.Authenticator。
func TestAdaptAuthenticator(t *testing.T) {
	adapted := AdaptAuthenticator(saml.AuthenticatorFunc(func(_ context.Context, request *saml.AuthnRequest) (*auth.Principal, error) {
		if request == nil || request.Issuer == nil || request.Issuer.Value != testRealm || request.AssertionConsumerServiceURL != testReply {
			return nil, errors.New("unexpected authn request")
		}
		return testPrincipal(), nil
	}))
	principal, err := adapted.Authenticate(context.Background(), &corewsfed.SignInRequest{Wtrealm: testRealm, Wreply: testReply})
	if err != nil || principal == nil || principal.Subject != "user-1" {
		t.Fatalf("principal = %+v, err = %v", principal, err)
	}
	if AdaptAuthenticator(nil) != nil {
		t.Fatalf("nil authenticator did not adapt to nil")
	}
}

// TestMetadataHandler serves and validates the metadata endpoint. | TestMetadataHandler 提供并校验
// 元数据端点。
func TestMetadataHandler(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	recorder := httptest.NewRecorder()
	handler.MetadataHandler(recorder, httptest.NewRequest(http.MethodGet, "/wsfed/metadata", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Header().Get("Content-Type"), "wsfederationmetadata") {
		t.Fatalf("status = %d, content type = %q", recorder.Code, recorder.Header().Get("Content-Type"))
	}
	if !strings.Contains(recorder.Body.String(), "EntityDescriptor") {
		t.Fatalf("metadata missing: %s", recorder.Body.String())
	}
	badMethod := httptest.NewRecorder()
	handler.MetadataHandler(badMethod, httptest.NewRequest(http.MethodPost, "/wsfed/metadata", nil))
	if badMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", badMethod.Code)
	}
}

// TestSTSRouterMount mounts the STS on a YD router. | TestSTSRouterMount 在 YD 路由上挂载 STS。
func TestSTSRouterMount(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	r := ydxrouter.New()
	RegisterSTS(r, sts, "/idp")
	for _, path := range []string{"/idp/wsfed/metadata", signInTargetForPrefix("/idp")} {
		recorder := httptest.NewRecorder()
		r.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("path %s status = %d, body = %s", path, recorder.Code, recorder.Body.String())
		}
	}
}

// signInTargetForPrefix builds a prefixed sign-in target. | signInTargetForPrefix 构建带前缀的登录目标。
func signInTargetForPrefix(prefix string) string {
	return prefix + "/wsfed/signin?wa=" + corewsfed.ActionSignIn + "&wtrealm=" + url.QueryEscape(testRealm) +
		"&wreply=" + url.QueryEscape(testReply) + "&wctx=ctx"
}

// TestSTSHTTPHandlerMount mounts the STS with net/http. | TestSTSHTTPHandlerMount 使用 net/http 挂载 STS。
func TestSTSHTTPHandlerMount(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	server := httptest.NewServer(handler.HTTPHandler("/idp"))
	defer server.Close()
	response, err := http.Get(server.URL + "/idp/wsfed/metadata")
	if err != nil {
		t.Fatalf("GET metadata: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read metadata: %v", err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "EntityDescriptor") {
		t.Fatalf("status = %d, body = %s", response.StatusCode, body)
	}
	signIn, err := http.Get(server.URL + signInTargetForPrefix("/idp"))
	if err != nil {
		t.Fatalf("GET sign-in: %v", err)
	}
	defer func() { _ = signIn.Body.Close() }()
	signInBody, err := io.ReadAll(signIn.Body)
	if err != nil {
		t.Fatalf("read sign-in: %v", err)
	}
	if signIn.StatusCode != http.StatusOK || !strings.Contains(string(signInBody), `name="wresult"`) {
		t.Fatalf("sign-in status = %d, body = %s", signIn.StatusCode, signInBody)
	}
}

// TestConcurrentSTSHandlers exercises shared stores under concurrency. | TestConcurrentSTSHandlers
// 在并发下测试共享存储。
func TestConcurrentSTSHandlers(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	handler := NewHandler(sts, HandlerOptions{})
	const workers = 16
	var wait sync.WaitGroup
	statuses := make(chan int, workers*3)
	for index := 0; index < workers; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			signIn := httptest.NewRecorder()
			handler.HandleSignIn(signIn, httptest.NewRequest(http.MethodGet, signInTarget(testRealm, testReply, "ctx"), nil))
			statuses <- signIn.Code
			signOut := httptest.NewRecorder()
			handler.HandleSignOut(signOut, httptest.NewRequest(http.MethodGet, "/wsfed/signout?wa="+corewsfed.ActionSignOutCleanup, nil))
			statuses <- signOut.Code
			metadata := httptest.NewRecorder()
			handler.MetadataHandler(metadata, httptest.NewRequest(http.MethodGet, "/wsfed/metadata", nil))
			statuses <- metadata.Code
		}()
	}
	wait.Wait()
	close(statuses)
	for status := range statuses {
		if status != http.StatusOK {
			t.Fatalf("status = %d", status)
		}
	}
}

// TestHandleSignInUsesJWTIssuerExpiry verifies that the published WS-Federation response lifetime
// matches the JWT exp chosen by the issuer instead of the configured token TTL. |
// TestHandleSignInUsesJWTIssuerExpiry 验证发布的 WS-Federation 响应寿命与签发方选择的 JWT exp
// 一致，而不是配置的令牌 TTL。
func TestHandleSignInUsesJWTIssuerExpiry(t *testing.T) {
	jwtExpiry := testNow.Add(17 * time.Minute)
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, func(config *corewsfed.STSConfig) {
		config.TokenType = corewsfed.TokenTypeJWT
		config.JWTIssuer = corewsfed.JWTIssuerFunc(func(context.Context, *auth.Principal, string, time.Duration) (string, time.Time, error) {
			return "header.payload.signature", jwtExpiry, nil
		})
	})
	handler := NewHandler(sts, HandlerOptions{})
	recorder := httptest.NewRecorder()
	handler.HandleSignIn(recorder, httptest.NewRequest(http.MethodGet, signInTarget(testRealm, testReply, "ctx"), nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	wresult := hiddenFormValue(recorder.Body.String(), corewsfed.ParamWresult)
	if wresult == "" {
		t.Fatalf("wresult field missing: %s", recorder.Body.String())
	}
	collection, err := corewsfed.ParseWResultString(wresult)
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

// TestParseSignInRequestPOST parses a form body and prefers it over query values. |
// TestParseSignInRequestPOST 解析表单正文并让其优先于查询值。
func TestParseSignInRequestPOST(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/signin?wctx=from-query", strings.NewReader(url.Values{
		corewsfed.ParamWA:      {corewsfed.ActionSignIn},
		corewsfed.ParamWtrealm: {testRealm},
		corewsfed.ParamWctx:    {"from-body"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	values, err := requestValues(request)
	if err != nil {
		t.Fatalf("requestValues: %v", err)
	}
	parsed, err := corewsfed.ParseSignInValues(values)
	if err != nil {
		t.Fatalf("ParseSignInValues: %v", err)
	}
	if parsed.Wctx != "from-body" {
		t.Fatalf("wctx = %q, want from-body", parsed.Wctx)
	}
}

// TestRequestBodyLimit rejects oversized bodies. | TestRequestBodyLimit 拒绝过大的正文。
func TestRequestBodyLimit(t *testing.T) {
	body := strings.Repeat("a", corewsfed.MaxRequestBytes+16)
	request := httptest.NewRequest(http.MethodPost, "/signin", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := requestValues(request); !errors.Is(err, corewsfed.ErrRequestTooLarge) {
		t.Fatalf("err = %v, want ErrRequestTooLarge", err)
	}
}

// TestRequestBodyLimitAndPreference rejects oversized bodies and prefers form values. |
// TestRequestBodyLimitAndPreference 拒绝过大正文并优先表单值。
func TestRequestBodyLimitAndPreference(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/signin?wctx=from-query", strings.NewReader(url.Values{
		corewsfed.ParamWA:      {corewsfed.ActionSignIn},
		corewsfed.ParamWtrealm: {testRealm},
		corewsfed.ParamWctx:    {"from-body"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	values, err := requestValues(request)
	if err != nil {
		t.Fatalf("requestValues: %v", err)
	}
	if values.Get(corewsfed.ParamWctx) != "from-body" {
		t.Fatalf("wctx = %q, want from-body", values.Get(corewsfed.ParamWctx))
	}
	oversized := httptest.NewRequest(http.MethodPost, "/signin", strings.NewReader(strings.Repeat("a", corewsfed.MaxRequestBytes+16)))
	oversized.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := requestValues(oversized); !errors.Is(err, corewsfed.ErrRequestTooLarge) {
		t.Fatalf("err = %v, want ErrRequestTooLarge", err)
	}
}
