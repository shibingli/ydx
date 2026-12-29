package saml

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shibingli/ydx/auth"
	coresaml "github.com/shibingli/ydx/auth/protocol/saml"
	ydxrouter "github.com/shibingli/ydx/router"
	"github.com/shibingli/ydx/xml"
)

// testNow is the fixed clock of the adapter tests. | testNow 是适配器测试的固定时钟。
var testNow = time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)

// testIDPMetadata returns IdP metadata pointing at example URLs. | testIDPMetadata 返回指向示例 URL 的
// IdP 元数据。
func testIDPMetadata() *coresaml.EntityDescriptor {
	return &coresaml.EntityDescriptor{
		EntityID: "https://idp.example/metadata",
		IDPSSODescriptor: &coresaml.IDPSSODescriptor{
			ProtocolSupportEnumeration: coresaml.NamespaceProtocol,
			SingleSignOnService: []coresaml.Endpoint{
				{Binding: coresaml.BindingHTTPRedirect, Location: "https://idp.example/sso"},
				{Binding: coresaml.BindingHTTPPost, Location: "https://idp.example/sso"},
			},
			SingleLogoutService: []coresaml.Endpoint{
				{Binding: coresaml.BindingHTTPRedirect, Location: "https://idp.example/slo"},
				{Binding: coresaml.BindingHTTPPost, Location: "https://idp.example/slo"},
			},
		},
	}
}

// testSPMetadata returns SP metadata with an SLO endpoint. | testSPMetadata 返回带 SLO 端点的 SP 元数据。
func testSPMetadata() *coresaml.EntityDescriptor {
	return &coresaml.EntityDescriptor{
		EntityID: "https://sp.example/metadata",
		SPSSODescriptor: &coresaml.SPSSODescriptor{
			ProtocolSupportEnumeration: coresaml.NamespaceProtocol,
			AssertionConsumerService: []coresaml.IndexedEndpoint{
				{Binding: coresaml.BindingHTTPPost, Location: "https://sp.example/acs", Index: 0, IsDefault: true},
			},
			SingleLogoutService: []coresaml.Endpoint{
				{Binding: coresaml.BindingHTTPPost, Location: "https://sp.example/slo"},
				{Binding: coresaml.BindingHTTPRedirect, Location: "https://sp.example/slo"},
			},
		},
	}
}

// newTestIdentityProvider returns a wrapped IdP for HTTP tests. | newTestIdentityProvider 返回用于
// HTTP 测试的已包装 IdP。
func newTestIdentityProvider(t *testing.T, mutate func(*coresaml.IdentityProviderConfig), options IdentityProviderOptions) *IdentityProvider {
	t.Helper()
	config := coresaml.IdentityProviderConfig{
		EntityID:             "https://idp.example/metadata",
		SSOURL:               "https://idp.example/sso",
		SLOURL:               "https://idp.example/slo",
		AllowUnregisteredACS: true,
		Store:                coresaml.NewMemoryStore(),
		Now:                  func() time.Time { return testNow },
		Authenticator: coresaml.AuthenticatorFunc(func(context.Context, *coresaml.AuthnRequest) (*auth.Principal, error) {
			return &auth.Principal{Subject: "alice", Email: "alice@example.com"}, nil
		}),
	}
	if mutate != nil {
		mutate(&config)
	}
	wrapped, err := NewIdentityProviderWithConfig(config, options)
	if err != nil {
		t.Fatalf("idp: %v", err)
	}
	return wrapped
}

// newTestServiceProvider returns a wrapped SP for HTTP tests. | newTestServiceProvider 返回用于 HTTP
// 测试的已包装 SP。
func newTestServiceProvider(t *testing.T, mutate func(*coresaml.ServiceProviderConfig), options ServiceProviderOptions) *ServiceProvider {
	t.Helper()
	config := coresaml.ServiceProviderConfig{
		EntityID:          "https://sp.example/metadata",
		ACSURL:            "https://sp.example/acs",
		SLOURL:            "https://sp.example/slo",
		IDPMetadata:       testIDPMetadata(),
		Store:             coresaml.NewMemoryStore(),
		AllowIDPInitiated: true,
		AllowUnsigned:     true,
		Now:               func() time.Time { return testNow },
	}
	if mutate != nil {
		mutate(&config)
	}
	wrapped, err := NewServiceProviderWithConfig(config, options)
	if err != nil {
		t.Fatalf("sp: %v", err)
	}
	return wrapped
}

// authnRequestXML builds an AuthnRequest targeting the test IdP. | authnRequestXML 构建发往测试 IdP 的
// AuthnRequest。
func authnRequestXML(t *testing.T, binding, acsURL string) []byte {
	t.Helper()
	document, err := xml.Marshal(&coresaml.AuthnRequest{
		ID:                          "id-1",
		Version:                     coresaml.Version,
		IssueInstant:                coresaml.FormatTime(testNow),
		Destination:                 "https://idp.example/sso",
		ProtocolBinding:             binding,
		AssertionConsumerServiceURL: acsURL,
		Issuer:                      &coresaml.Issuer{Value: "https://sp.example/metadata"},
	})
	if err != nil {
		t.Fatalf("authn request: %v", err)
	}
	return document
}

// signedResponse builds an IdP response and returns its POST encoding. | signedResponse 构建 IdP 响应并
// 返回其 POST 编码。
func signedResponse(t *testing.T, idp *IdentityProvider, binding string) ([]byte, string) {
	t.Helper()
	result, err := idp.ProcessAuthnRequest(context.Background(), &coresaml.SSORequest{
		Encoded:    coresaml.EncodePost(authnRequestXML(t, binding, "https://sp.example/acs")),
		RelayState: "relay-1",
	})
	if err != nil {
		t.Fatalf("idp response: %v", err)
	}
	if result.Action != coresaml.SSOActionRespond {
		t.Fatalf("action = %q", result.Action)
	}
	return result.Document, coresaml.EncodePost(result.Document)
}

// TestRegisterMountsEndpoints checks YD router registration for both providers. |
// TestRegisterMountsEndpoints 校验两个提供方的 YD 路由注册。
func TestRegisterMountsEndpoints(t *testing.T) {
	idp := newTestIdentityProvider(t, nil, IdentityProviderOptions{})
	r := ydxrouter.New()
	idp.Register(r, "")
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, idp.Config().MetadataPath, nil))
	if recorder.Code != http.StatusOK || !bytes.Contains(recorder.Body.Bytes(), []byte("EntityDescriptor")) {
		t.Fatalf("idp metadata status = %d", recorder.Code)
	}

	sp := newTestServiceProvider(t, nil, ServiceProviderOptions{})
	spRouter := ydxrouter.New()
	sp.Register(spRouter, "")
	recorder = httptest.NewRecorder()
	spRouter.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, sp.Config().MetadataPath, nil))
	if recorder.Code != http.StatusOK || !bytes.Contains(recorder.Body.Bytes(), []byte("EntityDescriptor")) {
		t.Fatalf("sp metadata status = %d", recorder.Code)
	}

	RegisterIdP(ydxrouter.New(), nil, "/saml")
	RegisterSP(ydxrouter.New(), nil, "/saml")
	RegisterIdP(nil, nil, "/saml")
	RegisterSP(nil, nil, "/saml")
}

// TestIdentityProviderSSOHTTP covers POST form delivery, login redirect and custom error handling. |
// TestIdentityProviderSSOHTTP 覆盖 POST 表单投递、登录重定向与自定义错误处理。
func TestIdentityProviderSSOHTTP(t *testing.T) {
	idp := newTestIdentityProvider(t, nil, IdentityProviderOptions{})
	recorder := httptest.NewRecorder()
	form := url.Values{"SAMLRequest": {coresaml.EncodePost(authnRequestXML(t, coresaml.BindingHTTPPost, "https://sp.example/acs"))}, "RelayState": {"relay-1"}}
	idp.HandleSSO(recorder, formRequest("/sso", form))
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d headers=%v", recorder.Code, recorder.Header())
	}
	body := recorder.Body.String()
	if !strings.Contains(body, `name="SAMLResponse"`) || !strings.Contains(body, `value="relay-1"`) {
		t.Fatalf("body = %s", body)
	}
	encoded := hiddenValue(body, "SAMLResponse")
	if encoded == "" {
		t.Fatal("missing SAMLResponse")
	}
	document, err := coresaml.DecodePost(encoded)
	if err != nil || !bytes.Contains(document, []byte("Assertion")) {
		t.Fatalf("document = %s err=%v", document, err)
	}

	login := newTestIdentityProvider(t, func(config *coresaml.IdentityProviderConfig) {
		config.LoginURL = "https://idp.example/login"
		config.Authenticator = coresaml.AuthenticatorFunc(func(context.Context, *coresaml.AuthnRequest) (*auth.Principal, error) {
			return nil, coresaml.ErrLoginRequired
		})
	}, IdentityProviderOptions{})
	recorder = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/sso?"+url.Values{"SAMLRequest": {encodedRedirect(t, authnRequestXML(t, coresaml.BindingHTTPPost, "https://sp.example/acs"))}}.Encode(), nil)
	login.HandleSSO(recorder, request)
	if recorder.Code != http.StatusFound {
		t.Fatalf("login status = %d", recorder.Code)
	}
	if location := recorder.Header().Get("Location"); !strings.HasPrefix(location, "https://idp.example/login?return_to=") {
		t.Fatalf("login location = %q", location)
	}

	custom := newTestIdentityProvider(t, nil, IdentityProviderOptions{
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusTeapot)
			_, _ = w.Write([]byte("handled"))
		},
	})
	recorder = httptest.NewRecorder()
	malformedRequest := httptest.NewRequest(http.MethodPost, "/sso", strings.NewReader("SAMLRequest=%zz"))
	malformedRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	custom.HandleSSO(recorder, malformedRequest)
	if recorder.Code != http.StatusTeapot || recorder.Body.String() != "handled" {
		t.Fatalf("error handler status = %d body=%s", recorder.Code, recorder.Body.String())
	}

	noLogin := newTestIdentityProvider(t, func(config *coresaml.IdentityProviderConfig) {
		config.Authenticator = coresaml.AuthenticatorFunc(func(context.Context, *coresaml.AuthnRequest) (*auth.Principal, error) {
			return nil, nil
		})
	}, IdentityProviderOptions{})
	recorder = httptest.NewRecorder()
	noLogin.HandleSSO(recorder, formRequest("/sso", url.Values{"SAMLRequest": {coresaml.EncodePost(authnRequestXML(t, coresaml.BindingHTTPPost, "https://sp.example/acs"))}}))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("login required status = %d", recorder.Code)
	}

	httpAuth := newTestIdentityProvider(t, func(config *coresaml.IdentityProviderConfig) {
		config.Authenticator = coresaml.AuthenticatorFunc(func(context.Context, *coresaml.AuthnRequest) (*auth.Principal, error) {
			return nil, errors.New("core authenticator must not run")
		})
	}, IdentityProviderOptions{
		Authenticate: func(_ context.Context, r *http.Request, _ *coresaml.AuthnRequest) (*auth.Principal, error) {
			return &auth.Principal{Subject: r.Header.Get("X-User")}, nil
		},
	})
	request = formRequest("/sso", url.Values{"SAMLRequest": {coresaml.EncodePost(authnRequestXML(t, coresaml.BindingHTTPPost, "https://sp.example/acs"))}})
	request.Header.Set("X-User", "bob")
	recorder = httptest.NewRecorder()
	httpAuth.HandleSSO(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("http authenticator status = %d", recorder.Code)
	}
	document, err = coresaml.DecodePost(hiddenValue(recorder.Body.String(), "SAMLResponse"))
	if err != nil || !bytes.Contains(document, []byte(">bob<")) {
		t.Fatalf("http authenticator response = %s err=%v", document, err)
	}
}

// TestIdentityProviderArtifactRedirect covers browser artifact delivery. | TestIdentityProviderArtifactRedirect
// 覆盖浏览器工件投递。
func TestIdentityProviderArtifactRedirect(t *testing.T) {
	idp := newTestIdentityProvider(t, func(config *coresaml.IdentityProviderConfig) {
		config.ArtifactResolutionURL = "https://idp.example/artifact"
	}, IdentityProviderOptions{})
	form := url.Values{"SAMLRequest": {coresaml.EncodePost(authnRequestXML(t, coresaml.BindingHTTPArtifact, "https://sp.example/acs"))}, "RelayState": {"relay"}}
	recorder := httptest.NewRecorder()
	idp.HandleSSO(recorder, formRequest("/sso", form))
	if recorder.Code != http.StatusFound {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Query().Get(coresaml.ArtifactParameter) == "" || location.Query().Get("RelayState") != "relay" {
		t.Fatalf("location = %s", location)
	}
}

// TestIdentityProviderMetadataHTTP covers GET and method rejection. |
// TestIdentityProviderMetadataHTTP 覆盖 GET 与方法拒绝。
func TestIdentityProviderMetadataHTTP(t *testing.T) {
	idp := newTestIdentityProvider(t, nil, IdentityProviderOptions{})
	recorder := httptest.NewRecorder()
	idp.MetadataHandler(recorder, httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "application/samlmetadata+xml; charset=utf-8" {
		t.Fatalf("metadata = %d %q", recorder.Code, recorder.Header().Get("Content-Type"))
	}
	if recorder.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("cache = %q", recorder.Header().Get("Cache-Control"))
	}
	recorder = httptest.NewRecorder()
	idp.MetadataHandler(recorder, httptest.NewRequest(http.MethodPost, "/saml/metadata", nil))
	if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != "GET" {
		t.Fatalf("post metadata = %d allow=%q", recorder.Code, recorder.Header().Get("Allow"))
	}
	if handler := idp.HTTPHandler(""); handler == nil {
		t.Fatal("nil HTTP handler")
	}
}

// TestIdentityProviderSLOHTTP covers redirect logout delivery. | TestIdentityProviderSLOHTTP 覆盖重定向
// 登出投递。
func TestIdentityProviderSLOHTTP(t *testing.T) {
	idp := newTestIdentityProvider(t, func(config *coresaml.IdentityProviderConfig) {
		config.AllowUnsignedLogout = true
		config.SPResolver = staticMetadataResolver{metadata: testSPMetadata()}
	}, IdentityProviderOptions{})
	document, err := xml.Marshal(&coresaml.LogoutRequest{
		ID:           "logout-1",
		Version:      coresaml.Version,
		IssueInstant: coresaml.FormatTime(testNow),
		Destination:  "https://idp.example/slo",
		NotOnOrAfter: coresaml.FormatTime(testNow.Add(5 * time.Minute)),
		Issuer:       &coresaml.Issuer{Value: "https://sp.example/metadata"},
		NameID:       coresaml.NewNameID(coresaml.NameIDUnspecified, "alice@example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded := encodedRedirect(t, document)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	idp.HandleSLO(recorder, httptest.NewRequest(http.MethodGet, "/slo?"+url.Values{"SAMLRequest": {encoded}}.Encode(), nil))
	if recorder.Code != http.StatusFound {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Query().Get("SAMLResponse") == "" {
		t.Fatalf("location = %s", location)
	}

	responseRecorder := httptest.NewRecorder()
	idp.HandleSLO(responseRecorder, formRequest("/slo", nil))
	if responseRecorder.Code != http.StatusBadRequest {
		t.Fatalf("missing message status = %d", responseRecorder.Code)
	}
}

// TestServiceProviderACSHTTP covers success, custom handlers and malformed input. |
// TestServiceProviderACSHTTP 覆盖成功、自定义处理器与畸形输入。
func TestServiceProviderACSHTTP(t *testing.T) {
	idp := newTestIdentityProvider(t, nil, IdentityProviderOptions{})
	_, encoded := signedResponse(t, idp, coresaml.BindingHTTPPost)

	sp := newTestServiceProvider(t, nil, ServiceProviderOptions{})
	recorder := httptest.NewRecorder()
	sp.ACS(recorder, formRequest("/acs", url.Values{"SAMLResponse": {encoded}, "RelayState": {"relay-1"}}))
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("acs = %d", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), `"subject":"alice"`) {
		t.Fatalf("acs body = %s", recorder.Body.String())
	}

	success := false
	custom := newTestServiceProvider(t, nil, ServiceProviderOptions{
		SuccessHandler: func(w http.ResponseWriter, _ *http.Request, result *coresaml.ValidationResult) {
			success = result != nil
			w.WriteHeader(http.StatusAccepted)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusForbidden)
		},
	})
	recorder = httptest.NewRecorder()
	custom.ACS(recorder, formRequest("/acs", url.Values{"SAMLResponse": {encoded}}))
	if recorder.Code != http.StatusAccepted || !success {
		t.Fatalf("custom success = %d success=%v", recorder.Code, success)
	}
	recorder = httptest.NewRecorder()
	custom.ACS(recorder, formRequest("/acs", nil))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("custom error = %d", recorder.Code)
	}

	recorder = httptest.NewRecorder()
	sp.ACS(recorder, formRequest("/acs", nil))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("missing response = %d", recorder.Code)
	}
	recorder = httptest.NewRecorder()
	malformedACS := httptest.NewRequest(http.MethodPost, "/acs", strings.NewReader("SAMLResponse=%zz"))
	malformedACS.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sp.ACS(recorder, malformedACS)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("malformed form = %d", recorder.Code)
	}
}

// TestServiceProviderSLOAndMetadataHTTP covers logout acknowledgement and metadata handlers. |
// TestServiceProviderSLOAndMetadataHTTP 覆盖登出确认与元数据处理器。
func TestServiceProviderSLOAndMetadataHTTP(t *testing.T) {
	sp := newTestServiceProvider(t, nil, ServiceProviderOptions{})
	if err := sp.Store().SaveRequest(context.Background(), &coresaml.RequestState{
		ID:          "logout-1",
		SPEntityID:  "https://sp.example/metadata",
		IDPEntityID: "https://idp.example/metadata",
		RelayState:  "relay-1",
		CreatedAt:   testNow,
		ExpiresAt:   testNow.Add(5 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	document, err := coresaml.EncodeLogoutResponse("https://idp.example/metadata", "https://sp.example/slo", "logout-1", testNow)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	sp.HandleSLO(recorder, formRequest("/slo", url.Values{"SAMLResponse": {coresaml.EncodePost(document)}, "RelayState": {"relay-1"}}))
	if recorder.Code != http.StatusOK || recorder.Body.String() != "logged out" {
		t.Fatalf("slo = %d %q", recorder.Code, recorder.Body.String())
	}

	recorder = httptest.NewRecorder()
	sp.MetadataHandler(recorder, httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
	if recorder.Code != http.StatusOK || !bytes.Contains(recorder.Body.Bytes(), []byte("EntityDescriptor")) {
		t.Fatalf("metadata = %d", recorder.Code)
	}
	recorder = httptest.NewRecorder()
	sp.MetadataHandler(recorder, httptest.NewRequest(http.MethodPost, "/saml/metadata", nil))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post metadata = %d", recorder.Code)
	}
	if handler := sp.HTTPHandler("/saml"); handler == nil {
		t.Fatal("nil HTTP handler")
	}
}

// TestHTTPHandlerMounts checks that HTTPHandler routes each endpoint. | TestHTTPHandlerMounts 校验
// HTTPHandler 路由每个端点。
func TestHTTPHandlerMounts(t *testing.T) {
	idp := newTestIdentityProvider(t, nil, IdentityProviderOptions{})
	handler := idp.HTTPHandler("")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("idp metadata = %d", recorder.Code)
	}
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/saml/artifact", nil))
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("idp artifact GET = %d", recorder.Code)
	}

	sp := newTestServiceProvider(t, nil, ServiceProviderOptions{})
	spHandler := sp.HTTPHandler("")
	recorder = httptest.NewRecorder()
	spHandler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("sp metadata = %d", recorder.Code)
	}
}
