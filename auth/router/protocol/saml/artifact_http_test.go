package saml

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	coresaml "github.com/shibingli/ydx/auth/protocol/saml"
	"github.com/shibingli/ydx/xml"
)

// TestIdentityProviderArtifactResolutionHTTP covers SOAP success, faults and body limits. |
// TestIdentityProviderArtifactResolutionHTTP 覆盖 SOAP 成功、异常与正文限制。
func TestIdentityProviderArtifactResolutionHTTP(t *testing.T) {
	idp := newTestIdentityProvider(t, func(config *coresaml.IdentityProviderConfig) {
		config.AllowUnsignedArtifactResolve = true
	}, IdentityProviderOptions{})
	artifact, err := coresaml.NewArtifact(0, idp.ArtifactSourceID())
	if err != nil {
		t.Fatal(err)
	}
	store, ok := idp.Store().(coresaml.ArtifactStore)
	if !ok {
		t.Fatal("store does not implement ArtifactStore")
	}
	if err := store.SaveArtifact(context.Background(), &coresaml.ArtifactRecord{
		Artifact:    *artifact,
		Message:     []byte(`<samlp:Response xmlns:samlp="` + coresaml.NamespaceProtocol + `"/>`),
		SPEntityID:  "https://sp.example/metadata",
		IDPEntityID: "https://idp.example/metadata",
		IssuedAt:    testNow,
		ExpiresAt:   testNow.Add(time.Minute),
	}, testNow); err != nil {
		t.Fatal(err)
	}
	resolve, err := xml.Marshal(&coresaml.ArtifactResolve{
		ID:           "resolve-1",
		Version:      coresaml.Version,
		IssueInstant: coresaml.FormatTime(testNow),
		Destination:  idp.Config().ArtifactResolutionURL,
		Issuer:       &coresaml.Issuer{Value: "https://sp.example/metadata"},
		Artifact:     artifact.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope := coresaml.BuildSOAPEnvelope(resolve)

	post := func(body []byte, contentType, action string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/saml/artifact", bytes.NewReader(body))
		request.Header.Set("Content-Type", contentType)
		if action != "" {
			request.Header.Set("SOAPAction", action)
		}
		recorder := httptest.NewRecorder()
		idp.HandleArtifactResolution(recorder, request)
		return recorder
	}

	recorder := post(envelope, coresaml.SOAPContentType, coresaml.SOAPActionArtifactResolve)
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != coresaml.SOAPContentType {
		t.Fatalf("resolve = %d %q", recorder.Code, recorder.Header().Get("Content-Type"))
	}
	if !bytes.Contains(recorder.Body.Bytes(), []byte("ArtifactResponse")) {
		t.Fatalf("body = %s", recorder.Body.String())
	}

	recorder = post(envelope, coresaml.SOAPContentType, coresaml.SOAPActionArtifactResponse)
	if recorder.Code != http.StatusBadRequest || !bytes.Contains(recorder.Body.Bytes(), []byte("faultcode")) {
		t.Fatalf("action fault = %d %s", recorder.Code, recorder.Body.String())
	}

	recorder = post([]byte("not xml"), coresaml.SOAPContentType, coresaml.SOAPActionArtifactResolve)
	if recorder.Code != http.StatusBadRequest || !bytes.Contains(recorder.Body.Bytes(), []byte("faultcode")) {
		t.Fatalf("malformed fault = %d %s", recorder.Code, recorder.Body.String())
	}

	oversized := httptest.NewRequest(http.MethodPost, "/saml/artifact", strings.NewReader("<x/>"))
	oversized.ContentLength = coresaml.MaxSOAPMessageBytes + 1
	oversizedRecorder := httptest.NewRecorder()
	idp.HandleArtifactResolution(oversizedRecorder, oversized)
	if oversizedRecorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d", oversizedRecorder.Code)
	}

	getRecorder := httptest.NewRecorder()
	idp.HandleArtifactResolution(getRecorder, httptest.NewRequest(http.MethodGet, "/saml/artifact", nil))
	if getRecorder.Code != http.StatusMethodNotAllowed || getRecorder.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET = %d allow=%q", getRecorder.Code, getRecorder.Header().Get("Allow"))
	}

	soap12 := coresaml.BuildSOAPEnvelopeVersion(coresaml.SOAPVersion12, resolve)
	recorder = post(soap12, coresaml.SOAPContentType12+`; action="`+coresaml.SOAPActionArtifactResponse+`"`, "")
	if recorder.Code != http.StatusBadRequest || recorder.Header().Get("Content-Type") != coresaml.SOAPContentType12 {
		t.Fatalf("SOAP 1.2 action = %d %q", recorder.Code, recorder.Header().Get("Content-Type"))
	}
	if !bytes.Contains(recorder.Body.Bytes(), []byte("env:Sender")) {
		t.Fatalf("SOAP 1.2 fault = %s", recorder.Body.String())
	}
}

// TestNewServiceProviderConfiguresDefaultTransport checks that wrapping a core SP adds the HTTP
// artifact transport. | TestNewServiceProviderConfiguresDefaultTransport 校验包装核心 SP 时补上
// HTTP 工件传输。
func TestNewServiceProviderConfiguresDefaultTransport(t *testing.T) {
	coreProvider, err := coresaml.NewServiceProvider(coresaml.ServiceProviderConfig{
		EntityID:    "https://sp.example/metadata",
		ACSURL:      "https://sp.example/acs",
		SLOURL:      "https://sp.example/slo",
		IDPMetadata: testIDPMetadata(),
		Store:       coresaml.NewMemoryStore(),
	})
	if err != nil {
		t.Fatalf("core sp: %v", err)
	}
	wrapped := NewServiceProvider(coreProvider, ServiceProviderOptions{})
	if wrapped.Config().ArtifactTransport == nil {
		t.Fatal("default artifact transport was not configured")
	}
	explicit := testTransport{}
	wrapped = NewServiceProvider(coreProvider, ServiceProviderOptions{ArtifactTransport: explicit})
	if wrapped.Config().ArtifactTransport == nil {
		t.Fatal("explicit artifact transport was not configured")
	}
}

// testTransport is a no-op SOAPTransport. | testTransport 是无操作 SOAPTransport。
type testTransport struct{}

// PostSOAP fails every call. | PostSOAP 每次调用都失败。
func (testTransport) PostSOAP(context.Context, *coresaml.SOAPPostRequest) (*coresaml.SOAPPostResponse, error) {
	return nil, errors.New("not configured")
}

// TestHTTPTransport covers the net/http artifact transport. | TestHTTPTransport 覆盖 net/http 工件传输。
func TestHTTPTransport(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("SOAPAction") != coresaml.SOAPActionArtifactResolve {
			http.Error(w, "missing action", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", coresaml.SOAPContentType)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("body"))
	}))
	defer server.Close()
	response, err := (HTTPTransport{}).PostSOAP(context.Background(), &coresaml.SOAPPostRequest{
		URL:    server.URL,
		Header: map[string]string{"SOAPAction": coresaml.SOAPActionArtifactResolve},
		Body:   []byte("request"),
	})
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "body" {
		t.Fatalf("body = %q err=%v", body, err)
	}
	if response.StatusCode != http.StatusAccepted || response.ContentType != coresaml.SOAPContentType {
		t.Fatalf("response = %+v", response)
	}
	if _, err := (HTTPTransport{}).PostSOAP(context.Background(), nil); !errors.Is(err, coresaml.ErrInvalidRequest) {
		t.Fatalf("nil request error = %v", err)
	}
}

// staticMetadataResolver implements MetadataResolver with fixed metadata. | staticMetadataResolver
// 使用固定元数据实现 MetadataResolver。
type staticMetadataResolver struct {
	metadata *coresaml.EntityDescriptor
}

// Resolve returns the fixed metadata. | Resolve 返回固定元数据。
func (r staticMetadataResolver) Resolve(context.Context, string) (*coresaml.EntityDescriptor, error) {
	return r.metadata, nil
}

// encodedRedirect encodes a document for the redirect binding. | encodedRedirect 为重定向绑定编码文档。
func encodedRedirect(t *testing.T, document []byte) string {
	t.Helper()
	encoded, err := coresaml.EncodeRedirect(document)
	if err != nil {
		t.Fatalf("EncodeRedirect: %v", err)
	}
	return encoded
}

// formRequest builds a form-encoded POST request. | formRequest 构建表单编码的 POST 请求。
func formRequest(target string, values url.Values) *http.Request {
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return request
}

// hiddenValue extracts the value of a hidden input by name. | hiddenValue 按名称提取隐藏输入值。
func hiddenValue(body, name string) string {
	needle := `name="` + name + `" value="`
	start := strings.Index(body, needle)
	if start < 0 {
		return ""
	}
	start += len(needle)
	end := strings.Index(body[start:], `"`)
	if end < 0 {
		return ""
	}
	return body[start : start+end]
}
