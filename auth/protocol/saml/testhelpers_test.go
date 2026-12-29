package saml

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
)

// testSOAPTransport adapts net/http for artifact resolution in tests. | testSOAPTransport 在测试中
// 为工件解析适配 net/http。
type testSOAPTransport struct {
	client *http.Client
}

// PostSOAP sends one SOAP request. | PostSOAP 发送一次 SOAP 请求。
func (t testSOAPTransport) PostSOAP(ctx context.Context, request *SOAPPostRequest) (*SOAPPostResponse, error) {
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, request.URL, bytes.NewReader(request.Body))
	if err != nil {
		return nil, err
	}
	for name, value := range request.Header {
		httpRequest.Header.Set(name, value)
	}
	client := t.client
	if client == nil {
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	response, err := client.Do(httpRequest)
	if err != nil {
		return nil, err
	}
	return &SOAPPostResponse{
		StatusCode:  response.StatusCode,
		ContentType: response.Header.Get("Content-Type"),
		Body:        response.Body,
	}, nil
}

// testSOAPBody renders a byte slice like a recorder buffer in tests. | testSOAPBody 在测试中像 recorder
// 缓冲区一样渲染字节切片。
type testSOAPBody []byte

// String returns the body as a string. | String 把正文返回为字符串。
func (b testSOAPBody) String() string { return string(b) }

// Bytes returns the body bytes. | Bytes 返回正文字节。
func (b testSOAPBody) Bytes() []byte { return b }

// testArtifactExchange is the rendered outcome of one core artifact resolution. | testArtifactExchange
// 是一次核心工件解析的渲染结果。
type testArtifactExchange struct {
	Code int
	Body testSOAPBody
}

// exchangeArtifactResolve renders ProcessArtifactResolve as a status and body. | exchangeArtifactResolve
// 把 ProcessArtifactResolve 渲染为状态与正文。
func exchangeArtifactResolve(idp *IdentityProvider, body []byte) testArtifactExchange {
	result, err := idp.ProcessArtifactResolve(context.Background(), body)
	if err == nil {
		return testArtifactExchange{Code: http.StatusOK, Body: BuildSOAPEnvelopeVersion(result.Version, result.Payload)}
	}
	var fault *ArtifactResolveError
	if errors.As(err, &fault) {
		version := fault.Version
		if version == "" {
			version = SOAPVersion11
		}
		status := http.StatusBadRequest
		if fault.Server {
			status = http.StatusInternalServerError
		}
		return testArtifactExchange{Code: status, Body: BuildSOAPFault(version, fault.Code, fault.Reason)}
	}
	return testArtifactExchange{Code: http.StatusBadRequest, Body: BuildSOAPFault(SOAPVersion11, "soap:Client", "invalid SOAP request")}
}

// serveArtifactResolutionTest adapts ProcessArtifactResolve to an http.Handler for transport tests. |
// serveArtifactResolutionTest 把 ProcessArtifactResolve 适配为用于传输测试的 http.Handler。
func serveArtifactResolutionTest(idp *IdentityProvider, w http.ResponseWriter, r *http.Request) {
	version := SOAPVersionFromContentType(r.Header.Get("Content-Type"))
	if version == "" {
		version = SOAPVersion11
	}
	if err := CheckSOAPAction(r.Header.Get("SOAPAction"), r.Header.Get("Content-Type"), SOAPActionArtifactResolve); err != nil {
		writeTestSOAPFault(w, version, http.StatusBadRequest, "soap:Client", "invalid SOAPAction")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxSOAPMessageBytes+1))
	if err != nil || len(body) > MaxSOAPMessageBytes {
		writeTestSOAPFault(w, version, http.StatusRequestEntityTooLarge, "soap:Client", "message too large")
		return
	}
	result, err := idp.ProcessArtifactResolve(r.Context(), body)
	if err != nil {
		var fault *ArtifactResolveError
		if errors.As(err, &fault) {
			faultVersion := fault.Version
			if faultVersion == "" {
				faultVersion = version
			}
			status := http.StatusBadRequest
			if fault.Server {
				status = http.StatusInternalServerError
			}
			writeTestSOAPFault(w, faultVersion, status, fault.Code, fault.Reason)
			return
		}
		writeTestSOAPFault(w, version, http.StatusBadRequest, "soap:Client", "invalid SOAP request")
		return
	}
	writeTestSOAPPayload(w, result.Version, result.Payload)
}

// writeTestSOAPPayload writes a SOAP envelope in tests. | writeTestSOAPPayload 在测试中写入 SOAP 信封。
func writeTestSOAPPayload(w http.ResponseWriter, version SOAPVersion, payload []byte) {
	w.Header().Set("Content-Type", SOAPContentTypeFor(version))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(BuildSOAPEnvelopeVersion(version, payload))
}

// writeTestSOAPFault writes a SOAP fault in tests. | writeTestSOAPFault 在测试中写入 SOAP 异常。
func writeTestSOAPFault(w http.ResponseWriter, version SOAPVersion, status int, code, reason string) {
	w.Header().Set("Content-Type", SOAPContentTypeFor(version))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(BuildSOAPFault(version, code, reason))
}
