package federation

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"
)

// testHTTPClient adapts a net/http client for transport-neutral provider tests. | testHTTPClient
// 为传输无关的提供方测试适配 net/http 客户端。
func testHTTPClient(client *http.Client) HTTPClient {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return netTestHTTPClient{client: client}
}

// netTestHTTPClient is a test-only HTTPClient over net/http. | netTestHTTPClient 是基于 net/http 的
// 仅测试 HTTPClient。
type netTestHTTPClient struct {
	client *http.Client
}

// Do executes one test provider request. | Do 执行一次测试提供方请求。
func (c netTestHTTPClient) Do(ctx context.Context, request *HTTPRequest) (*HTTPResponse, error) {
	var body io.Reader
	if len(request.Body) > 0 {
		body = bytes.NewReader(request.Body)
	}
	req, err := http.NewRequestWithContext(ctx, request.Method, request.URL, body)
	if err != nil {
		return nil, err
	}
	for name, values := range request.Header {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponse+1))
	if err != nil {
		return nil, err
	}
	header := Header{}
	for name, values := range resp.Header {
		header[name] = append([]string(nil), values...)
	}
	return &HTTPResponse{StatusCode: resp.StatusCode, Header: header, Body: data}, nil
}

// init installs a fallback client so brokers constructed without an explicit client can reach
// httptest servers in core tests. | init 安装回退客户端，使未显式配置客户端的代理能在核心测试中访问
// httptest 服务器。
func init() {
	if DefaultHTTPClient() == nil {
		SetDefaultHTTPClient(testHTTPClient(nil))
	}
}
