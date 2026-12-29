// This file provides the net/http provider transport and installs it as the core fallback client.
// | 本文件提供 net/http 提供方传输，并把它安装为核心包的回退客户端。
package federation

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	corefederation "github.com/shibingli/ydx/auth/protocol/federation"
	"github.com/shibingli/ydx/errs"
)

// maxProviderResponse mirrors the core provider response body limit. | maxProviderResponse 镜像核心
// 提供方响应体上限。
const maxProviderResponse = 1 << 20

// netHTTPClient adapts *http.Client to corefederation.HTTPClient. | netHTTPClient 把 *http.Client
// 适配为 corefederation.HTTPClient。
type netHTTPClient struct {
	// client is the wrapped net/http client. | client 是被包装的 net/http 客户端。
	client *http.Client
}

// Do executes one provider request. | Do 执行一次提供方请求。
func (c netHTTPClient) Do(ctx context.Context, request *corefederation.HTTPRequest) (*corefederation.HTTPResponse, error) {
	client := c.client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	var body io.Reader
	if len(request.Body) > 0 {
		body = bytes.NewReader(request.Body)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, request.Method, request.URL, body)
	if err != nil {
		return nil, err
	}
	for name, values := range request.Header {
		for _, value := range values {
			httpRequest.Header.Add(name, value)
		}
	}
	response, err := client.Do(httpRequest)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxProviderResponse+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProviderResponse {
		return nil, errResponseTooLarge
	}
	header := corefederation.Header{}
	for name, values := range response.Header {
		header[name] = append([]string(nil), values...)
	}
	return &corefederation.HTTPResponse{StatusCode: response.StatusCode, Header: header, Body: data}, nil
}

// WrapHTTPClient adapts client to the transport-neutral provider client interface. A nil client
// uses the package default timeout. | WrapHTTPClient 把 client 适配为传输无关的提供方客户端接口。
// nil 客户端使用包默认超时。
func WrapHTTPClient(client *http.Client) corefederation.HTTPClient {
	if client == nil {
		return netHTTPClient{}
	}
	return netHTTPClient{client: client}
}

// DefaultHTTPClient returns the package net/http provider client with a 15 second timeout. |
// DefaultHTTPClient 返回带 15 秒超时的包级 net/http 提供方客户端。
func DefaultHTTPClient() *http.Client {
	return &http.Client{Timeout: 15 * time.Second}
}

// errResponseTooLarge rejects provider responses above the core limit. | errResponseTooLarge 拒绝超过
// 核心上限的提供方响应。
var errResponseTooLarge = errs.New("federation: provider response is too large | federation：提供方响应过大")

// init installs the net/http transport as the core package default so brokers constructed without
// an explicit client keep working. | init 把 net/http 传输安装为核心包默认值，使未显式配置客户端的
// 代理继续工作。
func init() {
	corefederation.SetDefaultHTTPClient(netHTTPClient{client: DefaultHTTPClient()})
}
