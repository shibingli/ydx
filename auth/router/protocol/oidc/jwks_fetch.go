package oidc

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/shibingli/ydx/auth/token/jose"
)

// joseFetchFunc adapts an *http.Client to the transport-neutral jose.FetchFunc. The net/http JWKS
// publisher and fetcher for external consumers live in auth/router/token/jose; this helper keeps
// the relying party self-contained inside the auth module. | joseFetchFunc 把 *http.Client 适配为
// 与传输无关的 jose.FetchFunc。面向外部使用者的 net/http JWKS 发布器与抓取器位于
// auth/router/token/jose；本辅助函数使依赖方在 auth 模块内自洽。
func joseFetchFunc(client *http.Client) jose.FetchFunc {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return func(ctx context.Context, req jose.FetchRequest) (*jose.FetchResponse, error) {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Accept", "application/jwk-set+json, application/json")
		if req.ETag != "" {
			httpReq.Header.Set("If-None-Match", req.ETag)
		}
		if req.LastModified != "" {
			httpReq.Header.Set("If-Modified-Since", req.LastModified)
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		out := &jose.FetchResponse{
			StatusCode:   resp.StatusCode,
			ETag:         resp.Header.Get("ETag"),
			LastModified: resp.Header.Get("Last-Modified"),
		}
		// 304 and non-200 responses are decided by status alone; only a 200 body is parsed. |
		// 304 与非 200 响应仅凭状态判定，只有 200 正文会被解析。
		if resp.StatusCode != http.StatusOK {
			return out, nil
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, req.MaxBodySize+1))
		if err != nil {
			return nil, err
		}
		out.Body = body
		return out, nil
	}
}
