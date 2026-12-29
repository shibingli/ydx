package oidc

import (
	"context"

	"github.com/shibingli/ydx/auth/protocol/oauth2"
	"github.com/shibingli/ydx/auth/token/jose"
	"github.com/shibingli/ydx/errs"
)

// joseFetchFunc adapts the transport-neutral oauth2.Fetcher to the jose conditional GET contract.
// It forwards ETag and Last-Modified validators and caps the body at the requested size. |
// joseFetchFunc 把与传输无关的 oauth2.Fetcher 适配为 jose 条件 GET 契约。它转发 ETag 与
// Last-Modified 校验值，并按请求大小限制正文。
func joseFetchFunc(fetcher oauth2.Fetcher) jose.FetchFunc {
	return func(ctx context.Context, request jose.FetchRequest) (*jose.FetchResponse, error) {
		if fetcher == nil {
			return nil, errs.Detail(ErrInvalidConfig, "JWKS fetching needs a configured Fetcher | JWKS 抓取需要配置 Fetcher")
		}
		header := map[string][]string{
			"Accept": {"application/jwk-set+json, application/json"},
		}
		if request.ETag != "" {
			header["If-None-Match"] = []string{request.ETag}
		}
		if request.LastModified != "" {
			header["If-Modified-Since"] = []string{request.LastModified}
		}
		response, err := fetcher.Fetch(ctx, &oauth2.FetchRequest{
			Method: "GET",
			URL:    request.URL,
			Header: header,
		})
		if err != nil {
			return nil, err
		}
		out := &jose.FetchResponse{
			StatusCode:   response.Status,
			ETag:         response.HeaderValue("ETag"),
			LastModified: response.HeaderValue("Last-Modified"),
		}
		if response.Status == 304 {
			return out, nil
		}
		body := response.Body
		limit := request.MaxBodySize
		if limit > 0 && int64(len(body)) > limit+1 {
			body = body[:limit+1]
		}
		out.Body = body
		return out, nil
	}
}
