package oauth2

import (
	. "github.com/shibingli/ydx/auth/protocol/oauth2"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestParseAuthorizationRequestMethods verifies the HTTP method and content-type rules the adapter
// applies before calling the protocol parser. | TestParseAuthorizationRequestMethods 校验适配包在
// 调用协议解析器之前应用的 HTTP 方法与内容类型规则。
func TestParseAuthorizationRequestMethods(t *testing.T) {
	server, client := flowServer(t, nil)
	verifier, _ := pkcePair(t)
	values := codeAuthorizationValues(client, verifier)

	get := doRequest(t, server.Authorize, http.MethodGet, "/authorize?"+values.Encode(), nil, nil)
	if get.Code != http.StatusFound || locationValues(t, get.Result()).Get("code") == "" {
		t.Fatalf("GET = %d body=%s", get.Code, get.Body.String())
	}

	post := doRequest(t, server.Authorize, http.MethodPost, "/authorize", values, nil)
	if post.Code != http.StatusFound || locationValues(t, post.Result()).Get("code") == "" {
		t.Fatalf("POST = %d body=%s", post.Code, post.Body.String())
	}

	jsonPost := doRequest(t, server.Authorize, http.MethodPost, "/authorize",
		url.Values{"client_id": {client.ID}}, func(r *http.Request) {
			r.Header.Set("Content-Type", "application/json")
			r.Body = http.NoBody
		})
	requireErrorCode(t, jsonPost, http.StatusBadRequest, ErrorInvalidRequest)

	deleteReq := doRequest(t, server.Authorize, http.MethodDelete, "/authorize", nil, nil)
	if deleteReq.Code != http.StatusBadRequest || !strings.Contains(deleteReq.Header().Get("Allow"), http.MethodGet) {
		t.Fatalf("DELETE = %d allow=%q", deleteReq.Code, deleteReq.Header().Get("Allow"))
	}
}
