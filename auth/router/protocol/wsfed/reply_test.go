package wsfed

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	corewsfed "github.com/shibingli/ydx/auth/protocol/wsfed"
	ydxrouter "github.com/shibingli/ydx/router"
)

// postWResult builds a POST reply request. | postWResult 构建 POST 回复请求。
func postWResult(t *testing.T, target, wresult, wctx string) *http.Request {
	t.Helper()
	form := url.Values{corewsfed.ParamWresult: {wresult}}
	if wctx != "" {
		form.Set(corewsfed.ParamWctx, wctx)
	}
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return request
}

// TestRPRouterMount mounts the reply endpoint on a YD router. | TestRPRouterMount 在 YD 路由上挂载
// 回复端点。
func TestRPRouterMount(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	wresult := issueWResult(t, sts, "ctx")
	rp := newTestRP(t, nil)
	r := ydxrouter.New()
	RegisterRP(r, rp, "/rp")
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, postWResult(t, "/rp/wsfed/reply", wresult, "ctx"))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"subject":"user-1"`) {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
}

// TestRPHTTPHandlerMount mounts the reply endpoint with net/http. | TestRPHTTPHandlerMount 使用
// net/http 挂载回复端点。
func TestRPHTTPHandlerMount(t *testing.T) {
	sts := newTestSTS(t, &stubAuthenticator{principal: testPrincipal()}, nil)
	wresult := issueWResult(t, sts, "ctx")
	success := make(chan *corewsfed.SignInResult, 1)
	rp := newTestRP(t, nil)
	handler := NewReplyHandler(rp, ReplyOptions{
		SuccessHandler: func(w http.ResponseWriter, _ *http.Request, result *corewsfed.SignInResult) {
			success <- result
			w.WriteHeader(http.StatusNoContent)
		},
	})
	server := httptest.NewServer(handler.HTTPHandler("/rp"))
	defer server.Close()
	response, err := http.PostForm(server.URL+"/rp/wsfed/reply", url.Values{corewsfed.ParamWresult: {wresult}, corewsfed.ParamWctx: {"ctx"}})
	if err != nil {
		t.Fatalf("POST reply: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if _, err := io.ReadAll(response.Body); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d", response.StatusCode)
	}
	select {
	case result := <-success:
		if result.Principal.Subject != "user-1" {
			t.Fatalf("unexpected result: %+v", result)
		}
	default:
		t.Fatalf("success handler was not called")
	}
}

// TestRPReplyHandlerErrors renders errors. | TestRPReplyHandlerErrors 渲染错误。
func TestRPReplyHandlerErrors(t *testing.T) {
	rp := newTestRP(t, nil)
	handler := NewReplyHandler(rp, ReplyOptions{})
	recorder := httptest.NewRecorder()
	handler.Reply(recorder, postWResult(t, testReply, "<invalid", ""))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", recorder.Code)
	}
	method := httptest.NewRecorder()
	handler.Reply(method, httptest.NewRequest(http.MethodDelete, testReply, nil))
	if method.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", method.Code)
	}
	custom := make(chan error, 1)
	customRP := newTestRP(t, nil)
	customHandler := NewReplyHandler(customRP, ReplyOptions{
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			custom <- err
			w.WriteHeader(http.StatusTeapot)
		},
	})
	recorder = httptest.NewRecorder()
	customHandler.Reply(recorder, postWResult(t, testReply, "<invalid", ""))
	if recorder.Code != http.StatusTeapot {
		t.Fatalf("status = %d", recorder.Code)
	}
	select {
	case err := <-custom:
		if err == nil {
			t.Fatalf("custom handler got nil error")
		}
	default:
		t.Fatalf("custom error handler was not called")
	}
}
