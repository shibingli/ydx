package wsfed

import (
	"net/http"

	corewsfed "github.com/shibingli/ydx/auth/protocol/wsfed"
	"github.com/shibingli/ydx/json"
)

// ReplyOptions configures the HTTP behavior of a relying party reply endpoint. | ReplyOptions 配置
// 依赖方回复端点的 HTTP 行为。
type ReplyOptions struct {
	// SuccessHandler receives a validated result; nil writes a small JSON body. | SuccessHandler
	// 接收已校验结果；空值写入小型 JSON 正文。
	SuccessHandler func(w http.ResponseWriter, r *http.Request, result *corewsfed.SignInResult)
	// ErrorHandler renders failures; nil writes a generic 400. | ErrorHandler 渲染失败；空值写入通用 400。
	ErrorHandler func(w http.ResponseWriter, r *http.Request, err error)
}

// ReplyHandler serves the relying party wreply endpoint over net/http. | ReplyHandler 经 net/http
// 提供依赖方 wreply 端点。
type ReplyHandler struct {
	rp      *corewsfed.RelyingParty
	options ReplyOptions
}

// NewReplyHandler returns a ReplyHandler over rp. | NewReplyHandler 返回基于 rp 的 ReplyHandler。
func NewReplyHandler(rp *corewsfed.RelyingParty, options ReplyOptions) *ReplyHandler {
	return &ReplyHandler{rp: rp, options: options}
}

// RelyingParty returns the wrapped relying party. | RelyingParty 返回被封装的依赖方。
func (h *ReplyHandler) RelyingParty() *corewsfed.RelyingParty {
	if h == nil {
		return nil
	}
	return h.rp
}

// Reply handles the wreply endpoint. | Reply 处理 wreply 端点。
func (h *ReplyHandler) Reply(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.rp == nil {
		http.Error(w, "wsfed relying party is not configured", http.StatusInternalServerError)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	values, err := requestValues(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	result, err := h.rp.ParseSignInResponse(r.Context(), values)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if h.options.SuccessHandler != nil {
		h.options.SuccessHandler(w, r, result)
		return
	}
	body, marshalErr := json.Marshal(map[string]string{
		"subject": result.Principal.Subject,
		"wctx":    result.Wctx,
	})
	if marshalErr != nil {
		http.Error(w, "wsfed sign-in succeeded", http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// HTTPHandler returns a net/http handler for the reply endpoint under prefix. | HTTPHandler 返回在
// prefix 下挂载回复端点的 net/http 处理器。
func (h *ReplyHandler) HTTPHandler(prefix string) http.Handler {
	if h == nil || h.rp == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "wsfed relying party is not configured", http.StatusInternalServerError)
		})
	}
	mux := http.NewServeMux()
	mux.HandleFunc(joinPath(prefix, h.rp.Config().ReplyPath), h.Reply)
	return mux
}

// fail renders a reply failure. | fail 渲染回复失败。
func (h *ReplyHandler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if h.options.ErrorHandler != nil {
		h.options.ErrorHandler(w, r, err)
		return
	}
	http.Error(w, "wsfed sign-in rejected", http.StatusBadRequest)
}
