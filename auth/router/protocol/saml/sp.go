package saml

import (
	"net/http"

	coresaml "github.com/shibingli/ydx/auth/protocol/saml"
)

// ACS handles the assertion consumer service. | ACS 处理断言消费服务。
func (h *ServiceProvider) ACS(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.ServiceProvider == nil {
		http.Error(w, "saml provider is not configured", http.StatusInternalServerError)
		return
	}
	message := &coresaml.ACSRequest{}
	if r != nil && r.Method == http.MethodPost {
		if err := readForm(w, r); err != nil {
			h.fail(w, r, err)
			return
		}
		message.Artifact = r.PostForm.Get(coresaml.ArtifactParameter)
		message.Response = r.PostForm.Get("SAMLResponse")
		message.RelayState = r.PostForm.Get("RelayState")
	} else if r != nil {
		query := r.URL.Query()
		message.Artifact = query.Get(coresaml.ArtifactParameter)
		message.Response = query.Get("SAMLResponse")
		message.RelayState = query.Get("RelayState")
		message.Redirect = true
	}
	result, err := h.ProcessResponse(requestContext(r), message)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if h.options.SuccessHandler != nil {
		h.options.SuccessHandler(w, r, result)
		return
	}
	subject := ""
	if result != nil && result.Principal != nil {
		subject = result.Principal.Subject
	}
	sessionIndex := ""
	if result != nil {
		sessionIndex = result.SessionIndex
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"subject":"` + jsonEscape(subject) + `","session_index":"` + jsonEscape(sessionIndex) + `"}`))
}

// HandleSLO processes a SAML Single Logout request or response at the SP. | HandleSLO 在 SP 处理
// SAML 单点登出请求或响应。
func (h *ServiceProvider) HandleSLO(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.ServiceProvider == nil {
		http.Error(w, "saml provider is not configured", http.StatusInternalServerError)
		return
	}
	message, err := logoutMessageFromRequest(w, r)
	if err != nil {
		http.Error(w, "invalid SAML logout message", http.StatusBadRequest)
		return
	}
	result, err := h.ProcessLogout(requestContext(r), message)
	if err != nil {
		http.Error(w, "invalid SAML logout message", http.StatusBadRequest)
		return
	}
	if result.Complete {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("logged out"))
		return
	}
	config := h.Config()
	if err := writeLogoutResponse(w, r, result, config.RequestSigningKey, config.RequestSigningAlg); err != nil {
		http.Error(w, "logout response error", http.StatusInternalServerError)
	}
}

// MetadataHandler serves SP metadata. | MetadataHandler 提供 SP 元数据。
func (h *ServiceProvider) MetadataHandler(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.ServiceProvider == nil {
		http.Error(w, "saml provider is not configured", http.StatusInternalServerError)
		return
	}
	if r == nil || r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := h.MetadataXML()
	writeMetadata(w, data, err)
}

// HTTPHandler returns a net/http handler for the SP endpoints. | HTTPHandler 返回 SP 端点的 net/http 处理器。
func (h *ServiceProvider) HTTPHandler(prefix string) http.Handler {
	mux := http.NewServeMux()
	if h == nil || h.ServiceProvider == nil {
		return mux
	}
	config := h.Config()
	mux.HandleFunc(prefix+config.ACSPath, h.ACS)
	mux.HandleFunc(prefix+config.MetadataPath, h.MetadataHandler)
	mux.HandleFunc(prefix+config.SLOPath, h.HandleSLO)
	return mux
}

// fail renders an SP failure. | fail 渲染 SP 失败。
func (h *ServiceProvider) fail(w http.ResponseWriter, r *http.Request, err error) {
	if h.options.ErrorHandler != nil {
		h.options.ErrorHandler(w, r, err)
		return
	}
	http.Error(w, "saml assertion rejected", http.StatusBadRequest)
}
