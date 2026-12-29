package oidc

import (
	"errors"
	"io"
	"net/http"

	"github.com/shibingli/ydx/auth"
	coreoauth2 "github.com/shibingli/ydx/auth/protocol/oauth2"
	coreoidc "github.com/shibingli/ydx/auth/protocol/oidc"
	"github.com/shibingli/ydx/errs"
	"github.com/shibingli/ydx/json"
)

// RegisterClient handles RFC 7591 dynamic client registration. | RegisterClient 处理 RFC 7591 动态
// 客户端注册。
func (h *Handler) RegisterClient(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	config := h.provider.Config()
	if !config.EnableRegistration {
		writeError(w, http.StatusNotFound, "invalid_request", "registration is disabled | 注册已禁用")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
		return
	}
	if config.RegistrationInitialAccessToken != "" {
		token, err := bearerToken(r)
		if err != nil || !auth.SecureEqual(token, config.RegistrationInitialAccessToken) {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "initial access token is invalid | 初始访问令牌无效")
			return
		}
	}
	metadata, err := decodeClientMetadata(r, h.opts.MaxBodyBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}
	response, err := h.provider.RegisterClientMetadata(r.Context(), metadata)
	if err != nil {
		writeRegistrationError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, response)
}

// ClientConfiguration handles RFC 7592 read, update and delete. | ClientConfiguration 处理 RFC 7592
// 读取、更新与删除。
func (h *Handler) ClientConfiguration(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.provider == nil || r == nil {
		return
	}
	config := h.provider.Config()
	if !config.EnableRegistration {
		writeError(w, http.StatusNotFound, "invalid_request", "registration is disabled | 注册已禁用")
		return
	}
	clientID := coreoidc.ClientIDFromPath(r.URL.Path, h.provider.Path(config.RegistrationPath))
	if clientID == "" {
		badRequest(w, "client_id is missing | 缺少 client_id")
		return
	}
	token, err := bearerToken(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeError(w, http.StatusUnauthorized, "invalid_token", "registration access token is invalid | 注册访问令牌无效")
		return
	}
	switch r.Method {
	case http.MethodGet:
		response, err := h.provider.ClientConfigurationGet(r.Context(), clientID, token)
		if err != nil {
			writeRegistrationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, response)
	case http.MethodPut:
		metadata, err := decodeClientMetadata(r, h.opts.MaxBodyBytes)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
			return
		}
		response, err := h.provider.ClientConfigurationUpdate(r.Context(), clientID, metadata, token)
		if err != nil {
			writeRegistrationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, response)
	case http.MethodDelete:
		if err := h.provider.ClientConfigurationDelete(r.Context(), clientID, token); err != nil {
			writeRegistrationError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed | 方法不允许")
	}
}

// decodeClientMetadata reads and decodes an RFC 7591 metadata body. | decodeClientMetadata 读取并
// 解码 RFC 7591 元数据正文。
func decodeClientMetadata(r *http.Request, limit int64) (*coreoidc.ClientMetadata, error) {
	if limit <= 0 {
		limit = 1 << 20
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit))
	if err != nil {
		return nil, errs.New("cannot read registration body | 无法读取注册正文")
	}
	var metadata coreoidc.ClientMetadata
	if err := json.Unmarshal(body, &metadata); err != nil {
		return nil, errs.New("metadata is not valid JSON | 元数据不是合法 JSON")
	}
	return &metadata, nil
}

// writeRegistrationError renders a registration failure. | writeRegistrationError 渲染注册失败。
func writeRegistrationError(w http.ResponseWriter, err error) {
	var oauthErr *coreoauth2.Error
	if errors.As(err, &oauthErr) {
		status := oauthErr.Status
		if status == 0 {
			status = http.StatusBadRequest
		}
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		}
		writeError(w, status, oauthErr.Code, oauthErr.Description)
		return
	}
	invalidConfig(w, err)
}
