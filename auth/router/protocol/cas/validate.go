package cas

import (
	"net/http"
	"strings"

	corecas "github.com/shibingli/ydx/auth/protocol/cas"
)

// ServiceValidate serves GET /serviceValidate (CAS 2.0). | ServiceValidate 提供 GET /serviceValidate（CAS 2.0）。
func (h *Handler) ServiceValidate(w http.ResponseWriter, r *http.Request) {
	h.handleValidation(w, r, corecas.ValidationOptions{})
}

// P3ServiceValidate serves GET /p3/serviceValidate (CAS 3.0). | P3ServiceValidate 提供 GET
// /p3/serviceValidate（CAS 3.0）。
func (h *Handler) P3ServiceValidate(w http.ResponseWriter, r *http.Request) {
	h.handleValidation(w, r, corecas.ValidationOptions{CAS3: true})
}

// ProxyValidate serves GET /proxyValidate (CAS 2.0), which accepts ST and PT. | ProxyValidate 提供
// GET /proxyValidate（CAS 2.0），接受 ST 与 PT。
func (h *Handler) ProxyValidate(w http.ResponseWriter, r *http.Request) {
	h.handleValidation(w, r, corecas.ValidationOptions{Proxy: true})
}

// P3ProxyValidate serves GET /p3/proxyValidate (CAS 3.0). | P3ProxyValidate 提供 GET
// /p3/proxyValidate（CAS 3.0）。
func (h *Handler) P3ProxyValidate(w http.ResponseWriter, r *http.Request) {
	h.handleValidation(w, r, corecas.ValidationOptions{Proxy: true, CAS3: true})
}

// Validate serves GET /validate, the CAS 1.0 yes/no plain-text protocol. | Validate 提供 GET /validate，
// 即 CAS 1.0 的 yes/no 纯文本协议。
func (h *Handler) Validate(w http.ResponseWriter, r *http.Request) {
	h.handleValidation(w, r, corecas.ValidationOptions{CAS1: true})
}

// handleValidation implements every validation endpoint. | handleValidation 实现全部校验端点。
func (h *Handler) handleValidation(w http.ResponseWriter, r *http.Request, opts corecas.ValidationOptions) {
	if h == nil || h.server == nil {
		http.Error(w, "cas server is not configured", http.StatusInternalServerError)
		return
	}
	if !h.methodAllowed(w, r, http.MethodGet) {
		return
	}
	format := validationResponseFormat(r, opts.CAS1)
	result := h.server.Validate(r.Context(), opts, r.URL.Query())
	if result == nil || !result.Success {
		code, message := "", ""
		if result != nil {
			code, message = result.Code, result.Message
		}
		h.writeValidationFailure(w, format, opts, code, message)
		return
	}
	switch format {
	case validationFormatJSON:
		writeValidationSuccessJSON(w, result)
	case validationFormatXML:
		if opts.CAS1 {
			writeCAS10Validation(w, true, result.User)
			return
		}
		writeValidationSuccess(w, result, opts.CAS3)
	}
}

// writeValidationFailure writes a protocol failure in the dialect of opts. A CAS 1.0 failure is
// always the same "no" answer, regardless of cause. | writeValidationFailure 以 opts 的方言写出协议
// 失败。CAS 1.0 失败无论原因如何都是相同的 "no" 回答。
func (h *Handler) writeValidationFailure(w http.ResponseWriter, format validationFormat, opts corecas.ValidationOptions, code, message string) {
	if format == validationFormatJSON {
		writeValidationFailureJSON(w, code, message)
		return
	}
	if opts.CAS1 {
		writeCAS10Validation(w, false, "")
		return
	}
	writeValidationFailure(w, code, message)
}

// Proxy serves GET /proxy, exchanging a PGT for a PT. | Proxy 提供 GET /proxy，把 PGT 兑换为 PT。
func (h *Handler) Proxy(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil {
		http.Error(w, "cas server is not configured", http.StatusInternalServerError)
		return
	}
	if !h.methodAllowed(w, r, http.MethodGet) {
		return
	}
	query := r.URL.Query()
	result := h.server.Proxy(r.Context(), query.Get("pgt"), query.Get("targetService"))
	if result == nil || result.Code != "" {
		code, message := corecas.ErrorCodeInternalError, "The proxy ticket could not be issued | 代理票据无法签发"
		if result != nil {
			code, message = result.Code, result.Message
		}
		writeProxyFailure(w, code, message)
		return
	}
	writeProxySuccess(w, result.Ticket)
}

// SAMLValidate serves GET and POST /samlValidate, the SAML 1.1 artifact profile. | SAMLValidate
// 提供 GET 与 POST /samlValidate，即 SAML 1.1 制品配置。
//
// The request carries a base64 SAMLRequest whose AssertionArtifact is an ST or PT, plus the target
// service in the TARGET query parameter. The ticket is consumed exactly like proxyValidate. | 请求
// 携带 base64 的 SAMLRequest，其 AssertionArtifact 为 ST 或 PT，并通过 TARGET 查询参数给出目标
// 服务。票据的消费方式与 proxyValidate 完全一致。
func (h *Handler) SAMLValidate(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.server == nil {
		http.Error(w, "cas server is not configured", http.StatusInternalServerError)
		return
	}
	if !h.methodAllowed(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("TARGET"))
	var samlRequest string
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, corecas.MaxProtocolBody)
		if err := r.ParseForm(); err != nil {
			writeSAMLFault(w, "Cannot parse the SAML request | 无法解析 SAML 请求")
			return
		}
		samlRequest = strings.TrimSpace(r.Form.Get("SAMLRequest"))
		if target == "" {
			target = strings.TrimSpace(r.Form.Get("TARGET"))
		}
	} else {
		samlRequest = strings.TrimSpace(r.URL.Query().Get("SAMLRequest"))
	}
	body, fault := h.server.SAMLValidate(r.Context(), target, samlRequest)
	if fault != "" {
		writeSAMLFault(w, fault)
		return
	}
	writeSAMLResponse(w, body)
}
