package cas

import "time"

// SameSite controls cross-site cookie sending. The zero value selects Lax. | SameSite 控制跨站
// Cookie 发送。零值选择 Lax。
type SameSite int

const (
	// SameSiteLax is the default SameSite policy. | SameSiteLax 是默认的 SameSite 策略。
	SameSiteLax SameSite = iota
	// SameSiteStrict limits the cookie to same-site requests. | SameSiteStrict 把 Cookie 限制在同站请求。
	SameSiteStrict
	// SameSiteNone allows cross-site requests and requires Secure. | SameSiteNone 允许跨站请求并要求
	// Secure。
	SameSiteNone
)

// Cookie is the transport-neutral TGC cookie projection. | Cookie 是传输无关的 TGC Cookie 投影。
type Cookie struct {
	// Expires is the absolute expiry. | Expires 是绝对过期时间。
	Expires time.Time
	// Name is the cookie name. | Name 是 Cookie 名。
	Name string
	// Value is the cookie value. | Value 是 Cookie 值。
	Value string
	// Path scopes the cookie. | Path 限定 Cookie 范围。
	Path string
	// Domain scopes the cookie to a parent domain. | Domain 把 Cookie 限定到父域。
	Domain string
	// MaxAge is the relative lifetime in seconds. | MaxAge 是相对寿命（秒）。
	MaxAge int
	// SameSite controls cross-site sending. | SameSite 控制跨站发送。
	SameSite SameSite
	// HttpOnly marks the cookie script-inaccessible. | HttpOnly 标记 Cookie 不可由脚本读取。
	HttpOnly bool
	// Secure marks the cookie HTTPS-only. | Secure 标记 Cookie 仅 HTTPS。
	Secure bool
}

// CookieConfig configures the TGC cookie that carries the Ticket Granting Ticket identifier. |
// CookieConfig 配置携带票据授予票据标识的 TGC Cookie。
type CookieConfig struct {
	// Name is the cookie name; it defaults to "TGC". | Name 是 Cookie 名；默认 "TGC"。
	Name string
	// Path scopes the cookie; it defaults to "/". | Path 限定 Cookie 范围；默认 "/"。
	Path string
	// Domain scopes the cookie to a parent domain; empty uses the request host. | Domain 把 Cookie 限定到父域；空值使用请求主机。
	Domain string
	// Secure marks the cookie HTTPS-only. Production deployments must set it. | Secure 标记 Cookie 仅 HTTPS。生产部署必须设置。
	Secure bool
	// SameSite controls cross-site sending; the zero value selects Lax. | SameSite 控制跨站发送；零值选择 Lax。
	SameSite SameSite
}

// DefaultCookieConfig returns the conservative TGC cookie configuration. | DefaultCookieConfig
// 返回保守的 TGC Cookie 配置。
func DefaultCookieConfig() CookieConfig {
	return CookieConfig{
		Name:     CookieNameTGC,
		Path:     "/",
		SameSite: SameSiteLax,
	}
}

// TGCCookie returns the cookie that carries a TGT. | TGCCookie 返回携带 TGT 的 Cookie。
func (s *Server) TGCCookie(tgt *Ticket, rememberMe bool) *Cookie {
	if s == nil || tgt == nil {
		return nil
	}
	cookie := &Cookie{
		Name:     s.config.CookieConfig.Name,
		Value:    tgt.ID,
		Path:     s.config.CookieConfig.Path,
		Domain:   s.config.CookieConfig.Domain,
		HttpOnly: true,
		Secure:   s.config.CookieConfig.Secure,
		SameSite: s.config.CookieConfig.SameSite,
	}
	if rememberMe {
		ttl := tgt.ExpiresAt.Sub(s.nowTime())
		if ttl > 0 {
			cookie.Expires = tgt.ExpiresAt
			cookie.MaxAge = int(ttl.Seconds())
		}
	}
	return cookie
}

// ClearTGCCookie returns a cookie that removes the TGC from the browser. | ClearTGCCookie 返回从浏览器删除 TGC 的 Cookie。
func (s *Server) ClearTGCCookie() *Cookie {
	if s == nil {
		return nil
	}
	return &Cookie{
		Name:     s.config.CookieConfig.Name,
		Value:    "",
		Path:     s.config.CookieConfig.Path,
		Domain:   s.config.CookieConfig.Domain,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0).UTC(),
		HttpOnly: true,
		Secure:   s.config.CookieConfig.Secure,
		SameSite: s.config.CookieConfig.SameSite,
	}
}
