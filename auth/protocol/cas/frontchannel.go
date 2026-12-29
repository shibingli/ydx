package cas

import "context"

// DefaultMaxFrontChannelLogoutServices is the default cap of distinct front-channel logout URLs on
// one browser logout page. | DefaultMaxFrontChannelLogoutServices 是单个浏览器登出页面上不同前端
// 登出 URL 的默认上限。
const DefaultMaxFrontChannelLogoutServices = 10

// frontChannelLogoutURLs resolves the front-channel logout URLs of the given service sessions. Only
// services that are still accepted by the registry and URLs that are still absolute http(s) URLs are
// returned, so a stale session or a rogue resolver cannot inject an open redirect. Duplicate URLs are
// collapsed and the result is capped by MaxFrontChannelLogoutServices. | frontChannelLogoutURLs 解析
// 给定服务会话的前端登出 URL。只返回仍被注册表接受的服务与仍是绝对 http(s) URL 的地址，因此过期会话
// 或恶意校验器都无法注入开放重定向。重复 URL 会被合并，结果受 MaxFrontChannelLogoutServices 限制。
func (s *Server) frontChannelLogoutURLs(ctx context.Context, sessions []*ServiceSession) []string {
	if s == nil || s.frontChannel == nil || len(sessions) == 0 {
		return nil
	}
	limit := s.config.MaxFrontChannelLogoutServices
	if limit <= 0 {
		limit = DefaultMaxFrontChannelLogoutServices
	}
	seen := make(map[string]struct{}, len(sessions))
	targets := make([]string, 0, len(sessions))
	for _, session := range sessions {
		if len(targets) >= limit {
			break
		}
		if session == nil || session.Service == "" {
			continue
		}
		if !s.allowsService(ctx, session.Service) {
			continue
		}
		logoutURL, ok := s.frontChannel.FrontChannelLogoutURL(ctx, session.Service)
		if !ok || !validServiceURL(logoutURL) {
			continue
		}
		if _, duplicate := seen[logoutURL]; duplicate {
			continue
		}
		seen[logoutURL] = struct{}{}
		targets = append(targets, logoutURL)
	}
	return targets
}

// renderFrontChannelLogoutPage writes a page that loads one hidden frame per registered service so
// the browser visits every front-channel logout endpoint. All URLs are HTML-escaped and a Content
// Security Policy restricts frames to their origins. When continueURL is non-empty it becomes an
// escaped link the user can follow after the frames have started loading. | renderFrontChannelLogoutPage
// 写出为每个已注册服务加载一个隐藏框架的页面，使浏览器访问每个前端登出端点。所有 URL 都经过 HTML
// 转义，且 Content Security Policy 把框架限制在各自源。continueURL 非空时作为用户可在框架开始加载
// 后点击的转义链接。
