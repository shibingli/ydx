package oidc

import (
	"time"

	"github.com/shibingli/ydx/auth/protocol/oauth2"
)

// SetClock replaces the provider clock. | SetClock 替换提供方时钟。
func (p *Provider) SetClock(now func() time.Time) {
	if p == nil {
		return
	}
	p.now = now
	p.config.Clock = now
}

// SetFrontchannelLogoutClientID sets the receiver client identifier for front-channel logout. |
// SetFrontchannelLogoutClientID 设置前端登出接收端客户端标识。
func (p *Provider) SetFrontchannelLogoutClientID(clientID string) {
	if p == nil {
		return
	}
	p.config.FrontchannelLogoutClientID = clientID
}

// SetBackchannelLogoutClientID sets the receiver client identifier for back-channel logout. |
// SetBackchannelLogoutClientID 设置后端登出接收端客户端标识。
func (p *Provider) SetBackchannelLogoutClientID(clientID string) {
	if p == nil {
		return
	}
	p.config.BackchannelLogoutClientID = clientID
}

// SetLogoutReplay sets the logout-token replay store. | SetLogoutReplay 设置登出令牌重放存储。
func (p *Provider) SetLogoutReplay(store LogoutReplayStore) {
	if p == nil {
		return
	}
	p.config.LogoutReplay = store
}

// SetFetcher replaces the outbound resource fetcher and rebuilds the back-channel key resolver
// when a JWKS URI is configured. It must run before the provider serves requests. | SetFetcher 替换
// 出站资源抓取器，并在配置了 JWKS URI 时重建后端登出密钥解析器。它必须在提供方开始处理请求前调用。
func (p *Provider) SetFetcher(fetcher oauth2.Fetcher) {
	if p == nil {
		return
	}
	p.fetcher = fetcher
	p.config.Fetcher = fetcher
	if p.config.BackchannelLogoutJWKSURI == "" {
		return
	}
	issuer, resolver, err := backchannelLogoutVerifier(p.config, fetcher, p.now, p.keys)
	if err != nil {
		return
	}
	p.backchannelIssuer = issuer
	p.backchannelResolver = resolver
}
