package kms

import (
	"net/http"

	"github.com/shibingli/ydx/router"
)

// mountKMS mounts the KMS routes on r for tests. | mountKMS 在测试中把 KMS 路由挂载到 r。
func mountKMS(r *router.Router, server *Server, prefix string) {
	if r == nil || server == nil {
		return
	}
	mount := normalizePrefix(prefix)
	handler := server.HTTPHandler(mount)
	handle := func(method, path string) {
		r.Handle(method, mount+path, func(c *router.Ctx) { handler.ServeHTTP(c.Writer, c.Request) })
	}
	for _, route := range [][2]string{
		{http.MethodPost, "/keys"}, {http.MethodGet, "/keys"},
		{http.MethodGet, "/keys/:id"}, {http.MethodPatch, "/keys/:id"}, {http.MethodDelete, "/keys/:id"},
		{http.MethodPost, "/keys/:id/activate"}, {http.MethodPost, "/keys/:id/deactivate"},
		{http.MethodPost, "/keys/:id/compromise"}, {http.MethodPost, "/keys/:id/destroy"},
		{http.MethodPost, "/keys/:id/rotate"}, {http.MethodGet, "/keys/:id/versions"},
		{http.MethodPost, "/keys/:id/export"},
		{http.MethodPost, "/encrypt"}, {http.MethodPost, "/decrypt"}, {http.MethodPost, "/sign"},
		{http.MethodPost, "/verify"}, {http.MethodPost, "/generate-data-key"},
		{http.MethodPost, "/random"}, {http.MethodGet, "/audit"},
	} {
		handle(route[0], route[1])
	}
	for _, path := range []string{
		"/keys", "/keys/:id", "/keys/:id/activate", "/keys/:id/deactivate",
		"/keys/:id/compromise", "/keys/:id/destroy", "/keys/:id/rotate",
		"/keys/:id/versions", "/keys/:id/export", "/encrypt", "/decrypt", "/sign",
		"/verify", "/generate-data-key", "/random", "/audit",
	} {
		r.Handle(http.MethodOptions, mount+path, func(c *router.Ctx) { server.Preflight(c.Writer, c.Request) })
	}
}
