package scim

import (
	"net/http"

	"github.com/shibingli/ydx/router"
)

// mountSCIM mounts the SCIM routes on r for tests. | mountSCIM 在测试中把 SCIM 路由挂载到 r。
func mountSCIM(r *router.Router, server *Server, prefix string) {
	if r == nil || server == nil {
		return
	}
	mount := normalizePrefix(prefix)
	handler := server.HTTPHandler(mount)
	handle := func(method, path string) {
		r.Handle(method, mount+path, func(c *router.Ctx) { handler.ServeHTTP(c.Writer, c.Request) })
	}
	for _, route := range [][2]string{
		{http.MethodGet, "/Users"}, {http.MethodPost, "/Users"}, {http.MethodPost, "/Users/.search"},
		{http.MethodGet, "/Users/:id"}, {http.MethodPut, "/Users/:id"}, {http.MethodPatch, "/Users/:id"}, {http.MethodDelete, "/Users/:id"},
		{http.MethodGet, "/Groups"}, {http.MethodPost, "/Groups"}, {http.MethodPost, "/Groups/.search"},
		{http.MethodGet, "/Groups/:id"}, {http.MethodPut, "/Groups/:id"}, {http.MethodPatch, "/Groups/:id"}, {http.MethodDelete, "/Groups/:id"},
		{http.MethodGet, "/Me"}, {http.MethodPut, "/Me"}, {http.MethodPatch, "/Me"},
		{http.MethodGet, "/ServiceProviderConfig"},
		{http.MethodGet, "/ResourceTypes"}, {http.MethodGet, "/ResourceTypes/:name"},
		{http.MethodGet, "/Schemas"}, {http.MethodGet, "/Schemas/:urn"},
		{http.MethodPost, "/Bulk"},
	} {
		handle(route[0], route[1])
	}
}
