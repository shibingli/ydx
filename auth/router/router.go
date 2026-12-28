package router

import (
	"net/http"
	"strings"

	ydxrouter "github.com/shibingli/ydx/router"
)

// failRouter aborts the remaining chain, renders err through handler when set and answers status
// otherwise. Aborting is required by the YD router: returning from a middleware without calling Next
// still lets the outer dispatch loop run the remaining handlers. | failRouter 终止后续调用链；设置了
// handler 时由它渲染 err，否则以 status 应答。YD 路由要求显式终止：中间件不调用 Next 直接返回时，
// 外层调度循环仍会执行剩余处理器。
func failRouter(c *ydxrouter.Ctx, handler func(*ydxrouter.Ctx, error), status int, err error) {
	if c != nil {
		c.Abort()
	}
	if handler != nil {
		handler(c, err)
		return
	}
	if c == nil {
		return
	}
	_ = c.JSON(status, map[string]string{"error": http.StatusText(status)})
}

// writeHTTPError writes a compact JSON error body with no-store caching. | writeHTTPError 写入带
// no-store 缓存的紧凑 JSON 错误体。
func writeHTTPError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + message + `"}`))
}

// isUnsafeMethod reports whether method changes state. | isUnsafeMethod 报告 method 是否改变状态。
func isUnsafeMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}
