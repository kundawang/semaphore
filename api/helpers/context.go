package helpers

import (
	"context"
	"net/http"

	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/pkg/metrics"
)

// contextKey namespaces the request-scoped values set by these helpers. Using a
// package-private type instead of a bare string keeps the keys from colliding
// with values stored by other packages on the same request context.
type contextKey string

func GetFromContext(r *http.Request, key string) any {
	return r.Context().Value(contextKey(key))
}

func GetOkFromContext(r *http.Request, key string) (res any, ok bool) {
	res = r.Context().Value(contextKey(key))
	return res, res != nil
}

func SetContextValue(r *http.Request, key string, value any) *http.Request {
	ctx := context.WithValue(r.Context(), contextKey(key), value)
	return r.WithContext(ctx)
}

func UserFromContext(r *http.Request) *db.User {
	return GetFromContext(r, "user").(*db.User)
}

// MetricsFromContext returns the application metrics registry injected by the
// API router. Handlers use it to retire labeled series after deleting a
// project or template. It returns nil for requests built directly in unit
// tests; Metrics methods are nil-safe.
func MetricsFromContext(r *http.Request) *metrics.Metrics {
	m, _ := GetFromContext(r, "metrics").(*metrics.Metrics)
	return m
}

func GetGlobalRole(r *http.Request) db.Role {
	return GetFromContext(r, "role").(db.Role)
}
