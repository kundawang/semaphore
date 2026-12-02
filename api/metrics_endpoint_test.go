package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/semaphoreui/semaphore/pkg/metrics"
	"github.com/semaphoreui/semaphore/pkg/task_logger"
	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupMetricsAuthConfig(t *testing.T, enabled bool, user, pass string) {
	t.Helper()
	old := util.Config
	t.Cleanup(func() { util.Config = old })
	util.Config = &util.ConfigType{
		Debugging: &util.DebuggingConfig{},
		Metrics: &util.MetricsConfig{
			Enabled:  enabled,
			Username: user,
			Password: pass,
		},
	}
}

func TestMetricsAuthMiddleware_BasicAuth(t *testing.T) {
	setupMetricsAuthConfig(t, true, "prom", "secret")

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	h := metricsAuthMiddleware(next)

	tests := []struct {
		name       string
		user, pass string
		setAuth    bool
		wantCode   int
		wantCalled bool
	}{
		{"no credentials", "", "", false, http.StatusUnauthorized, false},
		{"wrong password", "prom", "wrong", true, http.StatusUnauthorized, false},
		{"wrong username", "nobody", "secret", true, http.StatusUnauthorized, false},
		{"empty password configured", "prom", "", true, http.StatusUnauthorized, false},
		{"correct credentials", "prom", "secret", true, http.StatusOK, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called = false
			req := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
			if tt.setAuth {
				req.SetBasicAuth(tt.user, tt.pass)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			assert.Equal(t, tt.wantCode, w.Code)
			assert.Equal(t, tt.wantCalled, called)
			if tt.wantCode == http.StatusUnauthorized {
				assert.Equal(t, `Basic realm="metrics"`, w.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

func TestMetricsAuthMiddleware_DisabledOrUnconfigured(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		user    string
		pass    string
	}{
		{"disabled", false, "prom", "secret"},
		{"empty username", true, "", "secret"},
		{"empty password", true, "prom", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupMetricsAuthConfig(t, tc.enabled, tc.user, tc.pass)
			called := false
			h := metricsAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
			req.SetBasicAuth("prom", "secret")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.False(t, called)
		})
	}
}

// TestMetricsEndpoint_ServesLifecycleMetricsBehindExistingAuth builds the real
// router (with all unrelated dependencies nil, as TestApiPing does) and proves
// the new bounded-label families are served by the existing /api/metrics
// endpoint and protected by its unchanged basic-auth middleware.
func TestMetricsEndpoint_ServesLifecycleMetricsBehindExistingAuth(t *testing.T) {
	setupMetricsAuthConfig(t, true, "prom", "secret")

	m := metrics.NewMetrics()
	created := time.Now().Add(-2 * time.Second)
	start := time.Now().Add(-1 * time.Second)
	m.RecordTaskEnqueued(metrics.TaskLabels{ProjectID: 7, TemplateID: 9})
	m.RecordTaskTransition(metrics.TaskTransition{
		Labels:    metrics.TaskLabels{ProjectID: 7, TemplateID: 9},
		OldStatus: task_logger.TaskWaitingStatus,
		NewStatus: task_logger.TaskStartingStatus,
	})
	m.RecordTaskTransition(metrics.TaskTransition{
		Labels:    metrics.TaskLabels{ProjectID: 7, TemplateID: 9},
		OldStatus: task_logger.TaskStartingStatus,
		NewStatus: task_logger.TaskRunningStatus,
		CreatedAt: created,
		StartedAt: &start,
	})
	m.RecordTaskTransition(metrics.TaskTransition{
		Labels:    metrics.TaskLabels{ProjectID: 7, TemplateID: 9},
		OldStatus: task_logger.TaskRunningStatus,
		NewStatus: task_logger.TaskSuccessStatus,
		CreatedAt: created,
		StartedAt: &start,
	})

	r := Route(
		nil, nil, nil, nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil, nil, nil, nil,
		nil, nil, nil, m,
	)

	// Unauthenticated scrape is rejected by the existing auth middleware.
	req := httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)

	// Authenticated scrape exposes the new lifecycle families with the IDs.
	req = httptest.NewRequest(http.MethodGet, "/api/metrics", nil)
	req.SetBasicAuth("prom", "secret")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	body := w.Body.String()
	assert.Contains(t, body, "go_goroutines")
	assert.Contains(t, body, `semaphore_task_finished_total{project_id="7",result="success",stage="running",template_id="9"} 1`)
	assert.Contains(t, body, `semaphore_task_attempts_total{project_id="7",template_id="9"} 1`)
	assert.Contains(t, body, "semaphore_task_duration_seconds_sum")
	// The legacy global families remain available on the same endpoint.
	assert.Contains(t, body, "semaphore_tasks_running")
}
