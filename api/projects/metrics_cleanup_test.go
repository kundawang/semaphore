package projects

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/semaphoreui/semaphore/pkg/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func scrapeTestMetrics(t *testing.T, m *metrics.Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/metrics", nil))
	require.Equal(t, http.StatusOK, w.Code)
	return w.Body.String()
}

// TestRemoveTemplate_RetiresMetricsSeries proves the DELETE template handler
// calls the metrics cleanup handle injected by the router context, so labeled
// series of a deleted template do not survive as orphan time series.
func TestRemoveTemplate_RetiresMetricsSeries(t *testing.T) {
	f := newResourceFixture(t)
	tpl := f.template(t)

	m := metrics.NewMetrics()
	l := metrics.TaskLabels{ProjectID: f.project.ID, TemplateID: tpl.ID}
	m.RecordTaskEnqueued(l)
	m.RecordTaskTransition(metrics.TaskTransition{
		Labels:    l,
		OldStatus: "waiting",
		NewStatus: "running",
	})
	m.RecordTaskTransition(metrics.TaskTransition{
		Labels:    l,
		OldStatus: "running",
		NewStatus: "success",
	})

	tplID := strconv.Itoa(tpl.ID)
	pid := strconv.Itoa(f.project.ID)
	before := scrapeTestMetrics(t, m)
	assert.Contains(t, before, `template_id="`+tplID+`"`)
	assert.Contains(t, before, `project_id="`+pid+`"`)

	r, _ := f.request(http.MethodDelete, "", map[string]any{
		"template": tpl,
		"metrics":  m,
	}, nil)
	w := httptest.NewRecorder()
	RemoveTemplate(w, r)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	// The template row is gone.
	_, err := f.store.GetTemplate(f.project.ID, tpl.ID)
	assert.Error(t, err)

	// Every series carrying the deleted template (and project) labels is retired.
	after := scrapeTestMetrics(t, m)
	assert.NotContains(t, after, `template_id="`+tplID+`"`)
	assert.NotContains(t, after, `project_id="`+pid+`"`)
}

// TestDeleteProject_RetiresAllProjectMetricsSeries proves the project delete
// handler retires every labeled family of the project, including templates
// other than the one exercised above.
func TestDeleteProject_RetiresAllProjectMetricsSeries(t *testing.T) {
	f := newResourceFixture(t)

	m := metrics.NewMetrics()
	// Two templates under the fixture project, including one that never
	// existed as a row (the index is keyed by labels only).
	for _, tplID := range []int{101, 102} {
		l := metrics.TaskLabels{ProjectID: f.project.ID, TemplateID: tplID}
		m.RecordTaskEnqueued(l)
		m.RecordTaskTransition(metrics.TaskTransition{
			Labels:    l,
			OldStatus: "running",
			NewStatus: "failed",
		})
	}

	pid := strconv.Itoa(f.project.ID)
	before := scrapeTestMetrics(t, m)
	assert.Contains(t, before, `project_id="`+pid+`",template_id="101"`)
	assert.Contains(t, before, `project_id="`+pid+`",template_id="102"`)

	controller := &ProjectController{ProjectService: fakeProjectService{}}
	r, _ := f.request(http.MethodDelete, "", map[string]any{"metrics": m}, nil)
	w := httptest.NewRecorder()
	controller.DeleteProject(w, r)
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	after := scrapeTestMetrics(t, m)
	assert.NotContains(t, after, `project_id="`+pid+`"`)
}
