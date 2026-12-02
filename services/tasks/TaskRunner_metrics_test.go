package tasks

import (
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/db/sql"
	"github.com/semaphoreui/semaphore/pkg/metrics"
	"github.com/semaphoreui/semaphore/pkg/task_logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var metricLabelPairRe = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)

// requireMetricSample finds the exposition line for name whose labels equal
// wantLabels (Prometheus renders labels in alphabetical order, so compare as
// maps) and asserts its sample value.
func requireMetricSample(t *testing.T, body, name string, wantLabels map[string]string, wantValue string) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, name+"{") {
			continue
		}
		open := strings.IndexByte(line, '{')
		close := strings.IndexByte(line, '}')
		require.Greater(t, close, open, "malformed metric line: %q", line)
		labels := map[string]string{}
		for _, m := range metricLabelPairRe.FindAllStringSubmatch(line[open+1:close], -1) {
			labels[m[1]] = m[2]
		}
		if len(labels) != len(wantLabels) {
			continue
		}
		match := true
		for k, v := range wantLabels {
			if labels[k] != v {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		rest := strings.TrimSpace(line[close+1:])
		assert.Equal(t, wantValue, rest, "metric %s labels=%v", name, wantLabels)
		return
	}
	t.Fatalf("metric %s with labels %v not found in:\n%s", name, wantLabels, body)
}

func assertNoMetricLabel(t *testing.T, body, labelKey, labelValue string) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if !strings.Contains(line, labelKey+"=\""+labelValue+"\"") {
			continue
		}
		// Comment lines (HELP/TYPE) never carry label values.
		assert.Falsef(t, strings.HasPrefix(strings.TrimSpace(line), "#"), "comment line carries label: %s", line)
		t.Fatalf("metric line still carries %s=%q: %s", labelKey, labelValue, line)
	}
}

// metricsFixtureProject creates a project with the key/repository/inventory
// chain a template needs, mirroring newTaskRunnerRunFixture. The distinctive
// template names let the test prove that names never reach the metrics output.
type metricsFixtureProject struct {
	project  db.Project
	template db.Template
}

func newMetricsFixtureProject(t *testing.T, store *sql.SqlDb, projectName, templateName string) metricsFixtureProject {
	t.Helper()

	proj, err := store.CreateProject(db.Project{Name: projectName})
	require.NoError(t, err)

	key, err := store.CreateAccessKey(db.AccessKey{
		ProjectID: &proj.ID,
		Type:      db.AccessKeyNone,
		Name:      projectName + "-key",
	})
	require.NoError(t, err)

	repo, err := store.CreateRepository(db.Repository{
		ProjectID: proj.ID,
		SSHKeyID:  key.ID,
		Name:      projectName + "-repo",
		GitURL:    "git@example.com:test/test",
		GitBranch: "master",
	})
	require.NoError(t, err)

	inv, err := store.CreateInventory(db.Inventory{ProjectID: proj.ID, Name: projectName + "-inv"})
	require.NoError(t, err)

	tpl, err := store.CreateTemplate(db.Template{
		Name:         templateName,
		Playbook:     "site.yml",
		ProjectID:    proj.ID,
		RepositoryID: repo.ID,
		InventoryID:  &inv.ID,
	})
	require.NoError(t, err)

	return metricsFixtureProject{project: proj, template: tpl}
}

func scrapePoolMetrics(t *testing.T, m *metrics.Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("GET", "/api/metrics", nil))
	require.Equal(t, 200, w.Code)
	return w.Body.String()
}

// TestTaskRunner_MetricsLifecycleThroughSetStatus verifies the production
// instrumentation path: the real TaskRunner.SetStatus hook forwards the task's
// project/template IDs into the bounded-label metrics families for the fixed
// two-project / one-retry / one-cancellation sequence.
func TestTaskRunner_MetricsLifecycleThroughSetStatus(t *testing.T) {
	store := sql.InitConfigCreateTestStore()

	m := metrics.NewMetrics()
	pool := CreateTaskPool(
		store,
		NewMemoryTaskStateStore(),
		nil,
		&InventoryServiceMock{},
		&EncryptionServiceMock{},
		&KeyInstallerMock{},
		&mockLogWriteService{},
		nil,
		m,
	)
	pool.queueEvents = make(chan PoolEvent, 16)

	alpha := newMetricsFixtureProject(t, store, "metrics-alpha-project", "metrics-secret-deploy-web")

	// The retried template is a second template inside project alpha, reusing
	// the project's repository/inventory chain.
	migrateTpl, err := store.CreateTemplate(db.Template{
		Name:         "metrics-secret-migrate-db",
		Playbook:     "migrate.yml",
		ProjectID:    alpha.project.ID,
		RepositoryID: alpha.template.RepositoryID,
		InventoryID:  alpha.template.InventoryID,
	})
	require.NoError(t, err)

	beta := newMetricsFixtureProject(t, store, "metrics-beta-project", "metrics-secret-deploy-api")

	runLifecycle := func(tpl db.Template, final task_logger.TaskStatus) {
		task, err := store.CreateTask(db.Task{
			ProjectID:  tpl.ProjectID,
			TemplateID: tpl.ID,
			Status:     task_logger.TaskWaitingStatus,
		}, 0)
		require.NoError(t, err)

		tr := &TaskRunner{
			Task:         task,
			Template:     tpl,
			pool:         &pool,
			keyInstaller: &KeyInstallerMock{},
		}

		// Mirrors the pool's register-funnel queue accounting.
		m.RecordTaskEnqueued(metrics.TaskLabels{ProjectID: tpl.ProjectID, TemplateID: tpl.ID})

		// Same accepted transitions TaskRunner.run performs locally.
		tr.SetStatus(task_logger.TaskStartingStatus)
		tr.SetStatus(task_logger.TaskRunningStatus)
		tr.SetStatus(final)

		// Persisted status must match the final transition.
		persisted, err := store.GetTaskByID(task.ID)
		require.NoError(t, err)
		assert.Equal(t, final, persisted.Status)
	}

	// Sequence: alpha/web succeeds; alpha/migrate fails once and is retried
	// (second TaskRunner, same template labels) and succeeds; beta/api is
	// canceled.
	runLifecycle(alpha.template, task_logger.TaskSuccessStatus)
	runLifecycle(migrateTpl, task_logger.TaskFailStatus)
	runLifecycle(migrateTpl, task_logger.TaskSuccessStatus) // retry
	runLifecycle(beta.template, task_logger.TaskStoppedStatus)

	body := scrapePoolMetrics(t, m)

	aP := strconv.Itoa(alpha.project.ID)
	aWeb := strconv.Itoa(alpha.template.ID)
	aMig := strconv.Itoa(migrateTpl.ID)
	bP := strconv.Itoa(beta.project.ID)
	bApi := strconv.Itoa(beta.template.ID)

	labelPair := func(p, tpl string) map[string]string {
		return map[string]string{metrics.LabelProjectID: p, metrics.LabelTemplateID: tpl}
	}
	outcome := func(p, tpl string, result metrics.TaskOutcome, stage metrics.TaskStage) map[string]string {
		l := labelPair(p, tpl)
		l[metrics.LabelResult] = string(result)
		l[metrics.LabelStage] = string(stage)
		return l
	}

	// Labeled final-state counters with real IDs and mapped outcomes.
	requireMetricSample(t, body, "semaphore_task_finished_total",
		outcome(aP, aWeb, metrics.OutcomeSuccess, metrics.StageRunning), "1")
	requireMetricSample(t, body, "semaphore_task_finished_total",
		outcome(aP, aMig, metrics.OutcomeFailed, metrics.StageRunning), "1")
	requireMetricSample(t, body, "semaphore_task_finished_total",
		outcome(aP, aMig, metrics.OutcomeSuccess, metrics.StageRunning), "1")
	requireMetricSample(t, body, "semaphore_task_finished_total",
		outcome(bP, bApi, metrics.OutcomeCanceled, metrics.StageRunning), "1")

	// The canceled project/template has no success final-state series.
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "semaphore_task_finished_total") &&
			strings.Contains(line, metrics.LabelProjectID+`="`+bP+`"`) &&
			strings.Contains(line, metrics.LabelTemplateID+`="`+bApi+`"`) &&
			strings.Contains(line, metrics.LabelResult+`="success"`) {
			t.Fatalf("canceled task must not have a success series: %s", line)
		}
	}

	// The retried template has two attempts; the others one each.
	requireMetricSample(t, body, "semaphore_task_attempts_total", labelPair(aP, aMig), "2")
	requireMetricSample(t, body, "semaphore_task_attempts_total", labelPair(aP, aWeb), "1")
	requireMetricSample(t, body, "semaphore_task_attempts_total", labelPair(bP, bApi), "1")

	// State gauges return to zero.
	requireMetricSample(t, body, "semaphore_task_running", labelPair(aP, aMig), "0")
	requireMetricSample(t, body, "semaphore_task_queued", labelPair(bP, bApi), "0")

	// The legacy unlabeled families kept working through the same hook.
	assert.Contains(t, body, `semaphore_tasks_total{status="success"} 2`)
	assert.Contains(t, body, `semaphore_tasks_total{status="error"} 1`)
	assert.Contains(t, body, `semaphore_tasks_total{status="stopped"} 1`)
	assert.Contains(t, body, "semaphore_tasks_running 0")

	// No task/template/project names leak into the metrics exposition.
	assert.NotContains(t, body, "metrics-secret-deploy-web")
	assert.NotContains(t, body, "metrics-secret-migrate-db")
	assert.NotContains(t, body, "metrics-secret-deploy-api")
	assert.NotContains(t, body, "metrics-alpha-project")
	assert.NotContains(t, body, "metrics-beta-project")

	// Deleting the retried template retires exactly its series; deleting the
	// alpha project retires the rest of project alpha; beta remains.
	m.RemoveTemplate(alpha.project.ID, migrateTpl.ID)
	body = scrapePoolMetrics(t, m)
	assertNoMetricLabel(t, body, metrics.LabelTemplateID, aMig)
	requireMetricSample(t, body, "semaphore_task_finished_total",
		outcome(bP, bApi, metrics.OutcomeCanceled, metrics.StageRunning), "1")

	m.RemoveProject(alpha.project.ID)
	body = scrapePoolMetrics(t, m)
	assertNoMetricLabel(t, body, metrics.LabelProjectID, aP)
	requireMetricSample(t, body, "semaphore_task_finished_total",
		outcome(bP, bApi, metrics.OutcomeCanceled, metrics.StageRunning), "1")
}

// TestTaskPool_AddFailedTask_RecordsFinalFailure covers the terminal path that
// never goes through TaskRunner.SetStatus (a workflow task whose inputs could
// not be resolved): it must still count one failed final state and no attempt.
func TestTaskPool_AddFailedTask_RecordsFinalFailure(t *testing.T) {
	store := sql.InitConfigCreateTestStore()
	m := metrics.NewMetrics()
	pool := CreateTaskPool(
		store,
		NewMemoryTaskStateStore(),
		nil,
		&InventoryServiceMock{},
		&EncryptionServiceMock{},
		&KeyInstallerMock{},
		&mockLogWriteService{},
		nil,
		m,
	)
	pool.queueEvents = make(chan PoolEvent, 4)

	fx := newMetricsFixtureProject(t, store, "metrics-failed-input-project", "metrics-failed-input-template")

	_, err := pool.AddFailedTask(db.Task{
		ProjectID:  fx.project.ID,
		TemplateID: fx.template.ID,
	}, nil, "", []string{"could not resolve workflow inputs"})
	require.NoError(t, err)

	body := scrapePoolMetrics(t, m)
	requireMetricSample(t, body, "semaphore_task_finished_total", map[string]string{
		metrics.LabelProjectID:  strconv.Itoa(fx.project.ID),
		metrics.LabelTemplateID: strconv.Itoa(fx.template.ID),
		metrics.LabelResult:     string(metrics.OutcomeFailed),
		metrics.LabelStage:      string(metrics.StagePreparation),
	}, "1")

	for _, line := range strings.Split(body, "\n") {
		assert.Falsef(t, strings.HasPrefix(line, "semaphore_task_attempts_total"),
			"AddFailedTask must not count an execution attempt: %s", line)
	}
}
