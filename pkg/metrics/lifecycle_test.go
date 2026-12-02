package metrics

import (
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/semaphoreui/semaphore/pkg/task_logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file verifies the task-lifecycle metrics against the fixed event
// sequence from the task brief: two projects (project 1 with templates 10 and
// 11, project 2 with template 20), one failed attempt of template 11 followed
// by one retry (a second execution attempt of the same template), and one
// cancellation of template 20. Deterministic timestamps make the duration
// assertions exact. The same Record* entry points the production hook uses
// (services/tasks.TaskRunner.SetStatus) are replayed here.

type promSample struct {
	name   string
	labels map[string]string
	value  float64
}

var sampleLineRe = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+([+-]?(?:NaN|Inf|[0-9.]+(?:[eE][+-]?[0-9]+)?))(?:\s|$)`)
var labelPairRe = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)

func parsePromExposition(t *testing.T, body string) []promSample {
	t.Helper()
	var out []promSample
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := sampleLineRe.FindStringSubmatch(line)
		require.NotNilf(t, m, "unparseable exposition line: %q", line)
		labels := map[string]string{}
		if m[2] != "" {
			for _, lm := range labelPairRe.FindAllStringSubmatch(m[2], -1) {
				labels[lm[1]] = lm[2]
			}
		}
		v, err := strconv.ParseFloat(m[3], 64)
		require.NoErrorf(t, err, "bad sample value in line %q", line)
		out = append(out, promSample{name: m[1], labels: labels, value: v})
	}
	return out
}

func findSample(samples []promSample, name string, labels map[string]string) (promSample, bool) {
	for _, s := range samples {
		if s.name != name {
			continue
		}
		if len(s.labels) != len(labels) {
			continue
		}
		match := true
		for k, v := range labels {
			if s.labels[k] != v {
				match = false
				break
			}
		}
		if match {
			return s, true
		}
	}
	return promSample{}, false
}

func requireSampleValue(t *testing.T, samples []promSample, name string, labels map[string]string, want float64) {
	t.Helper()
	got, ok := findSample(samples, name, labels)
	require.Truef(t, ok, "metric sample %s{%s} not found", name, formatLabels(labels))
	assert.InDeltaf(t, want, got.value, 1e-9, "%s{%s} = %v, want %v", name, formatLabels(labels), got.value, want)
}

func requireNoLabelValue(t *testing.T, samples []promSample, labelKey, labelValue string) {
	t.Helper()
	for _, s := range samples {
		if v, ok := s.labels[labelKey]; ok && v == labelValue {
			t.Fatalf("series %s still carries %s=%q: %v", s.name, labelKey, labelValue, s.labels)
		}
	}
}

func formatLabels(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"=\""+labels[k]+"\"")
	}
	return strings.Join(parts, ",")
}

func labelSetCount(samples []promSample, name string) int {
	seen := map[string]struct{}{}
	for _, s := range samples {
		if s.name != name {
			continue
		}
		seen[formatLabels(s.labels)] = struct{}{}
	}
	return len(seen)
}

func bucketValue(samples []promSample, histName string, labels map[string]string, le float64) (float64, bool) {
	for _, s := range samples {
		if s.name != histName+"_bucket" {
			continue
		}
		leRaw, ok := s.labels["le"]
		if !ok {
			continue
		}
		gotLE, err := strconv.ParseFloat(leRaw, 64)
		if err != nil || math.Abs(gotLE-le) > 1e-9 {
			continue
		}
		match := true
		for k, v := range labels {
			if s.labels[k] != v {
				match = false
				break
			}
		}
		if match {
			return s.value, true
		}
	}
	return 0, false
}

func idLabels(projectID, templateID int) map[string]string {
	return map[string]string{LabelProjectID: strconv.Itoa(projectID), LabelTemplateID: strconv.Itoa(templateID)}
}

func outcomeLabels(projectID, templateID int, outcome TaskOutcome, stage TaskStage) map[string]string {
	l := idLabels(projectID, templateID)
	l[LabelResult] = string(outcome)
	l[LabelStage] = string(stage)
	return l
}

// runScriptedTask replays the production transition sequence for one task
// lifecycle with deterministic timestamps. The retry is a separate task
// lifecycle on the same (project, template) labels — exactly how Semaphore
// implements a retry (a new task row for the same template).
func runScriptedTask(
	m *Metrics,
	l TaskLabels,
	created, running, finished time.Time,
	final task_logger.TaskStatus,
	stageHint string,
) {
	m.RecordTaskEnqueued(l)
	m.RecordTaskTransition(TaskTransition{
		Labels:    l,
		OldStatus: task_logger.TaskWaitingStatus,
		NewStatus: task_logger.TaskStartingStatus,
		At:        created.Add(time.Second),
	})
	start := running
	m.RecordTaskTransition(TaskTransition{
		Labels:    l,
		OldStatus: task_logger.TaskStartingStatus,
		NewStatus: task_logger.TaskRunningStatus,
		StageHint: stageHint,
		CreatedAt: created,
		StartedAt: &start,
		At:        running,
	})
	m.RecordTaskTransition(TaskTransition{
		Labels:    l,
		OldStatus: task_logger.TaskRunningStatus,
		NewStatus: final,
		StageHint: stageHint,
		CreatedAt: created,
		StartedAt: &start,
		At:        finished,
	})
}

func TestTaskLifecycle_FixedEventSequence_CountsDurationsAndCardinality(t *testing.T) {
	m := NewMetrics()
	base := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	p1t10 := TaskLabels{ProjectID: 1, TemplateID: 10} // project alpha, template "deploy-web"
	p1t11 := TaskLabels{ProjectID: 1, TemplateID: 11} // project alpha, template "migrate-db" (retried)
	p2t20 := TaskLabels{ProjectID: 2, TemplateID: 20} // project beta, template "deploy-api" (canceled)

	// 1. P1/T10: queued -> running -> success (queue wait 1s, run 2.5s, total 3.5s).
	runScriptedTask(m, p1t10,
		base, base.Add(1*time.Second), base.Add(3500*time.Millisecond),
		task_logger.TaskSuccessStatus, "")

	// 2. P1/T11 first attempt: queued -> running -> failed at execution
	//    (queue wait 1s, run 1s, total 2s).
	runScriptedTask(m, p1t11,
		base.Add(10*time.Second), base.Add(11*time.Second), base.Add(12*time.Second),
		task_logger.TaskFailStatus, "")

	// 3. P1/T11 RETRY: a second task lifecycle on the same template -> success
	//    (queue wait 2s, run 3s, total 5s). This is the retry: attempts for
	//    the template go to 2 while the retry's own final state is success.
	runScriptedTask(m, p1t11,
		base.Add(20*time.Second), base.Add(22*time.Second), base.Add(25*time.Second),
		task_logger.TaskSuccessStatus, "")

	// 4. P2/T20: queued -> running -> canceled while executing
	//    (queue wait 1s, run 0.5s, total 1.5s). Cancellation must be its own
	//    outcome and must never increment success.
	runScriptedTask(m, p2t20,
		base.Add(30*time.Second), base.Add(31*time.Second), base.Add(31500*time.Millisecond),
		task_logger.TaskStoppedStatus, "")

	// Late/duplicate terminal transitions must not count again — including a
	// bogus stopped -> success report for the canceled P2/T20 task.
	m.RecordTaskTransition(TaskTransition{
		Labels: p1t10, OldStatus: task_logger.TaskSuccessStatus, NewStatus: task_logger.TaskFailStatus,
	})
	m.RecordTaskTransition(TaskTransition{
		Labels: p1t11, OldStatus: task_logger.TaskFailStatus, NewStatus: task_logger.TaskSuccessStatus,
	})
	m.RecordTaskTransition(TaskTransition{
		Labels: p2t20, OldStatus: task_logger.TaskStoppedStatus, NewStatus: task_logger.TaskSuccessStatus,
	})

	body := scrape(m)
	samples := parsePromExposition(t, body)

	// --- Final-state counters: one per task final state, exactly four series. ---
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 1)
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(1, 11, OutcomeFailed, StageRunning), 1)
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(1, 11, OutcomeSuccess, StageRunning), 1)
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(2, 20, OutcomeCanceled, StageRunning), 1)

	assert.Equal(t, 4, labelSetCount(samples, "semaphore_task_finished_total"),
		"exactly four final-outcome label sets after the fixed sequence")

	// The canceled project/template has no success series at all.
	_, ok := findSample(samples, "semaphore_task_finished_total",
		outcomeLabels(2, 20, OutcomeSuccess, StageRunning))
	assert.False(t, ok, "a canceled task must not produce a success final-state series")
	// No duplicate counts from the late terminal transitions.
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 1)
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(1, 11, OutcomeSuccess, StageRunning), 1)

	// --- Attempt counters: retry adds a second attempt for T11. ---
	requireSampleValue(t, samples, "semaphore_task_attempts_total", idLabels(1, 10), 1)
	requireSampleValue(t, samples, "semaphore_task_attempts_total", idLabels(1, 11), 2)
	requireSampleValue(t, samples, "semaphore_task_attempts_total", idLabels(2, 20), 1)
	assert.Equal(t, 3, labelSetCount(samples, "semaphore_task_attempts_total"))

	// --- State gauges are balanced back to zero for every label set. ---
	for _, l := range []TaskLabels{p1t10, p1t11, p2t20} {
		lbl := idLabels(l.ProjectID, l.TemplateID)
		requireSampleValue(t, samples, "semaphore_task_queued", lbl, 0)
		requireSampleValue(t, samples, "semaphore_task_running", lbl, 0)
	}
	assert.Equal(t, 3, labelSetCount(samples, "semaphore_task_queued"))
	assert.Equal(t, 3, labelSetCount(samples, "semaphore_task_running"))

	// --- End-to-end duration histograms: exact sums and counts. ---
	requireSampleValue(t, samples, "semaphore_task_duration_seconds_sum",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 3.5)
	requireSampleValue(t, samples, "semaphore_task_duration_seconds_count",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 1)
	requireSampleValue(t, samples, "semaphore_task_duration_seconds_sum",
		outcomeLabels(1, 11, OutcomeFailed, StageRunning), 2.0)
	requireSampleValue(t, samples, "semaphore_task_duration_seconds_sum",
		outcomeLabels(1, 11, OutcomeSuccess, StageRunning), 5.0)
	requireSampleValue(t, samples, "semaphore_task_duration_seconds_sum",
		outcomeLabels(2, 20, OutcomeCanceled, StageRunning), 1.5)
	assert.Equal(t, 4, labelSetCount(samples, "semaphore_task_duration_seconds_count"))

	// --- Execution-only durations (Start -> final). ---
	requireSampleValue(t, samples, "semaphore_task_run_duration_seconds_sum",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 2.5)
	requireSampleValue(t, samples, "semaphore_task_run_duration_seconds_sum",
		outcomeLabels(1, 11, OutcomeFailed, StageRunning), 1.0)
	requireSampleValue(t, samples, "semaphore_task_run_duration_seconds_sum",
		outcomeLabels(1, 11, OutcomeSuccess, StageRunning), 3.0)
	requireSampleValue(t, samples, "semaphore_task_run_duration_seconds_sum",
		outcomeLabels(2, 20, OutcomeCanceled, StageRunning), 0.5)

	// --- Queue-wait histogram: the retried template has two waits summed. ---
	requireSampleValue(t, samples, "semaphore_task_queue_wait_seconds_sum", idLabels(1, 10), 1.0)
	requireSampleValue(t, samples, "semaphore_task_queue_wait_seconds_count", idLabels(1, 11), 2)
	requireSampleValue(t, samples, "semaphore_task_queue_wait_seconds_sum", idLabels(1, 11), 3.0)
	requireSampleValue(t, samples, "semaphore_task_queue_wait_seconds_sum", idLabels(2, 20), 1.0)

	// --- Bucket placement for the 3.5 s success and 2.5 s run durations. ---
	b, ok := bucketValue(samples, "semaphore_task_duration_seconds",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 2.0)
	require.True(t, ok)
	assert.Equal(t, float64(0), b, "3.5s must not be in the le=2 bucket")
	b, ok = bucketValue(samples, "semaphore_task_duration_seconds",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 5.0)
	require.True(t, ok)
	assert.Equal(t, float64(1), b, "3.5s must be in the le=5 bucket")
	b, ok = bucketValue(samples, "semaphore_task_run_duration_seconds",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 2.0)
	require.True(t, ok)
	assert.Equal(t, float64(0), b, "2.5s run must not be in the le=2 bucket")
	b, ok = bucketValue(samples, "semaphore_task_run_duration_seconds",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 5.0)
	require.True(t, ok)
	assert.Equal(t, float64(1), b)

	// --- Label safety and bounded cardinality. ---
	allowedKeys := map[string]bool{
		LabelProjectID: true, LabelTemplateID: true, LabelResult: true, LabelStage: true, "le": true,
	}
	for _, s := range samples {
		if !strings.HasPrefix(s.name, "semaphore_task_") {
			continue
		}
		for k, v := range s.labels {
			assert.Truef(t, allowedKeys[k], "unexpected label key %q on %s", k, s.name)
			if k == LabelProjectID || k == LabelTemplateID {
				_, err := strconv.Atoi(v)
				assert.NoErrorf(t, err, "entity label %s=%q must be a numeric ID", k, v)
			}
		}
	}
	// 3 queue + 3 running + 4 finished + 3 attempts + 4 duration + 4 run dur + 3 queue wait.
	assert.Equal(t, 24, m.trackedTupleCount())

	// --- Deleting template 11 retires every series of that template. ---
	m.RemoveTemplate(1, 11)
	samples = parsePromExposition(t, scrape(m))
	requireNoLabelValue(t, samples, LabelTemplateID, "11")
	// Other templates survive with their exact counts.
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(1, 10, OutcomeSuccess, StageRunning), 1)
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(2, 20, OutcomeCanceled, StageRunning), 1)
	requireSampleValue(t, samples, "semaphore_task_attempts_total", idLabels(1, 10), 1)
	requireSampleValue(t, samples, "semaphore_task_attempts_total", idLabels(2, 20), 1)
	assert.Equal(t, 14, m.trackedTupleCount()) // 24 - 10 tuples belonging to T11

	// --- Deleting project 1 retires all remaining project-1 series; P2 stays. ---
	m.RemoveProject(1)
	samples = parsePromExposition(t, scrape(m))
	requireNoLabelValue(t, samples, LabelProjectID, "1")
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(2, 20, OutcomeCanceled, StageRunning), 1)
	requireSampleValue(t, samples, "semaphore_task_attempts_total", idLabels(2, 20), 1)
	assert.Equal(t, 7, m.trackedTupleCount()) // the seven P2/T20 family tuples
}

// TestTaskLifecycle_DeleteChurnDoesNotAccumulateSeries replays a thousand
// create/run/delete cycles with fresh project and template IDs each time and
// proves deletion removes the series completely: no unbounded time-series
// growth from ID churn.
func TestTaskLifecycle_DeleteChurnDoesNotAccumulateSeries(t *testing.T) {
	m := NewMetrics()
	created := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

	for i := 0; i < 1000; i++ {
		l := TaskLabels{ProjectID: 1000 + i, TemplateID: 5000 + i}
		c := created.Add(time.Duration(i) * time.Second)
		running := c.Add(time.Second)
		finished := c.Add(2 * time.Second)
		runScriptedTask(m, l, c, running, finished, task_logger.TaskSuccessStatus, "")
		m.RemoveProject(l.ProjectID)
	}

	assert.Equal(t, 0, m.trackedTupleCount())
	samples := parsePromExposition(t, scrape(m))
	for _, s := range samples {
		assert.Falsef(t, strings.HasPrefix(s.name, "semaphore_task_"),
			"lifecycle series %s survived project deletion churn", s.name)
	}
}

func TestResolveStage_BoundedAllowlist(t *testing.T) {
	tests := []struct {
		name string
		old  task_logger.TaskStatus
		new  task_logger.TaskStatus
		hint string
		want TaskStage
	}{
		{"queued cancel", task_logger.TaskWaitingStatus, task_logger.TaskStoppedStatus, "", StageQueued},
		{"prepare failure from starting", task_logger.TaskStartingStatus, task_logger.TaskFailStatus, "", StagePreparation},
		{"approval rejection path", task_logger.TaskWaitingConfirmation, task_logger.TaskRejected, "", StagePreparation},
		{"execution failure", task_logger.TaskRunningStatus, task_logger.TaskFailStatus, "", StageRunning},
		{"cancel while stopping", task_logger.TaskStoppingStatus, task_logger.TaskStoppedStatus, "", StageRunning},
		{"parsed init stage wins", task_logger.TaskRunningStatus, task_logger.TaskFailStatus, "init", StageInit},
		{"parsed terraform plan", task_logger.TaskRunningStatus, task_logger.TaskFailStatus, "terraform_plan", StageTerraformPlan},
		{"parsed running stage", task_logger.TaskRunningStatus, task_logger.TaskFailStatus, "running", StageRunning},
		{"parsed print result", task_logger.TaskRunningStatus, task_logger.TaskSuccessStatus, "print_result", StagePrintResult},
		{"unknown hint collapses to status phase", task_logger.TaskStartingStatus, task_logger.TaskFailStatus, "notes\nevil", StagePreparation},
		{"garbage hint on running", task_logger.TaskRunningStatus, task_logger.TaskFailStatus, `{"x":1}`, StageRunning},
		{"terminal old status falls to unknown", task_logger.TaskSuccessStatus, task_logger.TaskFailStatus, "", StageUnknown},
	}

	allowed := map[TaskStage]bool{
		StageUnknown: true, StageQueued: true, StagePreparation: true, StageInit: true,
		StageTerraformPlan: true, StageRunning: true, StagePrintResult: true,
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ResolveStage(tt.old, tt.new, tt.hint)
			assert.Equal(t, tt.want, got)
			assert.Truef(t, allowed[got], "stage %q is outside the bounded allowlist", got)
		})
	}
}

func TestOutcomeForStatus_CancellationIsSeparateOutcome(t *testing.T) {
	tests := []struct {
		status task_logger.TaskStatus
		want   TaskOutcome
		ok     bool
	}{
		{task_logger.TaskSuccessStatus, OutcomeSuccess, true},
		{task_logger.TaskFailStatus, OutcomeFailed, true},
		{task_logger.TaskStoppedStatus, OutcomeCanceled, true},
		{task_logger.TaskRunningStatus, "", false},
		{task_logger.TaskWaitingStatus, "", false},
	}
	for _, tt := range tests {
		got, ok := OutcomeForStatus(tt.status)
		assert.Equal(t, tt.ok, ok)
		assert.Equal(t, tt.want, got)
	}
}

func TestRecordTaskTransition_PreparationAndQueuedStages(t *testing.T) {
	m := NewMetrics()
	l := TaskLabels{ProjectID: 3, TemplateID: 30}
	created := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)

	// A task that fails during preparation (never reaches running).
	m.RecordTaskEnqueued(l)
	m.RecordTaskTransition(TaskTransition{
		Labels: l, OldStatus: task_logger.TaskWaitingStatus, NewStatus: task_logger.TaskStartingStatus,
		CreatedAt: created, At: created.Add(100 * time.Millisecond),
	})
	m.RecordTaskTransition(TaskTransition{
		Labels: l, OldStatus: task_logger.TaskStartingStatus, NewStatus: task_logger.TaskFailStatus,
		CreatedAt: created, At: created.Add(200 * time.Millisecond),
	})

	samples := parsePromExposition(t, scrape(m))
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(3, 30, OutcomeFailed, StagePreparation), 1)
	// No attempt was counted because execution never started.
	_, ok := findSample(samples, "semaphore_task_attempts_total", idLabels(3, 30))
	assert.False(t, ok)
	// Queue gauge balanced by the waiting -> starting transition.
	requireSampleValue(t, samples, "semaphore_task_queued", idLabels(3, 30), 0)

	// A second task canceled while still queued.
	l2 := TaskLabels{ProjectID: 3, TemplateID: 31}
	m.RecordTaskEnqueued(l2)
	m.RecordTaskTransition(TaskTransition{
		Labels: l2, OldStatus: task_logger.TaskWaitingStatus, NewStatus: task_logger.TaskStoppedStatus,
		CreatedAt: created, At: created.Add(300 * time.Millisecond),
	})
	samples = parsePromExposition(t, scrape(m))
	requireSampleValue(t, samples, "semaphore_task_finished_total",
		outcomeLabels(3, 31, OutcomeCanceled, StageQueued), 1)
	requireSampleValue(t, samples, "semaphore_task_queued", idLabels(3, 31), 0)
}

func TestLifecycleMethods_NilReceiverAreNoop(t *testing.T) {
	var m *Metrics
	assert.NotPanics(t, func() {
		m.RecordTaskEnqueued(TaskLabels{ProjectID: 1, TemplateID: 2})
		m.RecordTaskQueueLeft(TaskLabels{ProjectID: 1, TemplateID: 2})
		m.RecordTaskTransition(TaskTransition{})
		m.RemoveProject(1)
		m.RemoveTemplate(1, 2)
		assert.Equal(t, 0, m.trackedTupleCount())
	})
}

func TestRecordTaskTransition_Concurrent(t *testing.T) {
	m := NewMetrics()
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			l := TaskLabels{ProjectID: 1, TemplateID: g + 1}
			for i := 0; i < 50; i++ {
				m.RecordTaskEnqueued(l)
				start := time.Now()
				m.RecordTaskTransition(TaskTransition{
					Labels: l, OldStatus: task_logger.TaskWaitingStatus, NewStatus: task_logger.TaskStartingStatus,
				})
				m.RecordTaskTransition(TaskTransition{
					Labels: l, OldStatus: task_logger.TaskStartingStatus, NewStatus: task_logger.TaskRunningStatus,
					CreatedAt: start.Add(-time.Second), StartedAt: &start,
				})
				m.RecordTaskTransition(TaskTransition{
					Labels: l, OldStatus: task_logger.TaskRunningStatus, NewStatus: task_logger.TaskSuccessStatus,
					CreatedAt: start.Add(-time.Second), StartedAt: &start,
				})
			}
		}(g)
	}
	wg.Wait()

	samples := parsePromExposition(t, scrape(m))
	for g := 0; g < 20; g++ {
		lbl := idLabels(1, g+1)
		requireSampleValue(t, samples, "semaphore_task_attempts_total", lbl, 50)
		requireSampleValue(t, samples, "semaphore_task_finished_total",
			outcomeLabels(1, g+1, OutcomeSuccess, StageRunning), 50)
	}
}
