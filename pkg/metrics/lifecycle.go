package metrics

import (
	"strconv"
	"strings"
	"time"

	"github.com/semaphoreui/semaphore/pkg/task_logger"
)

// Bounded label names for the task lifecycle families. The only entity labels
// are numeric project/template IDs: their value domain is the rows that exist,
// and series for deleted entities are retired by RemoveProject/RemoveTemplate
// so create/delete churn cannot grow the time series without bound. Task names,
// playbook/parameters and usernames are never used as labels.
const (
	LabelProjectID  = "project_id"
	LabelTemplateID = "template_id"
	LabelResult     = "result"
	LabelStage      = "stage"
)

// Family names key the per-family tuple index used by deletion cleanup.
const (
	familyTaskQueued    = "task_queued"
	familyTaskRunning   = "task_running"
	familyTaskFinished  = "task_finished"
	familyTaskAttempts  = "task_attempts"
	familyTaskDuration  = "task_duration"
	familyTaskRunDur    = "task_run_duration"
	familyTaskQueueWait = "task_queue_wait"
)

// TaskLabels is the bounded project/template label pair. Both values are
// database IDs and are rendered as decimal strings.
type TaskLabels struct {
	ProjectID  int
	TemplateID int
}

func (l TaskLabels) values() (projectID, templateID string) {
	return strconv.Itoa(l.ProjectID), strconv.Itoa(l.TemplateID)
}

// TaskOutcome is the bounded value of the result label for a task's FINAL
// state. A canceled task is reported as canceled and never as success.
type TaskOutcome string

const (
	OutcomeSuccess  TaskOutcome = "success"
	OutcomeFailed   TaskOutcome = "failed"
	OutcomeCanceled TaskOutcome = "canceled"
)

// TaskStage is the bounded value of the stage label: the lifecycle phase at
// which a task reached its final state (or the parser-defined output stage
// when one is available). Values are an allowlist; unmapped hints collapse to
// StageUnknown so no free text can become a label value.
type TaskStage string

const (
	StageUnknown       TaskStage = "unknown"
	StageQueued        TaskStage = "queued"         // ended while still waiting in the queue
	StagePreparation   TaskStage = "preparation"    // setup/checkout/dispatch/approval, before running
	StageInit          TaskStage = "init"           // parsed output stage: initialization
	StageTerraformPlan TaskStage = "terraform_plan" // parsed output stage: terraform plan
	StageRunning       TaskStage = "running"        // execution phase (matches parsed stage "running")
	StagePrintResult   TaskStage = "print_result"   // parsed output stage: result printing
)

// TaskTransition describes one accepted TaskRunner status change. The caller
// (services/tasks) maps the runner's IDs and timestamps into it; the metrics
// package never imports the task model, which keeps the recorder usable by the
// fixed event-sequence verification without a database.
type TaskTransition struct {
	Labels    TaskLabels
	OldStatus task_logger.TaskStatus
	NewStatus task_logger.TaskStatus

	// StageHint is the runner's current parser-defined stage type
	// (db.TaskStageType: init/terraform_plan/running/print_result). It is a
	// fixed enum; any other value is ignored and the status-derived phase is
	// used instead.
	StageHint string

	// CreatedAt is db.Task.Created; used for end-to-end and queue-wait durations.
	CreatedAt time.Time
	// StartedAt is db.Task.Start, stamped when the task enters running.
	StartedAt *time.Time
	// At is the transition timestamp. Zero means time.Now(); tests inject a
	// fixed clock so duration assertions are deterministic.
	At time.Time
}

// RecordTaskEnqueued increments the labeled queue gauge when a new task enters
// the pool queue. It is called once per task from the pool's register funnel.
func (m *Metrics) RecordTaskEnqueued(l TaskLabels) {
	if m == nil || m.taskQueued == nil {
		return
	}
	p, t := l.values()
	m.trackTuple(familyTaskQueued, p, t)
	m.taskQueued.WithLabelValues(p, t).Inc()
}

// RecordTaskQueueLeft decrements the labeled queue gauge when a queued task is
// removed from the queue by a path that does not emit a status transition
// (the bulk "stop all tasks of a template" DB sweep).
func (m *Metrics) RecordTaskQueueLeft(l TaskLabels) {
	if m == nil || m.taskQueued == nil {
		return
	}
	p, t := l.values()
	m.trackTuple(familyTaskQueued, p, t)
	m.taskQueued.WithLabelValues(p, t).Dec()
}

// RecordTaskTransition applies the lifecycle metrics for one accepted status
// transition. It is the single instrumentation entry point used by
// TaskRunner.SetStatus, so local execution, remote-runner reports, stops,
// reconciler requeues and API confirmation all flow through the same logic.
//
// Invariants:
//   - The labeled running gauge mirrors the legacy global gauge: Dec on
//     leaving running, Inc on entering it.
//   - The labeled queue gauge moves on waiting transitions; the initial
//     queue entry is recorded separately via RecordTaskEnqueued.
//   - An attempt is counted on every transition into running (retries and
//     re-dispatches included).
//   - A final outcome counter and the duration histograms fire only for a
//     non-finished -> finished transition, so each task final state is counted
//     exactly once even if late/duplicate terminal transitions arrive.
func (m *Metrics) RecordTaskTransition(tr TaskTransition) {
	if m == nil {
		return
	}

	now := tr.At
	if now.IsZero() {
		now = time.Now()
	}
	p, t := tr.Labels.values()

	// Queue gauge: entering/leaving the waiting state.
	if tr.OldStatus == task_logger.TaskWaitingStatus && tr.NewStatus != task_logger.TaskWaitingStatus {
		m.trackTuple(familyTaskQueued, p, t)
		m.taskQueued.WithLabelValues(p, t).Dec()
	}
	if tr.NewStatus == task_logger.TaskWaitingStatus && tr.OldStatus != task_logger.TaskWaitingStatus {
		m.trackTuple(familyTaskQueued, p, t)
		m.taskQueued.WithLabelValues(p, t).Inc()
	}

	// Running gauge and attempt accounting.
	if tr.OldStatus == task_logger.TaskRunningStatus {
		m.trackTuple(familyTaskRunning, p, t)
		m.taskRunning.WithLabelValues(p, t).Dec()
	}
	if tr.NewStatus == task_logger.TaskRunningStatus {
		m.trackTuple(familyTaskRunning, p, t)
		m.taskRunning.WithLabelValues(p, t).Inc()

		m.trackTuple(familyTaskAttempts, p, t)
		m.taskAttempts.WithLabelValues(p, t).Inc()

		if !tr.CreatedAt.IsZero() && tr.StartedAt != nil && !tr.StartedAt.IsZero() {
			if d := tr.StartedAt.Sub(tr.CreatedAt).Seconds(); d >= 0 {
				m.trackTuple(familyTaskQueueWait, p, t)
				m.taskQueueWait.WithLabelValues(p, t).Observe(d)
			}
		}
	}

	// Final state: exactly once per lifecycle.
	if tr.NewStatus.IsFinished() && !tr.OldStatus.IsFinished() {
		outcome, ok := OutcomeForStatus(tr.NewStatus)
		if !ok {
			return
		}
		stage := ResolveStage(tr.OldStatus, tr.NewStatus, tr.StageHint)
		r := string(outcome)
		s := string(stage)

		m.trackTuple(familyTaskFinished, p, t, r, s)
		m.taskFinished.WithLabelValues(p, t, r, s).Inc()

		if !tr.CreatedAt.IsZero() {
			if d := now.Sub(tr.CreatedAt).Seconds(); d >= 0 {
				m.trackTuple(familyTaskDuration, p, t, r, s)
				m.taskDuration.WithLabelValues(p, t, r, s).Observe(d)
			}
		}
		if tr.StartedAt != nil && !tr.StartedAt.IsZero() {
			if d := now.Sub(*tr.StartedAt).Seconds(); d >= 0 {
				m.trackTuple(familyTaskRunDur, p, t, r, s)
				m.taskRunDur.WithLabelValues(p, t, r, s).Observe(d)
			}
		}
	}
}

// OutcomeForStatus maps a task status to the bounded final-outcome label.
// TaskStoppedStatus (user stop, force stop or cancellation) maps to
// OutcomeCanceled; it is intentionally not mapped to success.
func OutcomeForStatus(status task_logger.TaskStatus) (TaskOutcome, bool) {
	switch status {
	case task_logger.TaskSuccessStatus:
		return OutcomeSuccess, true
	case task_logger.TaskFailStatus:
		return OutcomeFailed, true
	case task_logger.TaskStoppedStatus:
		return OutcomeCanceled, true
	default:
		return "", false
	}
}

// ResolveStage returns the bounded stage label for a terminal transition. A
// parser-defined stage hint from the runner's output-stage tracker wins when
// it is one of the fixed db.TaskStageType values; otherwise the phase implied
// by the previous status is used. Any unknown hint maps to StageUnknown.
func ResolveStage(oldStatus, newStatus task_logger.TaskStatus, parsedStage string) TaskStage {
	switch TaskStage(parsedStage) {
	case StageInit, StageTerraformPlan, StageRunning, StagePrintResult:
		return TaskStage(parsedStage)
	}

	switch oldStatus {
	case task_logger.TaskWaitingStatus:
		return StageQueued
	case task_logger.TaskStartingStatus,
		task_logger.TaskWaitingConfirmation,
		task_logger.TaskConfirmed,
		task_logger.TaskRejected:
		return StagePreparation
	case task_logger.TaskRunningStatus, task_logger.TaskStoppingStatus:
		return StageRunning
	default:
		return StageUnknown
	}
}

// RemoveProject deletes every labeled lifecycle series carrying projectID,
// across all templates, outcomes and stages. It is called after a project row
// and its templates/tasks have been deleted. Nil-safe.
func (m *Metrics) RemoveProject(projectID int) {
	if m == nil {
		return
	}
	m.removeEntities(strconv.Itoa(projectID), "", false)
}

// RemoveTemplate deletes every labeled lifecycle series for one
// (projectID, templateID) pair. It is called after a template row and its
// tasks have been deleted. Nil-safe.
func (m *Metrics) RemoveTemplate(projectID, templateID int) {
	if m == nil {
		return
	}
	m.removeEntities(strconv.Itoa(projectID), strconv.Itoa(templateID), true)
}

// removeEntities deletes tracked tuples whose first label is the project ID
// (every lifecycle family declares project_id first) and, when matchTemplate
// is set, whose second label is the template ID.
func (m *Metrics) removeEntities(projectID, templateID string, matchTemplate bool) {
	m.seriesMu.Lock()
	defer m.seriesMu.Unlock()

	for family, idx := range m.seriesIndex {
		for key, values := range idx.tuples {
			if len(values) < 2 || values[0] != projectID {
				continue
			}
			if matchTemplate && values[1] != templateID {
				continue
			}
			m.deleteTuple(family, values)
			delete(idx.tuples, key)
		}
	}
}

func (m *Metrics) deleteTuple(family string, values []string) {
	switch family {
	case familyTaskQueued:
		m.taskQueued.DeleteLabelValues(values...)
	case familyTaskRunning:
		m.taskRunning.DeleteLabelValues(values...)
	case familyTaskFinished:
		m.taskFinished.DeleteLabelValues(values...)
	case familyTaskAttempts:
		m.taskAttempts.DeleteLabelValues(values...)
	case familyTaskDuration:
		m.taskDuration.DeleteLabelValues(values...)
	case familyTaskRunDur:
		m.taskRunDur.DeleteLabelValues(values...)
	case familyTaskQueueWait:
		m.taskQueueWait.DeleteLabelValues(values...)
	}
}

// trackTuple records a materialized label tuple for later entity cleanup.
func (m *Metrics) trackTuple(family string, values ...string) {
	m.seriesMu.Lock()
	defer m.seriesMu.Unlock()

	idx, ok := m.seriesIndex[family]
	if !ok {
		idx = &labeledSeries{tuples: make(map[string][]string)}
		m.seriesIndex[family] = idx
	}
	key := strings.Join(values, "\x00")
	idx.tuples[key] = append([]string(nil), values...)
}

// trackedTupleCount returns the number of materialized label tuples across all
// lifecycle families. Used by the cardinality verification tests.
func (m *Metrics) trackedTupleCount() int {
	if m == nil {
		return 0
	}
	m.seriesMu.Lock()
	defer m.seriesMu.Unlock()

	total := 0
	for _, idx := range m.seriesIndex {
		total += len(idx.tuples)
	}
	return total
}
