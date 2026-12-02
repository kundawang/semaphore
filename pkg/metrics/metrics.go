package metrics

import (
	"net/http"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/semaphoreui/semaphore/pkg/task_logger"
)

type Metrics struct {
	registry *prometheus.Registry
	handler  http.Handler

	tasksRunning prometheus.Gauge
	tasksTotal   *prometheus.CounterVec

	// Bounded-label task lifecycle families. Every entity label is a numeric
	// project/template ID (see lifecycle.go); the series index lets delete
	// handlers retire all series of a removed project or template.
	taskQueued    *prometheus.GaugeVec
	taskRunning   *prometheus.GaugeVec
	taskFinished  *prometheus.CounterVec
	taskAttempts  *prometheus.CounterVec
	taskDuration  *prometheus.HistogramVec
	taskRunDur    *prometheus.HistogramVec
	taskQueueWait *prometheus.HistogramVec
	seriesMu      sync.Mutex
	seriesIndex   map[string]*labeledSeries
}

// labeledSeries records the concrete label tuples currently materialized in one
// family, so RemoveProject/RemoveTemplate can delete series by entity ID even
// though the vectors carry result/stage labels too.
type labeledSeries struct {
	tuples map[string][]string // joined label values (family label order) -> values
}

// taskDurationBuckets covers queue/run lifetimes from 50 ms to 4 h; Ansible
// and Terraform tasks routinely run minutes, so the default Prometheus
// buckets (up to 10 s) would pile every real task into the top bucket.
var taskDurationBuckets = []float64{
	0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200, 14400,
}

func NewMetrics() *Metrics {
	registry := prometheus.NewRegistry()

	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	tasksRunning := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "semaphore_tasks_running",
		Help: "Number of tasks currently running.",
	})

	tasksTotal := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "semaphore_tasks_total",
		Help: "Total number of tasks that finished, by outcome.",
	}, []string{"status"})

	taskQueued := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "semaphore_task_queued",
		Help: "Number of tasks currently waiting in the queue, by project and template.",
	}, []string{LabelProjectID, LabelTemplateID})

	taskRunning := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "semaphore_task_running",
		Help: "Number of tasks currently in the running status, by project and template.",
	}, []string{LabelProjectID, LabelTemplateID})

	taskFinished := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "semaphore_task_finished_total",
		Help: "Task final states counted exactly once per task lifecycle, by project, template, " +
			"outcome (success, failed, canceled) and terminal stage. Cancellation is never counted as success.",
	}, []string{LabelProjectID, LabelTemplateID, LabelResult, LabelStage})

	taskAttempts := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "semaphore_task_attempts_total",
		Help: "Execution attempts started (transitions into running), including retries and " +
			"re-dispatches after a requeue, by project and template. A retry adds an attempt without " +
			"changing the once-only final-state counters.",
	}, []string{LabelProjectID, LabelTemplateID})

	taskDuration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "semaphore_task_duration_seconds",
		Help:    "Wall-clock time from task creation to its final state, by project, template, outcome and stage.",
		Buckets: taskDurationBuckets,
	}, []string{LabelProjectID, LabelTemplateID, LabelResult, LabelStage})

	taskRunDur := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "semaphore_task_run_duration_seconds",
		Help:    "Time from the task entering running to its final state (execution duration), by project, template, outcome and stage.",
		Buckets: taskDurationBuckets,
	}, []string{LabelProjectID, LabelTemplateID, LabelResult, LabelStage})

	taskQueueWait := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "semaphore_task_queue_wait_seconds",
		Help:    "Time from task creation to entering running (queue and dispatch wait), by project and template.",
		Buckets: taskDurationBuckets,
	}, []string{LabelProjectID, LabelTemplateID})

	registry.MustRegister(
		tasksRunning,
		tasksTotal,
		taskQueued,
		taskRunning,
		taskFinished,
		taskAttempts,
		taskDuration,
		taskRunDur,
		taskQueueWait,
	)

	return &Metrics{
		registry:      registry,
		handler:       promhttp.HandlerFor(registry, promhttp.HandlerOpts{}),
		tasksRunning:  tasksRunning,
		tasksTotal:    tasksTotal,
		taskQueued:    taskQueued,
		taskRunning:   taskRunning,
		taskFinished:  taskFinished,
		taskAttempts:  taskAttempts,
		taskDuration:  taskDuration,
		taskRunDur:    taskRunDur,
		taskQueueWait: taskQueueWait,
		seriesIndex:   make(map[string]*labeledSeries),
	}
}

// RecordTaskStatusChange updates task metrics for a task transitioning from
// oldStatus to newStatus. It must only be called for transitions that a
// TaskRunner has already accepted (see TaskRunner.SetStatus), so that
// entering/leaving TaskRunningStatus is counted exactly once per task.
func (m *Metrics) RecordTaskStatusChange(oldStatus, newStatus task_logger.TaskStatus) {
	if m == nil {
		return
	}

	if oldStatus == task_logger.TaskRunningStatus {
		m.tasksRunning.Dec()
	}

	if newStatus == task_logger.TaskRunningStatus {
		m.tasksRunning.Inc()
	}

	if newStatus.IsFinished() && !oldStatus.IsFinished() {
		m.tasksTotal.WithLabelValues(string(newStatus)).Inc()
	}
}

func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m == nil || m.handler == nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	m.handler.ServeHTTP(w, r)
}

// Register adds collectors owned by other packages, such as the Pro audit exporter.
func (m *Metrics) Register(collectors ...prometheus.Collector) error {
	if m == nil {
		return nil
	}
	for _, c := range collectors {
		if err := m.registry.Register(c); err != nil {
			return err
		}
	}
	return nil
}
