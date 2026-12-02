package tasks

import (
	"strings"

	"github.com/semaphoreui/semaphore/db"
)

// Deterministic operator identities for tasks that have no authenticated
// starter. They are stable tokens that reuse the audit subsystem's actor
// vocabulary (audit.ComponentScheduler), so an external audit can aggregate
// unattended runs under one identity instead of seeing an empty variable.
const (
	// OperatorValueScheduler is the identity of tasks fired by a schedule
	// (cron or one-shot run-at), which are attributed to the scheduler actor.
	OperatorValueScheduler = "scheduler"

	// OperatorValueSystem is the identity of every other unattended start:
	// autorun child tasks, system workflow nodes and any task whose initiating
	// user row can no longer be resolved.
	OperatorValueSystem = "system"
)

// ResolveOperatorValue returns the authoritative value of the controlled
// operator environment variable for one task run.
//
// The authenticated starter's username wins for interactive web sessions and
// API-token starts: an API token is bound to a user and the API auth middleware
// puts that user in the request context, so token starts are as attributable as
// session starts. The username is resolved server-side from task.UserID (or
// carried in the runner job payload), never from a request or task variable.
//
// A task without an authenticated user gets a deterministic source identity:
// schedules are "scheduler", everything else unattended is "system". The
// result is therefore always a non-empty, stable string whenever the feature
// is enabled.
func ResolveOperatorValue(task db.Task, authenticatedUsername string) string {
	if authenticatedUsername != "" {
		return authenticatedUsername
	}
	if task.ScheduleID != nil {
		return OperatorValueScheduler
	}
	return OperatorValueSystem
}

// applyOperatorEnv returns env with exactly one entry for name, set to value.
// Every earlier entry carrying the same key is removed before the authoritative
// entry is appended.
//
// This is the forge/override boundary for the controlled operator variable.
// By the time LocalExecutor.Prepare assembles the final task environment, every
// user-controlled channel has been appended: the variable-group/template ENV
// map and env-type secrets (getEnvironmentENV), env-target survey variables
// (getSurveyEnvVars), the SEMAPHORE_TASK_DETAILS_* shell variables, SSH/host
// config, outputs/hosts captures and the SEMAPHORE_* task identity variables.
// Stripping same-named entries here means a user who defines the operator name
// in any of those channels cannot leave a duplicate that the child runtime
// might resolve instead of the controlled value (bash/Python/dash resolve
// duplicate env entries by the last occurrence; removing the duplicates makes
// the outcome independent of that convention).
//
// An empty name disables the feature and env is returned unchanged. Key
// comparison is platform-correct (case-sensitive on POSIX, case-insensitive
// on Windows where environment names are case-insensitive).
func applyOperatorEnv(env []string, name, value string) []string {
	if name == "" {
		return env
	}

	filtered := make([]string, 0, len(env)+1)
	for _, entry := range env {
		key, _, found := strings.Cut(entry, "=")
		if found && envKeyEqual(key, name) {
			continue
		}
		filtered = append(filtered, entry)
	}

	return append(filtered, name+"="+value)
}
