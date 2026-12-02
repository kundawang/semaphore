package tasks

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/semaphoreui/semaphore/db"
	"github.com/semaphoreui/semaphore/util"
)

// newOperatorExecutor builds a LocalExecutor whose App captures the final
// environment instead of running a real subprocess. The repository is a
// local absolute path (GetType == RepositoryLocal), so Prepare skips git
// checkout and only stats the directory — the same harness as
// TestLocalExecutor_PrepareAddsHostsPlugin.
func newOperatorExecutor(t *testing.T, captured *[]string) *LocalExecutor {
	t.Helper()
	setupExecutorConfig(t)
	util.Config.OperatorEnvVar = "AUDIT_OPERATOR"

	envGroupJSON := `{"AUDIT_OPERATOR":"forged-env-group"}`

	executor := &LocalExecutor{
		Task: db.Task{ID: 11, ProjectID: 3},
		Template: db.Template{
			ID:        7,
			ProjectID: 3,
			App:       db.AppBash,
			Playbook:  "dump-env.sh",
			// A survey variable delivered as a process env var with the same
			// name as the controlled operator variable.
			SurveyVars: []db.SurveyVar{
				{Name: "AUDIT_OPERATOR", Target: db.SurveyVarTargetEnv},
			},
		},
		Repository: db.Repository{ProjectID: 3, GitURL: t.TempDir()},
		Inventory:  db.Inventory{ID: 2, ProjectID: 3, Type: db.InventoryStatic, Inventory: "localhost"},
		Environment: db.Environment{
			// Variable-group ENV map: entries delivered straight to the process env.
			ENV: &envGroupJSON,
			// Merged task/template JSON: supplies the env-target survey value.
			JSON: `{"AUDIT_OPERATOR":"forged-survey"}`,
		},
		// Task-bound secret JSON also carrying a same-named env-target survey value.
		Secret: `{"AUDIT_OPERATOR":"forged-secret"}`,
		App: &hostsApp{run: func(env []string) error {
			*captured = env
			return nil
		}},
		Logger: &recordingLogger{},
	}
	t.Cleanup(executor.Cleanup)
	return executor
}

// TestLocalExecutor_OperatorEnv_AuthenticatedUser proves the configured
// variable reaches the app environment with the authenticated starter's
// username and that every user-supplied same-named value is removed. This is
// the shared assembly path used by the server-local executor and by the
// runner's LocalExecutor (remote execution).
func TestLocalExecutor_OperatorEnv_AuthenticatedUser(t *testing.T) {
	var captured []string
	executor := newOperatorExecutor(t, &captured)

	require.NoError(t, executor.Run("alice", nil, ""))

	values := envValues(captured, "AUDIT_OPERATOR")
	require.Len(t, values, 1, "controlled variable must occur exactly once, got env: %v", captured)
	assert.Equal(t, "alice", values[0])

	for _, entry := range captured {
		assert.NotContains(t, entry, "forged-", "no forged user value may survive: %s", entry)
	}
}

// TestLocalExecutor_OperatorEnv_ScheduleFallback proves an unattended schedule
// task (Task.ScheduleID set, no resolved username) receives the deterministic
// scheduler identity through the same Prepare path.
func TestLocalExecutor_OperatorEnv_ScheduleFallback(t *testing.T) {
	var captured []string
	executor := newOperatorExecutor(t, &captured)
	scheduleID := 99
	executor.Task.ScheduleID = &scheduleID

	require.NoError(t, executor.Prepare("", nil, ""))

	values := envValues(executor.preparedEnv, "AUDIT_OPERATOR")
	require.Len(t, values, 1)
	assert.Equal(t, OperatorValueScheduler, values[0])

	// The app receives the same prepared slice on Run.
	require.NoError(t, executor.Run("", nil, ""))
	runValues := envValues(captured, "AUDIT_OPERATOR")
	require.Len(t, runValues, 1)
	assert.Equal(t, OperatorValueScheduler, runValues[0])
}

// TestLocalExecutor_OperatorEnv_SystemFallback covers a non-scheduled task
// with no authenticated user (autorun / system workflow start).
func TestLocalExecutor_OperatorEnv_SystemFallback(t *testing.T) {
	var captured []string
	executor := newOperatorExecutor(t, &captured)

	require.NoError(t, executor.Prepare("", nil, ""))

	values := envValues(executor.preparedEnv, "AUDIT_OPERATOR")
	require.Len(t, values, 1)
	assert.Equal(t, OperatorValueSystem, values[0])
}

// TestLocalExecutor_OperatorEnv_Disabled proves that with no configured name
// the feature is inert: user variables pass through untouched and no
// controlled entry is synthesized.
func TestLocalExecutor_OperatorEnv_Disabled(t *testing.T) {
	setupExecutorConfig(t) // OperatorEnvVar stays ""

	envGroupJSON := `{"AUDIT_OPERATOR":"forged-env-group"}`
	var captured []string
	executor := &LocalExecutor{
		Task:       db.Task{ID: 12, ProjectID: 3},
		Template:   db.Template{ID: 8, ProjectID: 3, App: db.AppBash, Playbook: "dump-env.sh"},
		Repository: db.Repository{ProjectID: 3, GitURL: t.TempDir()},
		Inventory:  db.Inventory{ID: 2, ProjectID: 3, Type: db.InventoryStatic, Inventory: "localhost"},
		Environment: db.Environment{
			ENV:  &envGroupJSON,
			JSON: `{"AUDIT_OPERATOR":"forged-survey"}`,
		},
		App: &hostsApp{run: func(env []string) error {
			captured = env
			return nil
		}},
		Logger: &recordingLogger{},
	}
	t.Cleanup(executor.Cleanup)

	require.NoError(t, executor.Run("alice", nil, ""))

	// The ENV-group entry is a normal user env variable when the feature is off.
	assert.Contains(t, captured, "AUDIT_OPERATOR=forged-env-group")
	// No controlled value from the resolver is injected.
	for _, entry := range captured {
		assert.NotEqual(t, "AUDIT_OPERATOR=alice", entry)
		assert.NotEqual(t, "AUDIT_OPERATOR=scheduler", entry)
		assert.NotEqual(t, "AUDIT_OPERATOR=system", entry)
	}
}
