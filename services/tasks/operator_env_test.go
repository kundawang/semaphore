package tasks

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/semaphoreui/semaphore/db"
)

func TestResolveOperatorValue(t *testing.T) {
	scheduleID := 7
	tests := []struct {
		name     string
		task     db.Task
		username string
		expected string
	}{
		{
			name:     "interactive web user wins",
			task:     db.Task{ID: 1, ProjectID: 1},
			username: "alice",
			expected: "alice",
		},
		{
			name:     "api token user is the authenticated token owner",
			task:     db.Task{ID: 2, ProjectID: 1},
			username: "bob",
			expected: "bob",
		},
		{
			name:     "username with characters outside shell-safe set is kept verbatim",
			task:     db.Task{ID: 3, ProjectID: 1},
			username: "alice@example.com",
			expected: "alice@example.com",
		},
		{
			name:     "schedule without user gets deterministic scheduler identity",
			task:     db.Task{ID: 4, ProjectID: 1, ScheduleID: &scheduleID},
			username: "",
			expected: OperatorValueScheduler,
		},
		{
			name:     "schedule whose user cannot be resolved falls back to scheduler",
			task:     db.Task{ID: 5, ProjectID: 1, ScheduleID: &scheduleID},
			username: "",
			expected: "scheduler",
		},
		{
			name:     "autorun/system task without user gets system identity",
			task:     db.Task{ID: 6, ProjectID: 1},
			username: "",
			expected: OperatorValueSystem,
		},
		{
			name:     "authenticated username takes precedence over schedule marker",
			task:     db.Task{ID: 7, ProjectID: 1, ScheduleID: &scheduleID},
			username: "carol",
			expected: "carol",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, ResolveOperatorValue(tt.task, tt.username))
		})
	}
}

func envKeyValues(env []string) map[string]string {
	m := make(map[string]string)
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			m[k] = v
		}
	}
	return m
}

func TestApplyOperatorEnv(t *testing.T) {
	t.Run("disabled when name empty", func(t *testing.T) {
		env := []string{"PATH=/usr/bin", "FOO=bar"}
		got := applyOperatorEnv(env, "", "alice")
		assert.Equal(t, env, got)
	})

	t.Run("appends controlled value when absent", func(t *testing.T) {
		env := []string{"PATH=/usr/bin", "OTHER=1"}
		got := applyOperatorEnv(env, "AUDIT_OPERATOR", "alice")
		assert.Equal(t, []string{"PATH=/usr/bin", "OTHER=1", "AUDIT_OPERATOR=alice"}, got)
	})

	t.Run("strips every user supplied same-named entry and appends authoritative one", func(t *testing.T) {
		// The duplicates model the channels that feed preparedEnv: an ENV-group
		// variable, an env-type secret, an env-target survey variable and a
		// task-level environment value — all trying to forge the operator.
		env := []string{
			"PATH=/usr/bin",
			"AUDIT_OPERATOR=forged-env-group",
			"AUDIT_OPERATOR=forged-secret",
			"AUDIT_OPERATOR=forged-survey",
			"SEMAPHORE_TASK_ID=42",
			"AUDIT_OPERATOR=forged-task-env",
		}

		got := applyOperatorEnv(env, "AUDIT_OPERATOR", "bob")

		assert.Equal(t, []string{
			"PATH=/usr/bin",
			"SEMAPHORE_TASK_ID=42",
			"AUDIT_OPERATOR=bob",
		}, got)

		// Exactly one entry for the controlled name, with the controlled value.
		keys := make([]string, 0, len(got))
		values := envKeyValues(got)
		for _, entry := range got {
			k, _, _ := strings.Cut(entry, "=")
			keys = append(keys, k)
		}
		assert.Equal(t, []string{"PATH", "SEMAPHORE_TASK_ID", "AUDIT_OPERATOR"}, keys)
		assert.Equal(t, "bob", values["AUDIT_OPERATOR"])
	})

	t.Run("also replaces Semaphore internal variable when that name is configured", func(t *testing.T) {
		// The admin may choose a SEMAPHORE_* name; the controlled injection is
		// still the single authoritative occurrence.
		env := []string{"SEMAPHORE_TASK_ID=42", "SEMAPHORE_PROJECT_ID=1"}
		got := applyOperatorEnv(env, "SEMAPHORE_TASK_ID", "scheduler")
		assert.Equal(t, []string{
			"SEMAPHORE_PROJECT_ID=1",
			"SEMAPHORE_TASK_ID=scheduler",
		}, got)
	})

	t.Run("value is raw and not shell quoted", func(t *testing.T) {
		got := applyOperatorEnv(nil, "OPERATOR", "alice.example")
		assert.Equal(t, []string{"OPERATOR=alice.example"}, got)
	})

	t.Run("entries without equals sign are preserved", func(t *testing.T) {
		env := []string{"BROKEN", "AUDIT_OPERATOR=fake"}
		got := applyOperatorEnv(env, "AUDIT_OPERATOR", "scheduler")
		assert.Equal(t, []string{"BROKEN", "AUDIT_OPERATOR=scheduler"}, got)
	})

	t.Run("does not mutate the backing array of the input", func(t *testing.T) {
		env := []string{"AUDIT_OPERATOR=fake", "KEEP=1"}
		_ = applyOperatorEnv(env, "AUDIT_OPERATOR", "alice")
		assert.Equal(t, "AUDIT_OPERATOR=fake", env[0])
		assert.Equal(t, "KEEP=1", env[1])
	})

	t.Run("windows style case variants are removed by the platform helper", func(t *testing.T) {
		// envKeyEqual is platform-specific; on Linux only exact keys match,
		// which is the POSIX-correct behaviour. This assertion pins the helper
		// contract used by applyOperatorEnv.
		assert.True(t, envKeyEqual("OPERATOR", "OPERATOR"))
		assert.False(t, envKeyEqual("operator", "OPERATOR"))
	})

	t.Run("result satisfies the env entry shape", func(t *testing.T) {
		got := applyOperatorEnv(nil, "AUDIT_OPERATOR", "alice")
		require.Len(t, got, 1)
		k, v, ok := strings.Cut(got[0], "=")
		require.True(t, ok)
		assert.Equal(t, "AUDIT_OPERATOR", k)
		assert.Equal(t, "alice", v)
	})
}
