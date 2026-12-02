package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestInitRunnerRegistrationToken_OversizedFileRejected verifies the token
// file path goes through the size cap and panics with the structured limit
// error (which the command layer turns into a non-zero startup exit) without
// echoing the file contents.
func TestInitRunnerRegistrationToken_OversizedFileRejected(t *testing.T) {
	setupRunnerConfig()

	const marker = "REGISTRATION-TOKEN-MARKER-MUST-NOT-LEAK-aa"
	p := filepath.Join(t.TempDir(), "registration-token.txt")
	body := append([]byte(marker+"\n"), bytes.Repeat([]byte("t"), int(util.MaxSecretFileBytes)+16)...)
	require.NoError(t, os.WriteFile(p, body, 0o600))

	util.Config.Runner.RegistrationToken = ""
	util.Config.Runner.RegistrationTokenFile = p
	runnerRegisterArgs.registrationTokenFilePath = ""
	runnerRegisterArgs.stdinRegistrationToken = false

	defer func() {
		r := recover()
		require.NotNil(t, r, "expected panic for an oversized token file")
		limitErr, ok := r.(*util.FileSizeLimitError)
		require.True(t, ok, "panic value should be *util.FileSizeLimitError, got %T: %v", r, r)
		assert.Equal(t, p, limitErr.Path)
		assert.Equal(t, util.MaxSecretFileBytes, limitErr.Limit)
		assert.NotContains(t, limitErr.Error(), marker)
	}()

	initRunnerRegistrationToken()
}

// TestInitRunnerRegistrationToken_OversizedStdinRejected verifies the stdin
// token source is capped as well, so an unbounded pipe cannot be read fully.
func TestInitRunnerRegistrationToken_OversizedStdinRejected(t *testing.T) {
	setupRunnerConfig()

	r, w, err := os.Pipe()
	require.NoError(t, err)

	body := bytes.Repeat([]byte("s"), int(util.MaxSecretFileBytes)+128)
	go func() {
		_, _ = w.Write(body)
		_ = w.Close()
	}()

	oldStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = r.Close()
	})

	util.Config.Runner.RegistrationToken = ""
	util.Config.Runner.RegistrationTokenFile = ""
	runnerRegisterArgs.registrationTokenFilePath = ""
	runnerRegisterArgs.stdinRegistrationToken = true

	defer func() {
		r := recover()
		require.NotNil(t, r, "expected panic for oversized stdin token")
		limitErr, ok := r.(*util.FileSizeLimitError)
		require.True(t, ok, "panic value should be *util.FileSizeLimitError, got %T: %v", r, r)
		assert.Equal(t, "<stdin>", limitErr.Path)
		assert.Equal(t, util.MaxSecretFileBytes, limitErr.Limit)
	}()

	initRunnerRegistrationToken()
}
