package api

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetSecretFromFile_Bounded(t *testing.T) {
	dir := t.TempDir()

	ok := filepath.Join(dir, "client-secret")
	require.NoError(t, os.WriteFile(ok, []byte("client-secret-value\n"), 0o600))
	got, err := getSecretFromFile(ok)
	require.NoError(t, err)
	assert.Equal(t, "client-secret-value\n", got)

	missing := filepath.Join(dir, "missing")
	_, err = getSecretFromFile(missing)
	require.Error(t, err)
	assert.Contains(t, err.Error(), missing)

	big := filepath.Join(dir, "huge-secret")
	const marker = "OIDC-CLIENT-SECRET-MARKER-DO-NOT-LEAK-3d"
	body := append([]byte(marker+"\n"), make([]byte, int(util.MaxSecretFileBytes))...)
	require.NoError(t, os.WriteFile(big, body, 0o600))
	_, err = getSecretFromFile(big)
	require.Error(t, err)
	var limitErr *util.FileSizeLimitError
	require.True(t, errors.As(err, &limitErr), "got %T: %v", err, err)
	assert.Equal(t, big, limitErr.Path)
	assert.Equal(t, util.MaxSecretFileBytes, limitErr.Limit)
	assert.NotContains(t, err.Error(), marker)
}
