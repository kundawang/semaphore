package util

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// infiniteReader emits an unending stream of bytes, one or many per Read.
type infiniteReader struct {
	chunk int
}

func (r *infiniteReader) Read(p []byte) (int, error) {
	n := len(p)
	if r.chunk > 0 && r.chunk < n {
		n = r.chunk
	}
	for i := 0; i < n; i++ {
		p[i] = 'x'
	}
	return n, nil
}

func TestReadBoundedFile_Boundaries(t *testing.T) {
	tests := []struct {
		name      string
		size      int
		limit     int64
		wantOK    bool
		wantBytes int
	}{
		{"small file well within limit", 11, 64, true, 11},
		{"empty file", 0, 64, true, 0},
		{"exactly at limit", 8, 8, true, 8},
		{"one byte over limit", 9, 8, false, 0},
		{"far over limit", 4096, 64, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "f.bin")
			content := bytes.Repeat([]byte("a"), tt.size)
			require.NoError(t, os.WriteFile(p, content, 0o600))

			data, err := ReadBoundedFile(p, tt.limit, "test file")
			if tt.wantOK {
				require.NoError(t, err)
				assert.Len(t, data, tt.wantBytes)
				if tt.size > 0 {
					assert.Equal(t, content, data)
				} else {
					assert.Empty(t, data)
				}
				return
			}

			require.Error(t, err)
			var limitErr *FileSizeLimitError
			require.True(t, errors.As(err, &limitErr), "expected *FileSizeLimitError, got %T: %v", err, err)
			assert.Equal(t, p, limitErr.Path)
			assert.Equal(t, "test file", limitErr.Purpose)
			assert.Equal(t, tt.limit, limitErr.Limit)
			// The operator gets the path and the limit in the message...
			assert.Contains(t, err.Error(), p)
			assert.Contains(t, err.Error(), strconv.FormatInt(tt.limit, 10))
			// ...and the error is a plain, stable value type.
			assert.Implements(t, (*error)(nil), limitErr)
		})
	}
}

func TestFileSizeLimitError_NeverEchoesContents(t *testing.T) {
	const marker = "TOPSECRET-PRIVATE-KEY-MATERIAL-DO-NOT-LEAK-9f3a2b"
	p := filepath.Join(t.TempDir(), "cert.pem")
	body := "-----BEGIN CERTIFICATE-----\n" + marker + "\n" +
		strings.Repeat("A", int(MaxCertificateFileBytes)+1024)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))

	_, err := ReadBoundedFile(p, MaxCertificateFileBytes, "TLS certificate file")
	require.Error(t, err)
	msg := err.Error()
	assert.Contains(t, msg, p)
	assert.Contains(t, msg, strconv.FormatInt(MaxCertificateFileBytes, 10))
	assert.NotContains(t, msg, marker)
	assert.NotContains(t, msg, "BEGIN CERTIFICATE")
}

func TestReadBoundedFile_MissingAndDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	_, err := ReadBoundedFile(missing, 1024, "test file")
	require.Error(t, err)
	assert.Contains(t, err.Error(), missing)

	dir := t.TempDir()
	_, err = ReadBoundedFile(dir, 1024, "test file")
	require.Error(t, err)
}

func TestReadBoundedFile_InvalidLimit(t *testing.T) {
	_, err := ReadBoundedFile("whatever", 0, "test file")
	require.Error(t, err)
}

func TestReadCapped_StreamLimits(t *testing.T) {
	t.Run("infinite stream fills exactly limit+1", func(t *testing.T) {
		data, tooLarge, err := readCapped(&infiniteReader{}, 4096)
		require.NoError(t, err)
		assert.True(t, tooLarge)
		assert.Len(t, data, 4097)
	})

	t.Run("infinite stream with one-byte reads still bounded", func(t *testing.T) {
		data, tooLarge, err := readCapped(&infiniteReader{chunk: 1}, 256)
		require.NoError(t, err)
		assert.True(t, tooLarge)
		assert.Len(t, data, 257)
	})

	t.Run("short stream", func(t *testing.T) {
		data, tooLarge, err := readCapped(bytes.NewReader([]byte("abc")), 16)
		require.NoError(t, err)
		assert.False(t, tooLarge)
		assert.Equal(t, []byte("abc"), data)
	})

	t.Run("exactly limit bytes", func(t *testing.T) {
		data, tooLarge, err := readCapped(bytes.NewReader(bytes.Repeat([]byte("z"), 8)), 8)
		require.NoError(t, err)
		assert.False(t, tooLarge)
		assert.Len(t, data, 8)
	})

	t.Run("exactly limit+1 bytes", func(t *testing.T) {
		data, tooLarge, err := readCapped(bytes.NewReader(bytes.Repeat([]byte("z"), 9)), 8)
		require.NoError(t, err)
		assert.True(t, tooLarge)
		assert.Len(t, data, 9)
	})

	t.Run("empty stream", func(t *testing.T) {
		data, tooLarge, err := readCapped(bytes.NewReader(nil), 16)
		require.NoError(t, err)
		assert.False(t, tooLarge)
		assert.Empty(t, data)
	})
}

// TestReadBoundedFile_GrowingFile exercises a real regular file that another
// process keeps appending to while the bounded read runs. The safety contract
// is timing-independent: the call must return promptly, it can never return
// more than limit bytes, and once growth has settled past the cap a fresh
// read is rejected with the exact size.
func TestReadBoundedFile_GrowingFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "growing.pem")
	require.NoError(t, os.WriteFile(p, []byte("initial"), 0o600))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }()
		chunk := bytes.Repeat([]byte("GROWTH-BLOCK-"), 2048) // ~26 KiB per write
		for i := 0; i < 256; i++ {                           // up to ~6.7 MiB
			if _, err := f.Write(chunk); err != nil {
				return
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()

	type readResult struct {
		data []byte
		err  error
	}
	resultCh := make(chan readResult, 1)
	go func() {
		data, err := ReadBoundedFile(p, 256, "growing test file")
		resultCh <- readResult{data: data, err: err}
	}()

	select {
	case res := <-resultCh:
		if res.err == nil {
			// A prefix returned only when the file was still at/below the cap
			// at every check; the reader itself never took more than limit.
			assert.LessOrEqual(t, len(res.data), 256)
		} else {
			var limitErr *FileSizeLimitError
			require.True(t, errors.As(res.err, &limitErr))
			assert.Equal(t, p, limitErr.Path)
			assert.Equal(t, int64(256), limitErr.Limit)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ReadBoundedFile blocked on a concurrently growing file")
	}

	close(stop)
	wg.Wait()

	// The settled file is far over the cap: the stat fast path rejects it
	// with the real on-disk size and reads nothing.
	_, err := ReadBoundedFile(p, 256, "growing test file")
	require.Error(t, err)
	var limitErr *FileSizeLimitError
	require.True(t, errors.As(err, &limitErr))
	assert.Equal(t, p, limitErr.Path)
	assert.False(t, limitErr.AtLeast, "stat path reports the exact size")
	info, statErr := os.Stat(p)
	require.NoError(t, statErr)
	assert.Equal(t, info.Size(), limitErr.Observed)
	assert.Greater(t, limitErr.Observed, int64(256))
}

// TestReadBoundedFile_HugeFileRejectedAtStat verifies the resource property of
// the headline incident: a tens-of-MB file is rejected from its stat size with
// no read and a bounded allocation.
func TestReadBoundedFile_HugeFileRejectedAtStat(t *testing.T) {
	p := filepath.Join(t.TempDir(), "misconfigured-cert.pem")
	f, err := os.Create(p)
	require.NoError(t, err)
	// Sparse 32 MiB file: the size is real for stat while the test stays fast
	// and does not allocate/write 32 MiB.
	require.NoError(t, f.Truncate(32<<20))
	require.NoError(t, f.Close())

	start := time.Now()
	_, err = ReadBoundedFile(p, MaxCertificateFileBytes, "TLS certificate file")
	elapsed := time.Since(start)
	require.Error(t, err)
	var limitErr *FileSizeLimitError
	require.True(t, errors.As(err, &limitErr))
	assert.Equal(t, MaxCertificateFileBytes, limitErr.Limit)
	assert.Equal(t, int64(32<<20), limitErr.Observed)
	assert.Less(t, elapsed, 2*time.Second, "rejection must be immediate, not a full read")
}

func TestFormatByteSize(t *testing.T) {
	tests := []struct {
		n    int64
		want string
	}{
		{0, "0 B"},
		{1, "1 B"},
		{1023, "1023 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{64 << 10, "64.0 KiB"},
		{65537, "64.0 KiB"}, // 65537/1024 = 64.0009... -> 64.0
		{512 << 10, "512.0 KiB"},
		{1 << 20, "1.0 MiB"},
		{50 << 20, "50.0 MiB"},
		{32 << 20, "32.0 MiB"},
		{1 << 30, "1.0 GiB"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			assert.Equal(t, tt.want, FormatByteSize(tt.n))
		})
	}
}

// TestConfigInitOversizedConfigChild is the subprocess entry point for
// TestConfigInit_OversizedConfig_Exits. It runs only when the parent test
// re-invokes the test binary with SEM_BOUND_CHILD=1. ConfigInit must reject
// the oversized file through exitOnConfigError (os.Exit(1)) before any
// database or server startup stage.
func TestConfigInitOversizedConfigChild(t *testing.T) {
	if os.Getenv("SEM_BOUND_CHILD") != "1" {
		return
	}
	ConfigInit(os.Getenv("SEM_BOUND_CONFIG"), false)
	t.Fatal("ConfigInit returned for an oversized config; expected process exit")
}

func TestConfigInit_OversizedConfig_Exits(t *testing.T) {
	const marker = "CONFIG-CONTENT-MARKER-MUST-NOT-APPEAR-5c"
	p := filepath.Join(t.TempDir(), "config.json")
	body := append([]byte(marker+"\n"), bytes.Repeat([]byte("{"), int(MaxConfigFileBytes))...)
	require.NoError(t, os.WriteFile(p, body, 0o600))

	cmd := exec.Command(os.Args[0], "-test.run=^TestConfigInitOversizedConfigChild$", "-test.v")
	cmd.Env = append(os.Environ(),
		"SEM_BOUND_CHILD=1",
		"SEM_BOUND_CONFIG="+p,
	)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output

	err := cmd.Run()
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr, "child must exit non-zero, got output: %s", output.String())
	assert.Equal(t, 1, exitErr.ExitCode())

	msg := output.String()
	assert.Contains(t, msg, p)
	assert.Contains(t, msg, strconv.FormatInt(MaxConfigFileBytes, 10))
	assert.Contains(t, msg, "Configuration error")
	assert.NotContains(t, msg, marker, "error output must not echo config contents")
}
