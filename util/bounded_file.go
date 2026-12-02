package util

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
)

// Size caps for files Semaphore reads from operator-configured local paths.
//
// Each cap is chosen per purpose: far above the largest legitimate file of
// that kind (so valid files and every accepted format keep working) and small
// enough that a path mistakenly pointing at a tens-of-megabytes data file is
// rejected before its contents are read into memory or parsed. The caps are
// fixed constants, not configuration: the incident this guards against is an
// operator wiring the wrong path, and a configurable limit could simply be
// raised back to unbounded.
const (
	// MaxConfigFileBytes caps Semaphore configuration documents: the main
	// config file (JSON or YAML, auto-discovered or passed with --config) and
	// the encryption-keys registry. A complete configuration with every
	// section, provider and mapping is a few tens of KiB; 1 MiB leaves orders
	// of magnitude of headroom.
	MaxConfigFileBytes int64 = 1 << 20 // 1 MiB

	// MaxCertificateFileBytes caps PEM certificate material: a server
	// certificate with its intermediate chain, or a CA bundle used to verify
	// peers (the runner's server CA, audit exporter CAs). One PEM certificate
	// is 1-4 KiB; 512 KiB holds several hundred certificates.
	MaxCertificateFileBytes int64 = 512 << 10 // 512 KiB

	// MaxPrivateKeyFileBytes caps PEM private keys used for TLS. The largest
	// commonly used key sizes (RSA-4096, P-521) are a few KiB of PEM; even
	// RSA-16384 stays under 20 KiB. 64 KiB is generous.
	MaxPrivateKeyFileBytes int64 = 64 << 10 // 64 KiB

	// MaxSecretFileBytes caps files that carry a single secret value rather
	// than a document: encryption key material, runner and registration
	// tokens, the subscription key and OIDC client ID/secret files. Every
	// valid value here is at most a few KiB (encoded AES keys are 24-44
	// characters).
	MaxSecretFileBytes int64 = 64 << 10 // 64 KiB
)

// FileSizeLimitError reports that a path-driven file exceeded the cap for its
// purpose. Its message names the purpose, the path and the limit (in bytes and
// human-readable units) but never includes file contents, so it is safe to log
// and surface to operators.
type FileSizeLimitError struct {
	// Purpose is the human-readable kind of file, e.g. "TLS certificate file".
	Purpose string
	// Path is the configured path that was read.
	Path string
	// Limit is the enforced maximum in bytes.
	Limit int64
	// Observed is the size evidence: the exact stat size on the fast path, or
	// Limit+1 when the capped read proved at least that many bytes.
	Observed int64
	// AtLeast marks Observed as a lower bound (the capped-read path).
	AtLeast bool
}

func (e *FileSizeLimitError) Error() string {
	limitText := fmt.Sprintf("%d bytes (%s)", e.Limit, FormatByteSize(e.Limit))
	if e.AtLeast {
		return fmt.Sprintf(
			"%s at %q exceeds the allowed size limit of %s: at least %d bytes (%s) were present. "+
				"The file was not read or parsed further; verify that the path points at the intended file.",
			e.Purpose, e.Path, limitText, e.Observed, FormatByteSize(e.Observed))
	}
	return fmt.Sprintf(
		"%s at %q exceeds the allowed size limit of %s: the file is %d bytes (%s). "+
			"The file was rejected before reading or parsing; verify that the path points at the intended file.",
		e.Purpose, e.Path, limitText, e.Observed, FormatByteSize(e.Observed))
}

// FormatByteSize renders a byte count with binary units (KiB, MiB, ...).
func FormatByteSize(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB"}
	value := float64(n)
	unit := -1
	for value >= 1024 && unit < len(units)-1 {
		value /= 1024
		unit++
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}

// ReadBoundedFile reads a path-driven file with a hard byte cap. It is the
// only sanctioned way to read operator-configured config, certificate, key
// and secret files.
//
// The cap cannot be bypassed by a large, empty or concurrently changing file:
//
//   - A regular file whose stat size already exceeds the limit is rejected
//     without reading any bytes (the common misconfiguration: a tens-of-MB
//     file wired into a certificate path). This is an optimisation only.
//   - Otherwise exactly limit+1 bytes are read into a fixed-size buffer via
//     io.ReadFull. The buffer size is the enforcement point: an endlessly
//     producing reader or a file growing while read can never cause an
//     unbounded read. Reading limit+1 bytes proves the file is over the cap
//     and the bytes are discarded.
//   - A final stat re-check catches growth that landed during the read window.
//     The read itself was already bounded, so a concurrently truncated/grown
//     file can at worst yield a prefix that the caller's parser rejects.
//
// An empty file returns an empty slice and nil error; the caller's parser
// decides whether empty content is acceptable.
func ReadBoundedFile(path string, limit int64, purpose string) ([]byte, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("bounded read for %s %q requires a positive limit, got %d", purpose, path, limit)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s %q: %w", purpose, path, err)
	}
	defer func() { _ = f.Close() }()

	if info, statErr := f.Stat(); statErr == nil && info.Size() > limit {
		return nil, &FileSizeLimitError{
			Purpose:  purpose,
			Path:     path,
			Limit:    limit,
			Observed: info.Size(),
		}
	}

	data, tooLarge, err := readCapped(f, limit)
	if err != nil {
		return nil, fmt.Errorf("read %s %q: %w", purpose, path, err)
	}
	if tooLarge {
		return nil, &FileSizeLimitError{
			Purpose:  purpose,
			Path:     path,
			Limit:    limit,
			Observed: limit + 1,
			AtLeast:  true,
		}
	}

	if info, statErr := f.Stat(); statErr == nil && info.Size() > limit {
		return nil, &FileSizeLimitError{
			Purpose:  purpose,
			Path:     path,
			Limit:    limit,
			Observed: info.Size(),
		}
	}

	return data, nil
}

// readCapped reads at most limit+1 bytes from r into a fixed-size buffer.
// tooLarge is true when the whole limit+1 buffer was filled, i.e. the stream
// held at least limit+1 bytes. At most limit+1 bytes are ever consumed, so an
// infinite or rapidly growing source cannot drive an unbounded read.
func readCapped(r io.Reader, limit int64) (data []byte, tooLarge bool, err error) {
	buf := make([]byte, limit+1)
	n, readErr := io.ReadFull(r, buf)
	if readErr != nil {
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			return buf[:n], false, nil
		}
		return nil, false, readErr
	}
	return buf, true, nil
}

// ReadTLSKeyPair loads a PEM TLS certificate (which may be a chain bundle) and
// its PEM private key from configured paths through the purpose-specific caps
// and parses them with crypto/tls's own X509KeyPair — the same parser the
// standard library uses inside tls.LoadX509KeyPair — so every format that
// worked before keeps working (RSA, PKCS#8 and EC private keys, concatenated
// certificate chains). Returned errors name the paths but never contain PEM
// or key material.
func ReadTLSKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	certPEM, err := ReadBoundedFile(certFile, MaxCertificateFileBytes, "TLS certificate file")
	if err != nil {
		return tls.Certificate{}, err
	}

	keyPEM, err := ReadBoundedFile(keyFile, MaxPrivateKeyFileBytes, "TLS private key file")
	if err != nil {
		return tls.Certificate{}, err
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf(
			"parse TLS key pair from certificate %q and private key %q: %w",
			certFile, keyFile, err)
	}
	return pair, nil
}
