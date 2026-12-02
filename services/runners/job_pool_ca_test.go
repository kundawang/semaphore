package runners

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTestCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "runner-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestConfigureTLSRootCAs_ValidBundle(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(p, writeTestCAPEM(t), 0o600))

	cfg := &tls.Config{}
	require.NoError(t, configureTLSRootCAs(cfg, p))
	require.NotNil(t, cfg.RootCAs)
	assert.True(t, cfg.RootCAs.Subjects() != nil)
}

func TestConfigureTLSRootCAs_EmptyPathNoOp(t *testing.T) {
	cfg := &tls.Config{}
	require.NoError(t, configureTLSRootCAs(cfg, ""))
	assert.Nil(t, cfg.RootCAs)
}

func TestConfigureTLSRootCAs_OversizedRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(p, make([]byte, int(util.MaxCertificateFileBytes)+1), 0o600))

	cfg := &tls.Config{}
	err := configureTLSRootCAs(cfg, p)
	require.Error(t, err)
	var limitErr *util.FileSizeLimitError
	require.True(t, errors.As(err, &limitErr), "got %T: %v", err, err)
	assert.Equal(t, p, limitErr.Path)
	assert.Equal(t, util.MaxCertificateFileBytes, limitErr.Limit)
	assert.Nil(t, cfg.RootCAs, "trust store must not be installed from a rejected file")
}

func TestConfigureTLSRootCAs_NoPEM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(p, []byte("this is not a PEM bundle\n"), 0o600))

	cfg := &tls.Config{}
	err := configureTLSRootCAs(cfg, p)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no valid PEM certificates")
	assert.Nil(t, cfg.RootCAs)
}
