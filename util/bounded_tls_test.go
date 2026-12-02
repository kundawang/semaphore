package util

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tlsKeyFormat struct {
	name      string
	keyPEM    func(t *testing.T) []byte
	blockType string
}

func ecdsaP256KeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func rsaPKCS1KeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func rsaPKCS8KeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// writeSelfSignedCert writes a self-signed server certificate for the given
// public key and returns its PEM.
func writeSelfSignedCertPEM(t *testing.T, keyPEM []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(keyPEM)
	require.NotNil(t, block)
	var pub any
	var err error
	switch block.Type {
	case "EC PRIVATE KEY":
		key, parseErr := x509.ParseECPrivateKey(block.Bytes)
		require.NoError(t, parseErr)
		pub = &key.PublicKey
	case "RSA PRIVATE KEY":
		key, parseErr := x509.ParsePKCS1PrivateKey(block.Bytes)
		require.NoError(t, parseErr)
		pub = &key.PublicKey
	case "PRIVATE KEY":
		parsed, parseErr := x509.ParsePKCS8PrivateKey(block.Bytes)
		require.NoError(t, parseErr)
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		require.True(t, ok)
		pub = &rsaKey.PublicKey
	default:
		t.Fatalf("unsupported key block type %q", block.Type)
	}

	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bounded-file-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	// CreateCertificate needs the private key for signing; recover it.
	var signer any
	switch b := block.Type; b {
	case "EC PRIVATE KEY":
		signer, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		signer, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		signer, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pub, signer)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestReadTLSKeyPair_ValidFormats(t *testing.T) {
	formats := []tlsKeyFormat{
		{name: "ecdsa-p256", keyPEM: ecdsaP256KeyPEM, blockType: "EC PRIVATE KEY"},
		{name: "rsa-pkcs1", keyPEM: rsaPKCS1KeyPEM, blockType: "RSA PRIVATE KEY"},
		{name: "rsa-pkcs8", keyPEM: rsaPKCS8KeyPEM, blockType: "PRIVATE KEY"},
	}
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			dir := t.TempDir()
			keyPEM := f.keyPEM(t)
			certPEM := writeSelfSignedCertPEM(t, keyPEM)

			certPath := filepath.Join(dir, "cert.pem")
			keyPath := filepath.Join(dir, "key.pem")
			require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
			require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))

			pair, err := ReadTLSKeyPair(certPath, keyPath)
			require.NoError(t, err)
			assert.Len(t, pair.Certificate, 1)
			assert.NotNil(t, pair.PrivateKey)
			assert.NotNil(t, pair.Leaf)
			assert.Equal(t, "bounded-file-test", pair.Leaf.Subject.CommonName)
		})
	}
}

func TestReadTLSKeyPair_CertificateChainBundle(t *testing.T) {
	dir := t.TempDir()
	keyPEM := rsaPKCS1KeyPEM(t)
	leafPEM := writeSelfSignedCertPEM(t, keyPEM)

	// A second self-signed CA certificate appended after the leaf, the way a
	// fullchain.pem is assembled.
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	caTmpl := x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, &caTmpl, &caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, append(leafPEM, caPEM...), 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))

	pair, err := ReadTLSKeyPair(certPath, keyPath)
	require.NoError(t, err)
	// Both PEM blocks are retained as DER in Certificate; the leaf is parsed.
	assert.Len(t, pair.Certificate, 2)
	require.NotNil(t, pair.Leaf)
	assert.Equal(t, "bounded-file-test", pair.Leaf.Subject.CommonName)
}

func TestReadTLSKeyPair_OversizedCertRejected(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(keyPath, ecdsaP256KeyPEM(t), 0o600))

	const marker = "CERT-PATH-WAS-A-HUGE-DATA-FILE-MARKER-77"
	certPath := filepath.Join(dir, "cert.pem")
	body := []byte(marker + "\n" + strings.Repeat("C", int(MaxCertificateFileBytes)+4096))
	require.NoError(t, os.WriteFile(certPath, body, 0o600))

	_, err := ReadTLSKeyPair(certPath, keyPath)
	require.Error(t, err)
	var limitErr *FileSizeLimitError
	require.True(t, errors.As(err, &limitErr), "got %T: %v", err, err)
	assert.Equal(t, certPath, limitErr.Path)
	assert.Equal(t, MaxCertificateFileBytes, limitErr.Limit)
	assert.Equal(t, MaxCertificateFileBytes+4096+int64(len(marker))+1, limitErr.Observed)
	assert.NotContains(t, err.Error(), marker)
}

func TestReadTLSKeyPair_OversizedKeyRejected(t *testing.T) {
	dir := t.TempDir()
	keyPEM := ecdsaP256KeyPEM(t)
	certPath := filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(certPath, writeSelfSignedCertPEM(t, keyPEM), 0o600))

	const marker = "PRIVATE-KEY-PATH-WAS-A-HUGE-DATA-FILE-MARKER-88"
	keyPath := filepath.Join(dir, "key.pem")
	body := append([]byte(marker+"\n"), bytes.Repeat([]byte("K"), int(MaxPrivateKeyFileBytes)+1024)...)
	require.NoError(t, os.WriteFile(keyPath, body, 0o600))

	_, err := ReadTLSKeyPair(certPath, keyPath)
	require.Error(t, err)
	var limitErr *FileSizeLimitError
	require.True(t, errors.As(err, &limitErr), "got %T: %v", err, err)
	assert.Equal(t, keyPath, limitErr.Path)
	assert.Equal(t, MaxPrivateKeyFileBytes, limitErr.Limit)
	assert.NotContains(t, err.Error(), marker)
}

func TestReadTLSKeyPair_EmptyFilesAreParseErrors(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "empty-cert.pem")
	keyPath := filepath.Join(dir, "empty-key.pem")
	require.NoError(t, os.WriteFile(certPath, nil, 0o600))
	require.NoError(t, os.WriteFile(keyPath, nil, 0o600))

	_, err := ReadTLSKeyPair(certPath, keyPath)
	require.Error(t, err)
	var limitErr *FileSizeLimitError
	assert.False(t, errors.As(err, &limitErr), "empty files must reach the PEM parser, not the size guard")
	assert.Contains(t, err.Error(), "parse TLS key pair")
}

func TestReadTLSKeyPair_MissingFiles(t *testing.T) {
	dir := t.TempDir()
	_, err := ReadTLSKeyPair(filepath.Join(dir, "no-cert.pem"), filepath.Join(dir, "no-key.pem"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no-cert.pem")
}
