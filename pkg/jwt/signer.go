package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Signer mints signed task JWTs and exposes the verification keys as a JWKS.
// Implementations must sign with the current active key and publish every key
// still needed to verify outstanding tokens (see KeyRingSigner).
type Signer interface {
	// Sign produces a serialized compact JWS for the given task.
	Sign(info TaskInfo) (string, error)
	// JWKS returns the JSON Web Key Set used by external verifiers.
	JWKS() ([]byte, error)
	// KeyID returns the kid of the current signing key.
	KeyID() string
}

// defaultTTL is the fallback token lifetime when neither the template TTL nor
// SignerOptions specify one.
const defaultTTL = 24 * time.Hour

// GenerateKeyPEM generates a new ECDSA P-256 private key encoded as PKCS#8 PEM.
func GenerateKeyPEM() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("jwt: generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("jwt: marshal key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// NewECDSASignerFromPEM creates a Signer backed by a single ECDSA P-256 key.
// It is a compatibility constructor: the returned signer is a one-key
// KeyRingSigner, so callers get the same per-project issuer claims and JWKS
// shape as the rotated ring. Production wiring uses util.InitJWTSignerFromStore
// with the persisted key ring.
func NewECDSASignerFromPEM(pemBytes []byte, opts SignerOptions) (Signer, error) {
	data, err := NewRingDataFromPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	return NewKeyRingSigner(data, opts)
}

func parsePrivateKey(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("jwt: no PEM block found in key file")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("jwt: key is not ECDSA (got %T)", key)
	}
	if ecKey.Curve != elliptic.P256() {
		return nil, fmt.Errorf("jwt: unsupported curve %q, expected P-256", ecKey.Curve.Params().Name)
	}
	return ecKey, nil
}

// computeKID derives the stable key id from the SHA-256 thumbprint of the
// DER-encoded SubjectPublicKeyInfo, base64url without padding. The same
// value is stamped into the JWS header and the JWK "kid".
func computeKID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func randomJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
