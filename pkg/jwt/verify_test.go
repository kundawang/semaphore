package jwt

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tamperJwtSignature flips the first character of the JWS signature segment.
// Unlike the last base64 character (whose low bits can be padding for a
// 64-byte ECDSA signature), the first signature character encodes the top six
// bits of the first signature byte, so the decoded signature always changes
// and verification must fail.
func tamperJwtSignature(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[2]) == 0 {
		return token
	}
	sig := parts[2]
	replacement := byte('A')
	if sig[0] == 'A' {
		replacement = 'B'
	}
	parts[2] = string(replacement) + sig[1:]
	return strings.Join(parts, ".")
}

func TestAudience_UnmarshalJSON(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want Audience
	}{
		{"string", `"openbao"`, Audience{"openbao"}},
		{"array", `["openbao","vault"]`, Audience{"openbao", "vault"}},
		{"null", `null`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c TaskClaims
			require.NoError(t, json.Unmarshal([]byte(`{"aud":`+tt.raw+`}`), &c))
			assert.Equal(t, tt.want, c.Audience)
		})
	}

	// Round-trip: a single audience must survive marshal -> unmarshal through
	// TaskClaims, which is the path the Verifier uses.
	original := TaskClaims{Audience: Audience{"only-one"}}
	b, err := json.Marshal(original)
	require.NoError(t, err)
	var back TaskClaims
	require.NoError(t, json.Unmarshal(b, &back))
	assert.Equal(t, Audience{"only-one"}, back.Audience)
}

// signTestToken mints a token with the given clock/TTL via a fresh one-key
// signer and returns the token plus its JWKS bytes.
func signTestToken(t *testing.T, clk func() time.Time, ttl time.Duration, info TaskInfo) (string, []byte) {
	t.Helper()
	pemBytes, err := GenerateKeyPEM()
	require.NoError(t, err)
	s, err := NewECDSASignerFromPEM(pemBytes, SignerOptions{
		Issuer:     "https://s.example",
		DefaultTTL: ttl,
		MaxTTL:     24 * time.Hour,
		Clock:      clk,
	})
	require.NoError(t, err)
	token, err := s.Sign(info)
	require.NoError(t, err)
	jwks, err := s.JWKS()
	require.NoError(t, err)
	return token, jwks
}

func TestVerifier_ExpiryAndLeeway(t *testing.T) {
	t0 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	clk := func() time.Time { return t0 }
	token, jwks := signTestToken(t, clk, time.Hour, TaskInfo{
		TaskID: 1, ProjectID: 2, TemplateID: 3, Audience: Audience{"vault"},
	})
	opts := VerifyOptions{ExpectedProjectID: 2, IssuerBase: "https://s.example", Clock: clk}

	// Before expiry: accepted.
	v, err := NewVerifier(jwks, opts)
	require.NoError(t, err)
	_, err = v.Verify(token)
	require.NoError(t, err)

	// Two hours later the 1h token is expired.
	later := func() time.Time { return t0.Add(2 * time.Hour) }
	optsLater := opts
	optsLater.Clock = later
	vLater, err := NewVerifier(jwks, optsLater)
	require.NoError(t, err)
	_, err = vLater.Verify(token)
	assert.ErrorIs(t, err, ErrExpired)

	// A 90m leeway covers the same skew window.
	optsLeeway := opts
	optsLeeway.Clock = later
	optsLeeway.Leeway = 90 * time.Minute
	vLeeway, err := NewVerifier(jwks, optsLeeway)
	require.NoError(t, err)
	_, err = vLeeway.Verify(token)
	require.NoError(t, err)
}

func TestVerifier_NotYetValid(t *testing.T) {
	pemBytes, err := GenerateKeyPEM()
	require.NoError(t, err)
	key, err := parsePrivateKey(pemBytes)
	require.NoError(t, err)
	kid, err := computeKID(&key.PublicKey)
	require.NoError(t, err)

	future := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	signingKey := jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{
		Key: key, KeyID: kid, Algorithm: string(jose.ES256), Use: "sig",
	}}
	js, err := jose.NewSigner(signingKey, (&jose.SignerOptions{}).WithType("JWT"))
	require.NoError(t, err)

	claims := TaskClaims{
		Issuer:    ProjectIssuer("https://s.example", 9),
		Subject:   "task:90",
		ExpiresAt: future.Add(time.Hour).Unix(),
		NotBefore: future.Add(time.Hour).Unix(), // nbf one hour in the future
		IssuedAt:  future.Unix(),
		TaskID:    90, ProjectID: 9, TemplateID: 1,
	}
	token, err := josejwt.Signed(js).Claims(claims).Serialize()
	require.NoError(t, err)

	jwks, err := NewKeyRingSigner(mustRingFromPEM(t, pemBytes), SignerOptions{})
	require.NoError(t, err)
	jwksBytes, err := jwks.JWKS()
	require.NoError(t, err)

	now := func() time.Time { return future }
	v, err := NewVerifier(jwksBytes, VerifyOptions{ExpectedIssuer: claims.Issuer, Clock: now})
	require.NoError(t, err)
	_, err = v.Verify(token)
	assert.ErrorIs(t, err, ErrNotYetValid)
}

func TestVerifier_RejectsForeignKeyAndTampering(t *testing.T) {
	t0 := time.Now().UTC()
	clk := func() time.Time { return t0 }
	token, jwks := signTestToken(t, clk, time.Hour, TaskInfo{TaskID: 1, ProjectID: 1})

	// A token signed by a different key whose kid is absent from the JWKS.
	foreignPEM, err := GenerateKeyPEM()
	require.NoError(t, err)
	foreignRing, err := NewRingDataFromPEM(foreignPEM)
	require.NoError(t, err)
	foreignSigner, err := NewKeyRingSigner(foreignRing, SignerOptions{Clock: clk})
	require.NoError(t, err)
	foreignToken, err := foreignSigner.Sign(TaskInfo{TaskID: 1, ProjectID: 1})
	require.NoError(t, err)

	v, err := NewVerifier(jwks, VerifyOptions{Clock: clk, ExpectedIssuer: ProjectIssuer("", 1)})
	require.NoError(t, err)
	_, err = v.Verify(foreignToken)
	assert.ErrorIs(t, err, ErrUnknownKeyID)

	// Tampering with a verified token breaks the signature.
	tampered := tamperJwtSignature(token)
	_, err = v.Verify(tampered)
	assert.ErrorIs(t, err, ErrSignature)

	// Garbage input is ErrInvalidToken.
	_, err = v.Verify("not-a-jwt")
	assert.ErrorIs(t, err, ErrInvalidToken)
}

func TestVerifier_AudienceAndAllowedIssuers(t *testing.T) {
	t0 := time.Now().UTC()
	clk := func() time.Time { return t0 }
	token, jwks := signTestToken(t, clk, time.Hour, TaskInfo{
		TaskID: 5, ProjectID: 11, Audience: Audience{"openbao"},
	})
	iss := ProjectIssuer("https://s.example", 11)

	v, err := NewVerifier(jwks, VerifyOptions{
		AllowedIssuers:   []string{ProjectIssuer("https://s.example", 10), iss},
		ExpectedAudience: "openbao",
		Clock:            clk,
	})
	require.NoError(t, err)
	claims, err := v.Verify(token)
	require.NoError(t, err)
	assert.Equal(t, 11, claims.ProjectID)

	// Audience mismatch.
	v2, err := NewVerifier(jwks, VerifyOptions{ExpectedIssuer: iss, ExpectedAudience: "sts", Clock: clk})
	require.NoError(t, err)
	_, err = v2.Verify(token)
	assert.ErrorIs(t, err, ErrInvalidAudience)

	// Issuer not in the allowlist.
	v3, err := NewVerifier(jwks, VerifyOptions{
		AllowedIssuers: []string{ProjectIssuer("https://s.example", 10)}, Clock: clk,
	})
	require.NoError(t, err)
	_, err = v3.Verify(token)
	assert.ErrorIs(t, err, ErrInvalidIssuer)
}

func mustRingFromPEM(t *testing.T, pemBytes []byte) *RingData {
	t.Helper()
	d, err := NewRingDataFromPEM(pemBytes)
	require.NoError(t, err)
	return d
}
