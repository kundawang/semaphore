package jwt

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixedVerificationNow is the shared clock for the fixed-token fixtures. All
// accepted fixtures have iat=2026-01-01 and exp=2100-01-01, so they are valid
// at this clock (and, thanks to the far-future exp, under the real clock too).
var fixedVerificationNow = time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)

func fixedTestClock() func() time.Time {
	return func() time.Time { return fixedVerificationNow }
}

func fixedIssuerA() string { return ProjectIssuer(fixedBaseURL, fixedProjectAID) }
func fixedIssuerB() string { return ProjectIssuer(fixedBaseURL, fixedProjectBID) }

// fixedAOnlyJWKS is the instance JWKS for the two-project scenario: one
// instance-wide signing key (A) that signs both projects' tokens.
func fixedAOnlyJWKS(t *testing.T) []byte {
	t.Helper()
	data, err := NewRingDataFromPEM([]byte(fixedKeyAPEM))
	require.NoError(t, err)
	require.Equal(t, fixedKidA, data.ActiveKID)
	signer, err := NewKeyRingSigner(data, SignerOptions{Issuer: fixedBaseURL, Clock: fixedTestClock()})
	require.NoError(t, err)
	jwks, err := signer.JWKS()
	require.NoError(t, err)
	return jwks
}

// fixedRotationRing is the ring after rotating from key A to key B at
// fixedVerificationNow: B is active, A stays published until now+24h (the
// configured TTL ceiling). This is exactly the shape RotateRingData produces.
func fixedRotationRing() *RingData {
	return &RingData{
		Version:   1,
		ActiveKID: fixedKidB,
		Keys: []RingKey{
			{
				Kid:       fixedKidA,
				PEM:       []byte(fixedKeyAPEM),
				CreatedAt: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
				RetireAt:  fixedVerificationNow.Add(24 * time.Hour),
			},
			{
				Kid:       fixedKidB,
				PEM:       []byte(fixedKeyBPEM),
				CreatedAt: time.Date(2026, time.May, 1, 0, 0, 0, 0, time.UTC),
			},
		},
	}
}

func fixedRotationJWKS(t *testing.T, now func() time.Time) []byte {
	t.Helper()
	signer, err := NewKeyRingSigner(fixedRotationRing(), SignerOptions{Issuer: fixedBaseURL, Clock: now})
	require.NoError(t, err)
	jwks, err := signer.JWKS()
	require.NoError(t, err)
	return jwks
}

func fixedProjAVerifyOptions() VerifyOptions {
	return VerifyOptions{
		ExpectedIssuer:   fixedIssuerA(),
		ExpectedAudience: "openbao",
		Clock:            fixedTestClock(),
	}
}

func tokenPayloadString(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	return string(payload)
}

func tokenHeaderKid(t *testing.T, token string) string {
	t.Helper()
	parsed, err := josejwt.ParseSigned(token, allowedAlgs)
	require.NoError(t, err)
	require.Len(t, parsed.Headers, 1)
	return parsed.Headers[0].KeyID
}

// TestFixedTaskTokens_TwoProjects_OneVerifier proves the same JWKS verifier
// accepts both projects' fixed tokens and can tell their sources apart via
// the stable per-project issuer.
func TestFixedTaskTokens_TwoProjects_OneVerifier(t *testing.T) {
	jwks := fixedAOnlyJWKS(t)
	issA := fixedIssuerA()
	issB := fixedIssuerB()
	assert.Equal(t, "https://semaphore.example.com/project/101", issA)
	assert.Equal(t, "https://semaphore.example.com/project/202", issB)

	// Project-scoped verifiers: each project's token is accepted by its own.
	verifierA, err := NewVerifier(jwks, VerifyOptions{
		ExpectedIssuer: issA, ExpectedAudience: "openbao", Clock: fixedTestClock(),
	})
	require.NoError(t, err)
	claimsA, err := verifierA.Verify(fixedTokenProjectA)
	require.NoError(t, err)
	assert.Equal(t, 1001, claimsA.TaskID)
	assert.Equal(t, fixedProjectAID, claimsA.ProjectID)
	assert.Equal(t, 201, claimsA.TemplateID)
	require.NotNil(t, claimsA.UserID)
	assert.Equal(t, 7, *claimsA.UserID)

	verifierB, err := NewVerifier(jwks, VerifyOptions{
		ExpectedProjectID: fixedProjectBID, IssuerBase: fixedBaseURL,
		ExpectedAudience: "openbao", Clock: fixedTestClock(),
	})
	require.NoError(t, err)
	claimsB, err := verifierB.Verify(fixedTokenProjectB)
	require.NoError(t, err)
	assert.Equal(t, 2002, claimsB.TaskID)
	assert.Equal(t, fixedProjectBID, claimsB.ProjectID)
	assert.Nil(t, claimsB.UserID) // schedule/integration-style token omits user_id

	// One shared verifier consuming both projects (the deployment in the task):
	// both fixed tokens verify and the claims keep the source distinguishable.
	shared, err := NewVerifier(jwks, VerifyOptions{
		AllowedIssuers:   []string{issA, issB},
		ExpectedAudience: "openbao",
		Clock:            fixedTestClock(),
	})
	require.NoError(t, err)
	ca, err := shared.Verify(fixedTokenProjectA)
	require.NoError(t, err)
	cb, err := shared.Verify(fixedTokenProjectB)
	require.NoError(t, err)
	assert.NotEqual(t, ca.Issuer, cb.Issuer)
	assert.Equal(t, fixedProjectAID, ca.ProjectID)
	assert.Equal(t, fixedProjectBID, cb.ProjectID)

	// The project-scoped verifiers reject the other project's token: a token
	// from project B must never be accepted as project A's.
	_, err = verifierA.Verify(fixedTokenProjectB)
	assert.ErrorIs(t, err, ErrInvalidIssuer)
	_, err = verifierB.Verify(fixedTokenProjectA)
	assert.ErrorIs(t, err, ErrInvalidIssuer)
}

// TestFixedTaskTokens_ProjectRename keeps the same stable issuer and accepts
// the pre-rename token; the mutable display name never appears in the claims.
func TestFixedTaskTokens_ProjectRename(t *testing.T) {
	projectNames := map[int]string{
		fixedProjectAID: "Alpha",
		fixedProjectBID: "Beta",
	}
	issuerBeforeRename := ProjectIssuer(fixedBaseURL, fixedProjectAID)

	// Rename project A after the token was minted.
	projectNames[fixedProjectAID] = "Alpha Production"
	issuerAfterRename := ProjectIssuer(fixedBaseURL, fixedProjectAID)

	assert.Equal(t, issuerBeforeRename, issuerAfterRename)
	assert.Equal(t, "https://semaphore.example.com/project/101", issuerAfterRename)

	jwks := fixedAOnlyJWKS(t)
	verifier, err := NewVerifier(jwks, VerifyOptions{
		ExpectedIssuer: issuerAfterRename, ExpectedAudience: "openbao", Clock: fixedTestClock(),
	})
	require.NoError(t, err)

	// The fixed token was minted while the project was called "Alpha" and is
	// still accepted after the rename.
	claims, err := verifier.Verify(fixedTokenProjectA)
	require.NoError(t, err)
	assert.Equal(t, fixedProjectAID, claims.ProjectID)

	payload := tokenPayloadString(t, fixedTokenProjectA)
	assert.NotContains(t, payload, "Alpha")
	assert.NotContains(t, payload, "Alpha Production")
	assert.Contains(t, payload, `"project_id":101`)

	// The rename does not touch project B's issuer either.
	assert.Equal(t, "https://semaphore.example.com/project/202",
		ProjectIssuer(fixedBaseURL, fixedProjectBID))
	assert.Equal(t, "Beta", projectNames[fixedProjectBID])
}

// TestFixedTaskTokens_KeyRotation verifies that a token signed by the old key
// and a token signed by the new key are both accepted through the post-rotation
// JWKS while the old key is in its overlap window, and that the old key stops
// being published (and its tokens then fail key resolution) after the window.
func TestFixedTaskTokens_KeyRotation(t *testing.T) {
	issA := fixedIssuerA()

	// At rotation time both keys are published.
	jwks := fixedRotationJWKS(t, fixedTestClock())
	assert.Contains(t, string(jwks), fixedKidA)
	assert.Contains(t, string(jwks), fixedKidB)

	verifier, err := NewVerifier(jwks, VerifyOptions{
		ExpectedIssuer: issA, ExpectedAudience: "openbao", Clock: fixedTestClock(),
	})
	require.NoError(t, err)

	oldClaims, err := verifier.Verify(fixedTokenRotationOld)
	require.NoError(t, err)
	assert.Equal(t, 1003, oldClaims.TaskID)
	assert.Equal(t, fixedKidA, tokenHeaderKid(t, fixedTokenRotationOld))

	newClaims, err := verifier.Verify(fixedTokenRotationNew)
	require.NoError(t, err)
	assert.Equal(t, 1004, newClaims.TaskID)
	assert.Equal(t, fixedKidB, tokenHeaderKid(t, fixedTokenRotationNew))

	// 23h after rotation: the old key's retention (24h) still covers it and
	// the old token — still inside its own validity — verifies.
	withinWindow := func() time.Time { return fixedVerificationNow.Add(23 * time.Hour) }
	jwksWithin := fixedRotationJWKS(t, withinWindow)
	assert.Contains(t, string(jwksWithin), fixedKidA)
	vWithin, err := NewVerifier(jwksWithin, VerifyOptions{
		ExpectedIssuer: issA, ExpectedAudience: "openbao", Clock: withinWindow,
	})
	require.NoError(t, err)
	_, err = vWithin.Verify(fixedTokenRotationOld)
	require.NoError(t, err, "old-key token must verify during the retention window")
	_, err = vWithin.Verify(fixedTokenRotationNew)
	require.NoError(t, err)

	// 25h after rotation: the old key is retired from the JWKS. The old token
	// can no longer be verified through the published key set (in production
	// its own TTL — at most jwt.max_ttl — has also expired by then).
	afterWindow := func() time.Time { return fixedVerificationNow.Add(25 * time.Hour) }
	jwksAfter := fixedRotationJWKS(t, afterWindow)
	assert.NotContains(t, string(jwksAfter), fixedKidA)
	assert.Contains(t, string(jwksAfter), fixedKidB)
	vAfter, err := NewVerifier(jwksAfter, VerifyOptions{
		ExpectedIssuer: issA, ExpectedAudience: "openbao", Clock: afterWindow,
	})
	require.NoError(t, err)
	_, err = vAfter.Verify(fixedTokenRotationOld)
	assert.ErrorIs(t, err, ErrUnknownKeyID)
	_, err = vAfter.Verify(fixedTokenRotationNew)
	require.NoError(t, err, "new-key token keeps verifying after old-key retirement")
}

// TestFixedTaskTokens_ForgedIssuerAndBadTokens_Rejected is the acceptance
// matrix for every tampering/confusion case the task calls out.
func TestFixedTaskTokens_ForgedIssuerAndBadTokens_Rejected(t *testing.T) {
	// The trusted JWKS after rotation contains A and B; the attacker key C
	// is not published.
	jwks := fixedRotationJWKS(t, fixedTestClock())

	tampered := tamperJwtSignature(fixedTokenProjectA)

	tests := []struct {
		name   string
		token  string
		opts   VerifyOptions
		expect error
	}{
		{
			name:   "bare global issuer is not a per-project issuer",
			token:  fixedTokenGlobalIssuer,
			opts:   fixedProjAVerifyOptions(),
			expect: ErrInvalidIssuer,
		},
		{
			name:   "issuer project disagrees with project_id claim",
			token:  fixedTokenClaimMismatch,
			opts:   fixedProjAVerifyOptions(),
			expect: ErrProjectMismatch,
		},
		{
			name:   "token signed by unknown attacker key",
			token:  fixedTokenAttackerForged,
			opts:   fixedProjAVerifyOptions(),
			expect: ErrUnknownKeyID,
		},
		{
			name:   "expired fixed token",
			token:  fixedTokenExpired,
			opts:   fixedProjAVerifyOptions(),
			expect: ErrExpired,
		},
		{
			name:   "tampered signature",
			token:  tampered,
			opts:   fixedProjAVerifyOptions(),
			expect: ErrSignature,
		},
		{
			name:   "project B token presented to project A verifier",
			token:  fixedTokenProjectB,
			opts:   fixedProjAVerifyOptions(),
			expect: ErrInvalidIssuer,
		},
		{
			name:  "wrong expected audience",
			token: fixedTokenProjectA,
			opts: VerifyOptions{
				ExpectedIssuer:   fixedIssuerA(),
				ExpectedAudience: "sts.example.com",
				Clock:            fixedTestClock(),
			},
			expect: ErrInvalidAudience,
		},
		{
			name:  "verifier without issuer policy still refuses bare global issuer",
			token: fixedTokenGlobalIssuer,
			opts: VerifyOptions{
				Clock: fixedTestClock(),
			},
			expect: ErrInvalidIssuer,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := NewVerifier(jwks, tt.opts)
			require.NoError(t, err)
			_, err = v.Verify(tt.token)
			require.Error(t, err)
			assert.ErrorIs(t, err, tt.expect, "error=%v", err)
		})
	}

	// Control: the genuine fixed token is accepted by the same verifier.
	v, err := NewVerifier(jwks, fixedProjAVerifyOptions())
	require.NoError(t, err)
	claims, err := v.Verify(fixedTokenProjectA)
	require.NoError(t, err)
	assert.Equal(t, "fixed-jti-project-a", claims.JWTID)
}
