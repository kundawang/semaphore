package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/semaphoreui/semaphore/pkg/jwt"
	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJwksController_RotationKeysVerifyThroughHTTPS proves the exact path an
// external verifier uses: GET /.well-known/jwks.json -> JWKS bytes ->
// pkg/jwt.Verifier. Tokens signed by both the old and the rotated key must
// verify against the served document.
func TestJwksController_RotationKeysVerifyThroughHTTPS(t *testing.T) {
	util.Config = &util.ConfigType{JWT: &util.JWTConfig{Enabled: true}}

	base := "https://semaphore.example.com"
	projectID := 101
	issuer := jwt.ProjectIssuer(base, projectID)
	clk := func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }

	pemA, err := jwt.GenerateKeyPEM()
	require.NoError(t, err)
	ringA, err := jwt.NewRingDataFromPEM(pemA)
	require.NoError(t, err)
	signer, err := jwt.NewKeyRingSigner(ringA, jwt.SignerOptions{
		Issuer: base, DefaultTTL: time.Hour, MaxTTL: 24 * time.Hour, Clock: clk,
	})
	require.NoError(t, err)
	oldKid := signer.KeyID()

	// Token minted before rotation by the original key.
	oldToken, err := signer.Sign(jwt.TaskInfo{TaskID: 5001, ProjectID: projectID, TemplateID: 7})
	require.NoError(t, err)

	// Rotate: A stays in the JWKS for 24h, B becomes active.
	rotated, err := signer.Rotate(24 * time.Hour)
	require.NoError(t, err)
	newKid := rotated.ActiveKID
	assert.NotEqual(t, oldKid, newKid)

	newToken, err := signer.Sign(jwt.TaskInfo{TaskID: 5002, ProjectID: projectID, TemplateID: 7})
	require.NoError(t, err)

	// Serve the JWKS over HTTP exactly like the production route.
	controller := NewJwksController(signer)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rr := httptest.NewRecorder()
	controller.GetJWKS(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	body := rr.Body.Bytes()
	assert.Contains(t, rr.Body.String(), oldKid)
	assert.Contains(t, rr.Body.String(), newKid)

	// The external verifier consumes the HTTP body with no in-process key
	// access: both tokens verify, and a forged issuer is rejected.
	verifier, err := jwt.NewVerifier(body, jwt.VerifyOptions{
		ExpectedIssuer: issuer, ExpectedAudience: "", Clock: clk,
	})
	require.NoError(t, err)

	oldClaims, err := verifier.Verify(oldToken)
	require.NoError(t, err)
	assert.Equal(t, 5001, oldClaims.TaskID)
	assert.Equal(t, issuer, oldClaims.Issuer)

	newClaims, err := verifier.Verify(newToken)
	require.NoError(t, err)
	assert.Equal(t, 5002, newClaims.TaskID)

	forged, err := signer.Sign(jwt.TaskInfo{TaskID: 5003, ProjectID: 999, TemplateID: 7})
	require.NoError(t, err)
	_, err = verifier.Verify(forged)
	assert.ErrorIs(t, err, jwt.ErrInvalidIssuer)
}

// TestJwksController_NilSignerReturns404 keeps the disabled/unwired contract.
func TestJwksController_NilSignerReturns404(t *testing.T) {
	util.Config = &util.ConfigType{JWT: &util.JWTConfig{Enabled: true}}
	controller := NewJwksController(nil)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rr := httptest.NewRecorder()
	controller.GetJWKS(rr, req)
	assert.Equal(t, http.StatusNotFound, rr.Code)
}
