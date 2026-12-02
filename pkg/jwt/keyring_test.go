package jwt

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRotateRingData_ShapesAndPrunes(t *testing.T) {
	pemA, err := GenerateKeyPEM()
	require.NoError(t, err)
	ringA, err := NewRingDataFromPEM(pemA)
	require.NoError(t, err)
	kidA := ringA.ActiveKID

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// First rotation: A becomes retiring with a 1h retention, B is active.
	ringAB, err := RotateRingData(ringA, time.Hour, now)
	require.NoError(t, err)
	require.Equal(t, 1, ringAB.Version)
	require.Len(t, ringAB.Keys, 2)
	assert.NotEqual(t, kidA, ringAB.ActiveKID)
	kidB := ringAB.ActiveKID

	var oldA *RingKey
	for i := range ringAB.Keys {
		if ringAB.Keys[i].Kid == kidA {
			oldA = &ringAB.Keys[i]
		}
	}
	require.NotNil(t, oldA, "previous active key must be retained")
	assert.Equal(t, now.Add(time.Hour), oldA.RetireAt)
	require.NoError(t, ringAB.Validate())

	// Second rotation two hours later: A's window has passed and is pruned;
	// B becomes retiring; C is active.
	ringBC, err := RotateRingData(ringAB, time.Hour, now.Add(2*time.Hour))
	require.NoError(t, err)
	require.Len(t, ringBC.Keys, 2)
	kids := map[string]bool{}
	for _, k := range ringBC.Keys {
		kids[k.Kid] = true
	}
	assert.True(t, kids[kidB], "B retained during its window")
	assert.False(t, kids[kidA], "A pruned after its retention deadline")
	assert.NotEqual(t, kidB, ringBC.ActiveKID)
	require.NoError(t, ringBC.Validate())

	// Zero retention is a hard cut: the old active key is not in the ring.
	hard, err := RotateRingData(ringA, 0, now)
	require.NoError(t, err)
	require.Len(t, hard.Keys, 1)
	assert.NotEqual(t, kidA, hard.ActiveKID)
}

func TestKeyRingSigner_RotateSignAndVerifyAcrossRotation(t *testing.T) {
	base := "https://semaphore.example.com"
	projectID := 7
	issuer := ProjectIssuer(base, projectID)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	pemA, err := GenerateKeyPEM()
	require.NoError(t, err)
	ringA, err := NewRingDataFromPEM(pemA)
	require.NoError(t, err)

	signer, err := NewKeyRingSigner(ringA, SignerOptions{
		Issuer: base, DefaultTTL: 24 * time.Hour, MaxTTL: 24 * time.Hour, Clock: clk,
	})
	require.NoError(t, err)
	kidA := signer.KeyID()

	oldToken, err := signer.Sign(TaskInfo{TaskID: 100, ProjectID: projectID, TemplateID: 3})
	require.NoError(t, err)
	assert.Equal(t, kidA, tokenHeaderKid(t, oldToken))

	// Rotate in-process with a 2h overlap.
	rotated, err := signer.Rotate(2 * time.Hour)
	require.NoError(t, err)
	kidB := rotated.ActiveKID
	assert.NotEqual(t, kidA, kidB)
	assert.Equal(t, kidB, signer.KeyID())

	jwks, err := signer.JWKS()
	require.NoError(t, err)
	assert.Contains(t, string(jwks), kidA)
	assert.Contains(t, string(jwks), kidB)

	newToken, err := signer.Sign(TaskInfo{TaskID: 101, ProjectID: projectID, TemplateID: 3})
	require.NoError(t, err)
	assert.Equal(t, kidB, tokenHeaderKid(t, newToken))

	v, err := NewVerifier(jwks, VerifyOptions{ExpectedIssuer: issuer, Clock: clk})
	require.NoError(t, err)
	oldClaims, err := v.Verify(oldToken)
	require.NoError(t, err)
	assert.Equal(t, 100, oldClaims.TaskID)
	newClaims, err := v.Verify(newToken)
	require.NoError(t, err)
	assert.Equal(t, 101, newClaims.TaskID)

	// After the overlap window the old key leaves the JWKS; the old token is
	// rejected at key resolution (and would also be expired by then in prod).
	later := func() time.Time { return now.Add(3 * time.Hour) }
	signer.clock = later // drive the same injected clock forward for JWKS filtering
	jwksLater, err := signer.JWKS()
	require.NoError(t, err)
	assert.NotContains(t, string(jwksLater), kidA)
	assert.Contains(t, string(jwksLater), kidB)

	vLater, err := NewVerifier(jwksLater, VerifyOptions{ExpectedIssuer: issuer, Clock: later})
	require.NoError(t, err)
	_, err = vLater.Verify(oldToken)
	assert.ErrorIs(t, err, ErrUnknownKeyID)
	_, err = vLater.Verify(newToken)
	require.NoError(t, err)
}

func TestKeyRingSigner_ReplaceDataRejectsInvalid(t *testing.T) {
	pem, err := GenerateKeyPEM()
	require.NoError(t, err)
	ring, err := NewRingDataFromPEM(pem)
	require.NoError(t, err)
	signer, err := NewKeyRingSigner(ring, SignerOptions{})
	require.NoError(t, err)
	before := signer.KeyID()

	// An invalid snapshot must not replace the working ring.
	err = signer.ReplaceData(&RingData{Version: 1, ActiveKID: "missing", Keys: nil})
	require.Error(t, err)
	assert.Equal(t, before, signer.KeyID())

	// A valid replacement swaps the active kid.
	pem2, err := GenerateKeyPEM()
	require.NoError(t, err)
	ring2, err := NewRingDataFromPEM(pem2)
	require.NoError(t, err)
	require.NoError(t, signer.ReplaceData(ring2))
	assert.Equal(t, ring2.ActiveKID, signer.KeyID())
}

func TestKeyRingSigner_LoaderRefresh(t *testing.T) {
	pemA, err := GenerateKeyPEM()
	require.NoError(t, err)
	ringA, err := NewRingDataFromPEM(pemA)
	require.NoError(t, err)
	signer, err := NewKeyRingSigner(ringA, SignerOptions{})
	require.NoError(t, err)

	pemB, err := GenerateKeyPEM()
	require.NoError(t, err)
	ringB, err := NewRingDataFromPEM(pemB)
	require.NoError(t, err)

	loaded := false
	signer.SetLoader(func() (*RingData, error) {
		loaded = true
		return ringB, nil
	}, 0) // no throttle
	require.NoError(t, signer.Refresh())
	assert.True(t, loaded)
	assert.Equal(t, ringB.ActiveKID, signer.KeyID())
}
