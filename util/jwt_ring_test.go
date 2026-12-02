package util

import (
	"strings"
	"testing"
	"time"

	"github.com/semaphoreui/semaphore/pkg/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setupJWTRingConfig installs a keyset with two option keys and an enabled
// JWT config with an explicit issuer base.
func setupJWTRingConfig(t *testing.T, activeOption string) *ConfigType {
	t.Helper()
	keyA := genKey(0x01)
	keyB := genKey(0x02)
	cfg := mustKeyset(t, keysCfg(map[string]string{"a": keyA, "b": keyB}, "a", activeOption), "", "")
	cfg.JWT = &JWTConfig{
		Enabled:    true,
		Issuer:     "https://semaphore.example.com",
		DefaultTTL: "1h",
		MaxTTL:     "24h",
	}
	Config = cfg
	return cfg
}

func jwtVerifyOptions(projectID int) jwt.VerifyOptions {
	return jwt.VerifyOptions{
		ExpectedIssuer: jwt.ProjectIssuer("https://semaphore.example.com", projectID),
	}
}

func TestInitJWTSigner_RingCreatedAndSharedByNodes(t *testing.T) {
	setupJWTRingConfig(t, "b")
	store := newMockOptionStore()

	nodeA, err := InitJWTSignerFromStore(store)
	require.NoError(t, err)
	require.NotNil(t, nodeA)

	// New installs persist the ring option, not the legacy single-key option.
	assert.NotEmpty(t, store.options[jwtSigningKeyRingOption])
	assert.Empty(t, store.options[jwtSigningKeyOption])

	// A second server node initialising from the same database gets the same
	// active key (HA: tokens from either node verify against one JWKS).
	nodeB, err := InitJWTSignerFromStore(store)
	require.NoError(t, err)
	require.NotNil(t, nodeB)
	assert.Equal(t, nodeA.KeyID(), nodeB.KeyID())

	token, err := nodeA.Sign(jwt.TaskInfo{TaskID: 1001, ProjectID: 101, TemplateID: 201})
	require.NoError(t, err)

	jwksB, err := nodeB.JWKS()
	require.NoError(t, err)
	claims, err := jwt.VerifyJWKS(token, jwksB, jwtVerifyOptions(101))
	require.NoError(t, err)
	assert.Equal(t, 1001, claims.TaskID)
	assert.Equal(t, 101, claims.ProjectID)
	assert.Equal(t, "https://semaphore.example.com/project/101", claims.Issuer)
}

func TestInitJWTSigner_DisabledAndNilConfig(t *testing.T) {
	Config = &ConfigType{JWT: &JWTConfig{Enabled: false}}
	signer, err := InitJWTSignerFromStore(newMockOptionStore())
	require.NoError(t, err)
	assert.Nil(t, signer)

	// A config without a jwt section must behave as disabled, not panic.
	Config = &ConfigType{}
	signer, err = InitJWTSignerFromStore(newMockOptionStore())
	require.NoError(t, err)
	assert.Nil(t, signer)
}

func TestRotateJWTSigningKey_PersistsRingAndKeepsOldTokenVerifiable(t *testing.T) {
	setupJWTRingConfig(t, "b")
	store := newMockOptionStore()

	node, err := InitJWTSignerFromStore(store)
	require.NoError(t, err)
	ringSigner := node.(*jwt.KeyRingSigner)

	oldToken, err := ringSigner.Sign(jwt.TaskInfo{TaskID: 3001, ProjectID: 101, TemplateID: 201})
	require.NoError(t, err)
	oldKid := ringSigner.KeyID()

	// Operator rotates via the CLI path (same util function).
	ring, err := RotateJWTSigningKey(store, 24*time.Hour)
	require.NoError(t, err)
	require.Len(t, ring.Keys, 2)
	assert.NotEqual(t, oldKid, ring.ActiveKID)
	assert.NotEmpty(t, store.options[jwtSigningKeyRingOption])

	// The running node picks the new ring up through its loader (the periodic
	// reload calls Refresh; invoke it directly here).
	require.NoError(t, ringSigner.Refresh())
	assert.Equal(t, ring.ActiveKID, ringSigner.KeyID())

	jwks, err := ringSigner.JWKS()
	require.NoError(t, err)
	assert.Contains(t, string(jwks), oldKid)
	assert.Contains(t, string(jwks), ring.ActiveKID)

	newToken, err := ringSigner.Sign(jwt.TaskInfo{TaskID: 3002, ProjectID: 101, TemplateID: 201})
	require.NoError(t, err)

	verifier, err := jwt.NewVerifier(jwks, jwtVerifyOptions(101))
	require.NoError(t, err)

	// Old-key token from before rotation and new-key token after rotation both
	// verify through the same post-rotation JWKS.
	oldClaims, err := verifier.Verify(oldToken)
	require.NoError(t, err)
	assert.Equal(t, 3001, oldClaims.TaskID)
	newClaims, err := verifier.Verify(newToken)
	require.NoError(t, err)
	assert.Equal(t, 3002, newClaims.TaskID)

	// A fresh node starting after the rotation loads the two-key ring too.
	fresh, err := InitJWTSignerFromStore(store)
	require.NoError(t, err)
	freshJWKS, err := fresh.JWKS()
	require.NoError(t, err)
	assert.Contains(t, string(freshJWKS), oldKid)
	assert.Contains(t, string(freshJWKS), ring.ActiveKID)
}

func TestInitJWTSigner_LegacySingleKeyOptionWrappedAndRotated(t *testing.T) {
	cfg := setupJWTRingConfig(t, "b")
	store := newMockOptionStore()

	// Existing deployment: only the legacy encrypted single-key option.
	pemBytes, err := jwt.GenerateKeyPEM()
	require.NoError(t, err)
	legacyCipher, err := cfg.EncryptOption(pemBytes)
	require.NoError(t, err)
	store.options[jwtSigningKeyOption] = legacyCipher

	node, err := InitJWTSignerFromStore(store)
	require.NoError(t, err)

	token, err := node.Sign(jwt.TaskInfo{TaskID: 4001, ProjectID: 202, TemplateID: 303})
	require.NoError(t, err)
	jwks, err := node.JWKS()
	require.NoError(t, err)
	claims, err := jwt.VerifyJWKS(token, jwks, jwtVerifyOptions(202))
	require.NoError(t, err)
	assert.Equal(t, 4001, claims.TaskID)
	// The legacy option alone does not create the ring option yet.
	assert.Empty(t, store.options[jwtSigningKeyRingOption])

	// Rotation migrates the legacy key into the ring as the retiring key and
	// preserves its exact PEM material so outstanding tokens stay verifiable.
	ring, err := RotateJWTSigningKey(store, time.Hour)
	require.NoError(t, err)
	require.Len(t, ring.Keys, 2)
	assert.Equal(t, pemBytes, ring.Keys[0].PEM)
	assert.False(t, ring.Keys[0].RetireAt.IsZero())
	assert.Equal(t, ring.ActiveKID, ring.Keys[1].Kid)

	// A new node resolves the ring (authoritative) and serves both keys.
	fresh, err := InitJWTSignerFromStore(store)
	require.NoError(t, err)
	freshJWKS, err := fresh.JWKS()
	require.NoError(t, err)
	assert.Contains(t, string(freshJWKS), ring.Keys[0].Kid)
	assert.Contains(t, string(freshJWKS), ring.ActiveKID)
}

func TestRekeyJWTSigningKey_ReencryptsRingOption(t *testing.T) {
	keyA := genKey(0x01)
	keyB := genKey(0x02)

	// Ring created while option key "a" is active.
	Config = mustKeyset(t, keysCfg(map[string]string{"a": keyA, "b": keyB}, "a", "a"), "", "")
	Config.JWT = &JWTConfig{Enabled: true, Issuer: "https://semaphore.example.com"}
	store := newMockOptionStore()

	node, err := InitJWTSignerFromStore(store)
	require.NoError(t, err)
	require.NotNil(t, node)

	ringCipherBefore := store.options[jwtSigningKeyRingOption]
	require.NotEmpty(t, ringCipherBefore)
	assert.True(t, strings.HasPrefix(ringCipherBefore, keyID(keyA)+":"),
		"ring ciphertext is stamped with the active option key id")

	// Rotate the option keyring active pointer to b (a stays registered so
	// existing ciphertext remains decryptable).
	Config = mustKeyset(t, keysCfg(map[string]string{"a": keyA, "b": keyB}, "a", "b"), "", "")

	require.NoError(t, RekeyJWTSigningKey(store, ""))

	ringCipherAfter := store.options[jwtSigningKeyRingOption]
	assert.NotEqual(t, ringCipherBefore, ringCipherAfter)
	assert.True(t, strings.HasPrefix(ringCipherAfter, keyID(keyB)+":"),
		"rekey re-encrypts the ring under the new active option key")

	slot, err := CheckJWTSigningKeyRing(store)
	require.NoError(t, err)
	assert.Contains(t, slot, "active:"+keyID(keyB))
	assert.Contains(t, slot, "active jwt kid")

	// The re-encrypted ring still loads and validates.
	data, err := loadJWTRingData(store)
	require.NoError(t, err)
	assert.Len(t, data.Keys, 1)
}

func TestCheckJWTSigningKeyRing_EmptyWhenAbsent(t *testing.T) {
	setupJWTRingConfig(t, "b")
	slot, err := CheckJWTSigningKeyRing(newMockOptionStore())
	require.NoError(t, err)
	assert.Empty(t, slot)
}
