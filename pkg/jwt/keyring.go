package jwt

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
)

// RingData is the serializable task-JWT signing key ring. It is persisted by
// util as one encrypted database option (jwt_signing_keyring); the PEM fields
// are private keys and must never be logged or placed in token claims.
type RingData struct {
	// Version is the ring format version; the only supported value is 1.
	Version int `json:"version"`
	// ActiveKID is the kid of the key used to sign new tokens.
	ActiveKID string `json:"active_kid"`
	// Keys holds the active key first after a rotation plus the previous keys
	// that are still within their verification overlap window.
	Keys []RingKey `json:"keys"`
}

// RingKey is one key in a RingData.
type RingKey struct {
	// Kid is the SHA-256 thumbprint id of the public key (see computeKID).
	Kid string `json:"kid"`
	// PEM is the PKCS#8 PEM-encoded ECDSA P-256 private key.
	PEM []byte `json:"pem"`
	// CreatedAt is when the key was generated.
	CreatedAt time.Time `json:"created_at"`
	// RetireAt is the deadline after which the key is omitted from the JWKS.
	// The active signing key has the zero value. A rotated-out key keeps
	// RetireAt = rotation time + the token TTL ceiling so tokens minted just
	// before rotation still verify until they expire.
	RetireAt time.Time `json:"retire_at,omitempty"`
}

// Validate checks the ring shape and that every stored key is usable and its
// kid matches the material.
func (d *RingData) Validate() error {
	if d == nil {
		return errors.New("jwt: nil key ring")
	}
	if d.Version != 1 {
		return fmt.Errorf("jwt: unsupported key ring version %d", d.Version)
	}
	if len(d.Keys) == 0 {
		return errors.New("jwt: key ring has no keys")
	}
	seen := make(map[string]struct{}, len(d.Keys))
	activeFound := false
	for i := range d.Keys {
		k := &d.Keys[i]
		if k.Kid == "" {
			return fmt.Errorf("jwt: key %d has empty kid", i)
		}
		if _, dup := seen[k.Kid]; dup {
			return fmt.Errorf("jwt: duplicate key id %q", k.Kid)
		}
		seen[k.Kid] = struct{}{}
		key, err := parsePrivateKey(k.PEM)
		if err != nil {
			return fmt.Errorf("jwt: key %q: %w", k.Kid, err)
		}
		kid, err := computeKID(&key.PublicKey)
		if err != nil {
			return fmt.Errorf("jwt: key %q: %w", k.Kid, err)
		}
		if kid != k.Kid {
			return fmt.Errorf("jwt: key %q does not match its thumbprint kid %q", k.Kid, kid)
		}
		if k.Kid == d.ActiveKID {
			activeFound = true
		}
	}
	if !activeFound {
		return fmt.Errorf("jwt: active kid %q is not in the ring", d.ActiveKID)
	}
	return nil
}

// NewRingDataFromPEM builds a one-key ring from a PKCS#8 PEM private key.
func NewRingDataFromPEM(pemBytes []byte) (*RingData, error) {
	key, err := parsePrivateKey(pemBytes)
	if err != nil {
		return nil, err
	}
	kid, err := computeKID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &RingData{
		Version:   1,
		ActiveKID: kid,
		Keys: []RingKey{{
			Kid:       kid,
			PEM:       append([]byte(nil), pemBytes...),
			CreatedAt: time.Now().UTC(),
		}},
	}, nil
}

// RotateRingData returns a new ring in which a freshly generated key is the
// active signing key and the previous active key is retained for verification
// until now+retention. Keys whose retirement deadline has passed are pruned.
// When retention <= 0 the previous key is dropped immediately (hard cut).
// The input ring is not modified.
func RotateRingData(current *RingData, retention time.Duration, now time.Time) (*RingData, error) {
	if err := current.Validate(); err != nil {
		return nil, err
	}
	now = now.UTC()

	newPEM, err := GenerateKeyPEM()
	if err != nil {
		return nil, err
	}
	newKey, err := parsePrivateKey(newPEM)
	if err != nil {
		return nil, err
	}
	newKid, err := computeKID(&newKey.PublicKey)
	if err != nil {
		return nil, err
	}

	next := &RingData{Version: 1, ActiveKID: newKid, Keys: make([]RingKey, 0, len(current.Keys)+1)}

	for _, k := range current.Keys {
		// Prune keys that have already left the verification window.
		if !k.RetireAt.IsZero() && !k.RetireAt.After(now) {
			continue
		}
		if k.Kid == current.ActiveKID {
			if retention > 0 {
				k.RetireAt = now.Add(retention)
				next.Keys = append(next.Keys, k)
			}
			// retention <= 0: the old active key is removed from the ring.
			continue
		}
		next.Keys = append(next.Keys, k)
	}

	next.Keys = append(next.Keys, RingKey{
		Kid:       newKid,
		PEM:       newPEM,
		CreatedAt: now,
	})
	return next, nil
}

// RingLoader loads the persisted ring snapshot (wired to the encrypted DB
// option by util). A nil loader disables lazy reload.
type RingLoader func() (*RingData, error)

// KeyRingSigner is the production Signer: it signs with the active ring key
// and publishes every key still inside its verification overlap window as a
// JWKS. It is safe for concurrent use and supports lazy reload of a ring
// rotated by another process (e.g. `semaphore vault rotate-jwt-key`) so all
// HA nodes converge without a restart.
type KeyRingSigner struct {
	mu          sync.RWMutex
	state       *ringState
	opts        SignerOptions
	clock       func() time.Time
	loader      RingLoader
	reloadEvery time.Duration

	reloadMu sync.Mutex
	lastLoad time.Time
}

type ringState struct {
	data    *RingData
	active  *keyHandle
	handles map[string]*keyHandle
}

type keyHandle struct {
	kid        string
	key        *ecdsa.PrivateKey
	joseSigner jose.Signer
	retireAt   time.Time
}

// NewKeyRingSigner creates a signer from a ring snapshot.
func NewKeyRingSigner(data *RingData, opts SignerOptions) (*KeyRingSigner, error) {
	opts = normalizeOptions(opts)
	if opts.Clock == nil {
		opts.Clock = func() time.Time { return time.Now().UTC() }
	}
	st, err := buildRingState(data)
	if err != nil {
		return nil, err
	}
	return &KeyRingSigner{
		state: st,
		opts:  opts,
		clock: opts.Clock,
	}, nil
}

func buildRingState(data *RingData) (*ringState, error) {
	if err := data.Validate(); err != nil {
		return nil, err
	}
	st := &ringState{data: data, handles: make(map[string]*keyHandle, len(data.Keys))}
	for i := range data.Keys {
		k := &data.Keys[i]
		key, err := parsePrivateKey(k.PEM)
		if err != nil {
			return nil, fmt.Errorf("jwt: build signer for key %q: %w", k.Kid, err)
		}
		signingKey := jose.SigningKey{
			Algorithm: jose.ES256,
			Key: jose.JSONWebKey{
				Key:       key,
				KeyID:     k.Kid,
				Algorithm: string(jose.ES256),
				Use:       "sig",
			},
		}
		js, err := jose.NewSigner(signingKey, (&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			return nil, fmt.Errorf("jwt: create signer for key %q: %w", k.Kid, err)
		}
		h := &keyHandle{kid: k.Kid, key: key, joseSigner: js, retireAt: k.RetireAt}
		st.handles[k.Kid] = h
		if k.Kid == data.ActiveKID {
			st.active = h
		}
	}
	if st.active == nil {
		return nil, fmt.Errorf("jwt: active key %q has no usable signer", data.ActiveKID)
	}
	return st, nil
}

// SetLoader wires a store-backed ring loader and the minimum interval between
// reload attempts. Interval <= 0 disables throttling (reload on every use).
func (s *KeyRingSigner) SetLoader(loader RingLoader, interval time.Duration) {
	s.loader = loader
	s.reloadEvery = interval
}

// Refresh reloads the ring from the loader and swaps it in. If the loader
// fails the previous ring stays in service (a transient DB error must not
// break task signing or the JWKS endpoint).
func (s *KeyRingSigner) Refresh() error {
	if s.loader == nil {
		return nil
	}
	data, err := s.loader()
	if err != nil {
		return err
	}
	return s.ReplaceData(data)
}

// ReplaceData swaps the active ring snapshot.
func (s *KeyRingSigner) ReplaceData(data *RingData) error {
	st, err := buildRingState(data)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.state = st
	s.mu.Unlock()
	return nil
}

// maybeReload picks up a ring rotated by another node/process at most once per
// reloadEvery. Failures are swallowed here: Refresh is the explicit path that
// reports them, and the in-memory ring remains correct.
func (s *KeyRingSigner) maybeReload() {
	if s.loader == nil {
		return
	}
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	now := s.clock()
	if s.reloadEvery > 0 && !s.lastLoad.IsZero() && now.Sub(s.lastLoad) < s.reloadEvery {
		return
	}
	s.lastLoad = now
	if err := s.Refresh(); err != nil {
		// Keep serving the current ring; the next interval retries.
		_ = err
	}
}

// KeyID returns the kid of the active signing key.
func (s *KeyRingSigner) KeyID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.active.kid
}

// Sign mints a task JWT with the active ring key and the per-project stable
// issuer.
func (s *KeyRingSigner) Sign(info TaskInfo) (string, error) {
	s.maybeReload()

	s.mu.RLock()
	active := s.state.active
	opts := s.opts
	s.mu.RUnlock()

	return mintTaskJWT(active.joseSigner, opts, s.clock(), info)
}

// JWKS serializes the keys that are currently published for verification:
// the active key plus rotated-out keys whose retention deadline has not passed.
func (s *KeyRingSigner) JWKS() ([]byte, error) {
	s.maybeReload()

	now := s.clock()
	s.mu.RLock()
	defer s.mu.RUnlock()

	keys := make([]jose.JSONWebKey, 0, len(s.state.data.Keys))
	for i := range s.state.data.Keys {
		k := &s.state.data.Keys[i]
		if !k.RetireAt.IsZero() && !k.RetireAt.After(now) {
			continue
		}
		h := s.state.handles[k.Kid]
		if h == nil {
			continue
		}
		keys = append(keys, jose.JSONWebKey{
			Key:       &h.key.PublicKey,
			KeyID:     k.Kid,
			Algorithm: string(jose.ES256),
			Use:       "sig",
		})
	}
	if len(keys) == 0 {
		return nil, errors.New("jwt: JWKS has no publishable keys")
	}
	return json.Marshal(jose.JSONWebKeySet{Keys: keys})
}

// Rotate rotates the in-process ring immediately (used by tests and by
// embedders that do not persist through util). For production rotation use
// util.RotateJWTSigningKey, which persists the ring and lets all nodes reload.
func (s *KeyRingSigner) Rotate(retention time.Duration) (*RingData, error) {
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()

	next, err := RotateRingData(s.state.data, retention, now)
	if err != nil {
		return nil, err
	}
	st, err := buildRingState(next)
	if err != nil {
		return nil, err
	}
	s.state = st
	return next, nil
}

// PublishableKids returns the kids currently served by JWKS at now; it is a
// test/inspection helper.
func (s *KeyRingSigner) PublishableKids() []string {
	now := s.clock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	kids := make([]string, 0, len(s.state.data.Keys))
	for i := range s.state.data.Keys {
		k := &s.state.data.Keys[i]
		if !k.RetireAt.IsZero() && !k.RetireAt.After(now) {
			continue
		}
		kids = append(kids, k.Kid)
	}
	return kids
}

// normalizeOptions applies the shared TTL defaults/clamping.
func normalizeOptions(opts SignerOptions) SignerOptions {
	if opts.MaxTTL <= 0 {
		opts.MaxTTL = defaultTTL
	}
	if opts.DefaultTTL <= 0 {
		opts.DefaultTTL = defaultTTL
	}
	if opts.DefaultTTL > opts.MaxTTL {
		opts.DefaultTTL = opts.MaxTTL
	}
	return opts
}

// mintTaskJWT builds and serializes the compact JWS for one task. It is the
// single issuance path shared by the single-key constructor and the ring
// signer, so claims and timing can never diverge between them.
func mintTaskJWT(signer jose.Signer, opts SignerOptions, now time.Time, info TaskInfo) (string, error) {
	jti, err := randomJTI()
	if err != nil {
		return "", err
	}

	ttl := opts.DefaultTTL
	if info.TTL > 0 {
		ttl = info.TTL
	}
	if opts.MaxTTL > 0 && ttl > opts.MaxTTL {
		ttl = opts.MaxTTL
	}

	claims := TaskClaims{
		Issuer:    ProjectIssuer(opts.Issuer, info.ProjectID),
		Audience:  info.Audience,
		Subject:   fmt.Sprintf("task:%d", info.TaskID),
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
		JWTID:     jti,

		TaskID:     info.TaskID,
		ProjectID:  info.ProjectID,
		TemplateID: info.TemplateID,
		UserID:     info.UserID,
	}

	return josejwt.Signed(signer).Claims(claims).Serialize()
}
