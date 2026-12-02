package util

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/semaphoreui/semaphore/pkg/jwt"
)

// OptionStore is the minimal interface required to load and persist the JWT
// signing key ring. db.Store satisfies this interface; using an interface here
// avoids an import cycle between util and db.
type OptionStore interface {
	GetOption(key string) (string, error)
	SetOption(key string, value string) error
}

const (
	// jwtSigningKeyOption is the legacy database option holding the
	// AES-GCM encrypted single ECDSA P-256 signing key PEM (pre-rotation
	// scheme). It is still read for upgrades and still re-encrypted by
	// `vault rekey`; new deployments and rotations use the ring option.
	jwtSigningKeyOption = "jwt_signing_key"

	// jwtSigningKeyRingOption holds the AES-GCM encrypted JSON jwt.RingData:
	// the active signing key plus the previous keys retained for the token
	// validity overlap window. This is the HA-safe rotation format: every
	// node loads the same ring and lazily reloads it after a rotation.
	jwtSigningKeyRingOption = "jwt_signing_keyring"

	// jwtRingReloadInterval bounds how often a running server re-reads the
	// ring option after a CLI rotation performed by another process/node.
	jwtRingReloadInterval = 15 * time.Second
)

// InitJWTSignerFromStore initialises the task JWT signer from the persisted
// key ring. It must be called once after the db.Store has been opened and
// after ConfigInit has run. When JWT issuance is disabled it returns nil.
func InitJWTSignerFromStore(store OptionStore) (singer jwt.Signer, err error) {
	if Config == nil || Config.JWT == nil || !Config.JWT.Enabled {
		return nil, nil
	}

	opts := jwtSignerOptions()

	ringData, err := loadJWTRingData(store)
	if err != nil {
		return nil, fmt.Errorf("jwt: could not load or create signing key ring: %w", err)
	}

	signer, err := jwt.NewKeyRingSigner(ringData, opts)
	if err != nil {
		return nil, fmt.Errorf("jwt: failed to initialise signer: %w", err)
	}

	// Pick up rings rotated by `semaphore vault rotate-jwt-key` (or by
	// another HA node's CLI) without a restart. A failed reload keeps the
	// current in-memory ring serving.
	signer.SetLoader(func() (*jwt.RingData, error) {
		return loadJWTRingData(store)
	}, jwtRingReloadInterval)

	return signer, nil
}

// jwtIssuerBase resolves the instance-level issuer base used to build the
// stable per-project issuers. Explicit jwt.issuer wins; otherwise the public
// web root (SEMAPHORE_WEB_ROOT / web_host) is used; an empty result makes
// pkg/jwt emit the stable semaphore:project:<id> URN.
func jwtIssuerBase() string {
	if Config != nil && Config.JWT != nil && strings.TrimSpace(Config.JWT.Issuer) != "" {
		return strings.TrimSpace(Config.JWT.Issuer)
	}
	if WebHostURL != nil && strings.TrimSpace(WebHostURL.String()) != "" {
		return WebHostURL.String()
	}
	return ""
}

// jwtSignerOptions builds SignerOptions from the current Config.
func jwtSignerOptions() jwt.SignerOptions {
	ttl := time.Hour
	if Config.JWT.DefaultTTL != "" {
		if parsed, err := time.ParseDuration(Config.JWT.DefaultTTL); err == nil {
			ttl = parsed
		} else {
			fmt.Fprintf(os.Stderr, "jwt: invalid jwt_default_ttl %q, falling back to 1h: %v\n", Config.JWT.DefaultTTL, err)
		}
	}

	maxTTL := 24 * time.Hour
	if Config.JWT.MaxTTL != "" {
		if parsed, err := time.ParseDuration(Config.JWT.MaxTTL); err == nil && parsed > 0 {
			maxTTL = parsed
		} else {
			fmt.Fprintf(os.Stderr, "jwt: invalid jwt_max_ttl %q, falling back to 24h: %v\n", Config.JWT.MaxTTL, err)
		}
	}

	return jwt.SignerOptions{
		Issuer:     jwtIssuerBase(),
		DefaultTTL: ttl,
		MaxTTL:     maxTTL,
	}
}

// jwtMaxTTL returns the configured maximum token lifetime, used as the
// default key-retention window after rotation.
func jwtMaxTTL() time.Duration {
	if Config != nil && Config.JWT != nil && Config.JWT.MaxTTL != "" {
		if parsed, err := time.ParseDuration(Config.JWT.MaxTTL); err == nil && parsed > 0 {
			return parsed
		}
	}
	return 24 * time.Hour
}

// JWTDefaultKeyRetention is the default overlap window for a rotated-out JWT
// signing key: the configured jwt.max_ttl (or 24h), since no task token may
// live longer than that.
func JWTDefaultKeyRetention() time.Duration { return jwtMaxTTL() }

// loadJWTRingData returns the persisted key ring. Resolution order:
//  1. the rotated ring option (authoritative once written);
//  2. the legacy single-key option, wrapped into a one-key ring (upgrade
//     path; the old key keeps signing until the first rotation persists a
//     ring);
//  3. nothing stored: generate a fresh ring and persist it.
func loadJWTRingData(store OptionStore) (*jwt.RingData, error) {
	if rawRing, err := store.GetOption(jwtSigningKeyRingOption); err != nil {
		return nil, fmt.Errorf("read key ring option: %w", err)
	} else if rawRing != "" {
		plain, err := Config.DecryptOption(rawRing)
		if err != nil {
			return nil, fmt.Errorf("decrypt key ring: %w", err)
		}
		var data jwt.RingData
		if err := json.Unmarshal(plain, &data); err != nil {
			return nil, fmt.Errorf("parse key ring: %w", err)
		}
		if err := data.Validate(); err != nil {
			return nil, fmt.Errorf("invalid key ring: %w", err)
		}
		return &data, nil
	}

	stored, err := store.GetOption(jwtSigningKeyOption)
	if err != nil {
		return nil, fmt.Errorf("read legacy signing key option: %w", err)
	}
	if stored != "" {
		pemBytes, err := decryptJWTKey(stored)
		if err != nil {
			return nil, err
		}
		data, err := jwt.NewRingDataFromPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("wrap legacy signing key: %w", err)
		}
		return data, nil
	}

	// First start: create the ring and persist it encrypted.
	pemBytes, err := jwt.GenerateKeyPEM()
	if err != nil {
		return nil, err
	}
	data, err := jwt.NewRingDataFromPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	if err := persistJWTRingData(store, data); err != nil {
		return nil, err
	}
	return data, nil
}

// persistJWTRingData encrypts and stores the ring snapshot.
func persistJWTRingData(store OptionStore, data *jwt.RingData) error {
	plain, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("marshal key ring: %w", err)
	}
	encrypted, err := Config.EncryptOption(plain)
	if err != nil {
		return fmt.Errorf("encrypt key ring: %w", err)
	}
	if err := store.SetOption(jwtSigningKeyRingOption, encrypted); err != nil {
		return fmt.Errorf("persist key ring: %w", err)
	}
	return nil
}

// RotateJWTSigningKey generates a new active signing key, retains the previous
// active key in the ring for retention (the overlap window for outstanding
// tokens), prunes expired keys, and persists the ring. It returns the new ring
// so callers can report the active kid and the published key count. All
// running nodes reload the ring lazily (see InitJWTSignerFromStore).
func RotateJWTSigningKey(store OptionStore, retention time.Duration) (*jwt.RingData, error) {
	data, err := loadJWTRingData(store)
	if err != nil {
		return nil, err
	}
	rotated, err := jwt.RotateRingData(data, retention, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("rotate key ring: %w", err)
	}
	if err := persistJWTRingData(store, rotated); err != nil {
		return nil, err
	}
	return rotated, nil
}

// CheckJWTSigningKey classifies the legacy stored JWT signing key for
// `vault check`: "" (none), "active:<id>", "rekey pending:<id>",
// "legacy (no id)", or "MISSING KEY <id>". Read-only.
func CheckJWTSigningKey(store OptionStore) (slot string, err error) {
	stored, err := store.GetOption(jwtSigningKeyOption)
	if err != nil {
		return "", fmt.Errorf("read jwt signing key option: %w", err)
	}
	if stored == "" {
		return "", nil
	}
	return Config.classifyOptionSecret(stored), nil
}

// CheckJWTSigningKeyRing reports the encryption slot and the JWT kids of the
// rotated ring option. It returns "" when no ring option is stored (the
// deployment still uses the legacy single key). Read-only; an unreadable ring
// is reported as a problem rather than hidden.
func CheckJWTSigningKeyRing(store OptionStore) (string, error) {
	stored, err := store.GetOption(jwtSigningKeyRingOption)
	if err != nil {
		return "", fmt.Errorf("read jwt key ring option: %w", err)
	}
	if stored == "" {
		return "", nil
	}
	slot := Config.classifyOptionSecret(stored)

	data, err := loadJWTRingData(store)
	if err != nil {
		return fmt.Sprintf("%s; ring unreadable: %v", slot, err), nil
	}
	publishable := 0
	for i := range data.Keys {
		k := &data.Keys[i]
		if k.RetireAt.IsZero() || k.RetireAt.After(time.Now().UTC()) {
			publishable++
		}
	}
	return fmt.Sprintf("%s; active jwt kid %s; %d key(s) stored, %d published",
		slot, data.ActiveKID, len(data.Keys), publishable), nil
}

// RekeyJWTSigningKey re-encrypts the stored JWT key material under the active
// option key (stamping its id). It covers both the legacy single-key option
// and the rotated ring option. It decrypts via the option keyset, the access
// fallback, and — when supplied — oldKey (the legacy `vault rekey --old-key`
// flow). No-op for an option that is absent or already encrypted unchanged.
func RekeyJWTSigningKey(store OptionStore, oldKey string) error {
	for _, option := range []string{jwtSigningKeyOption, jwtSigningKeyRingOption} {
		if err := rekeyJWTOption(store, option, oldKey); err != nil {
			return err
		}
	}
	return nil
}

func rekeyJWTOption(store OptionStore, option, oldKey string) error {
	stored, err := store.GetOption(option)
	if err != nil {
		return fmt.Errorf("read %s option: %w", option, err)
	}
	if stored == "" {
		return nil
	}

	plaintext, err := Config.DecryptOption(stored)
	if err != nil && oldKey != "" {
		_, ct, _ := parseEnvelope(stored)
		plaintext, err = DecryptAESGCM(ct, oldKey)
	}
	if err != nil {
		return fmt.Errorf("jwt: decrypt %s for rekey: %w", option, err)
	}

	reEncrypted, err := Config.EncryptOption(plaintext)
	if err != nil {
		return fmt.Errorf("jwt: re-encrypt %s: %w", option, err)
	}

	if reEncrypted == stored {
		return nil
	}

	if err := store.SetOption(option, reEncrypted); err != nil {
		return fmt.Errorf("jwt: persist re-encrypted %s: %w", option, err)
	}
	return nil
}

// decryptJWTKey reverses the legacy single-key encryption. It tries the
// option keyring and then the access keyring as a migration fallback, so a
// key written before the option/access split (encrypted with the access key)
// still loads.
func decryptJWTKey(stored string) ([]byte, error) {
	plaintext, err := Config.DecryptOption(stored)
	if err != nil {
		return nil, fmt.Errorf("jwt: decrypt signing key: %w", err)
	}
	return plaintext, nil
}
