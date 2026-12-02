package jwt

import (
	"encoding/json"
	"strings"
	"time"
)

// Audience encodes the JWT "aud" claim. Per RFC 7519 §4.1.3 the value may be
// either a single string or a JSON array of strings. If we have only one audience,
// we encode it as a string, otherwise as an array. An empty audience is encoded as JSON null.
type Audience []string

// MarshalJSON implements json.Marshaler.
func (a Audience) MarshalJSON() ([]byte, error) {
	switch len(a) {
	case 0:
		return []byte("null"), nil
	case 1:
		return json.Marshal(a[0])
	default:
		return json.Marshal([]string(a))
	}
}

// IsZero lets `omitempty` skip an empty audience claim.
func (a Audience) IsZero() bool { return len(a) == 0 }

// UnmarshalJSON accepts both the RFC 7519 forms of "aud": a single JSON
// string and an array of strings (and null). Without it, unmarshalling a
// token with one audience into TaskClaims fails because the named slice type
// does not accept a JSON string.
func (a *Audience) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = Audience{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = Audience(many)
	return nil
}

// TaskClaims is the JWT payload issued by Semaphore for a single task run.
//
// The claims intentionally carry identifiers only: the per-project stable
// issuer (see ProjectIssuer), the per-run subject, and the immutable
// project/template/task/user ids. Project or template display names, signing
// keys and task-private parameters (extra vars, survey values, secrets) are
// never placed in the token: names change and the token is handed to external
// verifiers such as Vault/OpenBao and cloud STS.
type TaskClaims struct {
	// Registered claims. Issuer is the stable per-project identifier built by
	// ProjectIssuer from SignerOptions.Issuer and ProjectID.
	Issuer    string   `json:"iss,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	Audience  Audience `json:"aud,omitempty"`
	ExpiresAt int64    `json:"exp,omitempty"`
	NotBefore int64    `json:"nbf,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	JWTID     string   `json:"jti,omitempty"`

	// Semaphore-specific verifiable task claims. They let a verifier bind the
	// token to the exact project/template/task run; the Verifier cross-checks
	// ProjectID against the project encoded in Issuer and Subject against
	// TaskID.
	TaskID     int  `json:"task_id"`
	ProjectID  int  `json:"project_id"`
	TemplateID int  `json:"template_id"`
	UserID     *int `json:"user_id,omitempty"`
}

// TaskInfo bundles the data needed to mint a TaskClaims set.
type TaskInfo struct {
	TaskID     int
	ProjectID  int
	TemplateID int
	UserID     *int

	Audience Audience
	TTL      time.Duration
}

// SignerOptions controls token issuance defaults.
type SignerOptions struct {
	// Issuer is the instance-level issuer base (the jwt.issuer config, or the
	// public web root when that is empty). The actual iss of every token is
	// ProjectIssuer(Issuer, TaskInfo.ProjectID), so it is stable per project
	// and survives project renames. An empty base selects the built-in
	// semaphore:project:<id> issuer.
	Issuer string
	// DefaultTTL is used when TaskInfo.TTL is unset.
	DefaultTTL time.Duration
	// MaxTTL clamps every requested TTL.
	MaxTTL time.Duration
	// Clock returns the current time; defaults to time.Now (UTC). Test-only
	// injection point for deterministic token fixtures.
	Clock func() time.Time
}
