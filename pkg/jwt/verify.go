package jwt

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
)

// Verification failures are sentinel-wrapped so callers (and tests) can use
// errors.Is to distinguish the rejection reason.
var (
	// ErrInvalidToken covers malformed tokens, unsupported algorithms and
	// structural problems.
	ErrInvalidToken = errors.New("jwt: invalid task token")
	// ErrUnknownKeyID means the JWS kid is not published in the JWKS (for
	// example a token signed by a rotated-out or attacker key).
	ErrUnknownKeyID = errors.New("jwt: signing key not found in JWKS")
	// ErrSignature means cryptographic signature verification failed.
	ErrSignature = errors.New("jwt: signature verification failed")
	// ErrExpired means exp (minus leeway) is in the past.
	ErrExpired = errors.New("jwt: token expired")
	// ErrNotYetValid means nbf/iat (plus leeway) is in the future.
	ErrNotYetValid = errors.New("jwt: token not valid yet")
	// ErrInvalidIssuer means iss is not one of the allowed per-project
	// issuers (including a forged or bare global issuer).
	ErrInvalidIssuer = errors.New("jwt: issuer not allowed")
	// ErrInvalidAudience means the expected audience is absent from aud.
	ErrInvalidAudience = errors.New("jwt: audience not allowed")
	// ErrProjectMismatch means the project id encoded in iss disagrees with
	// the project_id claim.
	ErrProjectMismatch = errors.New("jwt: issuer project and project_id claim disagree")
	// ErrMissingClaim means a required task claim is absent or zero.
	ErrMissingClaim = errors.New("jwt: required task claim missing")
)

// VerifyOptions binds a Verifier to the project(s) it is allowed to consume.
type VerifyOptions struct {
	// ExpectedIssuer is the exact required iss. For a project-scoped verifier
	// use ProjectIssuer(base, projectID). When set it takes precedence over
	// AllowedIssuers and ExpectedProjectID.
	ExpectedIssuer string
	// AllowedIssuers accepts any of the listed issuers; use this for one
	// verifier consuming several projects of the same instance.
	AllowedIssuers []string
	// IssuerBase + ExpectedProjectID are a convenience alternative to
	// ExpectedIssuer: the required issuer is ProjectIssuer(IssuerBase,
	// ExpectedProjectID).
	IssuerBase        string
	ExpectedProjectID int
	// ExpectedAudience, when non-empty, must appear in the token aud claim.
	ExpectedAudience string
	// Clock defaults to time.Now (UTC).
	Clock func() time.Time
	// Leeway is allowed clock skew for exp/nbf/iat checks.
	Leeway time.Duration
}

// Verifier verifies task JWTs against a JWKS document — the same bytes served
// by Semaphore at /.well-known/jwks.json — and enforces the per-project
// issuer and the task claims. It is the verification counterpart of
// KeyRingSigner: both use TaskClaims and ProjectIssuer, so issuance and
// verification cannot drift apart.
type Verifier struct {
	jwks jose.JSONWebKeySet
	opts VerifyOptions
}

// NewVerifier parses a JWKS document and builds a Verifier.
func NewVerifier(jwksBytes []byte, opts VerifyOptions) (*Verifier, error) {
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(jwksBytes, &set); err != nil {
		return nil, fmt.Errorf("jwt: parse JWKS: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("jwt: JWKS contains no keys")
	}
	if opts.Clock == nil {
		opts.Clock = func() time.Time { return time.Now().UTC() }
	}
	if opts.ExpectedIssuer == "" && len(opts.AllowedIssuers) == 0 && opts.ExpectedProjectID > 0 {
		opts.ExpectedIssuer = ProjectIssuer(opts.IssuerBase, opts.ExpectedProjectID)
	}
	return &Verifier{jwks: set, opts: opts}, nil
}

// VerifyJWKS is a convenience wrapper: parse jwksBytes and verify token.
func VerifyJWKS(token string, jwksBytes []byte, opts VerifyOptions) (*TaskClaims, error) {
	v, err := NewVerifier(jwksBytes, opts)
	if err != nil {
		return nil, err
	}
	return v.Verify(token)
}

// Verify checks the signature against the JWKS key selected by the JWS kid,
// then validates time bounds, issuer, audience and task-claim consistency.
func (v *Verifier) Verify(token string) (*TaskClaims, error) {
	parsed, err := josejwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if len(parsed.Headers) != 1 {
		return nil, fmt.Errorf("%w: expected exactly one signature", ErrInvalidToken)
	}
	header := parsed.Headers[0]
	if header.Algorithm != string(jose.ES256) {
		return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidToken, header.Algorithm)
	}

	jwk := findJWK(&v.jwks, header.KeyID)
	if jwk == nil {
		return nil, fmt.Errorf("%w: kid %q", ErrUnknownKeyID, header.KeyID)
	}
	if jwk.Algorithm != "" && jwk.Algorithm != string(jose.ES256) {
		return nil, fmt.Errorf("%w: JWK %q advertises alg %q", ErrInvalidToken, header.KeyID, jwk.Algorithm)
	}

	var claims TaskClaims
	if err := parsed.Claims(jwk, &claims); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignature, err)
	}

	if err := v.validateClaims(&claims); err != nil {
		return nil, err
	}
	return &claims, nil
}

func (v *Verifier) validateClaims(c *TaskClaims) error {
	now := v.opts.Clock()
	leeway := v.opts.Leeway

	// Time bounds. exp is mandatory for task tokens.
	if c.ExpiresAt <= 0 {
		return fmt.Errorf("%w: exp", ErrMissingClaim)
	}
	if !time.Unix(c.ExpiresAt, 0).Add(leeway).After(now) {
		return fmt.Errorf("%w: exp=%d now=%s", ErrExpired, c.ExpiresAt, now.Format(time.RFC3339))
	}
	if c.NotBefore > 0 && time.Unix(c.NotBefore, 0).Add(-leeway).After(now) {
		return fmt.Errorf("%w: nbf=%d", ErrNotYetValid, c.NotBefore)
	}
	if c.IssuedAt > 0 && time.Unix(c.IssuedAt, 0).Add(-leeway).After(now) {
		return fmt.Errorf("%w: iat=%d", ErrNotYetValid, c.IssuedAt)
	}

	// Required task identity claims.
	if c.TaskID <= 0 {
		return fmt.Errorf("%w: task_id", ErrMissingClaim)
	}
	if c.ProjectID <= 0 {
		return fmt.Errorf("%w: project_id", ErrMissingClaim)
	}
	if want := fmt.Sprintf("task:%d", c.TaskID); c.Subject != want {
		return fmt.Errorf("%w: sub %q does not match task_id %d", ErrInvalidToken, c.Subject, c.TaskID)
	}

	// Issuer binding: exact expected issuer, or membership in the allowed set.
	switch {
	case v.opts.ExpectedIssuer != "":
		if c.Issuer != v.opts.ExpectedIssuer {
			return fmt.Errorf("%w: got %q want %q", ErrInvalidIssuer, c.Issuer, v.opts.ExpectedIssuer)
		}
	case len(v.opts.AllowedIssuers) > 0:
		if !slices.Contains(v.opts.AllowedIssuers, c.Issuer) {
			return fmt.Errorf("%w: %q not in allowed issuers", ErrInvalidIssuer, c.Issuer)
		}
	default:
		// No issuer policy configured: still require a non-empty per-project
		// issuer so a token with the legacy omitted iss cannot pass silently.
		if c.Issuer == "" {
			return fmt.Errorf("%w: empty iss", ErrInvalidIssuer)
		}
	}

	// The project encoded in the stable issuer must agree with project_id.
	// This is the check that makes the issuer a verifiable source identity
	// rather than a free-form string.
	if issuerProject, ok := ParseProjectIssuer(c.Issuer); ok {
		if issuerProject != c.ProjectID {
			return fmt.Errorf("%w: iss project %d, project_id %d", ErrProjectMismatch, issuerProject, c.ProjectID)
		}
	} else if v.opts.ExpectedIssuer == "" && len(v.opts.AllowedIssuers) == 0 {
		return fmt.Errorf("%w: issuer %q is not a per-project issuer", ErrInvalidIssuer, c.Issuer)
	}

	// Audience binding.
	if v.opts.ExpectedAudience != "" && !slices.Contains(c.Audience, v.opts.ExpectedAudience) {
		return fmt.Errorf("%w: %q not in %v", ErrInvalidAudience, v.opts.ExpectedAudience, []string(c.Audience))
	}

	return nil
}

func findJWK(set *jose.JSONWebKeySet, kid string) *jose.JSONWebKey {
	for i := range set.Keys {
		if set.Keys[i].KeyID == kid {
			return &set.Keys[i]
		}
	}
	// A token without kid can only be verified against a single-key set;
	// multi-key rings require the kid to select the rotation key.
	if kid == "" && len(set.Keys) == 1 {
		return &set.Keys[0]
	}
	return nil
}
