package util

import (
	"encoding/json"
	"reflect"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func reflectTypeField(value any, name string) (reflect.StructField, bool) {
	return reflect.TypeOf(value).FieldByName(name)
}

func TestEmailAuth_JSONRoundTrip(t *testing.T) {
	for _, mode := range []EmailAuthType{EmailAuthPassword, EmailAuthAnonymous, EmailAuthNone, ""} {
		t.Run(string(mode), func(t *testing.T) {
			cfg := NewConfigType()
			cfg.EmailAuth = mode

			raw, err := json.Marshal(cfg)
			require.NoError(t, err)

			decoded := NewConfigType()
			require.NoError(t, json.Unmarshal(raw, decoded))
			assert.Equal(t, mode, decoded.EmailAuth)
		})
	}
}

// TestEmailAuth_RuleAcceptsAndRejects proves the struct rule tag admits the
// documented modes and rejects anything else, which is the first gate the
// startup validation runs.
func TestEmailAuth_RuleAcceptsAndRejects(t *testing.T) {
	field, ok := reflectTypeField(ConfigType{}, "EmailAuth")
	require.True(t, ok)
	rule := field.Tag.Get("rule")
	require.NotEmpty(t, rule)

	matcher := regexp.MustCompile(rule)
	for _, accepted := range []string{"", "password", "anonymous", "none"} {
		assert.True(t, matcher.MatchString(accepted), "rule must accept %q", accepted)
	}
	for _, rejected := range []string{"kerberos", "PASSWORD", "anon", "password ", "none/anonymous"} {
		assert.False(t, matcher.MatchString(rejected), "rule must reject %q", rejected)
	}
}

// TestValidateEmailConfig_FullStartupSequence exercises the email-specific
// startup validation with realistic configurations.
func TestValidateEmailConfig_FullStartupSequence(t *testing.T) {
	t.Run("anonymous mode passes validation", func(t *testing.T) {
		cfg := NewConfigType()
		cfg.EmailAlert = true
		cfg.EmailAuth = EmailAuthAnonymous
		cfg.EmailHost = "relay.internal"
		require.NoError(t, validateEmailConfig(cfg))
		assert.Equal(t, EmailAuthAnonymous, cfg.EmailAuthMode())
	})

	t.Run("password mode with full credentials passes validation", func(t *testing.T) {
		cfg := NewConfigType()
		cfg.EmailAuth = EmailAuthPassword
		cfg.EmailUsername = "relay"
		cfg.EmailPassword = "secret"
		require.NoError(t, validateEmailConfig(cfg))
	})

	t.Run("legacy secure upgrade without credentials is rejected at startup", func(t *testing.T) {
		cfg := NewConfigType()
		cfg.EmailSecure = true
		err := validateEmailConfig(cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "email_username")
	})
}
