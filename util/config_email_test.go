package util

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigType_EmailAuthMode(t *testing.T) {
	tests := []struct {
		name   string
		config *ConfigType
		want   EmailAuthType
	}{
		{
			name:   "explicit password",
			config: &ConfigType{EmailAuth: EmailAuthPassword},
			want:   EmailAuthPassword,
		},
		{
			name:   "explicit anonymous",
			config: &ConfigType{EmailAuth: EmailAuthAnonymous},
			want:   EmailAuthAnonymous,
		},
		{
			name:   "explicit none",
			config: &ConfigType{EmailAuth: EmailAuthNone},
			want:   EmailAuthNone,
		},
		{
			name:   "legacy empty auth with email_secure true resolves to password",
			config: &ConfigType{EmailAuth: "", EmailSecure: true},
			want:   EmailAuthPassword,
		},
		{
			name:   "legacy empty auth with email_secure false resolves to none",
			config: &ConfigType{EmailAuth: "", EmailSecure: false},
			want:   EmailAuthNone,
		},
		{
			name:   "explicit mode overrides legacy email_secure flag",
			config: &ConfigType{EmailAuth: EmailAuthAnonymous, EmailSecure: true, EmailUsername: "u", EmailPassword: "p"},
			want:   EmailAuthAnonymous,
		},
		{
			name:   "missing username with legacy secure still resolves to password, validation then fails",
			config: &ConfigType{EmailAuth: "", EmailSecure: true, EmailUsername: "", EmailPassword: ""},
			want:   EmailAuthPassword,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.config.EmailAuthMode())
		})
	}
}

func TestValidateEmailConfig(t *testing.T) {
	// A distinctive secret value lets us prove error messages never carry the
	// configured credential without mistaking the word "password" for a leak.
	const secretValue = "x9Q7-leaked-marker"

	tests := []struct {
		name    string
		config  *ConfigType
		wantErr bool
		errText string
	}{
		{
			name: "password mode with credentials is valid",
			config: &ConfigType{
				EmailAuth:     EmailAuthPassword,
				EmailUsername: "user",
				EmailPassword: secretValue,
			},
		},
		{
			name: "password mode without username is rejected",
			config: &ConfigType{
				EmailAuth:     EmailAuthPassword,
				EmailUsername: "",
				EmailPassword: secretValue,
			},
			wantErr: true,
			errText: "email_username",
		},
		{
			name: "password mode without password is rejected",
			config: &ConfigType{
				EmailAuth:     EmailAuthPassword,
				EmailUsername: "user",
				EmailPassword: "",
			},
			wantErr: true,
			errText: "email_password",
		},
		{
			name: "anonymous mode without credentials is valid",
			config: &ConfigType{
				EmailAuth: EmailAuthAnonymous,
			},
		},
		{
			name: "anonymous mode with credentials is valid but warns elsewhere",
			config: &ConfigType{
				EmailAuth:     EmailAuthAnonymous,
				EmailUsername: "user",
				EmailPassword: secretValue,
			},
		},
		{
			name: "none mode is valid",
			config: &ConfigType{
				EmailAuth: EmailAuthNone,
			},
		},
		{
			name: "unknown explicit mode is rejected",
			config: &ConfigType{
				EmailAuth: "bogus",
			},
			wantErr: true,
			errText: "not valid",
		},
		{
			name: "legacy secure without credentials is rejected, not downgraded",
			config: &ConfigType{
				EmailAuth:   "",
				EmailSecure: true,
			},
			wantErr: true,
			errText: "email_auth \"password\"",
		},
		{
			name: "legacy insecure config stays valid",
			config: &ConfigType{
				EmailAuth:   "",
				EmailSecure: false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateEmailConfig(tt.config)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errText)
				// Errors must never carry credential material.
				assert.NotContains(t, err.Error(), secretValue)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestEmailWarnings(t *testing.T) {
	previous := Config
	t.Cleanup(func() { Config = previous })

	t.Run("legacy implicit selection warns", func(t *testing.T) {
		Config = &ConfigType{EmailAuth: "", EmailSecure: false}
		warnings := EmailWarnings()
		assert.Contains(t, joinWarnings(warnings), "email_auth is not set")
		assert.Contains(t, joinWarnings(warnings), "unencrypted")
	})

	t.Run("explicit anonymous stays quiet about legacy mode", func(t *testing.T) {
		Config = &ConfigType{EmailAuth: EmailAuthAnonymous}
		assert.Empty(t, EmailWarnings())
	})

	t.Run("credentials in non-password mode warn but are not printed", func(t *testing.T) {
		Config = &ConfigType{
			EmailAuth:     EmailAuthAnonymous,
			EmailUsername: "user",
			EmailPassword: "super-secret",
		}
		warnings := EmailWarnings()
		joined := joinWarnings(warnings)
		assert.Contains(t, joined, "credentials are ignored")
		assert.NotContains(t, joined, "super-secret")
	})

	t.Run("explicit none warns about plaintext", func(t *testing.T) {
		Config = &ConfigType{EmailAuth: EmailAuthNone}
		assert.Contains(t, joinWarnings(EmailWarnings()), "unencrypted")
	})

	t.Run("password mode with credentials produces no warnings", func(t *testing.T) {
		Config = &ConfigType{
			EmailAuth:     EmailAuthPassword,
			EmailUsername: "user",
			EmailPassword: "pass",
		}
		assert.Empty(t, EmailWarnings())
	})
}

func TestEmailAuth_EnvironmentLoading(t *testing.T) {
	previous := Config
	t.Cleanup(func() { Config = previous })

	t.Setenv("SEMAPHORE_EMAIL_AUTH", "anonymous")

	Config = NewConfigType()
	loadConfigEnvironment()

	assert.Equal(t, EmailAuthAnonymous, Config.EmailAuth)
	assert.Equal(t, EmailAuthAnonymous, Config.EmailAuthMode())
}

func TestEmailAuth_RuleTagAcceptsKnownModes(t *testing.T) {
	field, ok := reflect.TypeOf(ConfigType{}).FieldByName("EmailAuth")
	require.True(t, ok)
	assert.Equal(t, "^(|password|anonymous|none)$", field.Tag.Get("rule"))
	assert.Equal(t, "SEMAPHORE_EMAIL_AUTH", field.Tag.Get("env"))
	assert.Equal(t, "email_auth,omitempty", field.Tag.Get("json"))
}

func joinWarnings(warnings []string) string {
	joined := ""
	for _, w := range warnings {
		joined += w + "\n"
	}
	return joined
}
