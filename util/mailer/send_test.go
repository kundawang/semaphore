package mailer

import (
	"context"
	"testing"

	"github.com/semaphoreui/semaphore/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withMailerConfig swaps the global util.Config for one test and restores it.
func withMailerConfig(t *testing.T, cfg *util.ConfigType) {
	t.Helper()
	previous := util.Config
	util.Config = cfg
	t.Cleanup(func() { util.Config = previous })
}

// TestOptionsFromConfig_ExplicitModes proves the single selection logic used
// by both task failure notifications and test notifications maps the
// configuration to the right SendMail options.
func TestOptionsFromConfig_ExplicitModes(t *testing.T) {
	tests := []struct {
		name      string
		auth      util.EmailAuthType
		implicit  bool
		wantMode  AuthMode
		wantTLS   bool
		wantCreds bool
	}{
		{"password + STARTTLS", util.EmailAuthPassword, false, AuthPassword, false, true},
		{"password + implicit TLS", util.EmailAuthPassword, true, AuthPassword, true, true},
		{"anonymous + STARTTLS", util.EmailAuthAnonymous, false, AuthAnonymous, false, false},
		{"anonymous + implicit TLS", util.EmailAuthAnonymous, true, AuthAnonymous, true, false},
		{"explicit none", util.EmailAuthNone, false, AuthNone, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := util.NewConfigType()
			cfg.EmailAuth = tt.auth
			cfg.EmailTls = tt.implicit
			cfg.EmailHost = "smtp.example.com"
			cfg.EmailPort = "587"
			cfg.EmailUsername = testUsername
			cfg.EmailPassword = testPassword
			cfg.EmailTlsMinVersion = "1.3"
			withMailerConfig(t, cfg)

			got := optionsFromConfig("from@example.com", "to@example.com", "subject", "body")

			assert.Equal(t, "smtp.example.com", got.Host)
			assert.Equal(t, "587", got.Port)
			assert.Equal(t, tt.wantMode, got.Mode)
			assert.Equal(t, tt.wantTLS, got.ImplicitTLS)
			assert.Equal(t, "1.3", got.TLSMinVersion)
			if tt.wantCreds {
				assert.Equal(t, testUsername, got.Username)
				assert.Equal(t, testPassword, got.Password)
			} else {
				// Non-password modes must never carry credentials into the
				// SMTP exchange, even if configured.
				assert.Empty(t, got.Username)
				assert.Empty(t, got.Password)
			}
		})
	}
}

// TestOptionsFromConfig_LegacyInference proves an upgraded installation
// without email_auth keeps the historical behaviour, and that anonymous mode
// is unreachable by accident.
func TestOptionsFromConfig_LegacyInference(t *testing.T) {
	t.Run("legacy email_secure=true infers password", func(t *testing.T) {
		cfg := util.NewConfigType()
		cfg.EmailSecure = true
		cfg.EmailUsername = testUsername
		cfg.EmailPassword = testPassword
		withMailerConfig(t, cfg)

		got := optionsFromConfig("f@example.com", "t@example.com", "s", "b")
		assert.Equal(t, AuthPassword, got.Mode)
		assert.Equal(t, testUsername, got.Username)
	})

	t.Run("legacy email_secure=false infers none, never anonymous", func(t *testing.T) {
		cfg := util.NewConfigType()
		cfg.EmailSecure = false
		withMailerConfig(t, cfg)

		got := optionsFromConfig("f@example.com", "t@example.com", "s", "b")
		assert.Equal(t, AuthNone, got.Mode)
	})

	t.Run("missing credentials cannot silently select anonymous", func(t *testing.T) {
		cfg := util.NewConfigType()
		cfg.EmailAuth = util.EmailAuthPassword
		// username/password deliberately empty; startup validation rejects this,
		// and the mode stays password rather than dropping to anonymous.
		withMailerConfig(t, cfg)

		got := optionsFromConfig("f@example.com", "t@example.com", "s", "b")
		assert.Equal(t, AuthPassword, got.Mode)
		assert.Empty(t, got.Username)
		assert.Empty(t, got.Password)
	})
}

// TestSend_NilConfigFailsCleanly guards a mis-initialised process without a
// panic.
func TestSend_NilConfigFailsCleanly(t *testing.T) {
	previous := util.Config
	t.Cleanup(func() { util.Config = previous })
	util.Config = nil

	err := Send("f@example.com", "t@example.com", "s", "b")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not initialised")
}

// TestSend_AnonymousEndToEnd proves the wrapper delivers through a mock
// STARTTLS relay without AUTH when the config selects anonymous mode. The
// client trusts the mock via a system-independent path: SendMail is invoked
// with the same options Send would build, plus the test RootCAs.
func TestSend_AnonymousEndToEnd(t *testing.T) {
	srv := newFakeSMTP(t, fakeSMTPCapabilities{startTLS: true})
	host, port := srv.hostPort(t)

	cfg := util.NewConfigType()
	cfg.EmailAuth = util.EmailAuthAnonymous
	cfg.EmailHost = host
	cfg.EmailPort = port
	cfg.EmailTlsMinVersion = "1.2"
	cfg.EmailUsername = testUsername
	cfg.EmailPassword = testPassword
	withMailerConfig(t, cfg)

	opts := optionsFromConfig("semaphore@example.com", "ops@example.com", "build failed", "<p>x</p>")
	opts.RootCAs = testRootPool(t, srv.tlsCert)

	require.NoError(t, SendMail(context.Background(), opts))

	got := srv.snapshot()
	assert.True(t, got.tlsUpgraded)
	assert.False(t, got.authObserved)
}
