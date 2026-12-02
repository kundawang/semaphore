package util

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOperatorEnvVarRule verifies the rule tag on ConfigType.OperatorEnvVar
// itself (the tag is what ConfigInit's validateConfig enforces at startup):
// empty disables the optional feature; valid POSIX env var names pass; names
// that cannot be used as a process environment variable are rejected.
func TestOperatorEnvVarRule(t *testing.T) {
	field, ok := reflect.TypeOf(ConfigType{}).FieldByName("OperatorEnvVar")
	require.True(t, ok, "OperatorEnvVar must exist on ConfigType")

	rule := field.Tag.Get("rule")
	require.NotEmpty(t, rule)

	re, err := regexp.Compile(rule)
	require.NoError(t, err)

	valid := []string{
		"",                   // unset => feature disabled
		"OPERATOR",           // conventional uppercase name
		"SEMAPHORE_OPERATOR", // namespaced name
		"AUDIT_OPERATOR",
		"_OPERATOR", // leading underscore
		"operator1", // digits after the first character
		"X",
		"a_b_c_1",
	}
	invalid := []string{
		"1OPERATOR",      // starts with a digit
		"OPERATOR-NAME",  // hyphen is not allowed
		"OPERATOR NAME",  // whitespace
		"OPERATOR=alice", // assignment syntax is a value, not a name
		"OPERATOR.PROD",  // dot
		"OPERATOR/ALICE", // slash
		"OPÉRATEUR",      // non-ASCII letter
		"OPERATOR$",      // punctuation
	}

	for _, name := range valid {
		assert.Truef(t, re.MatchString(name), "expected %q to be accepted by rule %q", name, rule)
	}
	for _, name := range invalid {
		assert.Falsef(t, re.MatchString(name), "expected %q to be rejected by rule %q", name, rule)
	}
}

// TestOperatorEnvVarEnvTag pins the environment variable binding used by
// loadConfigEnvironment and documented in the configuration reference.
func TestOperatorEnvVarEnvTag(t *testing.T) {
	field, ok := reflect.TypeOf(ConfigType{}).FieldByName("OperatorEnvVar")
	require.True(t, ok)
	envTag := field.Tag.Get("env")
	assert.Equal(t, "SEMAPHORE_OPERATOR_ENV_VAR", envTag)
	jsonName, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	assert.Equal(t, "operator_env_var", jsonName)
}
