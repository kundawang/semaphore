package util

import (
	"errors"
	"fmt"
)

// EmailAuthMode resolves the effective SMTP authentication mode.
//
// An explicit email_auth value always wins. When email_auth is empty the mode
// is inferred from the legacy settings so existing configurations keep working:
//   - email_secure=true  -> password (credentials are mandatory)
//   - email_secure=false -> none (the legacy unencrypted, unauthenticated path)
//
// The anonymous mode can never be reached without an explicit email_auth
// setting, so a missing username or password cannot silently drop a sender
// into unauthenticated delivery.
func (conf *ConfigType) EmailAuthMode() EmailAuthType {
	switch conf.EmailAuth {
	case EmailAuthPassword, EmailAuthAnonymous, EmailAuthNone:
		return conf.EmailAuth
	case "":
		if conf.EmailSecure {
			return EmailAuthPassword
		}
		return EmailAuthNone
	default:
		// Unreachable once the rule-tag validation in validateConfig() passed.
		return conf.EmailAuth
	}
}

// validateEmailConfig checks the cross-field constraints the struct rule tags
// cannot express. Credential values never appear in returned errors.
func validateEmailConfig(conf *ConfigType) error {
	if conf.EmailAuth != "" {
		switch conf.EmailAuth {
		case EmailAuthPassword, EmailAuthAnonymous, EmailAuthNone:
		default:
			return fmt.Errorf(
				"email_auth %q is not valid, use one of: %s, %s, %s",
				conf.EmailAuth, EmailAuthPassword, EmailAuthAnonymous, EmailAuthNone,
			)
		}
	}

	switch conf.EmailAuthMode() {
	case EmailAuthPassword:
		if conf.EmailUsername == "" || conf.EmailPassword == "" {
			return errors.New(
				"email_auth \"password\" requires both email_username and email_password to be set; " +
					"set them, or choose email_auth \"anonymous\" for an encrypted relay without authentication",
			)
		}
	}

	return nil
}

// EmailWarnings returns the non-fatal findings of the e-mail configuration,
// for the server to log at startup. It never includes credential values.
func EmailWarnings() []string {
	var warnings []string

	if Config.EmailAuth == "" {
		warnings = append(warnings,
			"email_auth is not set; inferring the SMTP authentication mode from email_secure is deprecated, "+
				"set email_auth explicitly to \"password\", \"anonymous\" or \"none\"")
	}

	if Config.EmailAuthMode() != EmailAuthPassword && (Config.EmailUsername != "" || Config.EmailPassword != "") {
		warnings = append(warnings,
			"email_username/email_password are configured but the effective email_auth mode does not authenticate; "+
				"the credentials are ignored and never sent")
	}

	if Config.EmailAuthMode() == EmailAuthNone {
		warnings = append(warnings,
			"email_auth \"none\" sends mail over an unencrypted connection without authentication; "+
				"use \"password\" or \"anonymous\" unless the relay is on a trusted network")
	}

	return warnings
}
