# SMTP authentication modes (`email_auth`)

Why: company relays that admit senders by source IP support STARTTLS but offer no AUTH. The old
mailer always attempted AUTH whenever `email_secure=true`, so such relays rejected every message,
and the only unauthenticated path (`email_secure=false`) was plaintext.

## Modes (`util/config_email.go`, `util/mailer/mailer.go`)

`email_auth` / `SEMAPHORE_EMAIL_AUTH`, validated by rule `^(|password|anonymous|none)$`:

- `password` — STARTTLS or implicit TLS, then AUTH PLAIN/LOGIN. Both `email_username` and
  `email_password` are mandatory; startup (`validateEmailConfig` in `validateConfig()`) panics
  otherwise. Missing credentials can never fall through to an anonymous send.
- `anonymous` — STARTTLS or implicit TLS, no AUTH command ever. TLS is mandatory: if the server
  does not advertise STARTTLS (or the implicit-TLS handshake fails), the send fails and nothing
  is delivered in plaintext. Configured username/password are stripped from the `Options` and a
  startup warning says they are ignored.
- `none` — legacy unencrypted, unauthenticated behaviour. Logs a plaintext warning at startup.
- empty — legacy inference (`email_secure=true` → password, else none) with a deprecation
  warning. Anonymous mode is unreachable without an explicit setting.

## Guarantees

- One selection logic: task failure alerts (`services/tasks/alert.go sendMailAlert`) and the test
  notification (`SendProjectTestAlerts` → same method) both call `mailer.Send`, which reads
  `util.Config.EmailAuthMode()`.
- Error strings are fixed text wrapping the SMTP error (`%w`); they never interpolate username or
  password, and non-password modes never populate `Options.Username/Password`.
- No downgrade: STARTTLS absence/failure and implicit-TLS handshake failure abort before
  `MAIL FROM`; tests assert the DATA payload stays empty.
- `email_secure`/`email_tls` stay in the config for backward compatibility; `email_tls` still
  selects implicit vs STARTTLS.

## Tests

- `util/mailer/mailer_test.go` — fake SMTP server per capability profile (no Docker), incl.
  wrong-password, no-AUTH-server, plaintext-refusal and handshake-failure cases; error messages
  are asserted not to contain the secret.
- `util/mailer/send_test.go` — config → `Options` selection, legacy inference, nil-config guard.
- `util/config_email_test.go` / `config_email_integration_test.go` — mode resolution, startup
  validation, env loading, JSON round trip, rule tag.

## Docs

`docs/` is a separate gitignored clone and absent from a fresh worktree; run `task docs:gen` once
it is cloned. The generator already emits the `email_auth` row (verified to a scratch file).
`config.schema.yaml` was updated by hand.
