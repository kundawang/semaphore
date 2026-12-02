# Task JWTs (the "OIDC ID tokens" plan)

Semaphore mints a short-lived signed JWT for every run of a template that opts in, hands it to
the playbook or script as `SEMAPHORE_JWT`, and publishes the verification key at
`/.well-known/jwks.json`, so a task can exchange the token for credentials at OpenBao / Vault /
cloud STS instead of holding a long-lived secret. The plan modelled GitLab CI ID tokens; what
shipped is a smaller design.

Status (2026-12-03): the reduced shape from 2026-09-27 still stands, with three additions for
multi-project consumption and key rotation:

1. **Per-project stable issuer.** `iss` is now `ProjectIssuer(base, projectID)` =
   `<jwt.issuer or web_host>/project/<project id>` (or the URN `semaphore:project:<id>` when no
   base is configured). The project id is the immutable primary key, so a rename leaves `iss`
   unchanged; two projects in one instance never share an issuer. The global `jwt.issuer` is now the
   *base*, not the literal `iss`.
2. **JWKS verifier.** `pkg/jwt/verify.go` adds `Verifier`/`VerifyJWKS`, which consumes the same
   JWKS bytes the endpoint serves, selects the key by JWS `kid` (ES256 only), checks
   exp/nbf/iat with optional leeway, binds `iss` to an exact/allow-list policy, checks `aud`,
   cross-checks the project id parsed from `iss` against `project_id`, and checks
   `sub == task:<task_id>`. Sentinel errors (`ErrInvalidIssuer`, `ErrProjectMismatch`,
   `ErrUnknownKeyID`, `ErrExpired`, …) support `errors.Is`. `Audience` gained `UnmarshalJSON` so
   a single-string `aud` round-trips through `TaskClaims`.
3. **Key ring + rotation.** The signer is now `KeyRingSigner` backed by `RingData`
   (`version/active_kid/keys[{kid,pem,created_at,retire_at}]`). New keys are generated on
   rotation; the previous active key stays in the ring and in the JWKS until
   `retire_at = rotation + retention` (default `jwt.max_ttl`, i.e. no token can outlive the
   overlap). Persistence is the encrypted DB option `jwt_signing_keyring` (encrypted with the
   option keyring exactly like the old key). `semaphore vault rotate-jwt-key [--retention d]`
   performs rotation; running nodes lazy-reload the ring from the store at most every 15s
   (`KeyRingSigner.SetLoader`), so HA nodes converge without restart. `vault check` reports the
   ring; `vault rekey` re-encrypts both the new ring option and the legacy `jwt_signing_key`.

The fixed-token acceptance/rejection matrix requested for the multi-project scenario lives in
`pkg/jwt/task_jwt_fixed_test.go` with committed fixed keys/tokens in
`pkg/jwt/task_jwt_fixtures_consts_test.go` (generated once by a throwaway generator kept in
`AGENTS/tmp/jwtgen`, which is gitignored). It covers two projects accepted by one shared
verifier and cross-rejected by project-scoped verifiers, rename invariance (and the absence of the
display name from the payload), old-key + new-key tokens accepted through the post-rotation JWKS
inside the window and the old key dropped after it, and rejection of bare-global-issuer,
issuer/`project_id` mismatch, unknown attacker kid, expired, tampered-signature and wrong-audience
tokens. Layered coverage: `pkg/jwt/*_test.go` (unit + fixed fixtures + race),
`util/jwt_ring_test.go` (persistence, two-node shared ring, legacy migration, rotation, rekey),
`api/jwks_ring_test.go` (HTTP JWKS → `Verifier`), plus a real binary + SQLite smoke
(`vault check` / twice `rotate-jwt-key` / `server` on :3199 serving 3 kids).

History: implemented in reduced shape in `7834ffb79`…`5f644c0bc` (2026-05-26..30), column
`project__template.jwt_params` from `db/sql/migrations/v2.18.6.sql`, first tag `v2.19.10`, present
on `2-19-stable`; docker-executor fix in PR #4194 (2026-09-04). Every deviation from the original
plan is listed below.

## Compatibility behaviour (2026-12-03 contract)

| Situation | Behaviour |
| --- | --- |
| Project renamed | `iss` is derived from the immutable project id, not the name; tokens minted before the rename verify unchanged. The project display name is never a claim, so there is nothing to migrate. Tests assert the payload contains neither old nor new name. |
| Existing deployment upgrades | The legacy encrypted `jwt_signing_key` option is read and wrapped into a one-key ring with the **same kid** (kid is a thumbprint of the public key), so JWKS keeps serving the same key and already-outstanding tokens still pass signature verification until `exp` (TTL is capped at `jwt.max_ttl`, default 24h; default 1h). New tokens carry the per-project `iss`; the old literal-global `iss` shape is no longer emitted by new code and is rejected by the strict `Verifier` when a per-project policy is configured. |
| Key rotation | `vault rotate-jwt-key` writes `jwt_signing_keyring` with the new active key and the old key `retire_at = now + retention` (flag or `jwt.max_ttl`). JWKS publishes active + unexpired-retirement keys; JWS `kid` selects the key. Old and new tokens both verify through one JWKS during the overlap. After `retire_at` the old key is omitted; tokens signed by it then fail with `ErrUnknownKeyID` (and in production their own `exp` has also passed by then, because retention ≥ max TTL). `--retention 0s` is a hard cut (old key dropped immediately). |
| HA / multiple nodes | The ring is one encrypted DB option shared by all nodes; each signer reloads it lazily (≤15s) on `Sign`/`JWKS` and keeps serving its in-memory ring if a reload fails. A rotation CLI run against the shared DB is therefore cluster-wide within the interval or after restart. No node-local key state. |
| Forged / confused issuer | A token with an `iss` outside the configured exact/allow-list is rejected (`ErrInvalidIssuer`); an `iss` whose project id differs from `project_id` is rejected (`ErrProjectMismatch`); a token from project B presented to a project-A verifier is an issuer mismatch; a token signed by a key absent from JWKS is `ErrUnknownKeyID`; bad signature/expiry/audience each have their own sentinel. |
| Claims hygiene | Claims are IDs and timing only: `iss` (per-project stable), `sub=task:<id>`, `aud`, `iat/nbf/exp`, `jti`, `task_id`, `project_id`, `template_id`, optional `user_id`. No signing material, no project/template names, no extra vars, survey values or other task-private parameters. |

⚠️ The external consumer (OpenBao/Vault JWT auth, STS) validates `iss` against its own bound
issuer(s). Because `iss` is now per-project, a single Vault JWT mount with one `bound_issuer`
cannot accept two projects' tokens as-is; the consumer needs a verifier/relay that accepts the
instance's issuer base + `/project/<id>` pattern (or the Semaphore `Verifier` library embedded
in a small exchange service). The repo's own `Verifier` is the reference implementation of that
policy and is what the fixed-token tests exercise; Semaphore itself does not consume these tokens
on an inbound route. The user guide page `docs/docs/admin-guide/security/jwt.md` still describes
the single global issuer and must be updated for the new `iss` format and the rotate command when
the docs clone is present (this snapshot has no `docs/` clone; `tools/clidocs` was run to
`/tmp` and the new command renders under `semaphore vaults rotate-jwt-key`).

## Decisions and why

- Signature is ES256 (ECDSA P-256) through `go-jose/v4`, not RS256 through `golang-jwt`
  (`e818991ef`): smaller keys and tokens, one dependency that also produces the JWKS.
- Key identity `kid` is the SHA-256 of the DER SubjectPublicKeyInfo, base64url raw — derived from
  material, not operator-chosen; the same value is in the JWS header and the JWK.
- One instance-wide key **ring** shared by all projects; per-project separation is carried by
  `iss` + `project_id`, not by per-project keys. This keeps the JWKS endpoint and the consumer
  setup single while making source attribution unambiguous. Per-project keys would multiply JWKS
  and rotation complexity without adding trust boundaries (all projects run on the same Semaphore
  control plane and the same task-signing trust).
- Claims carry IDs only (`4ff3a9def`): `iss` (now per-project), `sub = task:<id>`, `aud`,
  `iat`/`nbf`/`exp`, `jti`, `project_id`, `template_id`, `task_id`, `user_id` (omitted for
  schedules and integrations). Names, runner, git ref, schedule and integration IDs from the plan
  were dropped — names change and would break policies. Consumers scope on the issuer project /
  `project_id`/`template_id`; `sub` is per run, so it is not the stable policy key.
- One token per template (`jwt_params {enabled, audience[], ttl}`), not a list of named tokens
  with distinct audiences. Audience is capped at 32 entries; TTL must be positive and at most
  `jwt.max_ttl` (default 24h); empty TTL uses `jwt.default_ttl` (default 1h). The plan's cap of
  `min(task timeout, 15 min)` was not adopted.
- Remote runners receive the token inside `JobData.JWT` at dispatch (`api/runners/runners.go`),
  the plan's "simpler alternative"; there is no on-demand endpoint, so the TTL must also cover
  queue wait. Local tasks get it in `TaskRunner` before the `LocalJob` starts and
  `services/tasks/local_executor.go` exports the env variable.
- Only the JWKS endpoint exists; there is no `/.well-known/openid-configuration`. Vault/OpenBao
  `jwt` auth with `jwks_url` works; consumers that insist on OIDC discovery do not.
- No feature gate beyond `jwt.enabled`; the template form shows the JWT section only when
  `systemInfo.jwt.enabled`.
- A template with an invalid TTL or a signing failure fails the task rather than running without
  a token — a task that silently lacks its credential is harder to diagnose than a failed one.
- HA: every node builds its signer from the same DB ring at start and lazy-reloads rotations, so
  tokens from any node verify against the one JWKS. No globals added (the signer is injected
  through `TaskPool` and the router).

## Open, broken or deferred

- Rotation is CLI-only (`vault rotate-jwt-key`); there is no admin API/page, no scheduled
  rotation, and no automatic pruning of ring keys beyond the prune-on-next-rotation /
  JWKS-filter-by-`retire_at` behaviour. Retired keys remain in the encrypted option row until a
  later rotation prunes them.
- ⚠️ 2026-09-27 (still open): on a fresh HA cluster the ring is created lazily by whichever node
  starts first; two nodes racing on first start could each generate a ring and the last
  `SetOption` wins. The loser converges via the 15s reload (its `Sign`/`JWKS` also trigger a
  reload), but a short startup window may serve a key whose public half is not the persisted one.
  Not verified against a real two-node stand.
- No audit-log entry per issuance or rotation (rotation via CLI is visible in shell/operator
  logs but not in Semaphore's audit table); no masking rule for the token in task logs (the plan
  wanted both); not verified whether `SEMAPHORE_JWT` can leak through verbose Ansible output.
- `nbf` equals `iat`; no clock-skew allowance on the issuing side (the Verifier supports a
  `Leeway` for consumers/tests).
- The in-repo `Verifier` is a library/reference policy; no Semaphore endpoint verifies inbound
  task JWTs (they are outbound credentials). A built-in exchange/verification endpoint or OIDC
  discovery document remains undeferred product work.
- Named multi-token support, `sub` customisation, per-project keys and presets for
  Vault/AWS/GCP/Azure remain ideas only.
- PR #3719 ("JWT proxy authentication for reverse proxy setups", open) is a different feature —
  inbound user auth — and shares nothing with this issuer.

## Key files and references

- `pkg/jwt/issuer.go` (`ProjectIssuer`/`ParseProjectIssuer`), `pkg/jwt/claims.go` (`TaskClaims`,
  `Audience` marshal/unmarshal, `SignerOptions.Clock`), `pkg/jwt/signer.go` (interface, key
  generation/thumbprint, one-key compatibility constructor), `pkg/jwt/keyring.go` (`RingData`,
  `RotateRingData`, `KeyRingSigner`), `pkg/jwt/verify.go` (`Verifier`, sentinel errors)
- Tests: `pkg/jwt/task_jwt_fixed_test.go` + `task_jwt_fixtures_consts_test.go` (fixed tokens for
  two projects/rename/rotation/forged issuer), `issuer_test.go`, `keyring_test.go`,
  `verify_test.go`, `signer_test.go`, `claims_test.go`
- `util/jwt.go` (ring load/persist, legacy `jwt_signing_key` fallback, `RotateJWTSigningKey`,
  `CheckJWTSigningKeyRing`, rekey of both options, issuer-base resolution), `util/jwt_ring_test.go`,
  `util/jwt_test.go`
- `api/jwks.go`, `api/jwks_test.go`, `api/jwks_ring_test.go`, `api/router.go`
  (`/.well-known/jwks.json`)
- `cli/cmd/vault_jwt_rotate.go` (new), `cli/cmd/vault_check.go`, `cli/cmd/vault_rekey.go`,
  `cli/cmd/vault.go`, `cli/cmd/root.go` (wiring)
- Signing call sites (unchanged signatures, now derive per-project `iss` from `TaskInfo.ProjectID`):
  `api/runners/runners.go` (remote dispatch `JobData.JWT`), `services/tasks/TaskRunner.go`
  (local `LocalJob.JWT`); env export in `services/tasks/local_executor.go`
- `db/TemplateJWT.go`, `db/Template.go` (`JWTParams`), `db/sql/migrations/v2.18.6.sql`
- Config: `util/config.go` `JWTConfig` (`jwt.enabled/issuer/default_ttl/max_ttl`) — no new config
  field in 2026-12-03; the rotation retention defaults to `jwt.max_ttl` with a CLI flag.
- Docs to update in the docs clone: `docs/docs/admin-guide/security/jwt.md`,
  `docs/docs/user-guide/task-templates/jwt.md`, and regenerated
  `docs/docs/reference/cli/commands.md` (`go run ./tools/clidocs -out ...` already shows
  `semaphore vaults rotate-jwt-key`).
- Plan: `AGENTS/plans/2_19/oidc-id-tokens.md`; related key handling:
  `AGENTS/plans/2_20/encryption-key-rotation.md`; encryption-key mechanics in
  `AGENTS/work/encryption-keys/keyset-rotation.md`.
- PR https://github.com/semaphoreui/semaphore/pull/4194
