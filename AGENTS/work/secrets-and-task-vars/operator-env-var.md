# Operator environment variable — authenticated starter identity for external audit

A configurable process environment variable that carries the username of the
authenticated user who started a task into the task process, on the
server-local executor and on remote runners. Built 2026-12-03 on
`40694417` (feedback workspace uid405); verified with two operators and
three startup sources on a real stand (scripted API-equivalent matrix,
local + remote runner).

## What was added

- Config `operator_env_var` (YAML/JSON `operator_env_var`, env
  `SEMAPHORE_OPERATOR_ENV_VAR`), top-level `util.ConfigType` field with
  `rule:"^([A-Za-z_][A-Za-z0-9_]*)?$"`. Empty (default) = feature off. The
  rule tag is enforced by `validateConfig` (`util/config.go`) inside
  `ConfigInit`, so an invalid name makes **both** `semaphore server` and
  `semaphore runner start` exit at startup; the error names the field.
- `services/tasks/operator_env.go`:
  - `ResolveOperatorValue(task, authenticatedUsername)` — authenticated
    username wins (web session and API token alike: the token is bound to a
    user and `api/auth.go` puts that user in the request context; task
    `UserID` is set by `TaskPool.AddTaskFrom` from the handler, overwriting any
    client body). No user → `scheduler` when `task.ScheduleID != nil`
    (cron and run-at schedules pass `nil` user with the scheduler audit
    actor), else `system` (autorun children, system workflow nodes,
    unresolvable user row).
  - `applyOperatorEnv(env, name, value)` — drops every existing entry whose
    key equals the controlled name (platform-correct comparison: exact on
    POSIX via `operator_env_unix.go`, `strings.EqualFold` on Windows via
    `operator_env_windows.go`) and appends exactly one authoritative
    `NAME=value` entry with the raw value (no shell quoting).
- Wired at the very end of `LocalExecutor.Prepare`
  (`services/tasks/local_executor.go`, after `taskIdentityEnv` and the task
  type block, immediately before `t.preparedEnv`). `LocalExecutor` is the
  shared executor the server runs in-process and the runner process runs via
  `services/runners` factory, so one injection point covers local and remote
  execution. The username arrives as the `Prepare`/`Run` parameter:
  `TaskRunner.run` resolves it from `task.UserID` on the server; for remote
  jobs `RemoteJob.Run` copies it onto the pool runner and
  `api/runners/runners.go prepareRemoteJob` sends it as `JobData.Username`,
  which the runner's `job_pool` passes to `Executor.Run`.

## Why the dedup is at the end of Prepare

User-controlled channels all flow into `preparedEnv` before the injection
point: variable-group/template `Environment.ENV` and env-type secrets
(`getEnvironmentENV`), env-target survey vars (`getSurveyEnvVars`),
`SEMAPHORE_TASK_DETAILS_*` (`getShellEnvironmentExtraENV`), SSH/host-config
env, outputs/hosts captures and `SEMAPHORE_*` identity vars. Stripping
same-named entries makes the guarantee independent of duplicate-env
resolution conventions (measured 2026-12-03: bash, dash and Python resolve
duplicate `NAME=` entries by the **last** occurrence on Linux; removing
duplicates is stronger than relying on that). The value is passed as a real
exec environment entry, so scripts read it directly with `$NAME` — unlike
`SEMAPHORE_TASK_DETAILS_USERNAME`, which exists only for shell apps and is
built through `ShellQuote`/`ShellStripUnsafe`, and unlike
`semaphore_vars.task_details.username`, which is Ansible extra-vars rather
than a process variable.

The admin-controlled `db_lib.BaseEnvironmentVars()` prefix
(`config.env_vars`, forwarded ambient vars, PATH) is composed later inside
each app's `makeCmd`, before the task env slice; a collision there requires
server/runner config trust, not project-user access. The configured name is
validated as an identifier only; choosing a critical name such as `PATH` is
an admin footgun (the controlled entry would then win last and can break
tool lookup), accepted as the explicit consequence of naming the variable.

## Deterministic values by source (verified)

| Source | Task user | Value of `AUDIT_OPERATOR` |
| --- | --- | --- |
| Web session start (`POST /api/project/<p>/tasks` with login cookie) | `op_alice` / `op_bob` | the login username (`op_alice` / `op_bob`) |
| API token (`Authorization: Bearer <token id>` from `POST /api/user/tokens`) | token owner | the token owner's username |
| Schedule (`type: run_at` or cron, `AddTaskFrom(..., nil, "", ...)` + scheduler actor) | none, `schedule_id` set | `scheduler` |
| Autorun / system workflow node / missing user row | none | `system` |

The verification stand (SQLite, port 3217, bash template whose script writes
`AUDIT_OPERATOR` + `SEMAPHORE_TASK_ID` to a per-task file) ran the matrix on
the server-local executor and again with a registered default local runner
(`use_remote_runner: true`, runner config carrying the same
`operator_env_var`): all 10 task cells reached `success`, every result file
had exactly one controlled assignment with the expected identity, and the
three forged channels (`ENV` variable group `AUDIT_OPERATOR=forged-env-group`,
env-target survey var, task `environment` JSON `forged-task-value`) never
survived. Invalid names `1BAD-NAME` (config file) and `bad name`
(`SEMAPHORE_OPERATOR_ENV_VAR`) both made the binary exit non-zero naming
`OperatorEnvVar`. Server/runner logs had zero `forged`/password hits; the
change adds no value logging.

## Tests and generated artifacts

- `util/config_operator_env_test.go` — the real `rule`/`env`/`json` tags
  accept the valid names and reject digits-first, hyphen, space, dot, slash,
  non-ASCII and punctuation; empty accepted (disabled).
- `services/tasks/operator_env_test.go` — resolver table (two operators,
  schedule/system fallbacks, precedence) and `applyOperatorEnv` cases
  (dedup across all forged duplicates, internal-name collision, raw value,
  no input mutation, platform helper contract).
- `services/tasks/operator_env_executor_test.go` — drives the real
  `LocalExecutor.Prepare`/`Run` assembly with a capturing fake app and
  forged ENV + survey + secret channels: exactly one authoritative entry in
  the app environment for the authenticated user, the `scheduler` and
  `system` fallbacks, and inert behaviour when the option is empty.
- `config.schema.yaml` gained `operator_env_var` (pattern + semantics);
  `tools/docsref/groups.json` claims the key in the **Tasks** group;
  `go run ./tools/docsref` renders the `operator_env_var` /
  `SEMAPHORE_OPERATOR_ENV_VAR` row. The `docs/` submodule is absent from this
  snapshot, so `docs/docs/reference/configuration.md` was not committed
  here — regenerate with `task docs:gen` in the docs clone and commit the
  row with the code (CI `docs-reference` checks it).
- E2E case: `tests/e2e/operator-env.md`.

## Constraints and open items

- ⚠️ The Pro container executors (`pro_impl/services/tasks/{docker,k8s}`
  `containerexec`, which render their own `sh -c` environment) do not run
  `LocalExecutor.Prepare` and were not changed here (`pro/` in this checkout
  holds only the compile-failing stubs). If the option must reach Docker/K8s
  tasks, inject the same resolved value from `JobData.Username`/task
  schedule marker into their rendered env in `pro_impl`; the community local
  executor and the remote runner's local executor are covered.
- The runner reads the option from its own config/environment; a runner whose
  config omits `operator_env_var` injects nothing even when the server sets
  it (the username still travels in `JobData.Username`). Deployments must set
  the same name on server and runner, as the E2E fixture does. A future
  wire field carrying the name from server to runner would remove that
  duplication; deliberately not added (config is already shared operationally
  and old runners ignore new fields anyway).
- No UI surface was added: this is an administrator-configured audit hook,
  consistent with `env_vars`/`forwarded_env_vars`.
