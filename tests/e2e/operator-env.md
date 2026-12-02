# Operator environment variable (external audit identity)

The optional `operator_env_var` configuration names a process environment
variable that receives the identity of the user who started each task, so
automation scripts can record the operator in an external audit. This suite
checks the value on the execution environment itself (a Bash script writes it
to a file), across two operators and three startup sources, on both the
server-local executor and a remote runner.

Run the cases in order; they share one fixture. Letters `A`/`B` stand for the
two operators (`alice`, `bob`); `<PID>` is the project id, `<TID>` the template
id, `<KEY>` the id of the project's `None` access key, `<ENVID>` the variable
group id and `<results-dir>` a directory the stand user can write (on a remote
runner use a path shared with the runner host, or run the dump script on the
runner and collect the file there). Task ids are recorded at run time and are
never hard-coded.

The HTTP calls below are the same calls the English UI makes (session login
sets the same cookie the browser uses; the **Run** dialog posts the task body
to `POST /api/project/<PID>/tasks`). A browser-only pass follows the quoted UI
labels; the curl form is the reproducible backbone.

## Fixture

Environment: English UI, a build of the branch under test (community build is
enough; the feature is in the shared `services/tasks` executor), SQLite or any
supported database, one server and — for case 6 — one registered runner with
`executor.type: local` marked as default. No license or Pro feature is needed.

1. Configure the option in the **server** config (`config.yaml`/`config.json`)
   and in the **runner** config used by case 6, then start (or restart) both:

   ```yaml
   operator_env_var: AUDIT_OPERATOR
   ```

   Equivalent environment binding: `SEMAPHORE_OPERATOR_ENV_VAR=AUDIT_OPERATOR`.
   The name must match `^[A-Za-z_][A-Za-z0-9_]*$` or startup is refused (case 1).
   With the key absent/empty the feature is off and no variable is injected.

2. Start the stand, create the admin (`semaphore user add --admin ...` or the
   setup flow) and sign in as admin. Create a private project **Operator Audit**;
   record `<PID>`.

3. Create two ordinary users with known passwords, `alice` and `bob` (CLI
   `semaphore user add --login alice --name "Alice Operator" --email
   alice@example.test --password <alice-password> --config <config>` and the
   same for `bob`). Add both to the project with the built-in **Task Runner**
   role:

   ```bash
   curl -b admin.jar -X POST "$BASE/api/project/<PID>/users" \
     -H 'Content-Type: application/json' \
     -d '{"user_id":<alice-uid>,"role":"task_runner"}'   # and bob
   ```

   Record their user ids from `GET /api/users`.

4. Create the fixture repository on the server/runner host in a new empty
   directory (for a same-host stand, an absolute local path is enough):

   ```bash
   mkdir -p <repo-dir> && cd <repo-dir && git init -b main
   cat > dump_env.sh <<'EOF'
   #!/usr/bin/env bash
   set -euo pipefail
   out="<results-dir>/task-${SEMAPHORE_TASK_ID:-unknown}.txt"
   mkdir -p "$(dirname "$out")"
   {
     echo "AUDIT_OPERATOR=${AUDIT_OPERATOR-<unset>}"
     echo "SEMAPHORE_TASK_ID=${SEMAPHORE_TASK_ID-}"
   } > "$out"
   EOF
   chmod +x dump_env.sh && git add dump_env.sh \
     && git -c user.email=verify@example.test -c user.name=Verify commit -m dump
   ```

5. Seed the project resources with the admin session. This snapshot's
   `ValidateRepository` resolves `ssh_key_id` even for a local repository, so
   create the `none` key first (the UI's default credential):

   ```bash
   KEY=$(curl -b admin.jar -X POST "$BASE/api/project/<PID>/keys" -H 'Content-Type: application/json' \
     -d '{"project_id":<PID>,"name":"op-none","type":"none"}' | jq .id)
   curl -b admin.jar -X POST "$BASE/api/project/<PID>/inventory" -H 'Content-Type: application/json' \
     -d '{"project_id":<PID>,"name":"local-inv","type":"static","inventory":"localhost","ssh_key_id":<KEY>}'
   curl -b admin.jar -X POST "$BASE/api/project/<PID>/environment" -H 'Content-Type: application/json' \
     -d '{"project_id":<PID>,"name":"forge-env-group","json":"{}",
          "env":"{\"AUDIT_OPERATOR\":\"forged-env-group\"}"}'
   curl -b admin.jar -X POST "$BASE/api/project/<PID>/repositories" -H 'Content-Type: application/json' \
     -d '{"project_id":<PID>,"name":"op-repo","git_url":"<repo-dir>","git_branch":"main","ssh_key_id":<KEY>}'
   ```

   Record the inventory id `<INV>`, variable-group id `<ENVID>` and repository
   id `<REPOID>` from the responses. The variable group deliberately defines the
   controlled name with a forged value.

6. Create the template **Operator audit dump** (Bash app, playbook
   `dump_env.sh`, the repository and inventory above, linked variable group,
   one text survey variable named `AUDIT_OPERATOR` with target **env**):

   ```bash
   curl -b admin.jar -X POST "$BASE/api/project/<PID>/templates" -H 'Content-Type: application/json' -d '{
     "project_id":<PID>, "name":"Operator audit dump", "app":"bash",
     "playbook":"dump_env.sh", "repository_id":<REPOID>, "inventory_id":<INV>,
     "environment_ids":[<ENVID>],
     "survey_vars":[{"name":"AUDIT_OPERATOR","type":"text","target":"env"}]}'
   ```

   Record `<TID>`. Every run of this template therefore carries three forgery
   channels at once: the variable-group ENV entry, the env-target survey
   variable, and the task `environment` value sent below.

Default wait rule: after starting a task, poll
`GET /api/project/<PID>/tasks` as admin until the task with the recorded id has
status `success`/`error`/`stopped` (timeout 120 s; on timeout record the last
status and the task log as a failure). Then wait for
`<results-dir>/task-<TASKID>.txt` to appear (state wait, timeout 60 s — never a
fixed sleep) and read its `AUDIT_OPERATOR` line. A case that leaves a schedule
active disables or deletes it in its last step.

## 1. Invalid variable names are rejected at configuration load

1. Write a server config with `operator_env_var: "1BAD-NAME"` (or set
   `SEMAPHORE_OPERATOR_ENV_VAR='bad name'` with the otherwise valid config) and
   start `semaphore server --config <config>`.
   Expected: the process exits non-zero during config validation; the output
   names the field `OperatorEnvVar` and the failed regex rule. No server listens
   on the port.
2. Repeat with `operator_env_var: "AUDIT_OPERATOR"` (and separately with the key
   omitted). Expected: the server starts and `/api/ping` answers. With the key
   omitted, case 5's disabled check applies.

## 2. Two operators start from the web session and get their own usernames

1. In a fresh browser session (or a cookie jar), sign in as `alice` on the
   English UI: the login page posts `{"auth":"alice","password":"<alice-password>"}`
   to `/api/auth/login` and returns `204`.
2. Open project **Operator Audit**, open the **Operator audit dump** template
   and click **Run**. In the **New Task** dialog set the `AUDIT_OPERATOR` survey
   field to `forged-ui-value` and click the dialog's **Run** button.
   Equivalent API call with the session cookie:

   ```bash
   curl -b alice.jar -c alice.jar -X POST "$BASE/api/project/<PID>/tasks" \
     -H 'Content-Type: application/json' \
     -d '{"template_id":<TID>,"environment":"{\"AUDIT_OPERATOR\":\"forged-ui-value\"}"}'
   ```

   Expected: `201` with the new task id (record as `A1`); the task reaches
   `success`; `task-A1.txt` contains exactly `AUDIT_OPERATOR=alice`. The string
   `forged-ui-value` and the variable-group value `forged-env-group` do not
   appear in the result file.
3. Sign out, sign in as `bob` and repeat (record task `B1`). Expected:
   `task-B1.txt` contains `AUDIT_OPERATOR=bob`.
4. Open the task history: both tasks are listed under the same template with
   their respective starters in the audit/task records; the two result files
   are distinct and each names only its own operator.

## 3. API token starts carry the token owner's username

1. As `alice` (session cookie), create a personal API token: in the UI open the
   account menu → **API Tokens** → **Add** (name `verify-alice`), or

   ```bash
   TOKEN_A=$(curl -b alice.jar -X POST "$BASE/api/user/tokens" -H 'Content-Type: application/json' \
     -d '{"name":"verify-alice"}' | jq -r .id)
   ```

   The returned `id` is the bearer secret; the token belongs to `alice`.
2. Start a task with the token (no session cookie):

   ```bash
   curl -X POST "$BASE/api/project/<PID>/tasks" -H 'Content-Type: application/json' \
     -H "Authorization: Bearer $TOKEN_A" \
     -d '{"template_id":<TID>,"environment":"{\"AUDIT_OPERATOR\":\"forged-api-value\"}"}'
   ```

   Expected: `201` (record `A2`); the task succeeds; `task-A2.txt` contains
   `AUDIT_OPERATOR=alice` — the deterministic value is the authenticated token
   owner, not a client-supplied name.
3. Create `verify-bob` for `bob` and repeat (record `B2`). Expected:
   `task-B2.txt` contains `AUDIT_OPERATOR=bob`.
4. Use a revoked/unknown token (`Authorization: Bearer does-not-exist`).
   Expected: `401`; no task is created (the project task count is unchanged).

## 4. A scheduled task gets the deterministic scheduler identity

1. As admin, create a one-shot schedule about one minute in the future (UI:
   template **Operator audit dump** → **Schedules** → add a schedule with type
   **Run once** and a future time; or API):

   ```bash
   RUN_AT=$(date -u -d '+60 seconds' +%Y-%m-%dT%H:%M:%SZ)
   curl -b admin.jar -X POST "$BASE/api/project/<PID>/schedules" -H 'Content-Type: application/json' -d "{
     \"project_id\":<PID>, \"name\":\"op-audit-run-at\", \"template_id\":<TID>,
     \"type\":\"run_at\", \"run_at\":\"$RUN_AT\", \"active\":true}"
   ```

   Record the schedule id `<SID>`.
2. Wait for a task whose `schedule_id == <SID>` appears in
   `GET /api/project/<PID>/tasks` (state wait, timeout 150 s), record its task
   id `S1`, and wait for terminal status and the result file.
   Expected: the task succeeds and `task-S1.txt` contains exactly
   `AUDIT_OPERATOR=scheduler`. No user is attached to the schedule run; the value
   is the stable system identity, never empty.
3. After the run the one-shot schedule is deactivated/deleted by Semaphore.
   For a cron schedule (`cron_format: "*/1 * * * *"`) the same expectation holds
   for every firing; delete the cron schedule in the last step so it does not
   keep running.

## 5. User-defined variables cannot forge or override the controlled value

This is asserted on every cell of cases 2–4 because the template bundles the
variable-group ENV entry, the env-target survey variable and the task
environment value with the same name. Additionally:

1. For each result file `A1`, `B1`, `A2`, `B2`, `S1`, count lines beginning with
   `AUDIT_OPERATOR=`. Expected: exactly one such line per file, and its value is
   the authoritative identity from cases 2–4. No result file contains the
   substring `forged`.
2. Inspect the assembled environment indirectly: the dump script already
   reads the real process environment. For a stronger check, temporarily add a
   second script line that runs `env | grep '^AUDIT_OPERATOR='` into the same
   result file and rerun one UI cell: the grep prints exactly one assignment
   with the controlled value (duplicate env entries are removed before the
   controlled entry is appended).
3. Disable the feature: remove `operator_env_var` from the config (or set it to
   empty) and restart the server. Start one task as `alice` with the same
   template. Expected: no controlled injection; the variable-group entry
   reaches the script as `AUDIT_OPERATOR=forged-env-group` (proving the fixture
   channel is real and that the controlled replacement is what cases 2–4
   observe). Re-enable the option and restart before case 6.

## 6. The same value reaches a remote runner

1. Register a default local runner as admin (UI: **Runners** → **Add runner**,
   or `POST /api/runners` with `{"name":"op-remote-runner","active":true,
   "max_parallel_tasks":4,"is_default":true,"registered":true}`); record the
   returned runner token.
2. Write the runner config with the **same** `operator_env_var: AUDIT_OPERATOR`
   and `runner.token`, start `semaphore runner start --config <runner-config>`,
   and wait until `GET /api/runners` shows the runner `status: online`.
3. Repeat cases 2–4 against this stand (the server config must have
   `use_remote_runner: true`, or the template/inventory must carry the runner
   tag). Confirm the task row records the runner id and the server task log
   contains `Task #<id> is assigned to runner #<RID>`.
   Expected: the four interactive cells again yield `AUDIT_OPERATOR=alice` /
   `=bob` for the session and token sources, and the scheduled cell yields
   `AUDIT_OPERATOR=scheduler` — the runner runs the same shared executor
   assembly and the username travels in the job payload.
4. Stop the runner when the suite ends. The Pro Docker/Kubernetes container
   executors render their own environment scripts outside the shared
   `LocalExecutor`; this case covers the local executor used by server-local and
   runner processes, and the container executors need the equivalent injection
   in `pro_impl/services/tasks/containerexec` (tracked as a divergence).

## 7. Permission boundary

1. Create a third user `carol`, add her to the project with the built-in
   **Guest** role (`role:"guest"`), and sign in as her.
2. `POST /api/project/<PID>/tasks` with the template body.
   Expected: `403` (the route requires `CanRunProjectTasks`); the task list
   count is unchanged and no result file is written.
3. Repeat the POST without credentials. Expected: `401`.

## 8. Log hygiene

1. Collect the server and runner stdout/stderr logs for the whole suite and
   search them for the forgery strings (`forged-env-group`, `forged-ui-value`,
   `forged-api-value`, `forged-task-value`) and for the operators' passwords.
   Expected: zero matches — the injection adds no value logging and the controlled
   variable is delivered through the process environment, not command lines.
2. The only startup error from case 1 names the invalid variable **name** and
   the validation rule; it does not enumerate users or contain account data.
3. Usernames appear only in Semaphore's access-controlled task/audit records
   (task log `Username`, audit events), which is the intended attribution the
   external audit consumes.

## Execution record

The API-equivalent matrix of cases 1–6 (two operators × session/token/schedule
sources × server-local and remote-runner executors, including all three
forgery channels and the invalid-config checks) was executed against a stand
built from the branch at commit `40694417` plus this change, on Linux with
SQLite and a same-host registered runner; every task reached `success` and
every result file carried the authoritative identity with a single
`AUDIT_OPERATOR` assignment. The literal browser click-through and the Guest
403 step (case 7) were specified but not driven by a browser in that run; the
HTTP calls they exercise are the same handlers and middleware.
