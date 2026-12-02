# Bounded reads for config, certificate and private-key files

This is a startup/security suite with no UI: it drives the `semaphore` binary
against crafted local files and checks that an oversized path is rejected
before parsing or use, that the error names the path and the limit but never
the file contents, and that legitimate PEM files and the original formats
keep working. The fast layer is the Go unit tests
(`util/bounded_file_test.go`, `util/bounded_tls_test.go`,
`cli/cmd/bounded_file_test.go`, `services/runners/job_pool_ca_test.go`); this
Markdown case is the reproducible stand check.

The caps are fixed per purpose in `util/bounded_file.go` (constants, not
configuration — a limit an operator could raise is no guard against the wrong
path):

| Purpose | Constant | Limit | What it covers |
| --- | --- | --- | --- |
| Configuration documents | `util.MaxConfigFileBytes` | `1 MiB` (`1048576`) | `--config` file, auto-discovered `config.json/yaml`, encryption-keys registry, runner config rewrite |
| Certificates / CA bundles | `util.MaxCertificateFileBytes` | `512 KiB` (`524288`) | `tls.cert_file` (with chain), runner `runner.connection.server_ca_cert_file` |
| TLS private keys | `util.MaxPrivateKeyFileBytes` | `64 KiB` (`65536`) | `tls.key_file` (RSA PKCS#1/PKCS#8, EC) |
| Single-secret files | `util.MaxSecretFileBytes` | `64 KiB` (`65536`) | runner/registration token files and stdin, subscription key, encryption key material, OIDC client secret files, access-key source files |

All fixture sizes are exact (assert with `stat -c %s`). Every failure case must
leave the process exited and the port free; the successful case must serve
HTTPS and release the port on `SIGTERM`.

## Fixture

Environment: Linux (the reference run was Linux/WSL2, Go 1.26.10, community
build), SQLite only, no external services, loopback listeners on ports
`3191`–`3198`. UI language and edition do not matter; no sign-in is needed:
`/api/ping` is public and an unauthenticated `/api/info` returns `401`.

1. Build the branch binary and prepare the work directory:

   ```bash
   cd <repo-root>
   W=/tmp/sem-bounded-e2e
   rm -rf "$W"; mkdir -p "$W/certs" "$W/data" "$W/tmp" "$W/logs"
   go build -o "$W/semaphore" ./cli
   BIN="$W/semaphore"
   ```

2. Create a valid EC P-256 self-signed certificate and key:

   ```bash
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
     -keyout "$W/certs/ok-key.pem" -out "$W/certs/ok-cert.pem" \
     -days 2 -nodes -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"
   chmod 600 "$W/certs/ok-key.pem"
   ```

   RSA PKCS#1/PKCS#8 and a leaf-plus-CA chain bundle are covered by
   `TestReadTLSKeyPair_ValidFormats` and
   `TestReadTLSKeyPair_CertificateChainBundle`.

3. Create the boundary and oversized files with exact sizes. `make_padded`
   writes a marker line first and pads with `P`/`C`/`K` bytes until the file is
   exactly `total` bytes; the marker must never appear in any log:

   ```bash
   make_padded() { # path total-bytes marker-text pad-char
     local path=$1 total=$2 marker=$3 padch=$4 msize pad
     printf '%s\n' "$marker" > "$path"
     msize=$(stat -c %s "$path")
     pad=$(( total - msize ))
     [ "$pad" -ge 0 ] || { echo "marker larger than $total"; return 1; }
     head -c "$pad" /dev/zero | tr '\000' "$padch" >> "$path"
     [ "$(stat -c %s "$path")" = "$total" ]
   }
   C="$W/certs"
   make_padded "$W/config-oversize.json" 1048577 'CONFIG-MARKER-DO-NOT-LEAK-01' P
   make_padded "$C/cert-justover.pem"      524289  'CERT-JUST-MARKER-DO-NOT-LEAK-02' C
   make_padded "$C/cert-50mb.pem"        52428800  'CERT-50MB-MARKER-DO-NOT-LEAK-03'  C
   make_padded "$C/key-justover.pem"       65537  'KEY-JUST-MARKER-DO-NOT-LEAK-04'  K
   make_padded "$C/key-50mb.pem"         52428800  'KEY-50MB-MARKER-DO-NOT-LEAK-05'   K
   : > "$C/empty-cert.pem"
   printf 'grow-start\n' > "$C/grow-cert.pem"
   ```

4. Generate one minimal SQLite config per TLS case with a Python generator
   (run with `python3 -I`; all paths are absolute and passed via `W`):

   ```bash
   W="$W" python3 -I - <<'PY'
   import json, os
   W = os.environ["W"]; C = os.path.join(W, "certs"); D = os.path.join(W, "data")
   os.makedirs(D, exist_ok=True)
   cases = [
       ("cfg-ok",            3191, "ok-cert.pem",        "ok-key.pem"),
       ("cfg-cert-justover", 3192, "cert-justover.pem",  "ok-key.pem"),
       ("cfg-cert-50mb",     3193, "cert-50mb.pem",      "ok-key.pem"),
       ("cfg-key-50mb",      3194, "ok-cert.pem",        "key-50mb.pem"),
       ("cfg-grow",          3195, "grow-cert.pem",      "ok-key.pem"),
       ("cfg-empty-cert",    3196, "empty-cert.pem",     "ok-key.pem"),
       ("cfg-key-justover",  3198, "ok-cert.pem",        "key-justover.pem"),
       ("cfg-baseline-cert50", 3197, "cert-50mb.pem",     "ok-key.pem"),
   ]
   for name, port, cert, key in cases:
       cfg = {
           "dialect": "sqlite",
           "sqlite": {"host": os.path.join(D, name + ".sqlite")},
           "port": port, "interface": "127.0.0.1",
           "tmp_path": os.path.join(W, "tmp"),
           "tls": {"enabled": True,
                   "cert_file": os.path.join(C, cert),
                   "key_file": os.path.join(C, key)},
       }
       with open(os.path.join(W, name + ".json"), "w") as f:
           json.dump(cfg, f, indent=2)
   print("configs written")
   PY
   ```

   The config-over-limit case passes the oversized JSON directly with
   `--config "$W/config-oversize.json"` and needs no generated config.

Default wait rule: a failure case must exit on its own within 30 s (wrap it in
`timeout 30s`; the cap makes the read return immediately, so hitting the
timeout is a failure). The success case waits up to 60 s for
`https://127.0.0.1:<port>/api/ping`. Record exit code, peak RSS
(`/usr/bin/time -v` → `Maximum resident set size`; required for the resource
comparison in case 4), and combined stdout/stderr in `$W/logs/<case>.log`.

## 1. Legitimate files and original formats keep working

1. Start `"$BIN" server --config "$W/cfg-ok.json"` with output to
   `$W/logs/ok.log`. Wait for `curl -k -sf https://127.0.0.1:3191/api/ping`.
   Expected: HTTP `200`.
2. Run
   `echo | openssl s_client -connect 127.0.0.1:3191 -servername localhost 2>/dev/null | openssl x509 -noout -subject`.
   Expected: `subject=CN=localhost`.
3. `curl -k -s -o /dev/null -w '%{http_code}' https://127.0.0.1:3191/api/info`.
   Expected: `401` — the route exists and the auth boundary is unchanged.
4. Send `SIGTERM` and wait for exit. Expected: the process exits and
   `ss -ltn` shows no listener on `3191`. Reference steady-state peak RSS on
   the reference machine: ~35 MB.

## 2. An oversized configuration file is rejected before parsing

1. Run `"$BIN" server --config "$W/config-oversize.json"`. Expected: exit
   code `1`; stdout starts with `Configuration error:` and the message names
   the absolute config path, `1048576 bytes (1.0 MiB)` (the limit) and
   `1048577 bytes (1.0 MiB)` (the observed size).
2. The output must not contain `CONFIG-MARKER-DO-NOT-LEAK-01`. No database is
   opened and no port is bound. Reference peak RSS: ~20 MB (early exit).

## 3. A certificate just one byte over the cap is rejected before bind

1. Run `timeout 30s "$BIN" server --config "$W/cfg-cert-justover.json"`.
   Expected: exit code `2` (logrus `Panic`); the log contains
   `failed to load TLS certificate and private key` and the
   `FileSizeLimitError` for `cert-justover.pem` with limit
   `524288 bytes (512.0 KiB)` and observed `524289` bytes.
2. The log must not contain `CERT-JUST-MARKER-DO-NOT-LEAK-02`. `ss -ltn`
   shows nothing on `3192`; `pgrep -f cfg-cert-justover.json` prints nothing.

## 4. A tens-of-MB file configured as the certificate path is rejected with bounded resources

1. Run
   `/usr/bin/time -v -o "$W/logs/cert-50mb.time" timeout 30s "$BIN" server --config "$W/cfg-cert-50mb.json" > "$W/logs/cert-50mb.log" 2>&1`.
   Expected: exit `2`; the log names `cert-50mb.pem`, the
   `524288 bytes (512.0 KiB)` limit and the exact observed
   `52428800 bytes (50.0 MiB)`; no `CERT-50MB-MARKER-DO-NOT-LEAK-03`; port
   `3193` is never bound.
2. Read `Maximum resident set size (kbytes)` from
   `$W/logs/cert-50mb.time`. Reference (Linux/WSL2, Go 1.26.10, SQLite DB
   already migrated): fixed binary ~33 000 kB.
3. Build the pristine pre-change binary from the PR base in a temporary
   worktree (`git worktree add /tmp/sem-base-e2e <base-commit>` and
   `go build -o "$W/semaphore-base" ./cli` there) and run the same 50 MiB
   fixture with `cfg-baseline-cert50.json` (port `3197`, its own DB). The old
   code fails with the raw `tls: failed to find any PEM data in certificate
   input` (or equivalent), has no size-limit diagnostic, and its peak RSS is
   ~85 000 kB — the extra ~52 MB is the unbounded whole-file read. The fixed
   peak must be materially below the baseline peak. Remove the worktree
   afterwards.

## 5. Oversized private-key files are rejected without echoing key material

1. Run `cfg-key-50mb.json` (port `3194`). Expected: exit `2`; the error names
   `key-50mb.pem` and the private-key limit `65536 bytes (64.0 KiB)` with
   observed `52428800 bytes (50.0 MiB)`; the log must not contain
   `KEY-50MB-MARKER-DO-NOT-LEAK-05`; port `3194` is free.
2. Run `cfg-key-justover.json` (port `3198`). Expected: exit `2` with
   `key-justover.pem`, limit `65536` and evidence `65537`; no
   `KEY-JUST-MARKER-DO-NOT-LEAK-04`. Panic stack traces contain source paths
   only, never file contents.

## 6. An empty certificate reaches the parser and fails as a format error

1. Run `cfg-empty-cert.json` (port `3196`). Expected: exit `2`; the log
   contains `parse TLS key pair` and `failed to find any PEM data in
   certificate input`; it must **not** contain `exceeds the allowed size
   limit` — an empty file is within the cap and the original parser still
   decides validity. Port `3196` is free.

## 7. A file that keeps growing cannot bypass the cap or cause an infinite read

1. Reset `$W/certs/grow-cert.pem` to `grow-start\n`, remove
   `$W/data/cfg-grow.sqlite*` so startup crosses migrations cold, and start a
   writer that appends 1 MiB chunks in the background:

   ```bash
   ( for i in $(seq 1 120); do
       head -c 1048576 /dev/zero | tr '\000' G >> "$W/certs/grow-cert.pem"
     done ) & WRITER=$!
   ```

2. Run `timeout 30s "$BIN" server --config "$W/cfg-grow.json"` and then
   `kill "$WRITER" 2>/dev/null || true`.
3. Expected: the server exits non-zero within a few seconds (reference:
   ~0.2–1 s), the error names `grow-cert.pem` and the `524288` limit and
   reports the size observed while the writer was active (reference run:
   `58720267 bytes (56.0 MiB)`), peak RSS ~35 MB, and port `3195` is not
   listening. The process must not hang on the growing file. The
   timing-independent mechanics are proven by `TestReadCapped_StreamLimits`
   (an infinite reader is capped at `limit+1` bytes) and
   `TestReadBoundedFile_GrowingFile` (concurrent appender).

## 8. Startup rollback and cleanup

After every failure case:

1. The timed command has returned; `pgrep -f '<config-name>.json'` prints
   nothing.
2. The case port is absent from `ss -ltn`.
3. `grep -R 'MARKER-DO-NOT-LEAK' "$W/logs"` prints nothing — no fixture
   content reached a log.
4. The case 1 server was stopped with `SIGTERM` and its port released; at the
   end run `pkill -f "$W/semaphore"` so no suite process survives.

The unit layer backing these cases:

```bash
go test ./util/ -run 'TestReadBoundedFile|TestFileSizeLimitError|TestReadCapped|TestReadTLSKeyPair|TestFormatByteSize|TestConfigInit_OversizedConfig' -v -count=1
go test ./cli/cmd/ -run 'TestInitRunnerRegistrationToken' -count=1
go test ./services/runners/ -run 'TestConfigureTLSRootCAs' -count=1
go test ./api/ -run 'TestGetSecretFromFile_Bounded' -count=1
```

Reference execution: these cases were executed on 2026-12-03 against a
Linux/WSL2 build of the bounded-read change (base `6db9010c` plus the
working-tree change), Go 1.26.10. An automated harness ran 44 assertions
covering cases 1–8 — all passed — and the Go suites for `util`, `cli/cmd`,
`services/runners`, `services/server` and `api` pass (the `api` run skips the
pre-existing `TestGlobalRoutes_TableCoversTheRouter` hang documented in
`AGENTS/memory/MEMORY.md`). Re-run on a fresh stand; cap numbers and exit
codes are the stable assertions, RSS and observed growth sizes are
machine-dependent evidence.
