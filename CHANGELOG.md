## [0.5.5] - Agent API authentication, validate path traversal fix - 12/08/2026

### Security

- **Agent API requires authentication.** Every `/_logstash/*` route now requires `Authorization: ApiKey <key>`. Previously anyone who could reach the agent port could read, create and delete pipelines, write files and run validation. Only `/` stays open, for container health checks. The OpenAPI and docs pages (`/docs`, `/redoc`, `/openapi.json`) are disabled.
  - Enrolled agents get their key from LogstashUI. New enrollments receive it directly. Agents enrolled earlier receive it encrypted on their next check-in, so no re-enrollment is needed.
  - Embedded and compose agents read it from the new `LOGSTASH_AGENT_API_KEY` env var.
  - The agent fails closed: protected routes return `503` until a key is provisioned, and `401` for a missing or wrong key.
- **Path traversal in `/_logstash/validate` fixed.** `pipeline_name` was put straight into `/tmp/{pipeline_name}.conf`, so `../` sequences could write a file anywhere the agent user could write. The name now goes through the same validation as every other pipeline route, and the temp file gets a random name from `tempfile.mkstemp`.

### Changed

- `docker/docker-compose.yml` no longer defaults `LOGSTASHUI_AGENT_CSR_SECRET` to `logstashui-compose-dev`, and it adds `LOGSTASH_AGENT_API_KEY`. The healthcheck now tries HTTPS first.

### Fixed

- Controller-triggered upgrades of managed and simulate instances now check, restart and health-check that instance's own unit (`managed-agent@<n>` or `simulate-agent@<n>`), not the packaged `logstash-agent` service. Before spawning the upgrade, the controller writes a one-time record of which instance asked, and passes its ID with a new hidden `--_caller-id` flag. If the record doesn't match a registered instance, the upgrade stops with an error instead of touching the wrong service.

### Upgrade notes

- Upgrade LogstashUI before, or together with, the agents. An older UI sends no key, so a new agent rejects all of its calls.
- Embedded/compose: set the same `LOGSTASH_AGENT_API_KEY` on the UI and the agent. LogstashUI's `bin/start_logstashui.sh` generates it for you.

## [0.5.4] - Safer self-upgrades, upgrade CLI flags - 10/26/2026

### Added

- `logstash-agent upgrade` accepts new flags (#10):
  - `--replace-ctl` regenerates the on-disk `logstash-agent-ctl`. On its own, without `--version`, it only regenerates the ctl and exits. Combined with `--version`, it regenerates the ctl after the binary swap (non-fatal if it fails).
  - `--force` skips the confirmation prompt (like `--yes`).
  - `--ignore-errors` skips rollback if the service restart or health check fails. Backups are kept and the upgrade still exits with an error.
- Controller-triggered self-upgrades re-launch themselves in a transient `systemd-run` unit named `logstash-agent-upgrade-<version>-<epoch>`. The upgrade no longer dies when it stops the agent service that spawned it. Two hidden flags (`--_self-upgrade`, `--_detached`) support this and aren't meant for operators.

### Changed

- `--version` is no longer required for `upgrade` when `--replace-ctl` is given. Without `--replace-ctl`, a missing `--version` still exits with an argument error.

### Fixed

- `perform_upgrade` no longer fails on hosts without the `logstash-agent` systemd unit (for example, when running only multi-instance `managed-agent@N` units). It logs a warning and skips the service restart and health check (steps 9 and 10) instead of failing and rolling back.
- If the systemd-run re-launch isn't available or fails, the upgrade falls back to running in-process rather than aborting.
- Tests: detach binary-path tests no longer depend on the host having `/opt/logstash-agent/bin/logstash-agent`.

### Notes

- No re-enrollment needed. Hosts running 0.5.3 upgrade through the UI as usual. The detached upgrade path only applies once the host is already on 0.5.4.

## [0.5.3] - Canonical systemd unit names, RPS scale testing - 10/06/2026

Package version is **0.5.3**. Pair with **LogstashUI 0.5.3** (lockstep).

### Added

- Upgrades rename existing systemd units automatically. `migrate_legacy_systemd_units` runs from `perform_upgrade`, template install, and `list_instances`. It checks whether each legacy unit is enabled or active (using `systemctl cat` to confirm the unit exists), copies those two states to the canonical unit separately, removes the four old host template files, installs the canonical templates, and runs `daemon-reload` before and after the install. It never runs `enable --now`, so a unit the operator stopped stays stopped and a unit the operator disabled stays disabled. If removing a file fails, the next run tries again. Each rename prints a `renamed: <old> -> <canonical>` line.
- Already-enrolled hosts repair themselves on check-in. `heal_legacy_systemd_units_on_checkin` runs on every check-in loop, but only escalates when a legacy unit file is actually present (that check needs no privileges). Multi-instance hosts escalate through `sudo -n … setup-simulate --yes` and packaged hosts through `sudo -n logstash-agent configure --yes`. The controller never writes to `/etc/systemd/system` itself.
- `logstash-agent-ctl` accepts `is-enabled <unit>` and `daemon-reload` with no unit argument. The sudoers file is unchanged.
- `scripts/scale_test.py` has an RPS mode. `--checkins-per-second` sends check-ins from a small agent pool at a fixed rate for `--rps-duration-seconds` (default 60). It reports the target rate, actual rate and success rate, and estimates how many agents that rate supports at the configured check-in interval (a nominal figure, and a conservative one that subtracts jitter). Results go to `scale-test-rps-<run_id>.json`.
- New scale-test options: `--concurrent-enrollment`, `--checkin-interval-seconds`, `--checkin-jitter-seconds`, `--startup-spread-seconds`, `--checkin-concurrency`, `--verify-tls` (verifies against the enrollment-token trust; off by default) and `--yes`/`--no-yes`. HTTP errors are grouped and summarised.

### Changed

- **Multi-instance systemd units now use canonical `<nodetype>-<role>@N` names.** The four templates were renamed, and `logstash-agent.spec` bundles the new files:

  | Old | New |
  | --- | --- |
  | `logstash-agent@N` | `managed-agent@N` |
  | `logstash-managed@N` | `managed-logstash@N` |
  | `lsagent-simulate@N` | `simulate-agent@N` |
  | `ls-simulate@N` | `simulate-logstash@N` |

  Packaged `logstash-agent` / `logstash` units are unchanged. The bare `logstash-agent` name (without `@`) is never rewritten.
- The repo templates declare `User=logstash`/`Group=logstash` and `Alias=` lines for the old names. The installed copy on each host keeps those `Alias=` lines only if legacy files were present on that host (checked before they are removed), so clean installs never get the old names.
- Old `@N` names are converted to canonical names wherever they appear: registry discovery, `resolve_multi_instance_units`, policy `agent_unit`/`logstash_unit` saved at enrollment, controller restart hints, `main.py` state fill, and `install-registry.json`. `list_instances` saves the corrected entries back to the registry.
- `logstash-agent-ctl` accepts both canonical and old instance names. An old name prints `DEPRECATED` plus the canonical name to stderr, then calls `systemctl` with the canonical name.
- `pyproject.toml` versions use the PEP 440 form (`0.5.3.devN` rather than `0.5.3-devN`), and `_VERSION_TOKEN_RE` accepts `.devN` suffixes.

### Fixed

- `systemctl` returned `Refusing to operate on linked unit file` when `enable_multi_instance_services` was given old `@N` names from policy or state. Those names are now rewritten to canonical names first.
- `_rewrite_legacy_unit` and the `list_instances` upgrade hook no longer swallow exceptions silently. Only `ImportError` is caught (and logged as a warning); any other mapping error propagates.
- Tests: the artifact-deadline test no longer assumes at least one `urlopen` call, and the source-version test reads the expected version from `pyproject.toml` instead of a hard-coded path or constant.

### Upgrade notes

- No re-enrollment needed. After the upgrade, or on the first check-in, the agent switches multi-instance units to the canonical names and keeps their enabled and running state. Scripts or monitoring that use the old names keep working through `Alias=` and the deprecated-name handling in `logstash-agent-ctl`, but should move to the new names.


## [0.5.2] - CLI modes, gated --help, env-vs-yml precedence - 09/02/2026

Package version is **0.5.2**. Works with **LogstashUI 0.5.1 & 0.5.2**.

### Added

- Check-in `status_blob` includes `runtime_download` (`pending|running|ready|failed`, version, error). No progress bars.
- Optional `LOGSTASH_AGENT_LOGSTASH_VIA_UI` (default false; env wins over state `logstash_via_ui`): tarball + `.sha512` from `{logstash_ui_url}/ConnectionManager/LogstashArtifact/{connection_id}/{filename}` with `Authorization: ApiKey` (raw enrollment key — never an `lsui_` admin token), product-CA trust, and **no Elastic fallback when on**. `connection_id` is in the path because a GET carries no body to narrow the API-key lookup.
- Via-UI downloads handle the proxy's cache semantics: `503` (cold cache — the normal first response), `429` (serve cap) and `502` (upstream failed, logged loudly) are retried honouring `Retry-After`, falling back to exponential 15s→300s when the header is absent. `401`/`404`/`405` fail immediately. Bounded by `LOGSTASH_AGENT_ARTIFACT_DEADLINE_SEC` (default 3600); on expiry the next check-in retries.
- Via-UI downloads resume: bytes land in `<download_dir>/.partial/<name>.part`, which survives an agent restart, so a death at 440/450 MB continues with `Range: bytes=<n>-` instead of re-pulling. `416` discards the partial and restarts from zero; orphans older than 24h are swept.
- Agents report `logstash_via_ui` in the `GetConfigChanges` body, so toggling the proxy checkbox alone produces a `logstash_runtime` delta. The **persisted state** value is sent, not the env override, which would otherwise disagree with policy permanently. Check-in drift detection compares it too, since a checkbox flip does not move the revision number.
- `logstash_via_ui` is now read from all three server channels: enrollment `policy_config` (previously dropped), check-in, and the config delta's `logstash_runtime.via_ui`.
- `logstash-agent --version` prints agent version and exits (lightweight).
- `LOGSTASH_AGENT_TLS` (default true) disables FastAPI SSL termination when false. Inbound HTTPS also requires an `https://` UI URL and a pinned product CA; leftover `agent-server.crt` is not enough. Not recommended.
- `LOGSTASH_UI_TLS_INSECURE` (default false) skips verifying the LogstashUI certificate when the UI URL is `https://`. The agent still attempts the well-known CA pin and does not fail if it misses. `http://` UI URLs skip pin/verify entirely. Not recommended. Elastic artifact downloads still verify.

### Changed

- First-class CLI `--mode` values: **packaged**, **managed**, **simulate**, **embedded**. Aliases rewritten on load and argparse: `default`|`agent` → packaged, `host` → managed.
- `--help`, admin commands, and `--enroll` no longer load agent yml or create `/etc/logstash` pipeline dirs.
- Documented config precedence: systemd `agent.env` / Logstash env win over `logstash-agent.yml` when set (example yml, installer templates, README).
- `resolve_path_settings_from_env(require_writable=True)`: missing directories are skipped; an explicit env path that exists but is not writable no longer falls back to `/etc/logstash`.
- Missing VERSION tree: start a **background** download (per-version flock still in ensure) and **hold the whole policy revision** (no yml/jvm/log4j2/keystore/pipelines, no revision bump) until the tree exists. Next check-in after ready: snapshot → apply → flip `LOGSTASH_BINARY` immediately before the single restart.
- Packaged/embedded: VERSION pin is a no-op (log once, no download). UI policy should not attach VERSION pins to those roles.
- `install --enroll` skips overwriting `/opt/logstash-agent/bin/logstash-agent` when it is the same file or the same version; dest newer is not downgraded; unknown dest version refuses overwrite.
- Dest older: prompt to upgrade in place (copy to `.new` + rename; `--yes` accepts). Either answer still enrolls.
- After an accepted in-place replace, restart running agent units only.

### Fixed

- Empty or missing `settings_path` no longer becomes cwd (`Path('')` → `.`) during runtime-upgrade snapshot or rollback. Settings copy/restore are skipped; env and `meta.json` still land under `path_root`.
- Check-in / node stats / health / simulate watchdog probed `localhost:9600` even when systemd `agent.env` had `LOGSTASH_API_PORT=9561`. They now use env-first `resolve_logstash_api_port` and persist the resolved int into `logstash_api_port` and `api_port` so state matches what we probe.
- **Policy `jvm.options` was written but never applied on managed/simulate instances.** JVM settings were absent from the `java` command line. `logstash.lib.sh` finds jvm.options by scanning `"$@"` for an argv entry *equal to* `--path.settings` and reading the next one; both Logstash units passed the equals form (`--path.settings=<dir>`), which never matches, so `LS_JVM_OPTS` was never exported and Logstash silently used the stock jvm.options from `LOGSTASH_HOME`. `logstash.yml` and `log4j2.properties` were unaffected because the Java settings loader accepts either form — which is why this was the only setting that went missing. Present since multi-instance units were introduced, so managed/simulate JVM tuning had never worked. Packaged (distro `logstash.service`) and embedded (Popen argv) already used the two-argument form and were never affected.
- Both Logstash units now pass `--path.settings` as two arguments, **and** the per-instance env file exports `LS_JVM_OPTS` outright, so correctness no longer rests on that argv scan. The env line is written only when jvm.options exists — naming a missing file makes `JvmOptionsParser` fail and Logstash refuse to start — and is added/removed as policy starts or stops supplying the file. A test asserts no shipped unit uses the equals form.
- jvm.options is now written mode `0644` by both writers. `logstash.lib.sh` requires `[ -r ]` to pass **for the logstash user**, so under a restrictive umask a root-owned `0600` file reproduced this exact bug — and, with `LS_JVM_OPTS` set, would turn it into a start failure. Newly relevant now that Logstash actually runs as `logstash` rather than root.
- Already-enrolled managed/simulate hosts self-heal: on controller start a stale unit (still equals-form) or an env file lacking `LS_JVM_OPTS` triggers a repair. The env half needs no privileges and **on its own fixes the bug**; refreshing `ExecStart` needs root and goes through the existing root → `sudo -n … setup-simulate` escalation, falling back to a warning pointing at `sudo logstash-agent configure`. The Logstash unit must still be restarted — `daemon-reload` does not re-exec a running process.
- **Install never created the `logstash` user.** The account was only ever *looked up* — it existed solely as a side effect of installing the Logstash DEB/RPM. On a host without the package, install silently produced root-owned directories, systemd units with **no `User=`** (so both the agent and Logstash ran as root), and a sudoers file granting rights to a nonexistent user. `install`/`configure`/`setup-simulate` now create the system group and user the way the package scriptlets do (`--system`, `--gid logstash`, home `/usr/share/logstash`, `--no-create-home`, nologin shell), before any directory is chowned. Idempotent: a host that already has the Logstash package runs no commands. If the account cannot be created the install **aborts** with the manual `groupadd`/`useradd` commands rather than continuing as root.
- All five systemd units now declare `User=logstash`/`Group=logstash` unconditionally. The packaged unit used to omit them when the account was missing, and the four multi-instance templates shipped with them commented out and uncommented only if the account happened to resolve.
- `sudo logstash-agent configure` is now a one-shot repair for hosts installed before the above: it creates the account, re-applies ownership to `config`/`state`/`logs`/`cache`/`logstash-versions` and every `managed-*`/`simulate-*` tree, fixes `state/.secret_key`, and rewrites all unit files — including the four multi-instance templates, which `configure` previously never touched. `bin/` is deliberately left root-owned, since sudoers grants `logstash` NOPASSWD on `bin/logstash-agent`. Units must be restarted for `User=` to take effect.
- `create_directories()` and `configure_logstash()` no longer log `✓ ... (owned by logstash)` when ownership actually fell back to root — the false success message that hid the missing account.
- `verify_logstash_installed()` no longer counts the `logstash` account as evidence that Logstash is installed, since the installer now creates it.
- systemd `logstash-agent@N` failed immediately: argparse rejected `--mode managed` (`invalid choice`). Units already passed managed; CLI validation had not.
- `--mode host` now maps to **managed** (0.5.1 mapped it to packaged). Same rewrite in argv peek, controller startup logs, and Logstash unit name (`logstash-managed@N`).
- `--enroll` no longer creates pipeline dirs; packaged/managed are included in simulation-style Logstash restart dispatch.
- Embedded supervisor records `_healthy_since` on first healthy API response and clears it on restart / sustained unresponsive (pipeline-bus warmup). Tests existed; the field never landed.
- `restart_logstash` unit tests mock `systemctl_via_sudo` so they do not need a host `systemctl` (macOS/Windows).
- Logstash pin changes (`VERSION` X→Y and `SYSTEM` ↔ `VERSION`) snapshot instance config+env, wait 180s for the API after restart, and restore the snapshot plus the previous binary if the new process never answers. Incomplete snapshots roll back on controller start / next check-in.


## [0.5.1] - Agent roles, multi-instance, TLS, pure-Python keystores - 08/31/2026

Package version is **0.5.1**. Pair with **LogstashUI 0.5.1**.

### Roles and multi-instance

- Modes: **`packaged`** (production; legacy `default` / `agent` / `host` map here), **`managed`**, **`simulate`**, **`embedded`**.
- Controller waits for enrollment state on start (avoids permanent Offline when the unit starts before state relocate finishes); `get_or_create_agent_id` no longer wipes enrolled fields.
- Simulate **N:** `/opt/logstash-agent/simulate-N/`, units `lsagent-simulate@N` / `ls-simulate@N`, ports **9500+N** / **9560+N**.
- Managed **N:** `/opt/logstash-agent/managed-N/`, units `logstash-agent@N` / `logstash-managed@N`, ports **9600+N** / **9700+N**.
- **Host coexistence:** per-instance state (`LOGSTASH_AGENT_STATE_DIR`) and config (`LOGSTASH_AGENT_CONFIG`); multi-instance yml lives under the instance tree so Packaged `/etc` + `/var/lib` stay untouched.
- Install registry (`/opt/logstash-agent/state/install-registry.json`); CLI `list-instances`; `uninstall --instance simulate-N|managed-N` removes one role (units + path tree); full `uninstall --purge` wipes `/opt/logstash-agent` and the CLI symlink.
- Agent-owned paths consolidated under `/opt/logstash-agent/{bin,config,state,logs,cache}` (no more `/etc`, `/var/lib`, `/var/log`, `/var/cache` for agent data).
- `logstash-agent-ctl` for sudo-rs-safe systemctl (packaged + multi-instance units, numeric instance ids only).
- Install is a full deploy (enable+start agent unit). Distro **`logstash` is enable-only** (never bounced at install).
- Non-root enroll + `setup-simulate` for deferred multi-instance materialize; bare simulate recovery / watchdog for enrolled sim.

### VERSION Logstash pins

- Policy `logstash_source=VERSION` downloads Elastic artifacts into `/opt/logstash-agent/logstash-versions/`.
- Applied on check-in without re-enroll; updates instance `env` `LOGSTASH_BINARY` (simulate and managed) and restarts Logstash when the binary changes.
- CLI: `list-versions`, `ensure-version`, `prune-versions` (keeps pins still in use).

### TLS

- Product-CA trust pin from enrollment fingerprint / well-known `ca.crt` bootstrap (embedded retry loop).
- Agent API served over **HTTPS** with product-CA-signed leaf (CSR at enroll/check-in; SAN drift re-issue).
- **Callback host defaults to non-loopback IPv4** (check-in/enroll `host` + `callback_ip`) so containerized LogstashUI can reach the agent without host DNS. Override with `LOGSTASH_AGENT_CALLBACK_HOST`.

### Keystores

- Pure-Python PKCS#12 keystore create/add/update/remove (default path; optional CLI fallback).
- Unauthenticated keystores; password set/clear/migrate on check-in; env file set/clear for `LOGSTASH_KEYSTORE_PASS`.
- Pre-simulation keystore sync API with compare-and-skip.

### Upgrade notes

- **Production agents do not need to re-enroll.** Upgrade package, restart the unit, confirm `mode=packaged` or `mode=default` in logs.
- Add Simulate/Managed instances with a new policy token (`install --enroll` or enroll + `setup-simulate`); existing Packaged service is left alone.
- Day-2: `logstash-agent list-instances` for a host map.

### Scale testing

- Added `scripts/scale_test.py` — end-to-end scale test that enrolls N agents, collects timing metrics, and generates a markdown report.
- Report includes average, median, min, and max enrollment and check-in latencies per batch.
- Automated mode: iterates over increasing agent counts and accumulates results across runs.
- Batch enrollment is resilient — test continues with however many agents successfully enrolled.

### Fixed

- Fixed additional edge cases in cold-start sequencing that could cause the agent controller to report Offline on fresh installs.


## [0.3.2] - SNMP compatibility

### Added

- Added SNMP management compatibility to Logstash Agent.
- Added support for applying multiple managed solution configurations in a single agent update cycle.
- Added ±10-second jitter to agent check-ins to reduce synchronized polling across large deployments.
- Added logging when Logstash keystore values are cleared.
- Added a post-installation `configure` command for environments where Logstash is installed after the initial Logstash Agent setup.
- Added support for Logstash source installations and other nonstandard installation layouts.
- Added further test coverage for newly introduced SNMP and Logstash Agent functionality.

### Changed

- Updated Logstash compatibility to 9.4.3 for LogstashUI 0.5.x.
- Changed policy application so agent and network policies are combined before being applied, preventing multiple Logstash restarts.
- Refactored policy application to support future solutions managed by Logstash Agent.
- Changed keystore handling so removing values no longer restarts Logstash.
- Keystore changes now restart Logstash only when values are created or updated.
- Normalized keystore key casing to prevent values from being rewritten continuously.
- Updated the installer to repair `/var/log` permissions when Logstash is not installed.
- Removed the requirement for Logstash to be installed and managed through `systemd` during initial setup.
- Updated installation behavior to support source builds and nonstandard Logstash installations.
- Moved controller logger initialization to the top of the module.

### Fixed

- Fixed an incorrect default port in the agent configuration and updated the related documentation.
- Fixed agent policies being applied before network policies, which caused Logstash to restart twice.
- Fixed repeated keystore writes caused by inconsistent key-name casing.
- Fixed installation failures caused by incorrect `/var/log` permissions when Logstash was not already installed.

## [0.3.1] - Simulation Slot Fixes and Port Update - 06/07/2026

### Added

### Changed

- Updated the default LogstashAgent port from `9600` to `9650` to avoid conflicts with Logstash monitoring APIs.

### Fixed

- Fixed an import issue that could occur when simulation slots were being deallocated.
- Fixed an issue where simulation slots were not properly evicted when a new pipeline needed to take over an existing slot.
- Fixed simulation flow so slot eviction properly waits for the new pipeline to be backfilled before continuing.

## [0.3.0] - Logstash Agent - ARM Compatibility - 05/14/2026

### Added

- Added ARM Docker image builds to the GitHub Actions workflow after successful test completion.

### Changed

- Incremented the application version number.
- Updated the preferred Logstash Agent version preemptively for the next release.
