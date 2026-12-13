# SentinelX compatibility target

This repository has one current goal: be a boring drop-in Rust replacement for
the official SentinelX agent. Sentinel0² architecture work is out of scope until
the compatibility replacement is complete and has been used in anger.

Reference surfaces:
- `pensados/sentinelx-cloud-protocol` protocol package 1.13.5.
- `pensados/sentinelx-cloud-core` 0.23.56 behavior at reviewed upstream commit
  `af4ea00167505f60b0c1261000d4f0d91b5ece2c`, with known bugs fixed rather
  than intentionally reproduced.
- `.github/upstream-parity.json` is the durable reviewed-release baseline.
  Scheduled maintenance ignores unreleased same-version commits; each upstream
  core/protocol version bump gets its own immutable commit/file/release-note/test
  dossier issue. The resolving SentinelO² update commit advances only that
  component's version/SHA baseline and closes the corresponding issue.
- Checked-in semantic fixtures under `fixtures/official-v1.13/`, generated
  from the official Python protocol; see [fixture provenance](fixtures/official-v1.13/README.md).

## Matched and tested

### Transport and protocol

- Bearer authorization on `/agent/connect`; token is never placed in the URL.
- `--verify-enrollment` performs a one-shot authenticated WebSocket probe and
  distinguishes hub rejection from network failure. A policy close (`1008`)
  is classified as `enrollment_rejected`, matching the upstream close/frame
  race as well as explicit JSON error frames.
- SentinelX protocol 1.13.5 constants and all 31 official operation names.
- Strict JSON message parsing equivalent to Pydantic `extra="forbid"`.
- `opaque_ref` maximum length of 256 characters.
- Hello / welcome / request / response / ping / pong / event / error semantic
  round-trips against official Python-generated fixtures.
- Binary transfer mini-frame layout: 16-byte transfer ID, BE u32 chunk index,
  payload; malformed short frames are rejected.
- Source export sends the raw binary frame before its JSON chunk ack.
- Destination transfer frames are durably staged before
  `transfer_chunk_ack`.
- Reconnect schedule, jitter, saturation and `retry_after=` parsing/clamping.
- 1012 restart reconnect behavior and retryable enrollment rejection.
- Bounded connect/welcome deadlines.
- Established-session loss discards stale pre-welcome backoff history.
- Malformed/unknown inbound JSON frames do not kill an otherwise healthy
  session.
- Application ping gets a fresh-timestamp pong.
- Request dispatch never blocks socket reads / ping handling.
- Tungstenite native outbound keepalive is disabled; application heartbeat is
  the active liveness mechanism while inbound WebSocket Pings are still
  answered automatically.

### Durable work and response handling

- Background request running ack, detached execution and `job_completed`
  result mapping.
- Completion is persisted before delivery, replayed after reconnect and removed
  only after successful send.
- Upstream 0.23.3 late-completion ordering is matched without copying the Python
  replay lock/in-flight set: persisted background completions are transmitted only
  by the active session. Persistence wakes that session even when its opening replay
  already ran, and heartbeat replay provides a second drain path. Worker tasks never
  directly send a persisted completion, so the duplicate-send race is absent by
  construction.
- Pending result store uses atomic replacement, a 24 h TTL, 500-file cap, safe
  job IDs, corrupt-file cleanup and duplicate replacement.
- Handler panics are converted to structured `internal_error` responses rather
  than taking down the connection loop.
- Official response bounding is checked against Python-generated fixtures and
  applied to foreground and background responses. Protocol 1.13.5 semantics are
  matched: oversized strings, nested lists and nested maps are trimmed in place;
  error messages/details have their own bounded diagnostic budget so they cannot
  evict a useful operation result; error codes are always capped to 128 characters;
  request/response IDs are capped to 256 characters; and `_truncation.omitted`
  reports JSON Pointer paths plus kept/omitted counts instead of marker elements.
- 0.18 `_sx_timing` metadata is attached to ordinary foreground results for Hub-side timing; the hosted Hub consumes and strips it before caller-visible tool output.
- Sentinel0² additionally attaches caller-visible `response_time` to every successful foreground `result` map as compact UTC `HH:MM:SS`. Background acknowledgements are stamped too. Keeping this additive extension inside `result` preserves the strict v1 response envelope while giving chat/model clients a cheap clock sample on every normal tool return. The former `agent.response_timestamp_interval_seconds` option is still accepted for config compatibility but is ignored.

### Host configuration and operations

- Existing `/etc/sentinelx/identity.json` and YAML policy/config are consumed
  directly; no host re-enrollment or config migration is required.
- Upstream 0.20.0 credential rotation is matched: after a proven-good session,
  credentials past half-life rotate through `POST /agent/rotate`, are written
  atomically to a separate mode-0600 `identity.rotated.json`, and are preferred
  only when they parse, are unexpired and match the enrolled host. The original
  enrollment identity is never overwritten, so rotation failure cannot strand a host.
- Upstream 0.23.0 single-instance semantics are matched on the current POSIX
  target: normal startup takes a nonblocking exclusive OS lock per host ID in
  the same writable state directory used for rotated credentials, records the
  holder PID, keeps different host IDs independent, and exits with status 3 on
  contention so a supervisor can retry. `--verify-enrollment` returns before
  lock acquisition, and absence of any writable state directory degrades with
  a warning rather than preventing the agent from starting.
- Upstream 0.23.1 was reviewed and is Windows-only: the Python agent moved its
  `msvcrt` locked byte 1 MiB past the PID text so a refused process can still
  read the holder PID. SentinelO² currently has no Windows agent build and uses
  POSIX `flock`, which does not hide the PID bytes, so there is no production
  change to port. A future Windows lock implementation must preserve this
  requirement and must not lock over the PID text at offset zero.
- Upstream 0.23.7 was explicitly reviewed. Its child-priority reset compensates
  for the official installer's `Nice=-5` and `OOMScoreAdjust=-500`. SentinelO²
  does not configure raised agent priority in this repository, and the current
  production unit runs at `Nice=0`, `OOMScoreAdjust=0` with `KillMode=process`,
  so child processes are already neutral and no Rust spawn hook is required.
  If future packaging raises either priority value, it must add a safe child
  neutralization mechanism at the same time rather than relying on inheritance.
- Upstream 0.23.8 audit compaction is matched with a stricter local privacy
  rule: `content_base64` is replaced by decoded byte count + SHA-256 (or a
  character count when malformed), text above 65,536 characters is replaced by
  count + SHA-256 + a bounded head, and token-like strings are still redacted.
  Ordinary paths, commands and prose remain readable. The request object itself
  is never mutated.
- Upstream 0.23.9 and 0.23.10 are satisfied by the protocol 1.13.2 update above;
  the intermediate 1.13.1 list-trimming behavior is superseded by 1.13.2's
  list+map trimming and omission metadata.
- Upstream 0.23.11 was reviewed. Its `Path.exists()` permission fix is specific
  to Python 3.14; Rust file operations already use fallible metadata calls and
  preserve `PermissionDenied`. The upstream root-owned-checkout update playbook
  is not shipped by this repository, so that config-only change is not ported.
- Upstream 0.23.12 systemd user services are matched on Linux. `services.<name>.user`
  is validated as a conservative POSIX-style account name. When the agent runs
  as that user it invokes `systemctl --user` with the user's runtime/bus
  environment; otherwise it uses non-interactive sudo with
  `systemctl --user --machine=<user>@.host`. Unknown users return a structured
  `service_user_not_found`, and invalid configured users are skipped rather than
  silently retargeted at the system manager.
- Upstream 0.23.13 unreadable-directory semantics are matched: an unreadable
  requested directory returns `permission_denied` instead of a false empty/no
  matches result, while unreadable nested directories/files make list/search
  results explicitly `partial`, with bounded `unreadable_dirs` evidence and a
  warning that absence was not proven.
- Upstream 0.23.29–0.23.35 parity adds fresh edit mtimes, writable-handle cross-filesystem upload finalization with destination-oriented permission errors, stdio JSON-RPC/MCP local APIs with fixed argv and bounded child cleanup, 250 ms Happy-Eyeballs address racing for both normal and enrollment connections, secret edits with backup/diff/audit suppression, and fail-closed exec concessions including empty-allowlist deny-all, relative file operands, file-reading options and redirections.
- Upstream 0.23.36–0.23.56 was reviewed cumulatively. Applicable Linux behavior is matched natively rather than copying the Python helper structure: process cancellation snapshots descendants before process-group kill and also terminates `setsid` escapees; Bash execution starts without profile/rc/BASH_ENV/exported-function hooks; custom edit validators and privileged edit commit helpers share the central bounded process lifecycle; script `cwd` is reflected in `PWD` and Python import order; hub URLs normalize optional `/agent/connect`; whole audit entries are capped to 64 KiB; upload chunk indexes are bounded without allocation proportional to the largest index; and trusted URL fetches retain DNS pinning plus proxy bypass prevention. The upstream Windows `icacls` timeout change is non-applicable to this Unix agent.
- The 0.23.52/0.23.53 edit/create invariants are matched more strictly on Linux: a create commits with `RENAME_NOREPLACE` (with the same safe hard-link fallback used by `tempfile`) and a sudo create runs the same Rust no-clobber commit primitive through the agent's hidden privileged helper, so a path that appears after validation is never overwritten even on filesystems without hard-link support. Failed creates remove only empty parent directories that the edit itself created. SentinelO² treats sudo-enabled agents as host-trusted/root-equivalent; command/path authorization is not a security boundary for this helper.
  Existing-file unprivileged in-place fallback is permitted only when a durable recovery backup exists, and a failed in-place write restores that copy before returning.
- Upstream 0.23.54/0.23.55 total-budget cleanup fixes were reviewed. SentinelO² does not wrap git/project-snapshot subprocesses in a second outer cancellation budget: each child receives the authoritative bounded timeout directly from the central runner, which reports `left_running` and cleanup errors itself. The Python double-timeout propagation bug therefore has no corresponding Rust path.
- Applicable Linux/cross-platform behavior through upstream 0.23.35 is
  matched. This includes host-valid config-edit guidance; `exec_mode`
  (`allowlist`, `strict`, `unrestricted`); whole-word command
  matching and full chain authorization; strict shell grammar/substitution/
  redirection hardening; Git option-injection checks; upload destination
  reauthorization and reserved staging protection; atomic cross-filesystem
  upload finalization; Python validation without `__pycache__`; a 60 s
  reconnect-delay cap; UTF-8 BOM handling; strict rejection of malformed config at startup and in `--check-config`; and help/
  capabilities reporting the effective exec policy.
- Upstream 0.23.20 was reviewed as Windows-only WDAC handling for an unsigned
  Python console-script launcher that the Rust agent does not have. Upstream
  0.23.27 was reviewed as macOS LaunchAgent/LaunchDaemon restart guidance that
  this Linux-first build does not ship. Upstream 0.23.25 is likewise entirely
  Windows-specific (Scheduled Task / service restart targeting) and is
  non-applicable to this Linux-first implementation.
- Linux host/OS/kernel/CPU/memory/uptime/load metadata used by hello/state.
- Capabilities are derived from the dispatcher surface rather than maintained
  as a second drifting list. Full capabilities include upstream policy evidence
  (`disabled_ops`, `exec_strict`, `unusable_commands`, locations and config
  location); compact capabilities match the progressive discovery contract.
- Linux handlers for capabilities/help/state, exec, script_run, service/restart,
  native structured edit and chunked edit, read/list/search, move/copy/delete,
  chmod/chown, git, project_snapshot, upload, binary file export, local audit
  and local_api.
- Upload URL fetching preserves the official HTTPS-only + trusted-host + public
  DNS/IP + no-redirect SSRF policy.
- Local API supports declared-action Unix-socket HTTP/JSON-RPC, field
  projection, declared parameter schemas, compatibility probes rechecked on
  each call so service restarts cannot inherit stale verdicts, and `run_as`
  through a deliberately narrow `sudo -n -u` relay implemented by the same
  Rust binary.
- `upload_init.land_in_place` matches upstream 0.19.0: an opted-in transfer may
  land directly under an rw path; otherwise it falls back to staging.
- `read`/`list` distinguish host permission errors from missing paths, matching
  upstream 0.19.1 diagnostics.
- `script_run` names staging host conditions (`no_space`, `permission_denied`,
  `read_only_filesystem`, `staging_failed`) and non-sudo cwd failures
  (`permission_denied`, `not_found`, `not_a_directory`) as in upstream 0.19.3,
  while preserving `interpreter_missing` when cwd itself is valid.
- Hello advertises upstream-compatible `agent_name=sentinelx-core` and the
  configured preferred tool profile.
- Help implements the upstream progressive topic/path/playbook/pagination
  query surface while retaining concise fork-specific project prose.
- Native edit is atomic, keeps permissions where appropriate, backs up the old
  file and deliberately advances mtime.
- Upstream 0.23.5 systemd validation is matched: unit candidates are copied to
  a private verification directory under the target's real unit basename before
  `systemd-analyze verify`; drop-ins and other unsupported files are refused
  before mutation. Permission-denied path inspection is reported as a structured
  refusal instead of surfacing as an internal worker failure.
- Upstream 0.23.6 ownership preservation is matched without handing a file to
  the agent user: if an unprivileged atomic replacement cannot chown its temp
  inode back to the target owner/group, a writable existing regular file is
  updated in place after backup, preserving its inode, owner, group, mode and
  ACLs; a non-writable target is refused instead.
- Upstream 0.22.0 dry-run edit semantics were already satisfied by the Rust
  architecture: edit candidates and validation live under the private SentinelX
  staging root rather than beside the target, and target parents/files are
  created only by the real write path. Regression tests now pin that dry-run
  creates, existing-file dry runs and missing targets leave the target directory
  untouched.
- Upstream 0.21.0 terminal backup deletion is matched: files whose names match
  legacy timestamp-only backups or the hardened timestamp+nonce backups produced
  by this Rust agent may be deleted without creating a backup-of-a-backup. The
  response reports `backup=null` and `terminal=true`; ordinary user files such
  as `config.bak` retain the mandatory-backup guarantee.
- External tools are resolved through configurable `tooling` policy and the
  resolved paths are exposed in state/capabilities for diagnosis.
- Legacy `script_run.interpreter=python3` remains accepted for the hosted Hub,
  but executes through `uv run`; direct Python/pip `exec` requests can be
  rejected with `use_uv` while preserving the old request schema.
  Python `script_run` also stages the version-matched `sentinelx_runtime`
  helper; its `exec_ssh()` context reuses one multiplexed OpenSSH session and
  provides argv-safe `run`, stdin-fed `bash`, and stdin-fed `python` remote
  execution without requiring a separately installed runtime package. Remote
  calls accept `env=` without placing environment values in the SSH command
  line, and `cwd` understands `~`/`~/...` relative to the SSH login user.
- Command admission filtering is intentionally optional, unlike upstream.
  The default build omits the `sentinel0-command-allowlist` dependency, and
  an empty configuration selects no filter. Opt-in builds support the
  existing `allowlist` and `strict` modes. Explicitly configured filters
  unavailable in the binary fail configuration loading. Custom Rust
  integrations may inject a `CommandPolicy`; the filter is not an OS
  sandbox and does not mediate `script_run` or subprocesses.
- `exec` and `script_run` capture child output with bounded head/tail buffers,
  report exact stdout/stderr byte counts when truncated, and kill process
  groups on timeout. Upstream 0.23.14 partial-output semantics are matched:
  bytes written before the deadline remain in the timeout result. Upstream
  0.23.18 cleanup semantics are also matched: post-timeout process/pipe cleanup
  is bounded to five seconds and reports `left_running=true` when an escaped
  descendant survives instead of extending the request indefinitely. Upstream
  0.22.1 cancellation semantics remain matched: cancelling an in-flight `exec`
  drops a process-group guard that synchronously kills the shell's whole group.
- Service actions invoke `systemctl`/`sudo` as argv rather than routing fixed
  operations through a shell.
- External edit validators have bounded diagnostics, a deadline and process
  group cleanup; JSON/YAML/TOML validators remain in-process.
- Move/copy/delete operate on the named directory entry rather than following
  a final symlink. Recursive copies preserve symlinks, and cross-filesystem
  copy/move stages and fsyncs the replacement before committing it.
- Search reports Unicode character columns and also exposes `byte_column`.
- Upstream 0.23.2 scan lifetime semantics are matched without copying Python's
  executor implementation: list/search scans have a 50 s cooperative budget
  and return partial results with `truncated_reason=time_budget`; result caps
  report `max_entries`/`max_results`. At most four list/search workers may
  occupy Tokio's blocking pool concurrently. The permit is owned by the
  blocking task itself, so a caller timeout cannot free the slot while an
  abandoned scan is still running, while ordinary reads never consume a scan
  permit and remain responsive behind scan load.
- Upstream 0.23.4 queue-inclusive scan budgeting is matched: the deadline is
  captured when the request reaches the dispatcher, before waiting for one of
  the four scan permits. A scan whose budget is exhausted in that queue returns
  `truncated_reason=time_budget` and `not_started=true` without traversing the
  target tree.
- Trusted `file_url` connections are pinned to the exact public DNS answers
  vetted by the SSRF check, closing the check/connect second-lookup race.
- Local audit keeps bounded useful request context rather than raw bulk payloads:
  large/base64 bodies are compacted to summaries, token-like strings are redacted,
  and ordinary small values remain visible for diagnosis.

### Verification

- The full workspace suite is required to pass in GitHub Actions on the pinned
  Rust 1.99.1 toolchain. This application does not maintain a separate older MSRV.
- Real local WebSocket tests cover reconnect/liveness and binary transfer.
- Property tests cover protocol parsing/bounding behavior.
- `cargo clippy --workspace --all-targets -- -D warnings` is clean.
- Workspace lint policy forbids unsafe code.
- `protocol_json` and `binary_frame` libFuzzer/ASan targets are runnable and
  pass 10k-run smoke tests.

## Remaining compatibility work

These are not blockers for the current Linux host, but remain before claiming a
universal replacement:

- Expand per-handler response-shape differential fixtures against the official
  Python implementation, especially obscure error branches.
- Cross-platform service/install/update packaging for macOS and Windows, plus
  the current Windows-only service/PowerShell/console fixes in upstream 0.18.x.
- Exercise the self-update/installer path independently of the existing Linux
  systemd unit.
- Longer-duration reconnect and fuzz soak beyond the bounded pre-deploy suite.

## Intentional bug fixes

Do not reproduce implementation accidents that are not required by the hosted
wire contract:

- edits preserving the old source mtime and fooling Cargo/Make/Ninja;
- stale reconnect history causing an established session to inherit a long
  pre-welcome penalty;
- connection/welcome operations without explicit deadlines;
- background completion disappearing when the request WebSocket dies;
- duplicate native WebSocket keepalive in addition to the application heartbeat;
- capability lists drifting away from the handlers the process can execute;
- unbounded subprocess output buffering before the response-size limiter runs;
- copying a symlink by dereferencing its target, including targets outside the
  allowed tree;
- destroying an existing copy/move destination before its replacement is
  completely staged;
- byte offsets presented as human text columns;
- fixed service actions unnecessarily interpreted by Bash;
- direct Python/pip invocation from agent-controlled execution paths when uv is
  available;
- opaque dependence on whatever executable PATH the service happened to inherit;
  resolved external tools are now configurable and reported explicitly.

Every intentional deviation should have a regression test and be recorded here.
