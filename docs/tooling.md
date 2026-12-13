# Runtime tooling

SentinelO2 resolves external programs through configurable `tooling` policy instead of assuming the service process's inherited `PATH`.

Example:

```yaml
tooling:
  path:
    - /usr/local/bin
    - /usr/bin
    - /bin
  executables:
    uv: /usr/local/bin/uv
    git: /usr/bin/git
  uv_python: "3"
  forbid_direct_python: true
```

`path` controls the search path used for agent-spawned external programs. `executables` can pin individual tools to exact paths. Resolved tool paths are reported in agent state/capabilities so PATH/version mistakes are visible remotely.

`forbid_direct_python` rejects direct `python`, `python3`, `pip`, and `pip3` exec requests with a `use_uv` error. The legacy hosted API value `script_run.interpreter=python3` remains accepted and is translated to `uv run --no-project --python <uv_python> python ...`.

Host-wide installation layout is intentionally outside this repository: SentinelO2 consumes configured/global tools but does not rearrange machine Rust, uv, sccache, or filesystem mounts.

## Unattended privilege escalation

The agent never requests an interactive sudo password for its own operations. Native Unix sudo invocations use `-n`, and native systemctl invocations use `--no-ask-password`. Direct shell invocations of these helpers are made noninteractive as well; the leading no-prompt option is transparent to the exec allowlist, so an authorization such as `sudo cat` covers both `sudo cat ...` and `sudo -n cat ...`, without authorizing unrelated commands or target users. A missing command-specific sudoers grant causes the operation to fail immediately rather than opening an authentication dialog. Windows sudo/UAC is not supported by the unattended agent. Arbitrary scripts and subprocesses remain responsible for their own noninteractive behavior; use the structured `sudo=true` option rather than prompting inside a script.

## Python script runtime and SSH targets

Python `script_run` stages a small `sentinelx_runtime.py` module beside the ephemeral script. It is versioned with the agent and disappears with the script workdir, so callers do not need to install or manage a helper package.

```python
from sentinelx_runtime import exec_ssh

with exec_ssh("jan@acer") as target:
    status = target.run(["git", "status", "--short"], cwd="~/projects/example")
    target.bash("printf '%s\\n' \"$1:$TOKEN\"", "literal $() data", env={"TOKEN": "value"})
    target.python("print('hello from the remote host')")
```

`exec_ssh()` owns one multiplexed OpenSSH session for the context. `run(list[str])` keeps dynamic values as argv data across the SSH boundary; `run(str)` intentionally requests a remote shell command. `bash()` and `python()` send source on stdin instead of interpolating it into an SSH command string. All three accept `env=`; environment values are framed over stdin rather than exposed in the remote command line, while `sudo=True` preserves only the requested variable names. `cwd` accepts ordinary absolute/relative paths plus `~` and `~/...`, resolved against the SSH login user's home. Results expose stdout, stderr, return code, byte counts, truncation state, and `check()`.

The helper is non-interactive (`BatchMode=yes`) and uses the normal SSH configuration/credentials of the agent account. Remote execution is currently Linux-first: commands are bounded with `timeout(1)`, calls using `env=` or `cwd` and `bash()` require Bash, and `python()` additionally requires `uv` and Python on the remote host. This is an ergonomic runtime for the already-arbitrary-code `script_run` capability; it does not make `script_run` subject to `allowed_commands`.

## Exec command encoding

The `exec` operation accepts ordinary UTF-8 shell text in `command`. For multiline or escaping-heavy commands, callers may instead pass `b64,<payload>`, where `<payload>` is standard Base64 encoding of the UTF-8 command text.

The agent decodes this prefix before direct-Python, strict-segmentation, and command-allowlist checks. Invalid Base64 or decoded non-UTF-8 is rejected as `invalid_payload`; encoded commands do not bypass normal exec policy.

## Optional command admission policy

The default agent build has no textual command allowlist. Commands execute under the agent OS identity, subject to enabled operations, the OS permissions and independent tooling checks. This is not a shell sandbox. The optional allowlist only filters the submitted `exec` source; it does not mediate subprocesses, `script_run`, or structured operations.

To build and activate the existing text filter:

```sh
cargo build -p sentinel0-agent --features command-allowlist
```

```yaml
exec_mode: allowlist
allowed_commands: [git, "sudo systemctl"]
```

The optional `sentinel0-command-allowlist` crate provides the existing whole-word/chain filter and the `strict` variant (which additionally rejects substitutions, file redirection, and control characters). The empty list denies all exec commands. A configured allowlist or strict mode is rejected when the binary does not include that module; it is never silently ignored. Explicit `exec_mode: unrestricted` disables the filter. Existing configurations with an explicit `allowed_commands` list or legacy opt-in flags also count as opting in when no mode is provided. Missing, invalid or unreadable configuration is an error; an empty YAML mapping explicitly selects the default policy.

For a custom Rust integration, implement `sentinel0_command_policy::CommandPolicy` (or use its re-export from `sentinel0_agent`) and assign `Policy::command_policy = Some(Arc::new(MyPolicy))` before constructing `CoreDispatcher`. The interface receives decoded shell source, returns a structured rejection, and reports the active module name and description. No built-in allowlist dependency is needed. The optional `shell-analysis` feature exposes the existing limited shell analyzer for consumers that need it; it does not execute or sandbox commands.

The `capabilities` response reports `exec_mode`, `command_policy_active`, and `builtin_command_allowlist_available`. The old list-related fields describe only an active policy that exposes a list. A custom filter can omit those details.

When the optional built-in allowlist is enabled, the agent supplies a comparison normalizer that ignores only the leading unattended option for sudo/systemctl (including configured executable overrides). The generic command-policy interface still receives the original source, and other elevation options remain significant.
