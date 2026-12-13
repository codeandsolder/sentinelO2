use crate::{
    handler_error::{HandlerError, HandlerResult},
    policy::Policy,
    process_output::{
        add_capture_metadata, add_timeout_metadata, merged_output, process_result, timeout_output,
    },
    process_runner::{self, ProcessFailure, ProcessGroupKill, ProcessOutcome},
};
use serde_json::{Map, Value};
#[cfg(all(test, unix))]
use std::time::Instant;
use std::{path::Path, time::Duration};

/// # Errors
/// Returns an error when process setup, execution, timeout handling, or output capture fails.
pub async fn run_argv(
    policy: &Policy,
    argv: &[String],
    timeout_duration: Duration,
    cwd: Option<&Path>,
    env: Option<&Map<String, Value>>,
) -> HandlerResult {
    let outcome = process_runner::run_argv(
        policy,
        argv,
        timeout_duration,
        cwd,
        env,
        ProcessGroupKill::Direct,
    )
    .await;

    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(ProcessFailure::Setup(error)) => return Err(error),
        Err(ProcessFailure::Spawn(error)) => {
            return Err(HandlerError::new(
                "exec_failed",
                format!("failed starting {:?}: {error}", argv.first()),
            ));
        }
        Err(ProcessFailure::Capture {
            error,
            cleanup_error,
        }) => {
            let mut details = Map::new();
            if let Some(cleanup_error) = cleanup_error {
                details.insert("cleanup_error".into(), Value::String(cleanup_error));
            }
            return Err(HandlerError::with_details(
                "exec_failed",
                format!("command output capture failed: {error}"),
                details,
            ));
        }
    };

    match outcome {
        ProcessOutcome::Completed { captured, duration } => {
            let rc = captured.status.code().unwrap_or(-1);
            let mut out = process_result(merged_output(&captured), duration, rc);
            add_capture_metadata(&mut out, &captured.stdout, &captured.stderr);
            Ok(out)
        }
        ProcessOutcome::TimedOut {
            captured,
            duration,
            cleanup_error,
        } => {
            let mut out = process_result(timeout_output(&captured), duration, -1);
            add_timeout_metadata(&mut out, &captured, cleanup_error);
            Ok(out)
        }
    }
}

// Keep the checked shell source intact: authorization still applies to the
// original command and arguments. Bash functions also cover subshells and
// command substitutions without rewriting quoted data, expansions or redirects.
// This is an unattended-execution convention, not a sandbox for arbitrary code.
fn unattended_shell(policy: &Policy, command: &str) -> Result<String, HandlerError> {
    let analysis = crate::segment::analyze(command).ok();
    #[cfg(unix)]
    let mut helpers =
        std::collections::BTreeMap::from([("sudo", "-n"), ("systemctl", "--no-ask-password")]);
    if let Some(analysis) = &analysis {
        for (program, arguments) in analysis.invocations() {
            let Some(flag) = policy.tooling.unattended_flag(program)? else {
                continue;
            };
            #[cfg(unix)]
            {
                // Bash accepts literal function names containing path separators,
                // but not whitespace or shell syntax. Never interpolate unchecked
                // names into the generated prologue.
                if !program.starts_with('-')
                    && program
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
                {
                    helpers.insert(program, flag);
                } else if !arguments.first().is_some_and(|argument| {
                    argument == flag || (flag == "-n" && argument == "--non-interactive")
                }) {
                    return Err(HandlerError::new(
                        "interactive_elevation_not_supported",
                        format!("invoke {program:?} with {flag} as the first option"),
                    ));
                }
            }
            #[cfg(windows)]
            let _ = (flag, arguments);
        }
    }
    #[cfg(unix)]
    {
        use std::fmt::Write as _;
        let mut source = String::new();
        for (program, flag) in helpers {
            // `command` bypasses the function itself and preserves ordinary PATH
            // resolution for bare names. The first flag guarantees no prompting.
            let pattern = if flag == "-n" {
                "-n|--non-interactive"
            } else {
                flag
            };
            let _ = writeln!(
                source,
                "function {program} {{ case \"${{1-}}\" in {pattern}) command {program} \"$@\" ;; *) command {program} {flag} \"$@\" ;; esac; }}"
            );
        }
        source.push_str(command);
        Ok(source)
    }
    #[cfg(windows)]
    Ok(command.to_owned())
}

/// # Errors
/// Returns an error when the shell command is invalid, disallowed, or execution fails.
pub async fn run_shell(
    policy: &Policy,
    command: &str,
    timeout_duration: Duration,
    cwd: Option<&str>,
    env: Option<&Map<String, Value>>,
) -> HandlerResult {
    let command = unattended_shell(policy, command)?;
    #[cfg(unix)]
    let argv = [
        policy.tooling.command("bash").display().to_string(),
        "--noprofile".into(),
        "--norc".into(),
        "-c".into(),
        command,
    ];
    #[cfg(windows)]
    let argv = [
        policy.tooling.command("cmd").display().to_string(),
        "/D".into(),
        "/S".into(),
        "/C".into(),
        command,
    ];
    #[cfg(unix)]
    let outcome = process_runner::run_bash_argv(
        policy,
        &argv,
        timeout_duration,
        cwd.map(Path::new),
        env,
        ProcessGroupKill::Direct,
    )
    .await;
    #[cfg(windows)]
    let outcome = process_runner::run_argv(
        policy,
        &argv,
        timeout_duration,
        cwd.map(Path::new),
        env,
        ProcessGroupKill::Direct,
    )
    .await;
    match outcome {
        Ok(ProcessOutcome::Completed { captured, duration }) => {
            let rc = captured.status.code().unwrap_or(-1);
            let mut out = process_result(merged_output(&captured), duration, rc);
            add_capture_metadata(&mut out, &captured.stdout, &captured.stderr);
            Ok(out)
        }
        Ok(ProcessOutcome::TimedOut {
            captured,
            duration,
            cleanup_error,
        }) => {
            let mut out = process_result(timeout_output(&captured), duration, -1);
            add_timeout_metadata(&mut out, &captured, cleanup_error);
            Ok(out)
        }
        Err(ProcessFailure::Setup(error)) => Err(error),
        Err(ProcessFailure::Spawn(error)) => Err(HandlerError::new(
            "exec_failed",
            format!("failed starting shell: {error}"),
        )),
        Err(ProcessFailure::Capture {
            error,
            cleanup_error,
        }) => {
            let mut details = Map::new();
            if let Some(cleanup_error) = cleanup_error {
                details.insert("cleanup_error".into(), Value::String(cleanup_error));
            }
            Err(HandlerError::with_details(
                "exec_failed",
                format!("command output capture failed: {error}"),
                details,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestResult, TestValue as _};

    const SUCCESS_TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[cfg(unix)]
    #[tokio::test]
    async fn unattended_elevation_is_enforced_for_shell_and_native_argv() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().test_value()?;
        let sudo = dir.path().join("sudo");
        let systemctl = dir.path().join("systemctl");
        // Model passwordless authorization and password-required rejection without
        // ever starting a real authentication agent or touching system services.
        std::fs::write(
            &sudo,
            r#"#!/bin/sh
case "$1" in -n|--non-interactive) shift ;; *) echo PROMPT; exit 99 ;; esac
case "$1" in allowed) printf 'allowed:%s' "$2" ;; *) echo 'password required'; exit 1 ;; esac
"#,
        )
        .test_value()?;
        std::fs::write(
            &systemctl,
            r#"#!/bin/sh
case "$1" in --no-ask-password) shift ;; *) echo PROMPT; exit 99 ;; esac
printf '%s' "$*"
"#,
        )
        .test_value()?;
        for path in [&sudo, &systemctl] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).test_value()?;
        }
        let mut policy = Policy::default();
        policy
            .tooling
            .search_path
            .insert(0, dir.path().to_path_buf());
        for command in [
            "sudo allowed 'value with spaces'".to_owned(),
            "sudo -n allowed 'value with spaces'".to_owned(),
            format!("{} allowed 'value with spaces'", sudo.display()),
            "printf '%s' \"$(sudo allowed 'value with spaces')\"".to_owned(),
        ] {
            let result = run_shell(&policy, &command, SUCCESS_TEST_TIMEOUT, None, None)
                .await
                .test_value()?;
            assert_eq!(result["returncode"], 0, "{command}: {result:?}");
            assert_eq!(result["output"], "allowed:value with spaces");
        }
        let denied = run_shell(&policy, "sudo denied", SUCCESS_TEST_TIMEOUT, None, None)
            .await
            .test_value()?;
        assert_eq!(denied["returncode"], 1);
        assert_eq!(denied["output"], "password required");
        let native = run_argv(
            &policy,
            &[sudo.display().to_string(), "denied".into()],
            SUCCESS_TEST_TIMEOUT,
            None,
            None,
        )
        .await
        .test_value()?;
        assert_eq!(native["returncode"], 1);
        assert_eq!(native["output"], "password required");
        for native in [false, true] {
            let result = if native {
                run_argv(
                    &policy,
                    &[
                        systemctl.display().to_string(),
                        "restart".into(),
                        "test.service".into(),
                    ],
                    SUCCESS_TEST_TIMEOUT,
                    None,
                    None,
                )
                .await
            } else {
                run_shell(
                    &policy,
                    "systemctl restart test.service",
                    SUCCESS_TEST_TIMEOUT,
                    None,
                    None,
                )
                .await
            }
            .test_value()?;
            assert_eq!(result["returncode"], 0);
            assert_eq!(result["output"], "restart test.service");
        }
        Ok(())
    }

    #[tokio::test]
    async fn windows_elevation_is_rejected_before_spawn() -> TestResult {
        let result = run_shell(
            &Policy::default(),
            "sudo.exe whoami",
            SUCCESS_TEST_TIMEOUT,
            None,
            None,
        )
        .await;
        let error = result.err().test_value()?;
        assert_eq!(error.code, "interactive_elevation_not_supported");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_merges_stdout_and_stderr_like_python_core() -> TestResult {
        let result = run_shell(
            &Policy::default(),
            "printf out; printf err >&2",
            SUCCESS_TEST_TIMEOUT,
            None,
            None,
        )
        .await
        .test_value()?;
        assert_eq!(result["returncode"], 0);
        assert_eq!(result["output"], "out\nerr");

        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_cmd_runs_in_requested_directory() -> TestResult {
        let dir = tempfile::tempdir().test_value()?;
        let result = run_shell(
            &Policy::default(),
            "echo native-windows && cd",
            SUCCESS_TEST_TIMEOUT,
            dir.path().to_str(),
            None,
        )
        .await
        .test_value()?;
        assert_eq!(result["returncode"], 0);
        assert!(
            result["output"]
                .as_str()
                .is_some_and(|s| s.contains("native-windows"))
        );
        assert!(
            result["output"]
                .as_str()
                .is_some_and(|s| s.contains(dir.path().to_str().unwrap_or_default()))
        );
        Ok(())
    }

    #[tokio::test]
    async fn nonzero_exit_is_not_reported_as_ok() -> TestResult {
        let result = run_shell(
            &Policy::default(),
            "exit 7",
            SUCCESS_TEST_TIMEOUT,
            None,
            None,
        )
        .await
        .test_value()?;
        assert_eq!(result["returncode"], 7);
        assert_eq!(result["ok"], false);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn empty_output_uses_legacy_marker() -> TestResult {
        let result = run_shell(&Policy::default(), "true", SUCCESS_TEST_TIMEOUT, None, None)
            .await
            .test_value()?;
        assert_eq!(result["output"], "⚠️ Sin salida");

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_ignores_profiles_bash_env_and_exported_functions() -> TestResult {
        let dir = tempfile::tempdir().test_value()?;
        let home = dir.path().join("home");
        std::fs::create_dir(&home).test_value()?;
        for name in [".bash_profile", ".bash_login", ".profile", ".bashrc"] {
            std::fs::write(home.join(name), "echo PROFILE_HIJACKED\n").test_value()?;
        }
        let bash_env = dir.path().join("bash_env.sh");
        std::fs::write(&bash_env, "echo BASH_ENV_HIJACKED\n").test_value()?;
        let env = Map::from_iter([
            ("HOME".into(), Value::String(home.display().to_string())),
            (
                "BASH_ENV".into(),
                Value::String(bash_env.display().to_string()),
            ),
            (
                "BASH_FUNC_printf%%".into(),
                Value::String("() { echo FUNCTION_HIJACKED; }".into()),
            ),
        ]);
        let result = run_shell(
            &Policy::default(),
            "printf clean",
            SUCCESS_TEST_TIMEOUT,
            None,
            Some(&env),
        )
        .await
        .test_value()?;
        assert_eq!(result["returncode"], 0);
        assert_eq!(result["output"], "clean");
        Ok(())
    }

    #[tokio::test]
    async fn timeout_is_structured() -> TestResult {
        let result = run_shell(
            &Policy::default(),
            "sleep 10",
            Duration::from_millis(30),
            None,
            None,
        )
        .await
        .test_value()?;
        assert_eq!(result["returncode"], -1);
        assert_eq!(result["timed_out"], true);
        assert_eq!(result["output"], "⏱️ Timeout");
        assert!(!result.contains_key("left_running"));

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_keeps_output_written_before_deadline() -> TestResult {
        let result = run_shell(
            &Policy::default(),
            "printf 'step1\n'; printf 'err1\n' >&2; sleep 10",
            Duration::from_secs(1),
            None,
            None,
        )
        .await
        .test_value()?;
        let output = result["output"].as_str().test_value()?;
        assert!(output.starts_with("⏱️ Timeout. Output written before the timeout:"));
        assert!(output.contains("step1"));
        assert!(output.contains("err1"));
        assert!(!result.contains_key("left_running"));

        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_cmd_timeout_preserves_stdout_and_stderr() -> TestResult {
        let result = run_shell(
            &Policy::default(),
            "echo step1 & echo err1 1>&2 & powershell -NoProfile -NonInteractive -Command Start-Sleep -Seconds 10",
            Duration::from_secs(3),
            None,
            None,
        ).await.test_value()?;
        let output = result["output"].as_str().test_value()?;
        assert_eq!(result["timed_out"], true);
        assert!(output.contains("step1"), "{result:?}");
        assert!(output.contains("err1"), "{result:?}");
        assert!(!result.contains_key("left_running"), "{result:?}");
        Ok(())
    }

    #[tokio::test]
    async fn huge_output_is_bounded_and_reported() -> TestResult {
        let policy = Policy {
            exec_capture_max_bytes: 64 * 1024,
            ..Policy::default()
        };
        let result = run_shell(
            &policy,
            "yes X | head -c 1000000",
            SUCCESS_TEST_TIMEOUT,
            None,
            None,
        )
        .await
        .test_value()?;
        assert_eq!(result["returncode"], 0);
        assert_eq!(result["output_truncated"], true);
        assert_eq!(result["stdout_bytes"], 1_000_000);
        assert!(result["output"].as_str().test_value()?.len() < 80_000);

        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[derive(Clone, Copy, Debug)]
    struct ProcessStamp {
        pid: u32,
        start_time: u64,
    }

    #[cfg(target_os = "linux")]
    fn parse_process_stat(stat: &str) -> Option<(ProcessStamp, char)> {
        let (pid_and_name, fields) = stat.rsplit_once(") ")?;
        let pid = pid_and_name.split_once(' ')?.0.parse().ok()?;
        let mut fields = fields.split_whitespace();
        let state = fields.next()?.chars().next()?;
        let start_time = fields.nth(18)?.parse().ok()?;
        Some((ProcessStamp { pid, start_time }, state))
    }

    #[cfg(target_os = "linux")]
    fn same_process_is_alive(stamp: ProcessStamp) -> bool {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{}/stat", stamp.pid)) else {
            return false;
        };
        parse_process_stat(&stat)
            .is_some_and(|(current, state)| current.start_time == stamp.start_time && state != 'Z')
    }

    #[cfg(target_os = "linux")]
    async fn wait_for_process_exit(stamp: ProcessStamp) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        while same_process_is_alive(stamp) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        !same_process_is_alive(stamp)
    }

    #[cfg(target_os = "linux")]
    async fn child_stamp_from(path: &Path) -> TestResult<ProcessStamp> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(stat) = std::fs::read_to_string(path)
                && let Some((stamp, _)) = parse_process_stat(&stat)
            {
                return Ok(stamp);
            }
            if Instant::now() >= deadline {
                return Err(std::io::Error::other("child process stamp was not written").into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn timeout_kills_detached_descendants() -> TestResult {
        let dir = tempfile::tempdir().test_value()?;
        let pidfile = dir.path().join("child.pid");
        let mut env = Map::new();
        env.insert(
            "PIDFILE".into(),
            Value::String(pidfile.display().to_string()),
        );
        let result = run_shell(
            &Policy::default(),
            r#"sleep 60 >/dev/null 2>&1 & cat "/proc/$!/stat" > "$PIDFILE"; wait"#,
            Duration::from_millis(500),
            None,
            Some(&env),
        )
        .await
        .test_value()?;

        assert_eq!(result["returncode"], -1);
        let stamp = child_stamp_from(&pidfile).await?;
        assert!(
            wait_for_process_exit(stamp).await,
            "descendant {} survived timeout",
            stamp.pid
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn timeout_kills_descendants_that_escape_the_process_group() -> TestResult {
        let dir = tempfile::tempdir().test_value()?;
        let pidfile = dir.path().join("escaped.pid");
        let mut env = Map::new();
        env.insert(
            "PIDFILE".into(),
            Value::String(pidfile.display().to_string()),
        );
        let started = Instant::now();
        let result = run_shell(
            &Policy::default(),
            r#"setsid sleep 60 & cat "/proc/$!/stat" > "$PIDFILE"; echo started; sleep 60"#,
            Duration::from_secs(1),
            None,
            Some(&env),
        )
        .await
        .test_value()?;

        assert!(
            started.elapsed() < Duration::from_secs(8),
            "escaped descendant extended timeout too far: {:?}",
            started.elapsed()
        );
        assert_eq!(result["timed_out"], true);
        assert!(!result.contains_key("left_running"));
        let output = result["output"].as_str().test_value()?;
        assert!(output.starts_with("⏱️ Timeout. Output written before the timeout:"));
        assert!(output.contains("started"));

        let stamp = child_stamp_from(&pidfile).await?;
        assert!(
            wait_for_process_exit(stamp).await,
            "escaped descendant {} survived timeout cleanup",
            stamp.pid
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn timeout_is_not_held_open_by_descendant_pipes() -> TestResult {
        let started = Instant::now();
        let result = run_shell(
            &Policy::default(),
            "sleep 20 & sleep 20 & wait",
            Duration::from_millis(100),
            None,
            None,
        )
        .await
        .test_value()?;

        assert_eq!(result["returncode"], -1);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout waited for descendant pipes: {:?}",
            started.elapsed()
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cancellation_kills_the_whole_process_group() -> TestResult {
        let dir = tempfile::tempdir().test_value()?;
        let pidfile = dir.path().join("child.pid");
        let pidfile_for_task = pidfile.clone();
        let task = tokio::spawn(async move {
            let mut env = Map::new();
            env.insert(
                "PIDFILE".into(),
                Value::String(pidfile_for_task.display().to_string()),
            );
            run_shell(
                &Policy::default(),
                r#"sleep 60 >/dev/null 2>&1 & cat "/proc/$!/stat" > "$PIDFILE"; wait"#,
                Duration::from_secs(30),
                None,
                Some(&env),
            )
            .await
        });

        let stamp = child_stamp_from(&pidfile).await?;
        assert!(
            same_process_is_alive(stamp),
            "fixture descendant was not alive"
        );
        task.abort();
        let join_error = match task.await {
            Err(error) => error,
            Ok(result) => {
                return Err(std::io::Error::other(format!(
                    "cancelled exec unexpectedly completed: {result:?}"
                ))
                .into());
            }
        };
        assert!(join_error.is_cancelled());
        assert!(
            wait_for_process_exit(stamp).await,
            "descendant {} survived cancellation",
            stamp.pid
        );
        Ok(())
    }
}
