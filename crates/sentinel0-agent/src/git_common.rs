//! Shared hermetic Git subprocess execution for repository operations and snapshots.

use crate::{
    handler_error::HandlerError,
    policy::Policy,
    process_output::{CapturedOutput, timeout_cleanup_details},
    process_runner::{
        ProcessFailure, ProcessGroupKill, ProcessOutcome, RunOptions, run_argv_with_limits,
    },
};
use serde_json::{Map, Value};
use std::{path::Path, time::Duration};

const MAX_GIT_STDOUT: usize = 32 * 1024 * 1024;
const MAX_GIT_STDERR: usize = 1024 * 1024;

fn git_argv<'a>(
    policy: &Policy,
    root: &Path,
    arguments: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let mut command = vec![
        policy.tooling.command("git").display().to_string(),
        "-C".into(),
        root.display().to_string(),
        "-c".into(),
        "core.fsmonitor=false".into(),
    ];
    command.extend(arguments.into_iter().map(str::to_owned));
    command
}

fn git_env() -> Map<String, Value> {
    Map::from_iter([
        ("GIT_TERMINAL_PROMPT".into(), Value::String("0".into())),
        ("GIT_OPTIONAL_LOCKS".into(), Value::String("0".into())),
        ("GIT_PAGER".into(), Value::String("cat".into())),
        ("GIT_CONFIG_NOSYSTEM".into(), Value::String("1".into())),
        ("LC_ALL".into(), Value::String("C".into())),
    ])
}

fn git_process_failure(failure: ProcessFailure) -> HandlerError {
    match failure {
        ProcessFailure::Setup(error) => error,
        ProcessFailure::Spawn(error) => {
            HandlerError::new("git_failed", format!("failed to start git: {error}"))
        }
        ProcessFailure::Capture {
            error,
            cleanup_error,
        } => {
            let mut details = Map::new();
            if let Some(error) = cleanup_error {
                details.insert("cleanup_error".into(), Value::String(error));
            }
            HandlerError::with_details("git_failed", format!("git I/O failed: {error}"), details)
        }
    }
}

pub(super) async fn run_git_capture(
    policy: &Policy,
    root: &Path,
    arguments: &[impl AsRef<str> + Sync],
    stdin: Option<&[u8]>,
    stdout_limit: usize,
    limit: Duration,
) -> Result<CapturedOutput, HandlerError> {
    let command = git_argv(policy, root, arguments.iter().map(AsRef::as_ref));
    let env = git_env();
    let outcome = run_argv_with_limits(
        policy,
        &command,
        limit,
        RunOptions {
            cwd: None,
            env: Some(&env),
            sanitize_bash_startup: false,
            stdin,
            stdout_limit,
            stderr_limit: MAX_GIT_STDERR,
            killer: ProcessGroupKill::Direct,
        },
    )
    .await
    .map_err(git_process_failure)?;

    match outcome {
        ProcessOutcome::Completed { captured, .. } => Ok(captured),
        ProcessOutcome::TimedOut {
            captured,
            cleanup_error,
            ..
        } => Err(HandlerError::with_details(
            "git_timeout",
            format!(
                "git {} timed out",
                arguments.first().map_or("?", AsRef::as_ref)
            ),
            timeout_cleanup_details(&captured, cleanup_error),
        )),
    }
}

pub(super) async fn run_git(
    policy: &Policy,
    root: &Path,
    args: &[impl AsRef<str> + Sync],
    stdin: Option<&[u8]>,
    limit: Duration,
) -> Result<(i32, Vec<u8>, Vec<u8>), HandlerError> {
    let captured = run_git_capture(policy, root, args, stdin, MAX_GIT_STDOUT, limit).await?;
    if captured.stdout.truncated() {
        return Err(HandlerError::with_details(
            "git_output_too_large",
            format!(
                "git {} stdout exceeded the {MAX_GIT_STDOUT} byte capture ceiling",
                args.first().map_or("?", AsRef::as_ref)
            ),
            Map::from_iter([(
                "stdout_bytes".into(),
                Value::from(captured.stdout.total_bytes()),
            )]),
        ));
    }

    Ok((
        captured.status.code().unwrap_or(-1),
        captured.stdout.rendered(),
        captured.stderr.rendered(),
    ))
}

/// Aggregate Git's NUL-delimited numstat format. Rename/copy records have an
/// empty path in the header followed by two NUL-delimited pathnames. They are
/// data, not additional statistics records, even if a pathname contains tabs.
pub(super) fn parse_numstat(raw: &[u8]) -> (u64, u64, u64) {
    let mut records = raw.split(|byte| *byte == 0);
    let mut files = 0_u64;
    let mut insertions = 0_u64;
    let mut deletions = 0_u64;
    while let Some(record) = records.next() {
        let mut fields = record.splitn(3, |byte| *byte == b'\t');
        let (Some(added), Some(removed), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let counts = if added == b"-" && removed == b"-" {
            Some((0, 0))
        } else {
            let count = |bytes| std::str::from_utf8(bytes).ok()?.parse::<u64>().ok();
            count(added).zip(count(removed))
        };
        let Some((added, removed)) = counts else {
            continue;
        };
        if path.is_empty() {
            if records.next().is_none_or(<[u8]>::is_empty)
                || records.next().is_none_or(<[u8]>::is_empty)
            {
                break;
            }
        }
        files = files.saturating_add(1);
        insertions = insertions.saturating_add(added);
        deletions = deletions.saturating_add(removed);
    }
    (files, insertions, deletions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numstat_aggregates_text_binary_and_renames_without_counting_pathnames() {
        let raw = b"2\t1\tplain.txt\0-\t-\tbinary\03\t4\t\099\t88\told\0new\tname\01\t2\tlast\0";
        assert_eq!(parse_numstat(raw), (4, 6, 7));
    }

    #[test]
    fn numstat_ignores_invalid_and_incomplete_records() {
        assert_eq!(
            parse_numstat(b"bad\t3\tx\01\t2\ty\03\t4\t\0old\0"),
            (1, 1, 2)
        );
    }
}
