//! Textual shell command allowlist. This is not a security sandbox.
#![forbid(unsafe_code)]
use sentinel0_command_policy::{
    CommandPolicy, Rejection,
    shell::{Analysis, analyze},
};
use serde_json::Value;
use std::{borrow::Cow, fmt::Debug, sync::Arc};

/// Optional normalization for comparing an already parsed shell segment
/// with an allowlist entry. Execution and shell analysis are unchanged.
pub trait CommandNormalizer: Debug + Send + Sync {
    fn normalize<'a>(&self, command: &'a str) -> Cow<'a, str>;
}

#[derive(Debug, Clone)]
pub struct Allowlist {
    commands: Vec<String>,
    strict: bool,
    normalizer: Option<Arc<dyn CommandNormalizer>>,
}
impl Allowlist {
    #[must_use = "the returned filter contains the configured admission policy"]
    pub fn new(commands: Vec<String>, strict: bool) -> Self {
        Self {
            commands: commands
                .into_iter()
                .filter(|entry| !entry.trim().is_empty())
                .collect(),
            strict,
            normalizer: None,
        }
    }

    /// Compare entries and parsed segments using caller-defined normalization.
    #[must_use = "the returned filter contains the normalization configuration"]
    pub fn with_normalizer(mut self, normalizer: Arc<dyn CommandNormalizer>) -> Self {
        self.normalizer = Some(normalizer);
        self
    }
}
impl CommandPolicy for Allowlist {
    fn name(&self) -> &str {
        if self.strict { "strict" } else { "allowlist" }
    }
    fn description(&self) -> &str {
        if self.strict {
            "run a shell command in strict mode with the optional textual command filter"
        } else {
            "run a shell command with the optional textual command filter"
        }
    }
    fn allowed_commands(&self) -> Option<&[String]> {
        Some(&self.commands)
    }
    fn strict_shell_checks(&self) -> bool {
        self.strict
    }
    fn allows_any(&self) -> bool {
        !self.commands.is_empty()
    }
    fn check(&self, command: &str) -> Result<(), Rejection> {
        if self.commands.is_empty() {
            return Err(Rejection::new(
                "allowed_commands is empty for this host, so exec is deny-all and runs no command",
            )
            .detail("command", command)
            .detail("allowed_commands", Value::Array(Vec::new())));
        }
        if self.strict
            && let Some(control) = control_character(command)
        {
            return Err(Rejection::new(format!(
                "strict exec refuses control character {control:?}"
            )));
        }
        let analysis = analyze(command).map_err(|error| {
            let prefix = if self.strict {
                "strict command structure"
            } else {
                "command structure"
            };
            Rejection::new(format!("{prefix} cannot be checked safely: {}", error.0))
                .detail("command", command)
                .detail("reason", error.0)
        })?;
        if self.strict {
            if let Some(substitution) = analysis.substitution {
                return Err(Rejection::new(format!(
                    "strict exec refuses {substitution} command substitution"
                ))
                .detail("command", command)
                .detail("substitution", substitution));
            }
            if let Some(redirection) = &analysis.file_redirection {
                return Err(Rejection::new(format!(
                    "strict exec refuses file redirection {redirection:?}"
                ))
                .detail("command", command)
                .detail("redirection", redirection.as_str()));
            }
        }
        if let Some(offending) = first_unauthorised(&analysis, !self.strict, |segment| {
            matches_entry(&self.commands, segment, self.normalizer.as_deref())
        }) {
            let prefix = if self.strict {
                "strict exec segment"
            } else {
                "command segment"
            };
            let word = offending.split_whitespace().next().unwrap_or(&offending);
            let hint = format!(
                "If {word:?} is a plain command and is safe and routine, review its entry under allowed_commands. The optional textual filter is not a sandbox."
            );
            return Err(Rejection::new(format!(
                "{prefix} {offending:?} is not covered by allowed_commands."
            ))
            .configuration_hint(hint)
            .detail("command", command)
            .detail("offending_segment", offending));
        }
        Ok(())
    }
}
const READ_ONLY_FILTERS: &[&str] = &[
    "head",
    "tail",
    "sort",
    "uniq",
    "wc",
    "cut",
    "tr",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "cat",
    "rev",
    "tac",
    "nl",
    "fold",
    "paste",
    "join",
    "comm",
    "column",
    "base64",
    "md5sum",
    "sha256sum",
    "echo",
    "printf",
    "true",
    "false",
    "seq",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "date",
];
const SAFE_BUILTINS: &[&str] = &[
    "test", "[", "[[", "true", "false", ":", "break", "continue", "exit", "return", "wait",
];
// These mutate the parent shell or execute/resolve another command. A textual
// command-name allowlist cannot stay meaningful once they can alter the state
// used to interpret the rest of the same `bash -lc` program.
const STATEFUL_OR_META_BUILTINS: &[&str] = &[
    ".",
    "alias",
    "bg",
    "builtin",
    "cd",
    "command",
    "declare",
    "dirs",
    "disown",
    "enable",
    "eval",
    "exec",
    "export",
    "fc",
    "fg",
    "getopts",
    "hash",
    "history",
    "let",
    "local",
    "mapfile",
    "popd",
    "pushd",
    "read",
    "readarray",
    "readonly",
    "set",
    "shift",
    "shopt",
    "source",
    "suspend",
    "trap",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "unset",
];
fn option_takes_value(name: &str, option: &str) -> bool {
    match name {
        "head" | "tail" => matches!(option, "-n" | "-c"),
        "cut" => matches!(option, "-d" | "-f" | "-b" | "-c"),
        "sort" => matches!(option, "-k" | "-t" | "-S" | "-T"),
        "grep" => matches!(option, "-e" | "-f" | "-m" | "-A" | "-B" | "-C"),
        "egrep" | "fgrep" => matches!(option, "-e" | "-f"),
        "rg" => matches!(option, "-e" | "-f" | "-m"),
        "fold" => option == "-w",
        "paste" => option == "-d",
        "join" => matches!(option, "-t" | "-1" | "-2"),
        _ => false,
    }
}

fn file_option(name: &str, option: &str) -> bool {
    match name {
        "grep" | "egrep" | "fgrep" => matches!(option, "-f" | "--file"),
        "rg" => matches!(
            option,
            "-f" | "--file" | "--pre" | "--pre-glob" | "--hostname-bin"
        ),
        "wc" | "sort" => option == "--files0-from",
        "date" => matches!(option, "-f" | "--file"),
        _ => false,
    }
}

fn filter_unsafe(name: &str, arguments: &[String], has_unsafe_redirection: bool) -> bool {
    if has_unsafe_redirection {
        return true;
    }
    if arguments.iter().any(|token| {
        let head = token.split('=').next().unwrap_or(token);
        file_option(name, head)
            || (name == "sort" && matches!(head, "-o" | "--output" | "--compress-program" | "-S"))
    }) {
        return true;
    }
    if matches!(
        name,
        "tr" | "echo" | "printf" | "true" | "false" | "seq" | "date"
    ) {
        return false;
    }
    let mut operands = Vec::new();
    let mut expecting_value = false;
    for token in arguments {
        if expecting_value {
            expecting_value = false;
            continue;
        }
        if token == "--" {
            continue;
        }
        if token.starts_with('-') && token != "-" {
            let head = token.split('=').next().unwrap_or(token);
            if !token.contains('=') && option_takes_value(name, head) {
                expecting_value = true;
            }
            continue;
        }
        operands.push(token.as_str());
    }
    if matches!(name, "grep" | "egrep" | "fgrep" | "rg") && !operands.is_empty() {
        operands.remove(0);
    }
    !operands.is_empty()
}

#[must_use = "the result identifies a disallowed control character, if present"]
fn control_character(command: &str) -> Option<char> {
    command
        .chars()
        .find(|ch| ((*ch as u32) < 32 && *ch != '\t') || *ch as u32 == 127)
}

fn normalized<'a>(normalizer: Option<&dyn CommandNormalizer>, command: &'a str) -> Cow<'a, str> {
    match normalizer {
        Some(normalizer) => normalizer.normalize(command.trim()),
        None => Cow::Borrowed(command.trim()),
    }
}

fn matches_entry(
    allowed: &[String],
    command: &str,
    normalizer: Option<&dyn CommandNormalizer>,
) -> bool {
    let command = normalized(normalizer, command);
    !command.is_empty()
        && allowed.iter().any(|entry| {
            let entry = normalized(normalizer, entry);
            if entry.is_empty() {
                return false;
            }
            let Some(rest) = command.strip_prefix(entry.as_ref()) else {
                return false;
            };
            rest.is_empty()
                || entry.ends_with('/')
                || rest.chars().next().is_some_and(char::is_whitespace)
        })
}
fn first_unauthorised(
    analysis: &Analysis,
    chain: bool,
    matches: impl Fn(&str) -> bool,
) -> Option<String> {
    for command in analysis.commands() {
        // Assignments can affect command resolution directly (PATH), alter what an
        // otherwise allowlisted executable loads (LD_PRELOAD, PYTHONPATH, ...), or
        // persist for later segments. A variable blacklist would always be partial.
        if command.has_assignment() {
            return Some(command.rendered.clone());
        }
        let name = command.program.as_str();
        if STATEFUL_OR_META_BUILTINS.contains(&name) {
            return Some(command.rendered.clone());
        }
        // Bash printf is normally harmless, but `printf -v NAME ...` writes a
        // shell variable and can therefore mutate PATH or another runtime hook.
        if name == "printf"
            && command
                .arguments
                .first()
                .is_some_and(|arg| arg.starts_with("-v"))
        {
            return Some(command.rendered.clone());
        }
        if matches(&command.rendered) {
            continue;
        }
        if chain && SAFE_BUILTINS.contains(&name) {
            if command.has_unsafe_redirection {
                return Some(command.rendered.clone());
            }
            continue;
        }
        if command.filter_position && READ_ONLY_FILTERS.contains(&name) {
            if filter_unsafe(name, &command.arguments, command.has_unsafe_redirection) {
                return Some(command.rendered.clone());
            }
            continue;
        }
        return Some(command.rendered.clone());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel0_command_policy::shell::UnparseableCommand;
    fn entries(commands: &[&str]) -> Vec<String> {
        commands.iter().map(|value| (*value).to_owned()).collect()
    }
    fn unauthorised_chain(
        commands: &[String],
        command: &str,
    ) -> Result<Option<String>, UnparseableCommand> {
        analyze(command).map(|analysis| {
            first_unauthorised(&analysis, true, |segment| {
                matches_entry(commands, segment, None)
            })
        })
    }
    fn unauthorised_segment(
        commands: &[String],
        command: &str,
    ) -> Result<Option<String>, UnparseableCommand> {
        analyze(command).map(|analysis| {
            first_unauthorised(&analysis, false, |segment| {
                matches_entry(commands, segment, None)
            })
        })
    }
    #[test]
    fn public_policy_contract() {
        let ordinary = Allowlist::new(entries(&["echo", "ls", "/usr/bin/"]), false);
        assert!(ordinary.check("ls -la").is_ok());
        assert!(ordinary.check("lsof").is_err());
        assert!(ordinary.check("/usr/bin/env").is_ok());
        assert!(ordinary.check("echo ok; id").is_err());
        assert!(
            Allowlist::new(entries(&[" "]), false)
                .check("echo x")
                .is_err()
        );
        let strict = Allowlist::new(entries(&["echo"]), true);
        assert!(strict.check("echo ok").is_ok());
        assert!(strict.check("echo $(echo x)").is_err());
        assert!(strict.check("echo ok > file").is_err());
    }
    #[test]
    fn nested_substitution_does_not_make_first_top_level_filter_free() {
        let policy = entries(&["printf"]);
        assert_eq!(
            unauthorised_chain(&policy, "cat \"$(printf x)\""),
            Ok(Some("cat \"$(printf x)\"".into()))
        );
    }

    #[test]
    fn parent_command_is_reported_before_nested_substitution() {
        let empty = entries(&[]);
        assert_eq!(
            unauthorised_chain(&empty, "curl \"$(id)\""),
            Ok(Some("curl \"$(id)\"".into()))
        );
        let outer_allowed = entries(&["curl"]);
        assert_eq!(
            unauthorised_chain(&outer_allowed, "curl \"$(id)\""),
            Ok(Some("id".into()))
        );
    }

    #[test]
    fn process_substitution_respects_nesting_limit() {
        let policy = entries(&["cat"]);
        let mut command = "cat".to_owned();
        for _ in 0..=8 {
            command = format!("cat <({command})");
        }
        assert!(unauthorised_chain(&policy, &command).is_err());
    }

    #[test]
    fn filters_cannot_open_paths_or_use_write_options() {
        let policy = entries(&["make"]);
        assert_eq!(unauthorised_segment(&policy, "make | cat"), Ok(None));
        assert_eq!(
            unauthorised_segment(&policy, "make | cat /etc/shadow"),
            Ok(Some("cat /etc/shadow".into()))
        );
        assert_eq!(
            unauthorised_segment(&policy, "make | sort -o /tmp/x"),
            Ok(Some("sort -o /tmp/x".into()))
        );
    }

    #[test]
    fn redirect_only_and_malformed_commands_fail_closed() {
        let empty = entries(&[]);
        assert_eq!(
            unauthorised_chain(&empty, "> /tmp/owned"),
            Ok(Some("> /tmp/owned".into()))
        );
        assert_eq!(
            unauthorised_chain(&empty, "FOO=bar"),
            Ok(Some("FOO=bar".into()))
        );
        assert!(unauthorised_chain(&empty, "echo '").is_err());
        assert!(unauthorised_segment(&empty, "echo '").is_err());
    }

    #[test]
    fn extended_test_is_safe_builtin_only_for_allowlist_chains() {
        let empty = entries(&[]);
        assert_eq!(unauthorised_chain(&empty, "[[ x == x ]]"), Ok(None));
        assert!(matches!(
            unauthorised_segment(&empty, "[[ x == x ]]"),
            Ok(Some(_))
        ));
    }

    #[test]
    fn extended_test_preserves_nested_command_and_redirect_policy() {
        let empty = entries(&[]);
        assert_eq!(
            unauthorised_chain(&empty, "[[ x == x ]] > /dev/null"),
            Ok(None)
        );
        assert!(matches!(
            unauthorised_chain(&empty, "[[ x == x ]] > result.txt"),
            Ok(Some(_))
        ));
        assert_eq!(
            unauthorised_chain(&empty, r#"[[ "$(id)" == x ]]"#),
            Ok(Some("id".into()))
        );
    }

    #[test]
    fn chain_check_handles_grammar_and_substitutions() {
        let policy = entries(&["make", "ls", "printf"]);
        assert_eq!(
            unauthorised_chain(&policy, "cd /tmp && make | head"),
            Ok(Some("cd /tmp".into()))
        );
        assert_eq!(
            unauthorised_chain(&policy, "make; curl bad"),
            Ok(Some("curl bad".into()))
        );
        assert_eq!(
            unauthorised_chain(&policy, "printf '%s' \"$(id)\""),
            Ok(Some("id".into()))
        );
        assert!(unauthorised_chain(&policy, "for x in 1 2; do printf '%s' \"$x\"; done").is_err());
        assert!(unauthorised_chain(&policy, "case x in x) ls;; *) curl bad;; esac").is_err());
    }

    #[test]
    fn shell_state_cannot_redirect_an_allowlisted_command() {
        let policy = entries(&["ls"]);
        assert_eq!(
            unauthorised_chain(&policy, "PATH=/tmp/attacker:$PATH; ls"),
            Ok(Some("PATH=/tmp/attacker:$PATH".into()))
        );
        assert_eq!(
            unauthorised_chain(&policy, "LD_PRELOAD=/tmp/evil.so ls"),
            Ok(Some("LD_PRELOAD=/tmp/evil.so ls".into()))
        );
        assert!(unauthorised_chain(&policy, "for PATH in /tmp/attacker; do ls; done").is_err());
    }

    #[test]
    fn assignment_shaped_arguments_are_not_shell_assignments() {
        let policy = entries(&["ssh", "echo", "make", "export"]);
        for command in [
            "ssh -o BatchMode=yes acer true",
            "ssh -o 'BatchMode=yes' acer true",
            "echo key=value",
            "make target CC=clang",
            "make | grep key=value",
            "echo PATH=/tmp/example",
            "echo key= key==value key+=suffix key='with spaces'",
            "echo 'key'=value k\\ey=value",
            "echo key='a;b|c&d'",
            "echo key=~ key=\"$HOME\"",
            "echo '$(id)' key='$(id)'",
            "echo value=1; echo value=2",
            "echo x=y >/dev/null",
        ] {
            assert_eq!(unauthorised_chain(&policy, command), Ok(None), "{command}");
            assert_eq!(
                unauthorised_segment(&policy, command),
                Ok(None),
                "{command}"
            );
        }
        for command in [
            "PATH=/tmp/example ssh acer true",
            "PATH=/tmp/example",
            "export PATH=/tmp/example",
            "PATH= /usr/bin/true",
            "PATH+=:/tmp/example echo value",
            "array[0]=value echo value",
            "array=(one two) echo value",
            "echo key=$(id)",
            "echo key=\"$(id)\"",
            "echo key=`id`",
            "make | cat key=value",
            "make | grep key=value other=value",
        ] {
            assert!(
                matches!(unauthorised_chain(&policy, command), Ok(Some(_))),
                "{command}"
            );
            assert!(
                matches!(unauthorised_segment(&policy, command), Ok(Some(_))),
                "{command}"
            );
        }
    }

    #[test]
    fn parent_shell_mutators_are_refused_even_when_named_in_the_allowlist() {
        let policy = entries(&["ls", "cd", "read", "export", "command", "eval"]);
        for command in [
            "cd /tmp; ls",
            "read PATH; ls",
            "export PATH=/tmp/attacker; ls",
            "command ls",
            "eval ls",
        ] {
            assert!(
                matches!(unauthorised_chain(&policy, command), Ok(Some(_))),
                "unexpectedly allowed {command:?}"
            );
        }
    }

    #[test]
    fn printf_cannot_write_shell_state_but_normal_printf_still_works() {
        let policy = entries(&["ls", "printf"]);
        assert_eq!(
            unauthorised_chain(&policy, "printf -v PATH /tmp/attacker; ls"),
            Ok(Some("printf -v PATH /tmp/attacker".into()))
        );
        assert_eq!(unauthorised_chain(&policy, "printf '%s' ok"), Ok(None));
        assert!(unauthorised_chain(&policy, ": ${PATH:=/tmp/attacker}; ls").is_err());
        assert!(unauthorised_chain(&policy, r#": "$((PATH=123))"; ls"#).is_err());
    }

    #[test]
    fn historically_unsupported_bash_constructs_still_fail_closed() {
        let policy = entries(&["echo", "true"]);
        for command in [
            "f() { echo ok; }",
            "((1 + 2))",
            "for ((i=0; i<2; i++)); do echo ok; done",
            "case x in x) echo ok;; esac",
            "coproc echo ok",
        ] {
            assert!(
                unauthorised_chain(&policy, command).is_err(),
                "unexpectedly accepted {command:?}"
            );
        }
    }

    #[test]
    fn chain_check_understands_heredocs_and_arithmetic() {
        let policy = entries(&["cat", "printf"]);
        assert_eq!(
            unauthorised_chain(&policy, "cat <<EOF\nplain data\nEOF"),
            Ok(None)
        );
        assert_eq!(
            unauthorised_chain(&policy, "cat <<'EOF'\n$(id)\nEOF"),
            Ok(None)
        );
        assert_eq!(
            unauthorised_chain(&policy, "cat <<EOF\n'$(id)'\nEOF"),
            Ok(Some("id".into()))
        );
        assert!(
            unauthorised_chain(&policy, "printf '%s' \"$((1 | 2))\"").is_err(),
            "checked exec rejects arithmetic expansion because it can mutate shell state"
        );
        assert!(
            unauthorised_chain(&policy, "printf '%s' \"$((1 + $(id)))\"").is_err(),
            "arithmetic expansion is rejected before nested shell evaluation"
        );
        assert!(unauthorised_chain(&policy, "cat <<EOF\nmissing terminator").is_err());
    }

    #[test]
    fn concessions_cannot_read_relative_files_or_hide_file_inputs_in_options() {
        let policy = entries(&["make"]);
        assert_eq!(
            unauthorised_chain(&policy, "make | cat secret.txt"),
            Ok(Some("cat secret.txt".into()))
        );
        assert_eq!(
            unauthorised_chain(&policy, "make | grep -f patterns needle"),
            Ok(Some("grep -f patterns needle".into()))
        );
        assert_eq!(
            unauthorised_chain(&policy, "make | rg --file=patterns needle"),
            Ok(Some("rg --file=patterns needle".into()))
        );
        assert_eq!(unauthorised_chain(&policy, "make | cat"), Ok(None));
        assert_eq!(unauthorised_chain(&policy, "make | printf done"), Ok(None));
    }

    #[test]
    fn concession_segments_cannot_redirect_to_files() {
        let policy = entries(&["make"]);
        assert_eq!(
            unauthorised_chain(&policy, "make && cd . > result.txt"),
            Ok(Some("cd . > result.txt".into()))
        );
        assert_eq!(
            unauthorised_chain(&policy, "make | printf done > result.txt"),
            Ok(Some("printf done > result.txt".into()))
        );
    }
}
