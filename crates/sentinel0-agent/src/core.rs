use crate::{
    DispatchContext, DispatchResponse, Dispatcher, edit, fileops,
    handler_error::{HandlerError, HandlerResult, require_str},
    host,
    policy::{ExecMode, Policy, ServiceSpec},
    segment, shell,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sentinel0_proto::{Message, Op};
use serde_json::{Map, Value, json};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};
use time::UtcDateTime;

const MAX_CONCURRENT_SCANS: usize = 4;
static SCAN_PERMITS: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SCANS)));

type ServiceInvocation = (Vec<String>, Option<Map<String, Value>>);

#[cfg(unix)]
fn systemd_service_invocation(
    policy: &Policy,
    service_name: &str,
    spec: &ServiceSpec,
    action: &str,
) -> Result<ServiceInvocation, HandlerError> {
    let systemctl = policy.tooling.command("systemctl").display().to_string();
    if !spec.user.is_empty() {
        let user = nix::unistd::User::from_name(&spec.user)
            .map_err(|error| {
                HandlerError::new(
                    "service_user_lookup_failed",
                    format!("failed looking up systemd user {:?}: {error}", spec.user),
                )
            })?
            .ok_or_else(|| {
                HandlerError::with_details(
                    "service_user_not_found",
                    format!(
                        "service {service_name:?} is declared as a systemd user unit of {:?}, but that user does not exist on this host",
                        spec.user
                    ),
                    Map::from_iter([
                        ("service".into(), Value::String(service_name.to_owned())),
                        ("user".into(), Value::String(spec.user.clone())),
                    ]),
                )
            })?;
        if user.uid == nix::unistd::Uid::effective() {
            let uid = user.uid.as_raw();
            let env = Map::from_iter([
                (
                    "XDG_RUNTIME_DIR".into(),
                    Value::String(format!("/run/user/{uid}")),
                ),
                (
                    "DBUS_SESSION_BUS_ADDRESS".into(),
                    Value::String(format!("unix:path=/run/user/{uid}/bus")),
                ),
            ]);
            return Ok((
                vec![systemctl, "--user".into(), action.into(), spec.unit.clone()],
                Some(env),
            ));
        }
        let sudo = policy.tooling.command("sudo").display().to_string();
        return Ok((
            vec![
                sudo,
                "-n".into(),
                systemctl,
                "--user".into(),
                format!("--machine={}@.host", spec.user),
                action.into(),
                spec.unit.clone(),
            ],
            None,
        ));
    }

    let read_only = matches!(action, "status" | "is-active" | "is-enabled");
    if spec.requires_sudo && !read_only {
        let sudo = policy.tooling.command("sudo").display().to_string();
        Ok((
            vec![
                sudo,
                "-n".into(),
                systemctl,
                action.into(),
                spec.unit.clone(),
            ],
            None,
        ))
    } else {
        Ok((vec![systemctl, action.into(), spec.unit.clone()], None))
    }
}

#[cfg(windows)]
fn systemd_service_invocation(
    policy: &Policy,
    _service_name: &str,
    spec: &ServiceSpec,
    action: &str,
) -> Result<ServiceInvocation, HandlerError> {
    let name = spec.unit.clone();
    match action {
        "start" | "stop" | "status" => {
            let verb = if action == "status" { "query" } else { action };
            Ok((
                vec![
                    policy.tooling.command("sc").display().to_string(),
                    verb.into(),
                    name,
                ],
                None,
            ))
        }
        "restart" => Ok((
            vec![
                policy.tooling.command("powershell").display().to_string(),
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                format!(
                    "Restart-Service -Name '{}' -ErrorAction Stop",
                    name.replace('\'', "''")
                ),
            ],
            None,
        )),
        _ => Err(HandlerError::new(
            "invalid_payload",
            format!("unsupported Windows service action: {action}"),
        )),
    }
}

fn decode_exec_command(command: &str) -> Result<Cow<'_, str>, HandlerError> {
    let Some(encoded) = command.strip_prefix("b64,") else {
        return Ok(Cow::Borrowed(command));
    };

    let bytes = STANDARD.decode(encoded).map_err(|error| {
        HandlerError::new(
            "invalid_payload",
            format!("invalid b64 command payload: {error}"),
        )
    })?;
    let decoded = String::from_utf8(bytes).map_err(|error| {
        HandlerError::new(
            "invalid_payload",
            format!("b64 command payload is not valid UTF-8: {error}"),
        )
    })?;
    Ok(Cow::Owned(decoded))
}

#[derive(Clone)]
pub struct CoreDispatcher {
    policy: Arc<Policy>,
    config_path: PathBuf,
    agent_version: String,
    audit: Arc<crate::local_audit::AuditLog>,
}

impl CoreDispatcher {
    pub fn new(policy: Policy, config_path: PathBuf, agent_version: impl Into<String>) -> Self {
        let audit = Arc::new(crate::local_audit::AuditLog::new(policy.audit_path.clone()));
        Self {
            policy: Arc::new(policy),
            audit,
            config_path,
            agent_version: agent_version.into(),
        }
    }

    #[must_use = "the returned reference supplies the active agent policy"]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    #[must_use = "the returned list describes the operations available to the client"]
    pub fn capabilities(&self) -> Vec<String> {
        let mut capabilities = Op::ALL
            .iter()
            .filter(|op| self.op_enabled(**op))
            .map(|op| op.as_str().to_owned())
            .chain(std::iter::once("opaque_ref".into()))
            .collect::<Vec<_>>();
        if self.op_enabled(Op::Edit) {
            capabilities.push("edit_secret".into());
        }
        capabilities
    }

    fn op_enabled(&self, op: Op) -> bool {
        if op == Op::LocalApi && !crate::local_api::has_usable_endpoints(&self.policy) {
            return false;
        }
        matches!(op, Op::Ping | Op::Capabilities | Op::State | Op::Help)
            || !self.policy.disabled_ops.contains(op.as_str())
    }

    fn response(id: &str, result: HandlerResult) -> Message {
        match result {
            Ok(result) => Message::Response {
                id: id.into(),
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => Message::Response {
                id: id.into(),
                ok: false,
                result: None,
                error: Some(error.response_error()),
            },
        }
    }

    fn ping(&self) -> BTreeMap<String, Value> {
        BTreeMap::from([
            ("pong".into(), Value::Bool(true)),
            (
                "agent_version".into(),
                Value::String(self.agent_version.clone()),
            ),
        ])
    }

    fn state(&self) -> BTreeMap<String, Value> {
        BTreeMap::from([
            ("hostname".into(), Value::String(host::hostname())),
            (
                "kernel".into(),
                host::kernel().map_or(Value::Null, Value::String),
            ),
            ("arch".into(), Value::String(std::env::consts::ARCH.into())),
            (
                "platform".into(),
                Value::String(format!(
                    "{} {} {}",
                    host::distro().unwrap_or_else(|| std::env::consts::OS.into()),
                    host::kernel().unwrap_or_default(),
                    std::env::consts::ARCH
                )),
            ),
            (
                "now_utc".into(),
                Value::String(sentinel0_proto::clock::timestamp(
                    UtcDateTime::now(),
                    sentinel0_proto::clock::UtcSuffix::Colon,
                    true,
                )),
            ),
            (
                "uptime_seconds".into(),
                host::uptime_seconds().map_or(Value::Null, Value::from),
            ),
            (
                "loadavg".into(),
                host::loadavg().map_or(Value::Null, |values| {
                    Value::Array(values.into_iter().map(Value::from).collect())
                }),
            ),
            ("tooling".into(), self.policy.tooling.report()),
        ])
    }

    fn no_new_privileges() -> bool {
        #[cfg(target_os = "linux")]
        {
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                return status.lines().any(|line| {
                    line.strip_prefix("NoNewPrivs:")
                        .and_then(|rest| rest.split_whitespace().next())
                        == Some("1")
                });
            }
        }
        false
    }

    fn unusable_commands_for(allowed_commands: &[String], no_new_privileges: bool) -> Value {
        if !no_new_privileges {
            return json!({});
        }

        let blocked = allowed_commands
            .iter()
            .filter(|command| {
                let mut parts = command.split_whitespace();
                let Some(first) = parts.next() else {
                    return false;
                };
                command.as_str() == "sudo"
                    || command.starts_with("sudo ")
                    || first.contains("/sudo")
            })
            .cloned()
            .collect::<Vec<_>>();

        if blocked.is_empty() {
            json!({})
        } else {
            json!({
                "commands": blocked,
                "reason": "no_new_privileges",
                "detail": concat!(
                    "This agent runs with NoNewPrivileges set, so sudo can never ",
                    "elevate regardless of sudoers. These entries are in the allowlist ",
                    "but will always fail. Either run the privileged step through a ",
                    "service action, or have the operator install the agent without ",
                    "that hardening -- not recommended -- or wrap the work in a ",
                    "setuid-free helper the agent can call directly."
                ),
            })
        }
    }

    fn capability_ops(&self) -> Vec<String> {
        let mut ops = self
            .capabilities()
            .into_iter()
            .filter(|name| !matches!(name.as_str(), "opaque_ref" | "edit_secret"))
            .collect::<Vec<_>>();
        ops.sort();
        ops
    }

    fn capability_host(&self) -> Value {
        json!({
            "hostname": host::hostname(),
            "label": self.policy.hostname_label,
            "kernel": host::kernel(),
            "arch": std::env::consts::ARCH,
        })
    }

    fn capability_base(&self, ops: Vec<String>) -> BTreeMap<String, Value> {
        BTreeMap::from([
            ("agent".into(), Value::String("sentinelx-cloud-core".into())),
            ("version".into(), Value::String(self.agent_version.clone())),
            ("host".into(), self.capability_host()),
            (
                "ops_supported".into(),
                Value::Array(ops.into_iter().map(Value::String).collect()),
            ),
        ])
    }

    fn capabilities_summary(&self, ops: Vec<String>) -> BTreeMap<String, Value> {
        let location_count = self.policy.locations.len()
            + usize::from(!self.policy.locations.contains_key("config"));
        let mut result = self.capability_base(ops);
        result.extend([
            (
                "limits".into(),
                json!({
                    "exec_timeout_default": self.policy.exec_timeout_default,
                    "exec_timeout_max": self.policy.exec_timeout_max,
                    "exec_capture_max_bytes": self.policy.exec_capture_max_bytes,
                    "exec_mode": self.policy.exec_mode.as_str(),
                    "exec_enforce_allowlist": self.policy.exec_enforce_allowlist,
                }),
            ),
            (
                "upload_base".into(),
                Value::String(self.policy.upload_base.display().to_string()),
            ),
            (
                "file_ops_limits".into(),
                json!({
                    "max_read_bytes": self.policy.file_ops_max_read_bytes,
                    "max_list_entries": self.policy.file_ops_max_list_entries,
                    "max_search_results": self.policy.file_ops_max_search_results,
                }),
            ),
            (
                "policy_summary".into(),
                json!({
                    "allowed_commands": self.policy.allowed_commands.len(),
                    "services": self.policy.services.len(),
                    "locations": location_count,
                    "playbooks": self.policy.playbooks.len(),
                    "file_ops_paths": self.policy.file_ops_paths.len(),
                    "writable_paths": self
                        .policy
                        .file_ops_paths
                        .iter()
                        .filter(|entry| entry.access == crate::policy::FileAccess::ReadWrite)
                        .count(),
                    "trusted_fetch_hosts": self.policy.trusted_fetch_hosts.len(),
                }),
            ),
            (
                "query_contract".into(),
                json!({
                    "help": ["topic", "path", "playbook", "offset", "limit"],
                    "capabilities_detail": ["summary", "full"],
                    "max_page_limit": 100,
                    "legacy_empty_payload": "full",
                }),
            ),
            (
                "next".into(),
                json!({
                    "help_index": {
                        "backend_operation": "help",
                        "payload": {"topic": "index"},
                    },
                    "playbook": {
                        "backend_operation": "help",
                        "payload": {"playbook": "<name>"},
                    },
                    "full_capabilities": {
                        "backend_operation": "capabilities",
                        "payload": {"detail": "full"},
                    },
                }),
            ),
        ]);
        result
    }

    fn capability_services(&self) -> Map<String, Value> {
        self.policy
            .services
            .iter()
            .map(|(name, spec)| {
                let mut details = json!({
                    "unit": spec.unit,
                    "backend": spec.backend,
                    "actions": spec.actions,
                    "requires_sudo": spec.requires_sudo,
                    "description": spec.description,
                });
                if !spec.user.is_empty()
                    && let Some(map) = details.as_object_mut()
                {
                    map.insert("user".into(), Value::String(spec.user.clone()));
                }
                (name.clone(), details)
            })
            .collect()
    }

    fn capability_paths(&self) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
        let paths = self
            .policy
            .file_ops_paths
            .iter()
            .map(|entry| {
                json!({
                    "path": entry.path.display().to_string(),
                    "access": match entry.access {
                        crate::policy::FileAccess::Read => "r",
                        crate::policy::FileAccess::ReadWrite => "rw",
                    },
                })
            })
            .collect::<Vec<_>>();
        let readable = self
            .policy
            .file_ops_paths
            .iter()
            .map(|entry| Value::String(entry.path.display().to_string()))
            .collect::<Vec<_>>();
        let writable = self
            .policy
            .file_ops_paths
            .iter()
            .filter(|entry| entry.access == crate::policy::FileAccess::ReadWrite)
            .map(|entry| Value::String(entry.path.display().to_string()))
            .collect::<Vec<_>>();
        (paths, readable, writable)
    }

    fn capability_playbooks(&self) -> Result<Map<String, Value>, HandlerError> {
        self.policy
            .playbooks
            .iter()
            .map(|(name, value)| {
                serde_json::to_value(value)
                    .map(|value| (name.clone(), value))
                    .map_err(|error| {
                        HandlerError::new(
                            "internal_error",
                            format!("playbook {name:?} could not be serialized: {error}"),
                        )
                    })
            })
            .collect()
    }

    fn capability_locations(&self) -> Result<Map<String, Value>, HandlerError> {
        let mut locations = self
            .policy
            .locations
            .iter()
            .map(|(name, value)| {
                serde_json::to_value(value)
                    .map(|value| (name.clone(), value))
                    .map_err(|error| {
                        HandlerError::new(
                            "internal_error",
                            format!("location {name:?} could not be serialized: {error}"),
                        )
                    })
            })
            .collect::<Result<Map<String, Value>, HandlerError>>()?;
        locations.entry("config").or_insert_with(|| {
            json!({
                "path": self.config_path.display().to_string(),
                "description": "The agent's active config.yaml.",
            })
        });
        Ok(locations)
    }

    fn capability_unusable_commands(&self) -> Value {
        if self.policy.exec_enforce_allowlist {
            Self::unusable_commands_for(&self.policy.allowed_commands, Self::no_new_privileges())
        } else {
            json!({})
        }
    }

    fn capabilities_full(&self, ops: Vec<String>) -> HandlerResult {
        let services = self.capability_services();
        let (paths, readable, writable) = self.capability_paths();
        let playbooks = self.capability_playbooks()?;
        let locations = self.capability_locations()?;

        let mut result = self.capability_base(ops);
        result.extend([
            (
                "allowed_commands".into(),
                Value::Array(
                    self.policy
                        .allowed_commands
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ),
            (
                "disabled_ops".into(),
                Value::Array(
                    self.policy
                        .disabled_ops
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            ),
            (
                "exec_mode".into(),
                Value::String(self.policy.exec_mode.as_str().into()),
            ),
            ("exec_strict".into(), Value::Bool(self.policy.exec_strict)),
            (
                "exec_enforce_allowlist".into(),
                Value::Bool(self.policy.exec_enforce_allowlist),
            ),
            (
                "unusable_commands".into(),
                self.capability_unusable_commands(),
            ),
            ("services".into(), Value::Object(services)),
            ("locations".into(), Value::Object(locations)),
            ("playbooks".into(), Value::Object(playbooks)),
            (
                "limits".into(),
                json!({
                    "exec_timeout_default": self.policy.exec_timeout_default,
                    "exec_timeout_max": self.policy.exec_timeout_max,
                }),
            ),
            (
                "fetch_policy".into(),
                json!({
                    "trusted_fetch_hosts": self.policy.trusted_fetch_hosts,
                    "file_url_timeout_seconds": self.policy.file_url_timeout_seconds,
                    "scheme_allowed": ["https"],
                    "follow_redirects": false,
                }),
            ),
            (
                "file_ops".into(),
                json!({
                    "paths": paths,
                    "allowed_read_paths": readable,
                    "writable_paths": writable,
                    "max_read_bytes": self.policy.file_ops_max_read_bytes,
                    "max_list_entries": self.policy.file_ops_max_list_entries,
                    "max_search_results": self.policy.file_ops_max_search_results,
                }),
            ),
            (
                "upload_base".into(),
                Value::String(self.policy.upload_base.display().to_string()),
            ),
            (
                "config_path".into(),
                Value::String(self.config_path.display().to_string()),
            ),
        ]);
        Ok(result)
    }

    fn capabilities_result(&self, payload: &Map<String, Value>) -> HandlerResult {
        let detail = crate::progressive_help::capabilities_detail(payload)?;
        let ops = self.capability_ops();
        if detail == "summary" {
            Ok(self.capabilities_summary(ops))
        } else {
            self.capabilities_full(ops)
        }
    }

    fn help_ops_live(&self, ops: &[Op]) -> bool {
        ops.iter()
            .all(|op| !self.policy.disabled_ops.contains(op.as_str()))
    }

    fn help_navigation(&self) -> Map<String, Value> {
        let has_read_paths = !self.policy.file_ops_paths.is_empty();
        let has_writable = self
            .policy
            .file_ops_paths
            .iter()
            .any(|entry| entry.access == crate::policy::FileAccess::ReadWrite);
        let exec_policy_allows_any = self.policy.exec_mode == ExecMode::Unrestricted
            || !self.policy.allowed_commands.is_empty();
        let has_services = !self.policy.services.is_empty();

        let mut navigation = Map::from_iter([
            (
                "capabilities".into(),
                Value::String(
                    "full policy: allowed paths (r/rw), commands, services, playbooks, limits"
                        .into(),
                ),
            ),
            (
                "state".into(),
                Value::String("live host status (hostname, kernel, uptime, load)".into()),
            ),
        ]);

        if self.help_ops_live(&[Op::Read, Op::List, Op::Search]) && has_read_paths {
            navigation.insert(
                "read / list / search".into(),
                Value::String("inspect files under allowed paths".into()),
            );
        }
        if self.help_ops_live(&[Op::Edit]) {
            navigation.insert(
                "edit".into(),
                Value::String(
                    "structured file edits; sudo=true for rw-gated or privileged writes".into(),
                ),
            );
        }
        if self.help_ops_live(&[Op::Move, Op::Copy, Op::Delete, Op::Chmod, Op::Chown])
            && has_writable
        {
            navigation.insert(
                "move / copy / delete / chmod / chown".into(),
                Value::String("mutate files under rw paths (never sudo)".into()),
            );
        }
        if self.help_ops_live(&[Op::Exec]) && exec_policy_allows_any {
            let description = match self.policy.exec_mode {
                ExecMode::Allowlist => {
                    "run a shell command whose command segments are covered by allowed_commands"
                }
                ExecMode::Strict => {
                    "run a shell command in strict mode; segments must be allowlisted and unsafe shell features are refused"
                }
                ExecMode::Unrestricted => {
                    "run a shell command in unrestricted mode; allowed_commands is not enforced"
                }
            };
            navigation.insert("exec".into(), Value::String(description.into()));
        }
        if self.help_ops_live(&[Op::ScriptRun]) {
            navigation.insert(
                "script_run".into(),
                Value::String("run a multi-step bash/python script; Python gets sentinelx_runtime.exec_ssh() for multiplexed remote execution".into()),
            );
        }
        if self.help_ops_live(&[Op::Service, Op::Restart]) && has_services {
            navigation.insert(
                "service / restart".into(),
                Value::String("manage allowlisted services".into()),
            );
        }
        if self.help_ops_live(&[Op::UploadFile, Op::UploadInit]) {
            navigation.insert(
                "upload_file / upload_init+chunk+complete".into(),
                Value::String("get files onto the host".into()),
            );
        }
        if self.help_ops_live(&[Op::ReadAudit]) {
            navigation.insert(
                "read_audit".into(),
                Value::String("review this host's own recent operation log".into()),
            );
        }
        if !self.policy.playbooks.is_empty() {
            navigation.insert(
                "playbooks".into(),
                Value::String("guided multi-step recipes (see 'playbooks' in capabilities)".into()),
            );
        }
        navigation
    }

    fn config_is_writable(&self) -> bool {
        let config = self.config_path.to_string_lossy();
        self.help_ops_live(&[Op::Edit]) && self.policy.resolve_path(config.as_ref(), true).is_some()
    }

    fn config_edit_step(&self) -> String {
        if self.config_is_writable() {
            format!(
                "call sentinel_edit on {} with validator_preset='yaml' (and sudo=true if OS ownership requires it)",
                self.config_path.display()
            )
        } else {
            format!(
                "ask the operator to edit {} ON the host from a terminal or dashboard; sentinel_edit cannot write this config because edit is disabled or the config path is not under a file_ops entry with access: rw",
                self.config_path.display()
            )
        }
    }

    const fn reload_agent_step() -> &'static str {
        "reload the agent with sentinel_restart (or restart sentinelx-cloud-core on the host if self-restart is not exposed)"
    }

    fn policy_change_guidance(&self) -> String {
        format!(
            "With the operator's approval: (1) {}; (2) make only the narrow policy change; (3) {}; (4) confirm the effective policy with capabilities.",
            self.config_edit_step(),
            Self::reload_agent_step()
        )
    }

    fn allow_command_guidance(&self, offending: &str) -> String {
        let word = offending.split_whitespace().next().unwrap_or(offending);
        format!(
            "If {word:?} is a plain command and is safe and routine, add it under allowed_commands with the operator's approval: (1) {}; (2) add a line for {word:?}; (3) {}; (4) confirm with capabilities that {word:?} is present. Shell assignments and stateful/meta constructs are intentionally not allowlistable; use script_run for those or for any one-off workflow that should not change policy.",
            self.config_edit_step(),
            Self::reload_agent_step()
        )
    }

    fn enrich_policy_error(&self, mut error: HandlerError) -> HandlerError {
        if matches!(
            error.code.as_str(),
            "path_not_allowed" | "service_not_allowed" | "service_action_not_allowed"
        ) {
            error
                .details
                .entry("policy_change_guidance".into())
                .or_insert_with(|| Value::String(self.policy_change_guidance()));
        }
        error
    }

    fn help_extending_access(&self) -> Map<String, Value> {
        let config_writable = self.config_is_writable();
        let policy_guidance = self.policy_change_guidance();
        let command = match self.policy.exec_mode {
            ExecMode::Allowlist => format!(
                "exec_mode is allowlist. Plain commands can be added under allowed_commands and then reloaded; shell assignments/stateful/meta constructs stay refused and belong in script_run. The configured add_allowed_command playbook may be used when available. {policy_guidance}"
            ),
            ExecMode::Strict => format!(
                "exec_mode is strict. Plain commands can be added under allowed_commands and then reloaded; shell assignments/stateful/meta constructs stay refused, and the additional strict shell checks still apply. {policy_guidance}"
            ),
            ExecMode::Unrestricted => "exec_mode is unrestricted, so exec does not require an allowed_commands entry. OS permissions and the agent's runtime guardrails still apply.".into(),
        };

        Map::from_iter([
            (
                "note".into(),
                Value::String(if config_writable {
                    format!(
                        "This host can edit its own config remotely when the operator approves it: {}.",
                        self.config_edit_step()
                    )
                } else {
                    format!(
                        "This host cannot edit its own config remotely. {}.",
                        self.config_edit_step()
                    )
                }),
            ),
            (
                "read_or_write_directory".into(),
                Value::String(format!(
                    "Add an entry under file_ops.paths with access 'r' or 'rw' covering a parent directory, then reload the agent; or use the configured add_allowed_read_path playbook when available. {policy_guidance}"
                )),
            ),
            ("command".into(), Value::String(command)),
            (
                "service".into(),
                Value::String(format!(
                    "Add the service and allowed actions under services, then reload; or use the configured add_service playbook when available. {policy_guidance}"
                )),
            ),
            ("how_to_edit_config".into(), Value::String(policy_guidance)),
        ])
    }

    fn help_static_sections() -> Map<String, Value> {
        Map::from_iter([
            (
                "security_model".into(),
                json!({
                    "two_layers": "Every action must pass the SentinelX policy checks that apply to it and the agent OS account's permissions. Exec behavior is controlled by exec_mode (allowlist by default, strict, or unrestricted) and reported explicitly.",
                    "allowlist_errors": "path_not_allowed, command_not_allowed and service_not_allowed mean the host policy refused the requested scope.",
                    "permission_errors": "permission_denied means policy allowed the request but the operating-system account could not access the resource.",
                    "sudo": "read/list/search never escalate; edit may use sudo when requested; move/copy/delete/chmod/chown never sudo.",
                    "audit_transparency": "Operations are recorded in the host-local audit without storing file contents or command arguments.",
                }),
            ),
            (
                "operating_notes".into(),
                json!([
                    "Diagnose before mutating: prefer read/list/search and state first.",
                    "For structured edits, use dry_run plus diff before applying risky changes.",
                    "When an action is blocked, use the returned policy or permission error rather than guessing.",
                    "Keep rollback paths for destructive or service-affecting changes.",
                    "Use capabilities for exact policy detail and help for progressive orientation.",
                ]),
            ),
            (
                "managing_hosts".into(),
                json!({
                    "add_a_host": "Install and enroll the SentinelX agent on the additional host; it joins the same account.",
                    "update_this_agent": "Use the repository/installer maintenance path for the installed implementation, then restart the agent.",
                    "targeting": "With multiple hosts, pass host_id on each operation or set a default host in the Hub integration.",
                }),
            ),
            (
                "examples".into(),
                json!([
                    "Diagnose why a service is failing and show the evidence before changing it.",
                    "Check disk usage and identify what is consuming space.",
                    "Review a bounded slice of a log for suspicious events.",
                    "Restart an allowlisted service and confirm it returned healthy.",
                    "Explain which policy entry is needed for a blocked operation.",
                ]),
            ),
            (
                "resources".into(),
                json!({
                    "dashboard": "https://mcp.sentinelx.app/dashboard",
                    "upstream": "https://github.com/pensados/sentinelx-cloud-core",
                    "compatibility_fork": "https://github.com/codeandsolder/sentinelO2",
                    "issues": "https://github.com/codeandsolder/sentinelO2/issues",
                }),
            ),
            (
                "about".into(),
                json!({
                    "project": "SentinelO2 is a Rust compatibility reimplementation of the SentinelX host agent.",
                    "scope": "Match the hosted SentinelX protocol and Linux feature set while fixing implementation bugs rather than reproducing them.",
                }),
            ),
        ])
    }

    fn help_document(&self) -> Map<String, Value> {
        let paths = &self.policy.file_ops_paths;
        let writable = paths
            .iter()
            .filter(|entry| entry.access == crate::policy::FileAccess::ReadWrite)
            .count();
        let playbook_names = self.policy.playbooks.keys().cloned().collect::<Vec<_>>();
        let mut full = Self::help_static_sections();
        full.extend([
            ("agent".into(), Value::String("sentinelx-cloud-core".into())),
            ("version".into(), Value::String(self.agent_version.clone())),
            (
                "host_label".into(),
                self.policy
                    .hostname_label
                    .clone()
                    .map_or(Value::Null, Value::String),
            ),
            (
                "summary".into(),
                Value::String(
                    "SentinelX provides policy-gated, auditable remote host operations over an authenticated outbound connection. The host policy and OS permissions are independent gates.".into(),
                ),
            ),
            (
                "navigation".into(),
                Value::Object(self.help_navigation()),
            ),
            (
                "extending_access".into(),
                Value::Object(self.help_extending_access()),
            ),
            (
                "playbooks".into(),
                json!({
                    "what": "Named multi-step recipes declared by this host policy.",
                    "names": playbook_names,
                    "count": self.policy.playbooks.len(),
                }),
            ),
            (
                "policy".into(),
                json!({
                    "allowed_commands": self.policy.allowed_commands.len(),
                    "exec_enforce_allowlist": self.policy.exec_enforce_allowlist,
                    "file_ops_paths": paths.len(),
                    "writable_paths": writable,
                    "services": self.policy.services.len(),
                    "locations": self.policy.locations.len() + usize::from(!self.policy.locations.contains_key("config")),
                    "playbooks": self.policy.playbooks.len(),
                    "trusted_fetch_hosts": self.policy.trusted_fetch_hosts.len(),
                }),
            ),
            (
                "getting_started".into(),
                Value::String(
                    "Start with capabilities for the effective policy and state for current host status. If something is blocked, use the returned error to determine whether policy or OS permissions need attention.".into(),
                ),
            ),
        ]);
        full
    }

    fn help(&self, payload: &Map<String, Value>) -> HandlerResult {
        crate::progressive_help::select_help_response(
            payload,
            self.help_document(),
            &self.policy.playbooks,
        )
    }

    /// Report parsed allowlist failures consistently while retaining the
    /// strict and chain parsers' distinct authorization semantics and wording.
    fn validate_allowed_segments(
        &self,
        command: &str,
        mode: ExecMode,
        analysis: &Result<segment::Analysis, segment::UnparseableCommand>,
    ) -> Result<(), HandlerError> {
        let (parsed, segment_prefix, structure_prefix) = match mode {
            ExecMode::Strict => (
                analysis
                    .as_ref()
                    .map(|analysis| segment::first_unauthorised(&self.policy, analysis, false)),
                "strict exec segment",
                "strict command structure",
            ),
            ExecMode::Allowlist => (
                analysis
                    .as_ref()
                    .map(|analysis| segment::first_unauthorised(&self.policy, analysis, true)),
                "command segment",
                "command structure",
            ),
            ExecMode::Unrestricted => return Ok(()),
        };
        match parsed {
            Ok(None) => Ok(()),
            Ok(Some(offending)) => {
                let suggestion = self.allow_command_guidance(&offending);
                Err(HandlerError::with_details(
                    "command_not_allowed",
                    format!(
                        "{segment_prefix} {offending:?} is not covered by allowed_commands. {suggestion}"
                    ),
                    Map::from_iter([
                        ("command".into(), Value::String(command.into())),
                        ("offending_segment".into(), Value::String(offending)),
                        ("suggestion".into(), Value::String(suggestion)),
                    ]),
                ))
            }
            Err(segment::UnparseableCommand(reason)) => Err(HandlerError::with_details(
                "command_not_allowed",
                format!("{structure_prefix} cannot be checked safely: {reason}"),
                Map::from_iter([
                    ("command".into(), Value::String(command.into())),
                    ("reason".into(), Value::String(reason.clone())),
                ]),
            )),
        }
    }

    fn validate_exec_policy(&self, command: &str) -> Result<(), HandlerError> {
        if self.policy.exec_mode == ExecMode::Unrestricted
            && !self.policy.tooling.forbid_direct_python
        {
            return Ok(());
        }
        let analysis = segment::analyze(command);
        if let Some(kind) = self
            .policy
            .tooling
            .shell_python_violation(command, analysis.as_ref().ok())
        {
            let replacement = if kind == "pip" {
                "uv pip … (or uv sync / uv tool install)"
            } else {
                "uv run --no-project python …"
            };
            return Err(HandlerError::with_details(
                "use_uv",
                format!("direct {kind} invocation is disabled; use {replacement}"),
                Map::from_iter([
                    ("command".into(), Value::String(command.into())),
                    ("replacement".into(), Value::String(replacement.into())),
                ]),
            ));
        }

        if self.policy.exec_mode != ExecMode::Unrestricted
            && self.policy.allowed_commands.is_empty()
        {
            return Err(HandlerError::with_details(
                "command_not_allowed",
                "allowed_commands is empty for this host, so exec is deny-all and runs no command",
                Map::from_iter([
                    ("command".into(), Value::String(command.into())),
                    ("allowed_commands".into(), Value::Array(Vec::new())),
                ]),
            ));
        }
        match self.policy.exec_mode {
            ExecMode::Unrestricted => {}
            ExecMode::Strict => {
                if let Some(control) = segment::control_character(command) {
                    return Err(HandlerError::new(
                        "command_not_allowed",
                        format!("strict exec refuses control character {control:?}"),
                    ));
                }
                if let Some(substitution) = analysis
                    .as_ref()
                    .ok()
                    .and_then(|analysis| analysis.substitution)
                {
                    return Err(HandlerError::with_details(
                        "command_not_allowed",
                        format!("strict exec refuses {substitution} command substitution"),
                        Map::from_iter([
                            ("command".into(), Value::String(command.into())),
                            ("substitution".into(), Value::String(substitution.into())),
                        ]),
                    ));
                }
                if let Some(redirection) = analysis
                    .as_ref()
                    .ok()
                    .and_then(|analysis| analysis.file_redirection.as_deref())
                {
                    return Err(HandlerError::with_details(
                        "command_not_allowed",
                        format!("strict exec refuses file redirection {redirection:?}"),
                        Map::from_iter([
                            ("command".into(), Value::String(command.into())),
                            ("redirection".into(), Value::String(redirection.into())),
                        ]),
                    ));
                }
                self.validate_allowed_segments(command, ExecMode::Strict, &analysis)?;
            }
            ExecMode::Allowlist => {
                self.validate_allowed_segments(command, ExecMode::Allowlist, &analysis)?;
            }
        }

        Ok(())
    }

    async fn exec(&self, payload: &Map<String, Value>) -> HandlerResult {
        let command = decode_exec_command(require_str(payload, "command")?)?;
        let command = command.as_ref();
        let timeout_secs = payload
            .get("timeout")
            .and_then(Value::as_f64)
            .unwrap_or_else(|| Duration::from_secs(self.policy.exec_timeout_default).as_secs_f64())
            .max(0.001);
        let ceiling = if payload
            .get("background")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            self.policy
                .exec_timeout_max
                .max(crate::jobs::BACKGROUND_TIMEOUT_MAX_SECS)
        } else {
            self.policy.exec_timeout_max
        };
        let timeout_secs = timeout_secs.min(Duration::from_secs(ceiling).as_secs_f64());

        self.validate_exec_policy(command)?;

        shell::run_shell(
            &self.policy,
            command,
            Duration::from_secs_f64(timeout_secs),
            None,
            None,
        )
        .await
    }

    async fn service(&self, payload: &Map<String, Value>, force_restart: bool) -> HandlerResult {
        let service = require_str(payload, "service")?;
        let action = if force_restart {
            "restart"
        } else {
            require_str(payload, "action")?
        };
        let Some(spec) = self.policy.services.get(service) else {
            return Err(HandlerError::with_details(
                "service_not_allowed",
                format!(
                    "service {service:?} is not registered in policy; if it is a systemd user unit, register it with user: <owner> so the agent targets that user's manager"
                ),
                Map::from_iter([(
                    "available".into(),
                    Value::Array(
                        self.policy
                            .services
                            .keys()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                )]),
            ));
        };
        if !spec.actions.iter().any(|allowed| allowed == action) {
            return Err(HandlerError::with_details(
                "service_action_not_allowed",
                format!("action {action:?} is not allowed for service {service:?}"),
                Map::from_iter([(
                    "allowed_actions".into(),
                    Value::Array(spec.actions.iter().cloned().map(Value::String).collect()),
                )]),
            ));
        }
        if spec.backend != "service" {
            let platform = if cfg!(windows) { "Windows" } else { "Linux" };
            return Err(HandlerError::new(
                "unsupported_backend",
                format!(
                    "service backend {:?} is not supported on this {platform} build",
                    spec.backend
                ),
            ));
        }

        let (argv, env) = systemd_service_invocation(&self.policy, service, spec, action)?;
        shell::run_argv(
            &self.policy,
            &argv,
            Duration::from_secs(30),
            None,
            env.as_ref(),
        )
        .await
    }

    async fn read_audit(&self, payload: &Map<String, Value>) -> HandlerResult {
        let max_lines = i64::try_from(crate::local_audit::MAX_LINES).unwrap_or(i64::MAX);
        let requested_limit = payload
            .get("limit")
            .and_then(Value::as_i64)
            .unwrap_or(200)
            .clamp(1, max_lines);
        let limit = usize::try_from(requested_limit).unwrap_or(crate::local_audit::MAX_LINES);
        let audit = Arc::clone(&self.audit);
        let entries = tokio::task::spawn_blocking(move || audit.read_recent(limit))
            .await
            .map_err(|error| {
                HandlerError::new("internal_error", format!("audit reader failed: {error}"))
            })?;
        Ok(BTreeMap::from([
            (
                "count".into(),
                Value::from(u64::try_from(entries.len()).unwrap_or(u64::MAX)),
            ),
            ("entries".into(), Value::Array(entries)),
            (
                "source".into(),
                Value::String(self.audit.path().display().to_string()),
            ),
            (
                "max_retained".into(),
                Value::from(u64::try_from(crate::local_audit::MAX_LINES).unwrap_or(u64::MAX)),
            ),
        ]))
    }

    async fn blocking_file_op(&self, op: Op, payload: Map<String, Value>) -> HandlerResult {
        self.blocking_file_op_with_scan_budget(op, payload, fileops::FILEOPS_TIME_BUDGET)
            .await
    }

    async fn blocking_file_op_with_scan_budget(
        &self,
        op: Op,
        payload: Map<String, Value>,
        scan_budget: Duration,
    ) -> HandlerResult {
        let policy = Arc::clone(&self.policy);
        let scan_deadline =
            matches!(op, Op::List | Op::Search).then(|| Instant::now() + scan_budget);
        let scan_permit = if matches!(op, Op::List | Op::Search) {
            Some(
                Arc::clone(&SCAN_PERMITS)
                    .acquire_owned()
                    .await
                    .map_err(|error| {
                        HandlerError::new(
                            "internal_error",
                            format!("scan concurrency limiter closed unexpectedly: {error}"),
                        )
                    })?,
            )
        } else {
            None
        };
        tokio::task::spawn_blocking(move || {
            let _scan_permit = scan_permit;
            match op {
                Op::Read => fileops::read(&policy, &payload),
                Op::List => fileops::list_until(
                    &policy,
                    &payload,
                    scan_deadline.unwrap_or_else(Instant::now),
                    scan_budget,
                ),
                Op::Search => fileops::search_until(
                    &policy,
                    &payload,
                    scan_deadline.unwrap_or_else(Instant::now),
                    scan_budget,
                ),
                Op::EditUploadInit => crate::edit_upload::init(&policy),
                Op::EditUploadFile => crate::edit_upload::file(&policy, &payload),
                Op::UploadInit => crate::upload::upload_init(&policy, &payload),
                Op::UploadChunk => crate::upload::upload_chunk(&policy, &payload),
                Op::UploadComplete => crate::upload::upload_complete(&policy, &payload),
                Op::FileExportInit => crate::file_export::init(&policy, &payload),
                Op::FileExportComplete => crate::file_export::complete(&payload),
                Op::Move | Op::Copy | Op::Delete | Op::Chmod | Op::Chown => {
                    crate::fsmutate::handle(&policy, op, &payload)
                }
                _ => Err(HandlerError::new(
                    "unsupported_op",
                    "not a blocking file op",
                )),
            }
        })
        .await
        .map_err(|error| {
            HandlerError::new("internal_error", format!("worker task failed: {error}"))
        })?
    }
}

impl CoreDispatcher {
    fn audit_fields(message: &Message) -> (bool, Option<String>, Option<bool>, Option<i64>) {
        let Message::Response {
            ok, result, error, ..
        } = message
        else {
            return (
                false,
                Some("internal_error: non-response dispatch result".into()),
                None,
                None,
            );
        };
        (
            *ok,
            error
                .as_ref()
                .map(|error| format!("{}: {}", error.code, error.message)),
            result
                .as_ref()
                .and_then(|result| result.get("ok"))
                .and_then(Value::as_bool),
            result
                .as_ref()
                .and_then(|result| result.get("returncode"))
                .and_then(Value::as_i64),
        )
    }

    async fn dispatch_inner(
        &self,
        id: &str,
        op: Op,
        payload: Map<String, Value>,
        context: DispatchContext,
    ) -> DispatchResponse {
        if !self.op_enabled(op) {
            return DispatchResponse::message(Self::response(
                id,
                Err(HandlerError::new(
                    "unsupported_op",
                    format!("agent does not support op: {op}"),
                )),
            ));
        }

        let started = Instant::now();
        let audit_payload = crate::local_audit::summarize_payload(&payload);
        let (result, binary_frame) = match op {
            Op::Ping => (Ok(self.ping()), None),
            Op::Capabilities => (self.capabilities_result(&payload), None),
            Op::Help => (self.help(&payload), None),
            Op::State => (Ok(self.state()), None),
            Op::Exec => (self.exec(&payload).await, None),
            Op::ScriptRun => (crate::script::handle(&self.policy, &payload).await, None),
            Op::UploadFile => (
                crate::upload::upload_file(&self.policy, &payload).await,
                None,
            ),
            Op::FileExportChunk => match crate::file_export::chunk(&payload).await {
                Ok(chunk) => (Ok(chunk.result), Some(chunk.binary_frame)),
                Err(error) => (Err(error), None),
            },
            Op::Service => (self.service(&payload, false).await, None),
            Op::Restart => (self.service(&payload, true).await, None),
            Op::Edit => (edit::edit(&self.policy, &payload).await, None),
            Op::EditUploadComplete => (
                crate::edit_upload::complete(&self.policy, &payload).await,
                None,
            ),
            Op::Read
            | Op::List
            | Op::Search
            | Op::EditUploadInit
            | Op::EditUploadFile
            | Op::UploadInit
            | Op::UploadChunk
            | Op::UploadComplete
            | Op::FileExportInit
            | Op::FileExportComplete
            | Op::Move
            | Op::Copy
            | Op::Delete
            | Op::Chmod
            | Op::Chown => (self.blocking_file_op(op, payload).await, None),
            Op::Git => (crate::git_ops::handle(&self.policy, &payload).await, None),
            Op::ProjectSnapshot => (
                crate::project_snapshot::handle(&self.policy, &payload).await,
                None,
            ),
            Op::ReadAudit => (self.read_audit(&payload).await, None),
            Op::LocalApi => (crate::local_api::handle(&self.policy, &payload).await, None),
        };

        let result = result.map_err(|error| self.enrich_policy_error(error));
        let message = Self::response(id, result);
        let (dispatch_ok, error, result_ok, result_returncode) = Self::audit_fields(&message);
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let op_name = op.as_str().to_owned();
        let audit = Arc::clone(&self.audit);
        let audit_task = tokio::task::spawn_blocking(move || {
            audit.record(
                &op_name,
                &audit_payload,
                crate::local_audit::RecordMeta {
                    opaque_ref: context.opaque_ref.as_deref(),
                    dispatch_ok,
                    error: error.as_deref(),
                    duration_ms,
                    result_ok,
                    result_returncode,
                },
            );
        });
        if let Err(error) = audit_task.await {
            tracing::warn!(?error, "local audit task failed");
        }
        match binary_frame {
            Some(frame) => DispatchResponse::with_binary(message, frame),
            None => DispatchResponse::message(message),
        }
    }
}

impl Dispatcher for CoreDispatcher {
    async fn dispatch(&self, id: &str, op: Op, payload: Map<String, Value>) -> DispatchResponse {
        self.dispatch_inner(id, op, payload, DispatchContext::default())
            .await
    }

    async fn dispatch_with_context(
        &self,
        id: &str,
        op: Op,
        payload: Map<String, Value>,
        context: DispatchContext,
    ) -> DispatchResponse {
        self.dispatch_inner(id, op, payload, context).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{FileAccess, FileOpsPath, ServiceSpec};
    use crate::test_support::{TestError as _, TestResult, TestValue as _};
    use tempfile::tempdir;

    #[test]
    fn strict_exec_rejects_unparseable_shell_structure() -> TestResult {
        let policy = Policy {
            exec_mode: ExecMode::Strict,
            allowed_commands: vec!["echo".into()],
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");
        let error = dispatcher.validate_exec_policy("echo '").test_error()?;
        assert_eq!(error.code, "command_not_allowed");
        assert!(error.message.contains("cannot be checked safely"));
        assert_eq!(error.details["command"], "echo '");
        Ok(())
    }

    #[test]
    fn strict_and_allowlist_diagnostics_preserve_distinct_wording_and_details() -> TestResult {
        for (mode, rejected_prefix, structure_prefix) in [
            (
                ExecMode::Strict,
                "strict exec segment",
                "strict command structure",
            ),
            (ExecMode::Allowlist, "command segment", "command structure"),
        ] {
            let dispatcher = CoreDispatcher::new(
                Policy {
                    exec_mode: mode,
                    allowed_commands: vec!["echo".into()],
                    ..Policy::default()
                },
                "/tmp/config".into(),
                "test",
            );
            assert!(dispatcher.validate_exec_policy("echo ok").is_ok());
            let rejected = dispatcher
                .validate_exec_policy("echo ok; id")
                .test_error()?;
            assert_eq!(rejected.code, "command_not_allowed");
            assert!(rejected.message.starts_with(rejected_prefix));
            assert_eq!(rejected.details["command"], "echo ok; id");
            assert_eq!(rejected.details["offending_segment"], "id");
            assert!(
                rejected.details["suggestion"]
                    .as_str()
                    .is_some_and(|s| s.contains("id"))
            );
            let malformed = dispatcher.validate_exec_policy("echo '").test_error()?;
            assert_eq!(malformed.code, "command_not_allowed");
            assert!(malformed.message.starts_with(structure_prefix));
            assert_eq!(malformed.details["command"], "echo '");
            assert!(malformed.details["reason"].is_string());
        }
        Ok(())
    }

    #[tokio::test]
    async fn read_does_not_wait_for_scan_permits() -> TestResult {
        let dir = tempdir().test_value()?;
        let file = dir.path().join("small.txt");
        std::fs::write(&file, "hello\n").test_value()?;
        let policy = Policy {
            file_ops_paths: vec![FileOpsPath {
                path: dir.path().to_owned(),
                access: FileAccess::Read,
            }],
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");
        let _all_scan_permits = Arc::clone(&SCAN_PERMITS)
            .acquire_many_owned(u32::try_from(MAX_CONCURRENT_SCANS).test_value()?)
            .await
            .test_value()?;
        let payload = Map::from_iter([("path".into(), Value::String(file.display().to_string()))]);

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            dispatcher.blocking_file_op(Op::Read, payload),
        )
        .await
        .test_value()?
        .test_value()?;

        assert_eq!(result["content"], "hello\n");
        Ok(())
    }

    #[tokio::test]
    async fn scan_budget_includes_waiting_for_a_worker() -> TestResult {
        let dir = tempdir().test_value()?;
        std::fs::write(dir.path().join("a.txt"), "needle\n").test_value()?;
        let policy = Policy {
            file_ops_paths: vec![FileOpsPath {
                path: dir.path().to_owned(),
                access: FileAccess::Read,
            }],
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");
        let all_scan_permits = Arc::clone(&SCAN_PERMITS)
            .acquire_many_owned(u32::try_from(MAX_CONCURRENT_SCANS).test_value()?)
            .await
            .test_value()?;
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            drop(all_scan_permits);
        });
        let payload = Map::from_iter([
            (
                "path".into(),
                Value::String(dir.path().display().to_string()),
            ),
            ("pattern".into(), Value::String("needle".into())),
        ]);

        let result = dispatcher
            .blocking_file_op_with_scan_budget(Op::Search, payload, Duration::from_millis(10))
            .await
            .test_value()?;
        releaser.await.test_value()?;

        assert_eq!(result["truncated"], Value::Bool(true));
        assert_eq!(result["truncated_reason"], "time_budget");
        assert_eq!(result["not_started"], Value::Bool(true));
        assert_eq!(result["files_searched"], 0);
        assert!(
            result["note"]
                .as_str()
                .test_value()?
                .contains("did not start")
        );
        Ok(())
    }

    #[tokio::test]
    async fn capabilities_are_derived_from_real_dispatch_surface() -> TestResult {
        let dir = tempdir().test_value()?;
        let dispatcher = CoreDispatcher::new(
            Policy {
                audit_path: dir.path().join("audit.jsonl"),
                ..Policy::default()
            },
            dir.path().join("config.yaml"),
            "test",
        );
        let shared = dispatcher.capability_base(dispatcher.capability_ops());
        let summary = dispatcher.capabilities_summary(dispatcher.capability_ops());
        let full = dispatcher.capabilities_full(dispatcher.capability_ops())?;
        for key in ["agent", "version", "host", "ops_supported"] {
            assert_eq!(summary.get(key), shared.get(key));
            assert_eq!(full.get(key), shared.get(key));
        }

        let Message::Response {
            result: Some(result),
            ..
        } = dispatcher
            .dispatch("x", Op::Capabilities, Map::new())
            .await
            .message
        else {
            return Err(std::io::Error::other("expected capabilities response").into());
        };
        let advertised = result["ops_supported"].as_array().test_value()?;
        assert_eq!(advertised.len(), Op::ALL.len() - 1);
        assert!(!advertised.iter().any(|value| value == "local_api"));

        let mut policy = Policy::default();
        policy.local_apis.insert(
            "fixture".into(),
            yaml_serde::from_str(
                "transport: unix\nprotocol: http\npath: /tmp/fixture.sock\nactions:\n  ping:\n    request: GET /ping\n",
            )
            .test_value()?,
        );
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");
        let capabilities = dispatcher.capabilities();
        assert_eq!(
            capabilities
                .iter()
                .filter(|name| !matches!(name.as_str(), "opaque_ref" | "edit_secret"))
                .count(),
            Op::ALL.len()
        );
        assert!(capabilities.iter().any(|name| name == "local_api"));

        Ok(())
    }

    #[tokio::test]
    async fn configured_audit_is_shared_by_dispatcher_clones() -> TestResult {
        let dir = tempdir().test_value()?;
        let path = dir.path().join("logs/audit.jsonl");
        let dispatcher = CoreDispatcher::new(
            Policy {
                audit_path: path.clone(),
                ..Policy::default()
            },
            dir.path().join("config.yaml"),
            "test",
        );
        let copy = dispatcher.clone();
        let Message::Response { ok: true, .. } = copy
            .dispatch("write", Op::Capabilities, Map::new())
            .await
            .message
        else {
            return Err(std::io::Error::other("capabilities failed").into());
        };
        let Message::Response {
            ok: true,
            result: Some(result),
            ..
        } = dispatcher
            .dispatch("read", Op::ReadAudit, Map::new())
            .await
            .message
        else {
            return Err(std::io::Error::other("read audit failed").into());
        };
        assert_eq!(result["source"], path.display().to_string());
        assert_eq!(result["count"], 1);
        assert_eq!(result["entries"][0]["op"], "capabilities");
        assert!(path.is_file());
        Ok(())
    }

    #[test]
    fn unusable_commands_reports_only_sudo_under_no_new_privileges() {
        let commands = vec![
            "sudo systemctl".to_owned(),
            "/usr/bin/sudo -n true".to_owned(),
            "echo".to_owned(),
        ];
        let value = CoreDispatcher::unusable_commands_for(&commands, true);
        assert_eq!(value["reason"], "no_new_privileges");
        assert_eq!(
            value["commands"],
            json!(["sudo systemctl", "/usr/bin/sudo -n true"])
        );

        assert_eq!(
            CoreDispatcher::unusable_commands_for(&commands, false),
            json!({})
        );
    }

    #[test]
    fn unusable_commands_ignores_empty_and_whitespace_wildcards() {
        let commands = vec![String::new(), "   ".to_owned(), "echo".to_owned()];
        assert_eq!(
            CoreDispatcher::unusable_commands_for(&commands, true),
            json!({})
        );
    }

    #[test]
    fn help_operations_only_recommends_live_reachable_surfaces() -> TestResult {
        let mut policy = Policy::default();
        policy.disabled_ops.extend(
            [
                "edit",
                "script_run",
                "upload_file",
                "upload_init",
                "read_audit",
            ]
            .into_iter()
            .map(str::to_owned),
        );
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");
        let response = dispatcher
            .help(&Map::from_iter([(
                "topic".into(),
                Value::String("operations".into()),
            )]))
            .test_value()?;
        let navigation = response["navigation"].as_object().test_value()?;

        assert_eq!(navigation.len(), 2);
        assert!(navigation.contains_key("capabilities"));
        assert!(navigation.contains_key("state"));
        assert!(!navigation.contains_key("exec"));
        assert!(!navigation.contains_key("read / list / search"));
        assert!(!navigation.contains_key("service / restart"));
        assert!(!navigation.contains_key("playbooks"));

        Ok(())
    }

    #[test]
    fn help_access_tells_non_self_editing_host_to_change_config_on_host() -> TestResult {
        let mut policy = Policy::default();
        policy.disabled_ops.insert("edit".into());
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");
        let response = dispatcher
            .help(&Map::from_iter([(
                "topic".into(),
                Value::String("access".into()),
            )]))
            .test_value()?;
        let note = response["extending_access"]["note"].as_str().test_value()?;

        assert!(note.contains("cannot edit its own config remotely"));
        assert!(note.contains("ON the host"));

        Ok(())
    }

    #[test]
    fn config_guidance_checks_the_actual_config_path() -> TestResult {
        let dir = tempdir().test_value()?;
        let unrelated = dir.path().join("rw");
        std::fs::create_dir(&unrelated).test_value()?;
        let config = dir.path().join("etc/config.yaml");
        let policy = Policy {
            file_ops_paths: vec![FileOpsPath {
                path: unrelated,
                access: FileAccess::ReadWrite,
            }],
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, config.clone(), "test");
        assert!(!dispatcher.config_is_writable());
        assert!(dispatcher.config_edit_step().contains("ON the host"));

        let config_dir = config.parent().test_value()?.to_owned();
        std::fs::create_dir_all(&config_dir).test_value()?;
        let policy = Policy {
            file_ops_paths: vec![FileOpsPath {
                path: config_dir,
                access: FileAccess::ReadWrite,
            }],
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, config.clone(), "test");
        assert!(dispatcher.config_is_writable());
        let guidance = dispatcher.config_edit_step();
        assert!(guidance.contains("sentinel_edit"));
        assert!(guidance.contains(&config.display().to_string()));
        Ok(())
    }

    #[test]
    fn allowlist_accepts_allowed_commands_touching_chain_separators() {
        let dispatcher = CoreDispatcher::new(
            Policy {
                allowed_commands: vec!["uptime".into(), "pwd".into(), "ls".into()],
                ..Policy::default()
            },
            PathBuf::from("config.yaml"),
            "test",
        );
        assert!(dispatcher.validate_exec_policy("uptime; ls").is_ok());
        assert!(dispatcher.validate_exec_policy("pwd&& ls").is_ok());
    }

    #[test]
    fn allowlist_rejection_carries_actionable_policy_guidance() -> TestResult {
        let dir = tempdir().test_value()?;
        let config = dir.path().join("config.yaml");
        let policy = Policy {
            allowed_commands: vec!["uptime".into()],
            file_ops_paths: vec![FileOpsPath {
                path: dir.path().to_owned(),
                access: FileAccess::ReadWrite,
            }],
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, config, "test");
        let error = dispatcher.validate_exec_policy("uptime; id").test_error()?;
        assert_eq!(error.code, "command_not_allowed");
        let suggestion = error.details["suggestion"].as_str().test_value()?;
        assert!(suggestion.contains("id"));
        assert!(suggestion.contains("sentinel_edit"));
        assert!(suggestion.contains("sentinel_restart"));
        Ok(())
    }

    #[test]
    fn path_refusal_guidance_does_not_recommend_an_impossible_edit() -> TestResult {
        let dir = tempdir().test_value()?;
        let policy = Policy {
            file_ops_paths: vec![FileOpsPath {
                path: dir.path().join("elsewhere"),
                access: FileAccess::ReadWrite,
            }],
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, dir.path().join("config.yaml"), "test");
        let error = dispatcher
            .enrich_policy_error(HandlerError::new("path_not_allowed", "fixture refusal"));
        let guidance = error.details["policy_change_guidance"]
            .as_str()
            .test_value()?;
        assert!(guidance.contains("ON the host"));
        assert!(!guidance.contains("call sentinel_edit"));
        Ok(())
    }

    #[test]
    fn help_navigation_requires_real_prerequisites() -> TestResult {
        let dir = tempdir().test_value()?;
        let mut policy = Policy {
            file_ops_paths: vec![FileOpsPath {
                path: dir.path().to_owned(),
                access: FileAccess::ReadWrite,
            }],
            allowed_commands: vec!["true".into()],
            ..Policy::default()
        };
        policy.services.insert(
            "fixture".into(),
            ServiceSpec {
                unit: "fixture.service".into(),
                actions: vec!["status".into()],
                requires_sudo: false,
                description: String::new(),
                domain: "system".into(),
                backend: "service".into(),
                user: String::new(),
            },
        );
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");
        let navigation = dispatcher.help_navigation();

        for key in [
            "read / list / search",
            "edit",
            "move / copy / delete / chmod / chown",
            "exec",
            "service / restart",
        ] {
            assert!(
                navigation.contains_key(key),
                "missing live help entry: {key}"
            );
        }

        Ok(())
    }

    #[test]
    fn help_exec_matches_exec_mode() {
        let default = CoreDispatcher::new(Policy::default(), PathBuf::from("config.yaml"), "test");
        let navigation = default.help_navigation();
        assert!(!navigation.contains_key("exec"));
        let access = default.help_extending_access();
        assert!(matches!(
            access["command"].as_str(),
            Some(value) if value.contains("exec_mode is allowlist")
        ));

        let unrestricted = CoreDispatcher::new(
            Policy {
                exec_mode: ExecMode::Unrestricted,
                exec_enforce_allowlist: false,
                ..Policy::default()
            },
            PathBuf::from("config.yaml"),
            "test",
        );
        let navigation = unrestricted.help_navigation();
        assert!(matches!(
            navigation["exec"].as_str(),
            Some(value) if value.contains("unrestricted mode")
        ));

        let strict = CoreDispatcher::new(
            Policy {
                exec_mode: ExecMode::Strict,
                exec_strict: true,
                allowed_commands: vec!["git".into()],
                ..Policy::default()
            },
            PathBuf::from("config.yaml"),
            "test",
        );
        let navigation = strict.help_navigation();
        assert!(matches!(
            navigation["exec"].as_str(),
            Some(value) if value.contains("strict mode")
        ));
    }

    #[test]
    fn exec_b64_command_decodes_utf8_and_leaves_plain_commands_unchanged() -> TestResult {
        let plain = "printf 'hello\\n'";
        assert_eq!(decode_exec_command(plain)?.as_ref(), plain);

        let encoded = STANDARD.encode(plain);
        let encoded_command = format!("b64,{encoded}");
        let decoded = decode_exec_command(&encoded_command)?;
        assert_eq!(decoded.as_ref(), plain);
        Ok(())
    }

    #[test]
    fn exec_b64_command_rejects_invalid_base64_and_utf8() -> TestResult {
        let Err(invalid_base64) = decode_exec_command("b64,%%%") else {
            return Err(std::io::Error::other("invalid base64 was accepted").into());
        };
        assert_eq!(invalid_base64.code, "invalid_payload");
        assert!(
            invalid_base64
                .message
                .contains("invalid b64 command payload")
        );

        let Err(invalid_utf8) = decode_exec_command("b64,/w==") else {
            return Err(std::io::Error::other("invalid UTF-8 was accepted").into());
        };
        assert_eq!(invalid_utf8.code, "invalid_payload");
        assert!(
            invalid_utf8
                .message
                .contains("b64 command payload is not valid UTF-8")
        );
        Ok(())
    }

    #[tokio::test]
    async fn exec_b64_command_is_checked_after_decoding() -> TestResult {
        let dir = tempdir().test_value()?;
        let policy = Policy {
            audit_path: dir.path().join("audit.jsonl"),
            allowed_commands: vec!["printf".into()],
            exec_enforce_allowlist: true,
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");

        let allowed = format!("b64,{}", STANDARD.encode("printf b64-ok"));
        let Message::Response { ok: true, .. } = dispatcher
            .dispatch(
                "exec-b64-allowed",
                Op::Exec,
                Map::from_iter([("command".into(), Value::String(allowed))]),
            )
            .await
            .message
        else {
            return Err(std::io::Error::other("allowed b64 command failed").into());
        };

        let denied = format!("b64,{}", STANDARD.encode("echo should-not-run"));
        let Message::Response {
            ok: false,
            error: Some(error),
            ..
        } = dispatcher
            .dispatch(
                "exec-b64-denied",
                Op::Exec,
                Map::from_iter([("command".into(), Value::String(denied))]),
            )
            .await
            .message
        else {
            return Err(std::io::Error::other("disallowed b64 command was accepted").into());
        };
        assert_eq!(error.code, "command_not_allowed");

        let python = format!("b64,{}", STANDARD.encode("python3 -c 'print(1)'"));
        let Message::Response {
            ok: false,
            error: Some(error),
            ..
        } = dispatcher
            .dispatch(
                "exec-b64-python",
                Op::Exec,
                Map::from_iter([("command".into(), Value::String(python))]),
            )
            .await
            .message
        else {
            return Err(std::io::Error::other("encoded direct Python was accepted").into());
        };
        assert_eq!(error.code, "use_uv");
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_preserves_assignment_shaped_arguments_as_data() -> TestResult {
        for mode in [ExecMode::Allowlist, ExecMode::Strict] {
            let dir = tempdir().test_value()?;
            let dispatcher = CoreDispatcher::new(
                Policy {
                    audit_path: dir.path().join("audit.jsonl"),
                    exec_mode: mode,
                    allowed_commands: vec!["printf".into()],
                    ..Policy::default()
                },
                "/tmp/config".into(),
                "test",
            );
            let command = r#"printf '<%s>\n' a=b empty= nested=a=b append+=x spaces='a b' quote="a'b" literal='$(id)' escaped=\$HOME"#;
            let Message::Response {
                ok: true,
                result: Some(result),
                ..
            } = dispatcher
                .dispatch(
                    "exec-assignment-arguments",
                    Op::Exec,
                    Map::from_iter([("command".into(), Value::String(command.into()))]),
                )
                .await
                .message
            else {
                return Err(std::io::Error::other("assignment-shaped arguments refused").into());
            };
            assert_eq!(result["returncode"], 0);
            assert_eq!(
                result["output"].as_str().map(str::trim_end),
                Some(
                    "<a=b>\n<empty=>\n<nested=a=b>\n<append+=x>\n<spaces=a b>\n<quote=a'b>\n<literal=$(id)>\n<escaped=$HOME>"
                ),
            );
            let denied = dispatcher
                .validate_exec_policy("PATH=/tmp/example printf ok")
                .test_error()?;
            assert_eq!(denied.code, "command_not_allowed");
        }
        Ok(())
    }

    #[tokio::test]
    async fn exec_and_file_ops_cover_self_hosting_minimum() -> TestResult {
        let dir = tempdir().test_value()?;
        let file = dir.path().join("hello.txt");
        std::fs::write(&file, "hello").test_value()?;
        let policy = Policy {
            audit_path: dir.path().join("audit.jsonl"),
            allowed_commands: vec!["printf".into()],
            file_ops_paths: vec![FileOpsPath {
                path: dir.path().to_owned(),
                access: FileAccess::ReadWrite,
            }],
            ..Policy::default()
        };
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");

        let Message::Response { ok: true, .. } = dispatcher
            .dispatch(
                "exec",
                Op::Exec,
                Map::from_iter([("command".into(), Value::String("printf ok".into()))]),
            )
            .await
            .message
        else {
            return Err(std::io::Error::other("exec failed").into());
        };
        let Message::Response {
            ok: true,
            result: Some(result),
            ..
        } = dispatcher
            .dispatch(
                "read",
                Op::Read,
                Map::from_iter([("path".into(), Value::String(file.display().to_string()))]),
            )
            .await
            .message
        else {
            return Err(std::io::Error::other("read failed").into());
        };
        assert_eq!(result["content"], "hello");

        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_service_invocation_uses_native_commands() -> TestResult {
        let spec = ServiceSpec {
            unit: "Spooler".into(),
            actions: vec!["status".into(), "restart".into()],
            requires_sudo: false,
            description: String::new(),
            domain: "system".into(),
            backend: "service".into(),
            user: String::new(),
        };
        let (status, env) =
            systemd_service_invocation(&Policy::default(), "spooler", &spec, "status")
                .test_value()?;
        assert!(status[0].contains("sc"));
        assert_eq!(status[1..], ["query", "Spooler"]);
        assert!(env.is_none());
        let (restart, _) =
            systemd_service_invocation(&Policy::default(), "spooler", &spec, "restart")
                .test_value()?;
        assert!(restart[0].contains("powershell"));
        assert_eq!(
            restart.last().map(String::as_str),
            Some("Restart-Service -Name 'Spooler' -ErrorAction Stop")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn systemd_user_invocation_targets_the_users_manager() -> TestResult {
        let Some(user) = nix::unistd::User::from_uid(nix::unistd::Uid::effective()).test_value()?
        else {
            return Ok(());
        };
        let spec = ServiceSpec {
            unit: "fixture.service".into(),
            actions: vec!["status".into()],
            requires_sudo: true,
            description: String::new(),
            domain: "system".into(),
            backend: "service".into(),
            user: user.name,
        };
        let (argv, env) =
            systemd_service_invocation(&Policy::default(), "fixture", &spec, "status")
                .test_value()?;
        assert_eq!(argv[1], "--user");
        let env = env.test_value()?;
        assert!(
            env["XDG_RUNTIME_DIR"]
                .as_str()
                .is_some_and(|value| value.starts_with("/run/user/"))
        );
        assert!(
            env["DBUS_SESSION_BUS_ADDRESS"]
                .as_str()
                .is_some_and(|value| value.starts_with("unix:path=/run/user/"))
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn missing_systemd_user_is_a_structured_error() {
        let spec = ServiceSpec {
            unit: "fixture.service".into(),
            actions: vec!["status".into()],
            requires_sudo: true,
            description: String::new(),
            domain: "system".into(),
            backend: "service".into(),
            user: "sentinelo2-user-that-does-not-exist".into(),
        };
        let error =
            systemd_service_invocation(&Policy::default(), "fixture", &spec, "status").err();
        assert!(error.is_some_and(|error| error.code == "service_user_not_found"));
    }

    #[tokio::test]
    async fn read_only_service_action_does_not_add_sudo() -> TestResult {
        let action = if cfg!(windows) { "status" } else { "is-active" };
        let mut policy = Policy::default();
        policy.services.insert(
            "fixture".into(),
            ServiceSpec {
                unit: "definitely-not-real.service".into(),
                actions: vec![action.into()],
                requires_sudo: true,
                description: String::new(),
                domain: "system".into(),
                backend: "service".into(),
                user: String::new(),
            },
        );
        let dispatcher = CoreDispatcher::new(policy, "/tmp/config".into(), "test");
        let result = dispatcher
            .service(
                &Map::from_iter([
                    ("service".into(), Value::String("fixture".into())),
                    ("action".into(), Value::String(action.into())),
                ]),
                false,
            )
            .await
            .test_value()?;
        assert!(result.contains_key("returncode"));

        Ok(())
    }

    #[tokio::test]
    async fn empty_exec_allowlist_is_deny_all_even_for_concession_commands() -> TestResult {
        for mode in [ExecMode::Allowlist, ExecMode::Strict] {
            let dispatcher = CoreDispatcher::new(
                Policy {
                    exec_mode: mode,
                    allowed_commands: Vec::new(),
                    ..Policy::default()
                },
                PathBuf::from("/tmp/config.yaml"),
                "test",
            );
            let error = dispatcher
                .validate_exec_policy("printf harmless")
                .test_error()?;
            assert_eq!(error.code, "command_not_allowed");
        }
        Ok(())
    }

    #[test]
    fn edit_secret_is_advertised_only_when_edit_is_enabled() {
        let enabled =
            CoreDispatcher::new(Policy::default(), PathBuf::from("/tmp/config.yaml"), "test");
        assert!(
            enabled
                .capabilities()
                .iter()
                .any(|name| name == "edit_secret")
        );
        let disabled = CoreDispatcher::new(
            Policy {
                disabled_ops: std::collections::BTreeSet::from(["edit".into()]),
                ..Policy::default()
            },
            PathBuf::from("/tmp/config.yaml"),
            "test",
        );
        assert!(
            !disabled
                .capabilities()
                .iter()
                .any(|name| name == "edit_secret")
        );
    }
}
