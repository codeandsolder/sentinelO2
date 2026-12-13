//! Shared SQLite statements and backend-independent persistence decisions.
//!
//! The adapters own connection lifetimes, transactions and parameter binding;
//! this module owns the persisted state transitions and their interpretation.

use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;

pub const IDEMPOTENCY_TTL_MS: i64 = 24 * 60 * 60 * 1_000;

#[derive(Debug, PartialEq, Eq)]
pub enum BeginIdempotency {
    Start,
    Conflict,
    Pending { hub_request_id: String },
    Replay { status: u16, body: Value },
}

#[derive(Debug, Deserialize)]
pub struct IdempotencyRow {
    pub fingerprint: String,
    pub state: String,
    pub hub_request_id: String,
    pub response_json: Option<String>,
    pub http_status: Option<i64>,
}

#[derive(Debug, Error)]
pub enum IdempotencyError {
    #[error("corrupt idempotency row: {0}")]
    Corrupt(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl BeginIdempotency {
    /// An existing invocation is answered without dispatching the operation again.
    #[must_use = "the response prevents dispatching an existing invocation again"]
    pub fn response(self, client_request_id: &str) -> Option<(u16, Value)> {
        match self {
            Self::Start => None,
            Self::Conflict => Some((
                409,
                json!({
                    "ok": false,
                    "error": "request_id_conflict",
                    "message": "client_request_id was already used for a different invocation",
                }),
            )),
            Self::Pending { hub_request_id } => Some((
                409,
                json!({
                    "ok": false,
                    "error": "request_in_progress",
                    "message": "the original invocation is still in progress",
                    "client_request_id": client_request_id,
                    "hub_request_id": hub_request_id,
                    "replayed": false,
                }),
            )),
            Self::Replay { status, body } => Some((status, body)),
        }
    }
}

/// Determine whether a request can start or must return a prior result.
///
/// # Errors
/// Returns an error if an existing request has corrupt persisted state.
pub fn classify_idempotency(
    row: Option<IdempotencyRow>,
    fingerprint: &str,
) -> Result<BeginIdempotency, IdempotencyError> {
    row.map_or(Ok(BeginIdempotency::Start), |row| row.classify(fingerprint))
}

impl IdempotencyRow {
    /// Interpret an existing request without dispatching it again.
    ///
    /// # Errors
    /// Returns an error for corrupt persisted state.
    fn classify(self, fingerprint: &str) -> Result<BeginIdempotency, IdempotencyError> {
        if self.fingerprint != fingerprint {
            return Ok(BeginIdempotency::Conflict);
        }
        match self.state.as_str() {
            "pending" => Ok(BeginIdempotency::Pending {
                hub_request_id: self.hub_request_id,
            }),
            "complete" => {
                let response_json = self.response_json.ok_or_else(|| {
                    IdempotencyError::Corrupt("complete row has no response_json".to_owned())
                })?;
                let mut body = serde_json::from_str::<Value>(&response_json)?;
                if let Value::Object(values) = &mut body {
                    values.insert("replayed".to_owned(), Value::Bool(true));
                }
                let status = self
                    .http_status
                    .and_then(|value| u16::try_from(value).ok())
                    .filter(|value| (100..=599).contains(value))
                    .ok_or_else(|| {
                        IdempotencyError::Corrupt("complete row has invalid http_status".to_owned())
                    })?;
                Ok(BeginIdempotency::Replay { status, body })
            }
            other => Err(IdempotencyError::Corrupt(format!(
                "unknown state {other:?}"
            ))),
        }
    }
}

pub const LOAD_HOSTS: &str =
    "SELECT host_id, hostname, label, disabled FROM hosts ORDER BY host_id";
pub const HOST_DISABLED: &str = "SELECT disabled FROM hosts WHERE host_id = ? LIMIT 1";
pub const MARK_DISCONNECTED: &str = "UPDATE hosts SET last_disconnected_ms = ? WHERE host_id = ?";
pub const LABEL_OWNER: &str = "SELECT host_id FROM hosts WHERE label = ? AND host_id <> ? LIMIT 1";
pub const SET_LABEL: &str = "UPDATE hosts SET label = ? WHERE host_id = ?";
pub const SET_DISABLED: &str = "UPDATE hosts SET disabled = ? WHERE host_id = ?";
pub const EXPIRE_IDEMPOTENCY: &str = "DELETE FROM idempotency WHERE expires_ms <= ?";
pub const LOAD_IDEMPOTENCY: &str = "SELECT fingerprint, state, hub_request_id, response_json, http_status FROM \
    idempotency WHERE client_request_id = ? LIMIT 1";
pub const PENDING_CLIENT_REQUEST: &str = "SELECT client_request_id FROM idempotency WHERE hub_request_id = ? AND host_id = ? \
    AND state = 'pending' LIMIT 1";
pub const COMPLETE_IDEMPOTENCY: &str = "UPDATE idempotency SET state = 'complete', response_json = ?, http_status = ? WHERE \
    client_request_id = ? AND hub_request_id = ? AND state = 'pending'";
pub const ORPHAN_HOST_JOBS: &str =
    "UPDATE jobs SET status = 'orphaned', updated_ms = ? WHERE host_id = ? AND status = 'running'";
pub const START_JOB: &str = "INSERT INTO jobs (job_id, host_id, tool, status, completion_json, created_ms, \
    updated_ms) VALUES (?, ?, ?, 'running', NULL, ?, ?) ON CONFLICT(job_id) DO NOTHING";
pub const JOB_OWNER: &str = "SELECT host_id FROM jobs WHERE job_id = ? LIMIT 1";
pub const COMPLETE_JOB: &str = "INSERT INTO jobs (job_id, host_id, tool, status, completion_json, created_ms, \
    updated_ms) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(job_id) DO UPDATE SET tool = \
    excluded.tool, status = excluded.status, completion_json = excluded.completion_json, \
    updated_ms = excluded.updated_ms WHERE jobs.host_id = excluded.host_id AND \
    jobs.completion_json IS NULL";
pub const PUBLISH_NOTIFICATION: &str = "INSERT INTO notifications (notification_id, kind, ref_id, summary_json, created_ms, \
    read_ms, acked_ms) VALUES (?, 'job_completed', ?, ?, ?, NULL, NULL) ON \
    CONFLICT(notification_id) DO NOTHING";
pub const UNREAD_NOTIFICATIONS: &str = "SELECT notification_id, summary_json FROM notifications WHERE read_ms IS NULL AND \
    acked_ms IS NULL ORDER BY created_ms LIMIT 100";
pub const MARK_NOTIFICATION_READ: &str = "UPDATE notifications SET read_ms = ? WHERE notification_id = ? AND read_ms IS NULL \
    AND acked_ms IS NULL";
pub const LOAD_JOB: &str = "SELECT job_id, host_id, tool, status, completion_json, created_ms, updated_ms FROM \
    jobs WHERE job_id = ? LIMIT 1";
pub const ACK_ALL_NOTIFICATIONS: &str =
    "UPDATE notifications SET acked_ms = ? WHERE acked_ms IS NULL";
pub const ACK_NOTIFICATION: &str =
    "UPDATE notifications SET acked_ms = ? WHERE ref_id = ? AND acked_ms IS NULL";
pub const PERSIST_HELLO: &str = "INSERT INTO hosts ( host_id, hostname, agent_version, protocol_version, \
    last_connected_ms, last_disconnected_ms ) VALUES (?, ?, ?, ?, ?, NULL) ON \
    CONFLICT(host_id) DO UPDATE SET hostname = excluded.hostname, agent_version = \
    excluded.agent_version, protocol_version = excluded.protocol_version, \
    last_connected_ms = excluded.last_connected_ms, last_disconnected_ms = NULL";
pub const INSERT_IDEMPOTENCY: &str = "INSERT INTO idempotency ( client_request_id, fingerprint, state, hub_request_id, \
    host_id, response_json, http_status, created_ms, expires_ms ) VALUES (?, ?, \
    'pending', ?, ?, NULL, NULL, ?, ?)";

/// Schema statements shared by the native and Durable Object SQLite stores.
pub const SCHEMA: &[&str] = &[
    CREATE_HOSTS,
    CREATE_LABEL_INDEX,
    CREATE_SETTINGS,
    CREATE_JOBS,
    CREATE_JOBS_INDEX,
    CREATE_IDEMPOTENCY,
    CREATE_IDEMPOTENCY_INDEX,
    CREATE_NOTIFICATIONS,
];
const CREATE_HOSTS: &str = "CREATE TABLE IF NOT EXISTS hosts ( host_id TEXT PRIMARY KEY, hostname TEXT NOT NULL, \
    label TEXT, disabled INTEGER NOT NULL DEFAULT 0, agent_version TEXT NOT NULL DEFAULT \
    '', protocol_version TEXT NOT NULL DEFAULT '', last_connected_ms INTEGER NOT NULL \
    DEFAULT 0, last_disconnected_ms INTEGER )";
const CREATE_LABEL_INDEX: &str =
    "CREATE UNIQUE INDEX IF NOT EXISTS hosts_label_unique ON hosts(label) WHERE label IS NOT NULL";
const CREATE_SETTINGS: &str =
    "CREATE TABLE IF NOT EXISTS tenant_settings ( key TEXT PRIMARY KEY, value TEXT NOT NULL )";
const CREATE_JOBS: &str = "CREATE TABLE IF NOT EXISTS jobs ( job_id TEXT PRIMARY KEY, host_id TEXT NOT NULL, \
    tool TEXT NOT NULL, status TEXT NOT NULL, completion_json TEXT, created_ms INTEGER \
    NOT NULL, updated_ms INTEGER NOT NULL )";
const CREATE_JOBS_INDEX: &str = "CREATE INDEX IF NOT EXISTS jobs_status_idx ON jobs(status)";
const CREATE_IDEMPOTENCY: &str = "CREATE TABLE IF NOT EXISTS idempotency ( client_request_id TEXT PRIMARY KEY, \
    fingerprint TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('pending', \
    'complete')), hub_request_id TEXT NOT NULL UNIQUE, host_id TEXT NOT NULL, \
    response_json TEXT, http_status INTEGER, created_ms INTEGER NOT NULL, expires_ms \
    INTEGER NOT NULL )";
const CREATE_IDEMPOTENCY_INDEX: &str =
    "CREATE INDEX IF NOT EXISTS idempotency_expires_idx ON idempotency(expires_ms)";
const CREATE_NOTIFICATIONS: &str = "CREATE TABLE IF NOT EXISTS notifications ( notification_id TEXT PRIMARY KEY, kind \
    TEXT NOT NULL, ref_id TEXT NOT NULL UNIQUE, summary_json TEXT NOT NULL, created_ms \
    INTEGER NOT NULL, read_ms INTEGER, acked_ms INTEGER )";
pub const IDEMPOTENCY_COLUMNS: &str = "PRAGMA table_info(idempotency)";
pub const ADD_IDEMPOTENCY_HOST: &str =
    "ALTER TABLE idempotency ADD COLUMN host_id TEXT NOT NULL DEFAULT ''";
pub const DEFAULT_HOST_KEY: &str = "default_host_id";
pub const LOAD_DEFAULT_HOST: &str = "SELECT value FROM tenant_settings WHERE key = ? LIMIT 1";
pub const SET_DEFAULT_HOST: &str = "INSERT INTO tenant_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET \
    value = excluded.value";
pub const CLEAR_DEFAULT_HOST: &str = "DELETE FROM tenant_settings WHERE key = ?";
pub const RUNNING_JOBS: &str = "SELECT job_id, host_id AS host, tool, status FROM jobs WHERE status = 'running' ORDER \
    BY created_ms LIMIT 100";
pub const ORPHANED_JOBS: &str = "SELECT job_id, host_id AS host, tool, status FROM jobs WHERE status = 'orphaned' \
    ORDER BY updated_ms LIMIT 100";

#[cfg(test)]
mod tests {
    use super::*;

    fn row(state: &str, body: Option<&str>, status: Option<i64>) -> IdempotencyRow {
        IdempotencyRow {
            fingerprint: "same".to_owned(),
            state: state.to_owned(),
            hub_request_id: "original".to_owned(),
            response_json: body.map(str::to_owned),
            http_status: status,
        }
    }

    #[test]
    fn idempotency_never_redispatches_existing_invocations() -> Result<(), IdempotencyError> {
        assert_eq!(classify_idempotency(None, "same")?.response("client"), None);
        let conflict =
            classify_idempotency(Some(row("pending", None, None)), "different")?.response("client");
        assert_eq!(
            conflict,
            Some((
                409,
                json!({"ok":false,"error":"request_id_conflict","message":"client_request_id was already used for a different invocation"})
            ))
        );
        let pending =
            classify_idempotency(Some(row("pending", None, None)), "same")?.response("client");
        assert_eq!(
            pending,
            Some((
                409,
                json!({"ok":false,"error":"request_in_progress","message":"the original invocation is still in progress","client_request_id":"client","hub_request_id":"original","replayed":false})
            ))
        );
        let replay = classify_idempotency(
            Some(row(
                "complete",
                Some(r#"{"ok":false,"replayed":false,"output":"original"}"#),
                Some(503),
            )),
            "same",
        )?
        .response("client");
        assert_eq!(
            replay,
            Some((503, json!({"ok":false,"replayed":true,"output":"original"})))
        );
        Ok(())
    }

    #[test]
    fn corrupt_idempotency_state_fails_closed() {
        for row in [
            row("unknown", None, None),
            row("complete", None, Some(200)),
            row("complete", Some("not JSON"), Some(200)),
            row("complete", Some("{}"), None),
            row("complete", Some("{}"), Some(99)),
            row("complete", Some("{}"), Some(600)),
            row("complete", Some("{}"), Some(i64::MAX)),
        ] {
            assert!(classify_idempotency(Some(row), "same").is_err());
        }
    }
}
