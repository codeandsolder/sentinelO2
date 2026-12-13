use rusqlite::{Connection, OptionalExtension as _, params};
use sentinel0_hub_core::{HostRecord, HostRegistry, JobCompletion};
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use time::UtcDateTime;

pub use sentinel0_hub_core::persistence::BeginIdempotency;
use sentinel0_hub_core::persistence::{self, IDEMPOTENCY_TTL_MS, IdempotencyRow};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("job completion host does not match existing job owner")]
    JobHostMismatch,
    #[error(transparent)]
    Idempotency(#[from] persistence::IdempotencyError),
    #[cfg(test)]
    #[error("corrupt idempotency row: {0}")]
    CorruptIdempotency(String),
    #[error("host label is already assigned to {0}")]
    LabelConflict(String),
}

#[derive(Debug, Serialize)]
pub struct JobSummary {
    pub job_id: String,
    #[serde(rename = "host")]
    pub host_id: String,
    pub tool: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct NotificationsCheck {
    pub completed: Vec<Value>,
    pub running: Vec<JobSummary>,
    pub orphaned: Vec<JobSummary>,
}

#[derive(Debug, Serialize)]
pub struct JobView {
    pub job_id: String,
    #[serde(rename = "host")]
    pub host_id: String,
    pub tool: String,
    pub status: String,
    pub completion: Option<Value>,
    pub created_ms: i64,
    pub updated_ms: i64,
}

pub struct NativeStore {
    connection: Connection,
}

impl NativeStore {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")?;
        for statement in persistence::SCHEMA {
            connection.execute_batch(statement)?;
        }
        // Existing databases may predate request-to-host correlation.
        let host_id_column_exists = {
            let mut columns = connection.prepare(persistence::IDEMPOTENCY_COLUMNS)?;
            let names = columns
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            names.iter().any(|name| name == "host_id")
        };
        if !host_id_column_exists {
            connection.execute(persistence::ADD_IDEMPOTENCY_HOST, [])?;
        }
        let now_ms = sentinel0_proto::clock::unix_millis(UtcDateTime::now());
        connection.execute(
            "UPDATE jobs SET status = 'orphaned', updated_ms = ?1 WHERE status = 'running'",
            params![now_ms],
        )?;
        Ok(Self { connection })
    }

    pub fn load_host_registry(&self) -> Result<HostRegistry, StoreError> {
        let mut statement = self.connection.prepare(persistence::LOAD_HOSTS)?;
        let hosts = statement
            .query_map([], |row| {
                Ok(HostRecord {
                    host_id: row.get(0)?,
                    hostname: row.get(1)?,
                    label: row.get(2)?,
                    connected: false,
                    disabled: row.get::<_, i64>(3)? != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let default_host_id = self
            .connection
            .query_row(
                persistence::LOAD_DEFAULT_HOST,
                params![persistence::DEFAULT_HOST_KEY],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(HostRegistry::from_records(hosts, default_host_id))
    }

    pub fn host_disabled(&self, host_id: &str) -> Result<bool, StoreError> {
        Ok(self
            .connection
            .query_row(persistence::HOST_DISABLED, params![host_id], |row| {
                row.get::<_, i64>(0)
            })
            .optional()?
            .is_some_and(|disabled| disabled != 0))
    }

    pub fn persist_hello(
        &self,
        host_id: &str,
        hostname: &str,
        agent_version: &str,
        protocol_version: &str,
    ) -> Result<(), StoreError> {
        self.connection.execute(
            persistence::PERSIST_HELLO,
            params![
                host_id,
                hostname,
                agent_version,
                protocol_version,
                sentinel0_proto::clock::unix_millis(UtcDateTime::now())
            ],
        )?;
        Ok(())
    }

    pub fn mark_host_disconnected(&self, host_id: &str) -> Result<(), StoreError> {
        self.connection.execute(
            persistence::MARK_DISCONNECTED,
            params![
                sentinel0_proto::clock::unix_millis(UtcDateTime::now()),
                host_id
            ],
        )?;
        Ok(())
    }

    pub fn set_default_host(&self, host_id: &str) -> Result<(), StoreError> {
        self.connection.execute(
            persistence::SET_DEFAULT_HOST,
            params![persistence::DEFAULT_HOST_KEY, host_id],
        )?;
        Ok(())
    }

    pub fn clear_default_host(&self) -> Result<bool, StoreError> {
        Ok(self.connection.execute(
            persistence::CLEAR_DEFAULT_HOST,
            params![persistence::DEFAULT_HOST_KEY],
        )? > 0)
    }

    pub fn set_host_label(&self, host_id: &str, label: Option<&str>) -> Result<(), StoreError> {
        if let Some(label) = label {
            let owner = self
                .connection
                .query_row(persistence::LABEL_OWNER, params![label, host_id], |row| {
                    row.get::<_, String>(0)
                })
                .optional()?;
            if let Some(owner) = owner {
                return Err(StoreError::LabelConflict(owner));
            }
        }
        self.connection
            .execute(persistence::SET_LABEL, params![label, host_id])?;
        Ok(())
    }

    pub fn set_host_disabled(&self, host_id: &str, disabled: bool) -> Result<(), StoreError> {
        self.connection
            .execute(persistence::SET_DISABLED, params![disabled, host_id])?;
        Ok(())
    }

    pub fn begin_idempotency(
        &self,
        client_request_id: &str,
        fingerprint: &str,
        hub_request_id: &str,
        host_id: &str,
    ) -> Result<BeginIdempotency, StoreError> {
        let now_ms = sentinel0_proto::clock::unix_millis(UtcDateTime::now());
        self.connection
            .execute(persistence::EXPIRE_IDEMPOTENCY, params![now_ms])?;

        let row = self
            .connection
            .query_row(
                persistence::LOAD_IDEMPOTENCY,
                params![client_request_id],
                |row| {
                    Ok(IdempotencyRow {
                        fingerprint: row.get(0)?,
                        state: row.get(1)?,
                        hub_request_id: row.get(2)?,
                        response_json: row.get(3)?,
                        http_status: row.get(4)?,
                    })
                },
            )
            .optional()?;

        let decision = persistence::classify_idempotency(row, fingerprint)?;
        if decision != BeginIdempotency::Start {
            return Ok(decision);
        }

        self.connection.execute(
            persistence::INSERT_IDEMPOTENCY,
            params![
                client_request_id,
                fingerprint,
                hub_request_id,
                host_id,
                now_ms,
                now_ms + IDEMPOTENCY_TTL_MS
            ],
        )?;
        Ok(BeginIdempotency::Start)
    }

    pub fn pending_client_request_id(
        &self,
        hub_request_id: &str,
        host_id: &str,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .connection
            .query_row(
                persistence::PENDING_CLIENT_REQUEST,
                params![hub_request_id, host_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn complete_idempotency<T: Serialize>(
        &self,
        client_request_id: &str,
        hub_request_id: &str,
        status: u16,
        body: &T,
    ) -> Result<(), StoreError> {
        let response_json = serde_json::to_string(body)?;
        self.connection.execute(
            persistence::COMPLETE_IDEMPOTENCY,
            params![
                response_json,
                i64::from(status),
                client_request_id,
                hub_request_id
            ],
        )?;
        Ok(())
    }

    pub fn mark_running_jobs_orphaned(&self, host_id: &str) -> Result<usize, StoreError> {
        let now_ms = sentinel0_proto::clock::unix_millis(UtcDateTime::now());
        Ok(self
            .connection
            .execute(persistence::ORPHAN_HOST_JOBS, params![now_ms, host_id])?)
    }

    pub fn job_started(&self, job_id: &str, host_id: &str, tool: &str) -> Result<(), StoreError> {
        let now_ms = sentinel0_proto::clock::unix_millis(UtcDateTime::now());
        self.connection.execute(
            persistence::START_JOB,
            params![job_id, host_id, tool, now_ms, now_ms],
        )?;
        Ok(())
    }

    pub fn job_completed(&self, completion: &JobCompletion) -> Result<(), StoreError> {
        let owner = self
            .connection
            .query_row(persistence::JOB_OWNER, params![completion.job_id], |row| {
                row.get::<_, String>(0)
            })
            .optional()?;
        if owner
            .as_deref()
            .is_some_and(|host_id| host_id != completion.host_id)
        {
            return Err(StoreError::JobHostMismatch);
        }

        let now_ms = sentinel0_proto::clock::unix_millis(UtcDateTime::now());
        let completion_json = serde_json::to_string(&completion.data)?;
        let summary_json = serde_json::to_string(&completion.summary())?;
        self.connection.execute(
            persistence::COMPLETE_JOB,
            params![
                completion.job_id,
                completion.host_id,
                completion.tool,
                completion.status,
                completion_json,
                now_ms,
                now_ms
            ],
        )?;
        self.connection.execute(
            persistence::PUBLISH_NOTIFICATION,
            params![
                format!("job:{}", completion.job_id),
                completion.job_id,
                summary_json,
                now_ms
            ],
        )?;
        Ok(())
    }

    pub fn notifications_check(&mut self) -> Result<NotificationsCheck, StoreError> {
        let transaction = self.connection.transaction()?;
        let mut unread_statement = transaction.prepare(persistence::UNREAD_NOTIFICATIONS)?;
        let unread = unread_statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(unread_statement);

        let now_ms = sentinel0_proto::clock::unix_millis(UtcDateTime::now());
        let mut completed = Vec::with_capacity(unread.len());
        for (notification_id, summary_json) in unread {
            completed.push(serde_json::from_str(&summary_json)?);
            transaction.execute(
                persistence::MARK_NOTIFICATION_READ,
                params![now_ms, notification_id],
            )?;
        }

        let running = query_jobs_by_status(&transaction, persistence::RUNNING_JOBS)?;
        let orphaned = query_jobs_by_status(&transaction, persistence::ORPHANED_JOBS)?;
        transaction.commit()?;
        Ok(NotificationsCheck {
            completed,
            running,
            orphaned,
        })
    }

    pub fn notifications_get(&self, job_id: &str) -> Result<Option<JobView>, StoreError> {
        let row = self
            .connection
            .query_row(persistence::LOAD_JOB, params![job_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .optional()?;
        let Some((job_id, host_id, tool, status, completion_json, created_ms, updated_ms)) = row
        else {
            return Ok(None);
        };
        let completion = completion_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?;
        Ok(Some(JobView {
            job_id,
            host_id,
            tool,
            status,
            completion,
            created_ms,
            updated_ms,
        }))
    }

    pub fn notifications_ack(&self, job_id: Option<&str>) -> Result<usize, StoreError> {
        let now_ms = sentinel0_proto::clock::unix_millis(UtcDateTime::now());
        let changed = match job_id {
            None | Some("all") => self
                .connection
                .execute(persistence::ACK_ALL_NOTIFICATIONS, params![now_ms])?,
            Some(job_id) => self
                .connection
                .execute(persistence::ACK_NOTIFICATION, params![now_ms, job_id])?,
        };
        Ok(changed)
    }
}

fn query_jobs_by_status(
    connection: &Connection,
    sql: &str,
) -> Result<Vec<JobSummary>, rusqlite::Error> {
    let mut statement = connection.prepare(sql)?;
    statement
        .query_map([], |row| {
            Ok(JobSummary {
                job_id: row.get(0)?,
                host_id: row.get(1)?,
                tool: row.get(2)?,
                status: row.get(3)?,
            })
        })?
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn host_registry_state_survives_store_reopen() -> Result<(), StoreError> {
        let path = std::env::temp_dir().join(format!(
            "sentinel0-hub-native-host-test-{}.sqlite3",
            uuid::Uuid::now_v7().simple()
        ));
        {
            let store = NativeStore::open(&path)?;
            store.persist_hello("host_a", "alpha", "1.0", "1.13")?;
            store.persist_hello("host_b", "beta", "1.0", "1.13")?;
            store.set_host_label("host_a", Some("build"))?;
            store.set_host_disabled("host_b", true)?;
            store.set_default_host("host_a")?;
        }
        {
            let store = NativeStore::open(&path)?;
            let registry = store.load_host_registry()?;
            assert_eq!(registry.default_host_id(), Some("host_a"));
            let hosts = registry.hosts().collect::<Vec<_>>();
            assert_eq!(hosts.len(), 2);
            assert!(hosts.iter().all(|host| !host.connected));
            assert_eq!(
                hosts
                    .iter()
                    .find(|host| host.host_id == "host_a")
                    .and_then(|host| host.label.as_deref()),
                Some("build")
            );
            assert!(
                hosts
                    .iter()
                    .find(|host| host.host_id == "host_b")
                    .is_some_and(|host| host.disabled)
            );
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
        Ok(())
    }

    #[test]
    fn idempotency_replays_conflicts_and_tracks_pending() -> Result<(), StoreError> {
        let store = NativeStore::open(":memory:")?;
        assert_eq!(
            store.begin_idempotency("client_1", "fingerprint_a", "hreq_1", "alpha")?,
            BeginIdempotency::Start
        );
        assert_eq!(
            store.begin_idempotency("client_1", "fingerprint_a", "hreq_2", "alpha")?,
            BeginIdempotency::Pending {
                hub_request_id: "hreq_1".to_owned()
            }
        );
        assert_eq!(
            store.begin_idempotency("client_1", "fingerprint_b", "hreq_3", "alpha")?,
            BeginIdempotency::Conflict
        );
        assert_eq!(
            store
                .pending_client_request_id("hreq_1", "alpha")?
                .as_deref(),
            Some("client_1")
        );
        assert_eq!(store.pending_client_request_id("hreq_1", "beta")?, None);

        let body = serde_json::json!({
            "ok": true,
            "hub_request_id": "hreq_1",
            "client_request_id": "client_1",
            "replayed": false,
            "result": {"value": 7}
        });
        store.complete_idempotency("client_1", "hreq_1", 200, &body)?;

        match store.begin_idempotency("client_1", "fingerprint_a", "hreq_4", "alpha")? {
            BeginIdempotency::Replay { status, body } => {
                assert_eq!(status, 200);
                assert_eq!(body.get("replayed"), Some(&Value::Bool(true)));
                assert_eq!(
                    body.get("hub_request_id").and_then(Value::as_str),
                    Some("hreq_1")
                );
            }
            other => {
                return Err(StoreError::CorruptIdempotency(format!(
                    "expected replay, got {other:?}"
                )));
            }
        }
        Ok(())
    }

    #[test]
    fn old_sqlite_schema_migrates_without_trusting_unbound_late_responses() -> Result<(), StoreError>
    {
        let path = std::env::temp_dir().join(format!(
            "sentinel0-hub-idempotency-migration-{}.sqlite3",
            uuid::Uuid::now_v7().simple()
        ));
        {
            let connection = Connection::open(&path)?;
            connection.execute_batch(
                "CREATE TABLE idempotency (
                    client_request_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('pending', 'complete')),
                    hub_request_id TEXT NOT NULL UNIQUE,
                    response_json TEXT,
                    http_status INTEGER,
                    created_ms INTEGER NOT NULL,
                    expires_ms INTEGER NOT NULL
                );
                INSERT INTO idempotency
                    (client_request_id, fingerprint, state, hub_request_id,
                     response_json, http_status, created_ms, expires_ms)
                VALUES ('old-client', 'fp', 'pending', 'old-wire',
                        NULL, NULL, 1, 9223372036854775807);",
            )?;
        }
        {
            let path = path.to_str().ok_or_else(|| {
                StoreError::CorruptIdempotency("temporary path is not UTF-8".to_owned())
            })?;
            let store = NativeStore::open(path)?;
            assert_eq!(store.pending_client_request_id("old-wire", "alpha")?, None);
            assert_eq!(
                store.begin_idempotency("new-client", "fp", "new-wire", "alpha")?,
                BeginIdempotency::Start
            );
            assert_eq!(
                store
                    .pending_client_request_id("new-wire", "alpha")?
                    .as_deref(),
                Some("new-client")
            );
            assert_eq!(store.pending_client_request_id("new-wire", "beta")?, None);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite3-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite3-shm"));
        Ok(())
    }

    #[test]
    fn job_lifecycle_tracks_running_orphaned_and_completed_once() -> Result<(), StoreError> {
        let mut store = NativeStore::open(":memory:")?;
        store.job_started("job_test", "host_test", "script_run")?;

        let running = store.notifications_check()?;
        assert_eq!(running.running.len(), 1);
        assert_eq!(running.orphaned.len(), 0);
        assert_eq!(running.completed.len(), 0);

        assert_eq!(store.mark_running_jobs_orphaned("host_test")?, 1);
        let orphaned = store.notifications_check()?;
        assert_eq!(orphaned.running.len(), 0);
        assert_eq!(orphaned.orphaned.len(), 1);

        let mut data = BTreeMap::new();
        data.insert("job_id".to_owned(), Value::String("job_test".to_owned()));
        data.insert("tool".to_owned(), Value::String("script_run".to_owned()));
        data.insert("host".to_owned(), Value::String("host_test".to_owned()));
        data.insert("status".to_owned(), Value::String("succeeded".to_owned()));
        data.insert("output".to_owned(), Value::String("done".to_owned()));
        let completion = JobCompletion {
            job_id: "job_test".to_owned(),
            tool: "script_run".to_owned(),
            host_id: "host_test".to_owned(),
            status: "succeeded".to_owned(),
            data,
        };

        store.job_completed(&completion)?;
        // Late conflicting replays must not replace the first terminal result
        // or rewrite the notification that the caller observes.
        let mut contradictory_replay = completion.clone();
        contradictory_replay.status = "failed".to_owned();
        contradictory_replay
            .data
            .insert("status".to_owned(), Value::String("failed".to_owned()));
        contradictory_replay.data.insert(
            "output".to_owned(),
            Value::String("stale replay".to_owned()),
        );
        store.job_completed(&contradictory_replay)?;
        store.job_completed(&completion)?;
        let completed = store.notifications_check()?;
        assert_eq!(completed.completed.len(), 1);
        assert_eq!(completed.completed[0]["status"], "succeeded");
        assert_eq!(completed.running.len(), 0);
        assert_eq!(completed.orphaned.len(), 0);

        let after_read = store.notifications_check()?;
        assert_eq!(after_read.completed.len(), 0);

        let job = store.notifications_get("job_test")?;
        assert!(job.is_some());
        if let Some(job) = job {
            assert_eq!(job.status, "succeeded");
            assert_eq!(
                job.completion
                    .as_ref()
                    .and_then(|value| value.get("output")),
                Some(&Value::String("done".to_owned()))
            );
        }
        Ok(())
    }
}
