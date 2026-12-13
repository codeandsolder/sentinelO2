#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

#[cfg(test)]
#[path = "../tests/common/handshake.rs"]
mod test_handshake;

#[cfg(test)]
pub(crate) mod test_support {
    use std::{fmt::Debug, io};

    pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    pub trait TestValue<T> {
        fn test_value(self) -> TestResult<T>;
    }

    impl<T, E: Debug> TestValue<T> for Result<T, E> {
        fn test_value(self) -> TestResult<T> {
            match self {
                Ok(value) => Ok(value),
                Err(error) => {
                    Err(io::Error::other(format!("expected Ok(..), got Err({error:?})")).into())
                }
            }
        }
    }

    impl<T> TestValue<T> for Option<T> {
        fn test_value(self) -> TestResult<T> {
            self.ok_or_else(|| io::Error::other("expected Some(..), got None").into())
        }
    }

    pub trait TestError<E> {
        fn test_error(self) -> TestResult<E>;
    }

    impl<T, E> TestError<E> for Result<T, E> {
        fn test_error(self) -> TestResult<E> {
            match self {
                Err(error) => Ok(error),
                Ok(_) => Err(io::Error::other("expected Err(..), got Ok(..)").into()),
            }
        }
    }
}

mod backup;
pub mod core;
pub mod edit;
pub mod edit_upload;
pub mod file_export;
pub mod fileops;
pub mod fsmutate;
pub mod fsutil;
pub mod git_common;
mod git_ops;
pub mod handler_error;
mod transport;
pub use transport::HubConnectError;
pub mod host;
pub mod identity;
pub mod instance_lock;
pub mod jobs;
pub mod local_api;
pub mod local_audit;
pub mod pending_results;
pub mod policy;
pub mod preflight;
pub mod process_output;
mod process_runner;
pub mod progressive_help;
pub mod project_snapshot;
pub mod rotation;
pub mod script;
pub use sentinel0_command_policy::{
    CommandPolicy, Rejection as CommandRejection, shell as segment,
};
pub mod shell;
pub mod ssh_target;
pub mod staging;
pub mod tooling;
pub mod upload;

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

use futures_util::{FutureExt, StreamExt};
use http::HeaderValue;
use rand::RngExt;
use sentinel0_proto::{HostInfo, Message, Op, PreferredProfile, bounding::bound_response_default};
use std::{
    collections::BTreeMap, panic::AssertUnwindSafe, path::PathBuf, sync::Arc, time::Duration,
};
use time::UtcDateTime;
use tokio::{
    sync::{Notify, mpsc},
    task::JoinSet,
    time::{Instant, interval, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use wreq_util::ws::message::{CloseCode, Message as WsMessage};

const MAX_IN_FLIGHT_TASKS: usize = 64;

type AgentWebSocket = wreq_util::ws::WebSocket;

fn add_response_time(message: &mut Message) {
    if let Message::Response {
        result: Some(result),
        ..
    } = message
    {
        result.insert(
            "response_time".into(),
            serde_json::Value::String(sentinel0_proto::clock::clock_time(UtcDateTime::now())),
        );
    }
}

fn overloaded_response(id: String, in_flight: usize) -> Message {
    Message::Response {
        id,
        ok: false,
        result: None,
        error: Some(sentinel0_proto::ResponseError {
            code: "busy".into(),
            message: format!(
                "agent is handling {in_flight} operations (limit {MAX_IN_FLIGHT_TASKS}); retry later"
            ),
            details: Some(BTreeMap::from([
                ("retryable".into(), serde_json::Value::Bool(true)),
                (
                    "in_flight".into(),
                    serde_json::Value::from(in_flight as u64),
                ),
                (
                    "limit".into(),
                    serde_json::Value::from(MAX_IN_FLIGHT_TASKS as u64),
                ),
            ])),
        }),
    }
}

#[derive(Clone)]
pub struct AuthToken(String);

impl AuthToken {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    fn bearer_header(&self) -> Result<HeaderValue, http::header::InvalidHeaderValue> {
        HeaderValue::from_str(&format!("Bearer {}", self.0))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Clone)]
pub struct AgentConfig {
    pub hub_ws_base: String,
    pub token: AuthToken,
    pub host: HostInfo,
    pub agent_version: String,
    pub capabilities: Vec<String>,
    pub preferred_profile: Option<PreferredProfile>,
    pub upload_base: PathBuf,
    pub reconnect: ReconnectPolicy,
    pub connect_timeout: Duration,
    pub welcome_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    pub steps: Arc<[Duration]>,
    pub jitter: bool,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            steps: vec![0, 1, 2, 5, 10, 20, 30, 60]
                .into_iter()
                .map(Duration::from_secs)
                .collect::<Vec<_>>()
                .into(),
            jitter: true,
        }
    }
}

impl ReconnectPolicy {
    #[must_use = "the returned duration determines the retry interval"]
    pub fn delay(&self, attempt: usize) -> Duration {
        let Some(&raw) = self
            .steps
            .get(attempt.min(self.steps.len().saturating_sub(1)))
        else {
            return Duration::ZERO;
        };
        if !self.jitter || raw.is_zero() {
            return raw;
        }
        Duration::from_secs_f64(rand::rng().random_range(0.0..=raw.as_secs_f64()))
    }
}

#[derive(Debug)]
pub struct DispatchResponse {
    pub message: Message,
    pub binary_frame: Option<Vec<u8>>,
}

impl DispatchResponse {
    #[must_use = "the returned outbound item owns the message to send"]
    pub const fn message(message: Message) -> Self {
        Self {
            message,
            binary_frame: None,
        }
    }

    #[must_use = "the returned outbound item owns both the message and binary frame"]
    pub const fn with_binary(message: Message, binary_frame: Vec<u8>) -> Self {
        Self {
            message,
            binary_frame: Some(binary_frame),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DispatchContext {
    pub opaque_ref: Option<String>,
}

pub trait Dispatcher: Send + Sync + 'static {
    fn dispatch(
        &self,
        id: &str,
        op: Op,
        payload: serde_json::Map<String, serde_json::Value>,
    ) -> impl std::future::Future<Output = DispatchResponse> + Send;

    fn dispatch_with_context(
        &self,
        id: &str,
        op: Op,
        payload: serde_json::Map<String, serde_json::Value>,
        _context: DispatchContext,
    ) -> impl std::future::Future<Output = DispatchResponse> + Send {
        self.dispatch(id, op, payload)
    }
}

struct RequestWork {
    id: String,
    op: Op,
    payload: serde_json::Map<String, serde_json::Value>,
    context: DispatchContext,
    received_at: f64,
}

#[derive(Debug, Default)]
pub struct UnsupportedDispatcher;

impl Dispatcher for UnsupportedDispatcher {
    fn dispatch(
        &self,
        id: &str,
        op: Op,
        _payload: serde_json::Map<String, serde_json::Value>,
    ) -> impl std::future::Future<Output = DispatchResponse> + Send {
        std::future::ready(DispatchResponse::message(Message::Response {
            id: id.into(),
            ok: false,
            result: None,
            error: Some(sentinel0_proto::ResponseError {
                code: "unsupported_op".into(),
                message: format!("agent does not support op: {op}"),
                details: None,
            }),
        }))
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("hub WebSocket base URL must not be empty")]
    EmptyHubUrl,
    #[error("authorization token must not be empty")]
    EmptyToken,
    #[error("authorization token cannot be represented as an HTTP header")]
    InvalidTokenHeader,
    #[error("{0} must be greater than zero")]
    ZeroDuration(&'static str),
    #[error("heartbeat_timeout must be greater than heartbeat_interval")]
    HeartbeatTimeoutTooShort,
}

impl AgentConfig {
    /// # Errors
    /// Returns an error when the agent configuration is internally inconsistent or invalid.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.hub_ws_base.trim().is_empty() {
            return Err(ConfigError::EmptyHubUrl);
        }
        if self.token.0.is_empty() {
            return Err(ConfigError::EmptyToken);
        }
        self.token
            .bearer_header()
            .map_err(|_| ConfigError::InvalidTokenHeader)?;

        for (name, value) in [
            ("connect_timeout", self.connect_timeout),
            ("welcome_timeout", self.welcome_timeout),
            ("heartbeat_interval", self.heartbeat_interval),
            ("heartbeat_timeout", self.heartbeat_timeout),
        ] {
            if value.is_zero() {
                return Err(ConfigError::ZeroDuration(name));
            }
        }
        if self.heartbeat_timeout <= self.heartbeat_interval {
            return Err(ConfigError::HeartbeatTimeoutTooShort);
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentError {
    #[error("bad authorization header: {0}")]
    InvalidHeader(#[from] http::header::InvalidHeaderValue),
    #[error("websocket: {0}")]
    WebSocket(#[from] wreq_util::ws::Error),
    #[error("HTTP client: {0}")]
    HttpClient(#[from] wreq::Error),
    #[error(transparent)]
    HubConnect(#[from] HubConnectError),
    #[error("protocol JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("hub rejected agent: {code}: {message}")]
    Rejected { code: String, message: String },
    #[error("enrollment rejected: {0}")]
    EnrollmentRejected(String),
    #[error("expected welcome as first hub message")]
    ExpectedWelcome,
    #[error("hub closed before welcome")]
    ClosedBeforeWelcome,
    #[error("{0} timed out")]
    Timeout(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum SessionEnd {
    Clean,
    Restart(Option<Duration>),
    Lost(Option<Duration>),
}

struct Outbound {
    message: Message,
    binary_frame: Option<Vec<u8>>,
}

pub struct Agent<D> {
    config: AgentConfig,
    dispatcher: Arc<D>,
    rotation: Option<rotation::RotationConfig>,
    pending_ready: Arc<Notify>,
}

impl<D: Dispatcher> Agent<D> {
    /// # Errors
    /// Returns an error when the supplied agent configuration fails validation.
    pub fn new(config: AgentConfig, dispatcher: D) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            dispatcher: Arc::new(dispatcher),
            rotation: None,
            pending_ready: Arc::new(Notify::new()),
        })
    }

    #[must_use = "the returned agent contains the requested rotation configuration"]
    pub fn with_credential_rotation(mut self, config: rotation::RotationConfig) -> Self {
        self.rotation = Some(config);
        self
    }

    /// # Errors
    /// Returns an error when a hub session cannot be established or a non-recoverable agent failure occurs.
    pub async fn run(&self, cancel: CancellationToken) -> Result<(), AgentError> {
        let client = sentinel0_transport::client_builder().build()?;
        let mut attempt = 0usize;
        let mut retry_hint = None;
        let mut tasks = JoinSet::new();

        while !cancel.is_cancelled() {
            let delay = retry_hint
                .take()
                .unwrap_or_else(|| self.config.reconnect.delay(attempt));
            if !delay.is_zero() {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = sleep(delay) => {}
                }
            }

            match self.serve_one(&client, &cancel, &mut tasks).await {
                Ok(SessionEnd::Clean) => {
                    attempt = 0;
                }
                Ok(SessionEnd::Restart(hint)) => {
                    retry_hint = hint;
                    attempt = 0;
                }
                Ok(SessionEnd::Lost(hint)) => {
                    debug!("established SentinelX compatibility session lost");
                    retry_hint = hint;
                    attempt = 1;
                }
                Err(AgentError::EnrollmentRejected(message)) => {
                    warn!(%message, "SentinelX enrollment rejected; keeping normal retry cadence");
                    attempt = attempt.saturating_add(1);
                }
                Err(AgentError::Rejected { code, message }) => {
                    return Err(AgentError::Rejected { code, message });
                }
                Err(error) => {
                    warn!(attempt, %error, "SentinelX compatibility connection failed before session establishment");
                    attempt = attempt.saturating_add(1);
                }
            }
        }

        tasks.abort_all();
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result
                && !error.is_cancelled()
            {
                warn!(?error, "request task failed during shutdown");
            }
        }
        Ok(())
    }

    async fn open_websocket(&self, client: &wreq::Client) -> Result<AgentWebSocket, AgentError> {
        let ws = timeout(
            self.config.connect_timeout,
            transport::connect_hub(
                client,
                &self.config.hub_ws_base,
                self.config.token.bearer_header()?,
            ),
        )
        .await
        .map_err(|_| AgentError::Timeout("connect"))??;
        Ok(ws)
    }

    async fn exchange_welcome(
        &self,
        ws: &mut AgentWebSocket,
        cancel: &CancellationToken,
    ) -> Result<Option<SessionEnd>, AgentError> {
        let hello = Message::hello_with_profile(
            self.config.host.clone(),
            self.config.agent_version.clone(),
            self.config.capabilities.clone(),
            self.config.preferred_profile,
        );
        ws.send(WsMessage::Text(serde_json::to_string(&hello)?.into()))
            .await?;

        let first = tokio::select! {
            () = cancel.cancelled() => {
                if let Err(error) = ws.send(WsMessage::Close(None)).await {
                    debug!(?error, "websocket close failed during cancellation");
                }
                return Ok(Some(SessionEnd::Clean));
            }
            item = timeout(self.config.welcome_timeout, ws.next()) => {
                item.map_err(|_| AgentError::Timeout("welcome"))?
            },
        };
        let Some(first) = first else {
            return Err(AgentError::ClosedBeforeWelcome);
        };
        let first = first?;
        let WsMessage::Text(text) = first else {
            return Err(AgentError::ExpectedWelcome);
        };
        match serde_json::from_str::<Message>(&text)? {
            Message::Welcome { .. } => Ok(None),
            Message::Error { code, message, .. } if code == "enrollment_rejected" => {
                Err(AgentError::EnrollmentRejected(message))
            }
            Message::Error { code, message, .. } => Err(AgentError::Rejected { code, message }),
            _ => Err(AgentError::ExpectedWelcome),
        }
    }

    async fn replay_pending_results(&self, ws: &mut AgentWebSocket) -> Result<bool, AgentError> {
        for (path, event) in drain_pending(self.config.upload_base.clone()).await {
            if let Err(error) = ws
                .send(WsMessage::Text(serde_json::to_string(&event)?.into()))
                .await
            {
                debug!(?error, path = %path.display(), "pending-result replay interrupted by session loss");
                return Ok(false);
            }
            clear_pending(Some(path)).await;
        }
        Ok(true)
    }

    async fn post_welcome(&self, client: &wreq::Client) -> Result<(), AgentError> {
        if let Some(rotation_config) = self.rotation.as_ref() {
            match rotation::maybe_rotate(client, rotation_config, &self.config.token).await {
                Ok(true) => {
                    info!(
                        "credential rotated; new credential will be preferred on next process start"
                    );
                }
                Ok(false) => {}
                Err(error) => warn!(%error, "credential rotation skipped"),
            }
        }
        Ok(())
    }

    async fn send_outbound(
        ws: &mut AgentWebSocket,
        outbound: Outbound,
    ) -> Result<bool, AgentError> {
        let mut message = outbound.message;
        add_response_time(&mut message);
        if let Some(frame) = outbound.binary_frame
            && ws.send(WsMessage::Binary(frame.into())).await.is_err()
        {
            return Ok(false);
        }
        let is_response = matches!(message, Message::Response { .. });
        let mut wire = serde_json::to_value(&message)?;
        if is_response {
            let _truncation = bound_response_default(&mut wire);
        }
        Ok(ws
            .send(WsMessage::Text(serde_json::to_string(&wire)?.into()))
            .await
            .is_ok())
    }

    fn spawn_foreground_request(
        &self,
        tasks: &mut JoinSet<()>,
        response_tx: mpsc::Sender<Outbound>,
        request: RequestWork,
    ) {
        let dispatcher = Arc::clone(&self.dispatcher);
        tasks.spawn(async move {
            let RequestWork {
                id,
                op,
                payload,
                context,
                received_at,
            } = request;
            let mut dispatch_response =
                dispatch_safely(dispatcher, id.clone(), op, payload, context).await;
            if let Message::Response {
                result: Some(result),
                ..
            } = &mut dispatch_response.message
            {
                result.insert(
                    "_sx_timing".into(),
                    serde_json::json!({
                        "received_at": received_at,
                        "finished_at": unix_time_seconds(),
                    }),
                );
            }
            if let Err(error) = response_tx
                .send(Outbound {
                    message: dispatch_response.message,
                    binary_frame: dispatch_response.binary_frame,
                })
                .await
            {
                debug!(
                    ?error,
                    "session ended before foreground response could be queued"
                );
            }
        });
    }

    fn background_job_id(payload: &serde_json::Map<String, serde_json::Value>) -> String {
        payload
            .get("job_id")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || {
                    format!(
                        "job_{:012x}",
                        rand::rng().random::<u64>() & 0xffff_ffff_ffff
                    )
                },
                ToOwned::to_owned,
            )
    }

    fn background_ack(&self, id: String, op: Op, job_id: &str) -> Message {
        Message::Response {
            id,
            ok: true,
            result: Some(BTreeMap::from([
                ("status".into(), serde_json::Value::String("running".into())),
                ("job_id".into(), serde_json::Value::String(job_id.into())),
                ("tool".into(), serde_json::Value::String(op.as_str().into())),
                (
                    "host".into(),
                    serde_json::Value::String(self.config.host.id.clone()),
                ),
            ])),
            error: None,
        }
    }

    async fn start_background_request(
        &self,
        ws: &mut AgentWebSocket,
        tasks: &mut JoinSet<()>,
        response_tx: mpsc::Sender<Outbound>,
        request: RequestWork,
    ) -> Result<bool, AgentError> {
        let job_id = Self::background_job_id(&request.payload);
        let mut ack = self.background_ack(request.id.clone(), request.op, &job_id);
        add_response_time(&mut ack);
        if ws
            .send(WsMessage::Text(serde_json::to_string(&ack)?.into()))
            .await
            .is_err()
        {
            return Ok(false);
        }

        let dispatcher = Arc::clone(&self.dispatcher);
        let started_at = UtcDateTime::now();
        let started = Instant::now();
        let host_id = self.config.host.id.clone();
        let upload_base = self.config.upload_base.clone();
        let pending_ready = Arc::clone(&self.pending_ready);
        tasks.spawn(async move {
            let RequestWork {
                id,
                op,
                payload,
                context,
                ..
            } = request;
            let dispatch_response =
                dispatch_safely(dispatcher, id.clone(), op, payload, context).await;
            let mut response = if dispatch_response.binary_frame.is_some() {
                Message::Response {
                    id: id.clone(),
                    ok: false,
                    result: None,
                    error: Some(sentinel0_proto::ResponseError {
                        code: "background_not_supported".into(),
                        message: "binary responses cannot be persisted as background jobs".into(),
                        details: None,
                    }),
                }
            } else {
                dispatch_response.message
            };
            match serde_json::to_value(&response) {
                Ok(mut bounded) => {
                    let _truncation = bound_response_default(&mut bounded);
                    match serde_json::from_value(bounded) {
                        Ok(parsed) => response = parsed,
                        Err(error) => warn!(
                            ?error,
                            %job_id,
                            "failed to decode bounded background completion"
                        ),
                    }
                }
                Err(error) => warn!(
                    ?error,
                    %job_id,
                    "failed to encode background completion for bounding"
                ),
            }
            let finished_at = UtcDateTime::now();
            let data = jobs::build_completed_event_data(
                &job_id,
                op.as_str(),
                &host_id,
                &response,
                jobs::JobTiming { started_at, finished_at, elapsed: started.elapsed() },
            );
            let event = Message::Event {
                kind: "job_completed".into(),
                data,
                timestamp: UtcDateTime::now(),
            };
            let pending_path = match serde_json::to_value(&event) {
                Ok(value) => record_pending(upload_base, job_id.clone(), value).await,
                Err(error) => {
                    warn!(?error, %job_id, "failed to serialize background completion for persistence");
                    None
                }
            };
            if pending_path.is_some() {
                // Durable completions are transmitted only by the active session.
                // Notify stores a permit when no session is currently waiting, so
                // a completion that lands just after reconnect's opening replay is
                // replayed as soon as the new session loop starts.
                pending_ready.notify_one();
            } else if let Err(error) = response_tx
                .send(Outbound {
                    message: event,
                    binary_frame: None,
                })
                .await
            {
                debug!(
                    ?error,
                    %job_id,
                    "background completion could neither be persisted nor queued"
                );
            }
        });
        Ok(true)
    }

    async fn handle_request(
        &self,
        ws: &mut AgentWebSocket,
        tasks: &mut JoinSet<()>,
        response_tx: &mpsc::Sender<Outbound>,
        request: RequestWork,
    ) -> Result<bool, AgentError> {
        if tasks.len() >= MAX_IN_FLIGHT_TASKS {
            let response = overloaded_response(request.id, tasks.len());
            warn!(
                in_flight = tasks.len(),
                limit = MAX_IN_FLIGHT_TASKS,
                op = %request.op,
                "rejecting request while agent is overloaded"
            );
            return Ok(ws
                .send(WsMessage::Text(serde_json::to_string(&response)?.into()))
                .await
                .is_ok());
        }
        let background = request
            .payload
            .get("background")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        if background && request.op == Op::FileExportChunk {
            let response = Message::Response {
                id: request.id,
                ok: false,
                result: None,
                error: Some(sentinel0_proto::ResponseError {
                    code: "background_not_supported".into(),
                    message:
                        "file_export_chunk returns a binary frame and cannot run as a background job"
                            .into(),
                    details: None,
                }),
            };
            return Ok(ws
                .send(WsMessage::Text(serde_json::to_string(&response)?.into()))
                .await
                .is_ok());
        }
        if background {
            self.start_background_request(ws, tasks, response_tx.clone(), request)
                .await
        } else {
            self.spawn_foreground_request(tasks, response_tx.clone(), request);
            Ok(true)
        }
    }

    async fn handle_binary_frame(
        &self,
        ws: &mut AgentWebSocket,
        tasks: &mut JoinSet<()>,
        response_tx: &mpsc::Sender<Outbound>,
        raw: Vec<u8>,
    ) -> Result<bool, AgentError> {
        let Ok(frame) = sentinel0_proto::decode_binary_frame(&raw) else {
            warn!("discarding malformed binary transfer frame");
            return Ok(true);
        };
        let transfer_id = hex_lower(&frame.transfer_id);
        let chunk_index = frame.chunk_index;
        if tasks.len() >= MAX_IN_FLIGHT_TASKS {
            let data = BTreeMap::from([
                ("transfer_id".into(), serde_json::Value::String(transfer_id)),
                ("chunk_index".into(), serde_json::Value::from(chunk_index)),
                ("ok".into(), serde_json::Value::Bool(false)),
                (
                    "error".into(),
                    serde_json::Value::String(format!(
                        "busy: agent has {} in-flight operations (limit {MAX_IN_FLIGHT_TASKS})",
                        tasks.len()
                    )),
                ),
            ]);
            warn!(
                in_flight = tasks.len(),
                limit = MAX_IN_FLIGHT_TASKS,
                "rejecting transfer chunk while agent is overloaded"
            );
            let event = Message::Event {
                kind: "transfer_chunk_ack".into(),
                data,
                timestamp: UtcDateTime::now(),
            };
            return Ok(ws
                .send(WsMessage::Text(serde_json::to_string(&event)?.into()))
                .await
                .is_ok());
        }

        let payload = frame.payload.to_vec();
        let upload_base = self.config.upload_base.clone();
        let response_tx = response_tx.clone();
        tasks.spawn(async move {
            let transfer_for_write = transfer_id.clone();
            let written = tokio::task::spawn_blocking(move || {
                crate::upload::write_transfer_part_at(
                    &upload_base,
                    &transfer_for_write,
                    chunk_index,
                    &payload,
                )
            })
            .await;
            let mut data = BTreeMap::from([
                ("transfer_id".into(), serde_json::Value::String(transfer_id)),
                ("chunk_index".into(), serde_json::Value::from(chunk_index)),
            ]);
            match written {
                Ok(Ok(bytes)) => {
                    data.insert("ok".into(), serde_json::Value::Bool(true));
                    data.insert(
                        "bytes".into(),
                        serde_json::Value::from(u64::try_from(bytes).unwrap_or(u64::MAX)),
                    );
                }
                Ok(Err(error)) => {
                    data.insert("ok".into(), serde_json::Value::Bool(false));
                    data.insert(
                        "error".into(),
                        serde_json::Value::String(format!("{}: {}", error.code, error.message)),
                    );
                }
                Err(error) => {
                    data.insert("ok".into(), serde_json::Value::Bool(false));
                    data.insert(
                        "error".into(),
                        serde_json::Value::String(format!("ingest_error: {error}")),
                    );
                }
            }
            if let Err(error) = response_tx
                .send(Outbound {
                    message: Message::Event {
                        kind: "transfer_chunk_ack".into(),
                        data,
                        timestamp: UtcDateTime::now(),
                    },
                    binary_frame: None,
                })
                .await
            {
                debug!(?error, "session ended before transfer ack could be queued");
            }
        });
        Ok(true)
    }

    async fn handle_text_message(
        &self,
        ws: &mut AgentWebSocket,
        tasks: &mut JoinSet<()>,
        response_tx: &mpsc::Sender<Outbound>,
        last_pong: &mut Instant,
        text: &str,
    ) -> Result<Option<SessionEnd>, AgentError> {
        let msg = match serde_json::from_str::<Message>(text) {
            Ok(msg) => msg,
            Err(error) => {
                warn!(
                    %error,
                    bytes = text.len(),
                    "discarding malformed hub JSON message"
                );
                return Ok(None);
            }
        };
        match msg {
            Message::Ping { .. } => {
                let pong = Message::Pong {
                    timestamp: UtcDateTime::now(),
                };
                if ws
                    .send(WsMessage::Text(serde_json::to_string(&pong)?.into()))
                    .await
                    .is_err()
                {
                    return Ok(Some(SessionEnd::Lost(None)));
                }
            }
            Message::Request {
                id,
                op,
                payload,
                opaque_ref,
                ..
            } => {
                let request = RequestWork {
                    id,
                    op,
                    payload: payload.into_iter().collect(),
                    context: DispatchContext { opaque_ref },
                    received_at: unix_time_seconds(),
                };
                if !self.handle_request(ws, tasks, response_tx, request).await? {
                    return Ok(Some(SessionEnd::Lost(None)));
                }
            }
            Message::Pong { .. } => *last_pong = Instant::now(),
            Message::Error {
                code,
                message,
                fatal: true,
            } => return Err(AgentError::Rejected { code, message }),
            _ => {}
        }
        Ok(None)
    }

    async fn session_loop(
        &self,
        ws: &mut AgentWebSocket,
        cancel: &CancellationToken,
        tasks: &mut JoinSet<()>,
    ) -> Result<SessionEnd, AgentError> {
        let mut heartbeat = interval(self.config.heartbeat_interval);
        heartbeat.tick().await;
        let mut last_pong = Instant::now();
        let (response_tx, mut response_rx) = mpsc::channel::<Outbound>(64);

        // Arm the notification before the opening replay. A completion that is
        // persisted while that replay is enumerating the store then either lands
        // in the replay itself or completes this future for an immediate second
        // drain. Keep the same future alive across select iterations so another
        // ready branch cannot cancel away a granted notification.
        let pending_ready = Arc::clone(&self.pending_ready);
        let mut pending_notification = Box::pin(Arc::clone(&pending_ready).notified_owned());
        if !self.replay_pending_results(ws).await? {
            return Ok(SessionEnd::Lost(None));
        }

        loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    if let Err(error) = ws.send(WsMessage::Close(None)).await {
                        debug!(?error, "websocket close failed during cancellation");
                    }
                    return Ok(SessionEnd::Clean);
                }
                _ = heartbeat.tick() => {
                    if last_pong.elapsed() >= self.config.heartbeat_timeout {
                        return Ok(SessionEnd::Lost(None));
                    }
                    if !self.replay_pending_results(ws).await? {
                        return Ok(SessionEnd::Lost(None));
                    }
                    let ping = Message::Ping { timestamp: UtcDateTime::now() };
                    if ws.send(WsMessage::Text(serde_json::to_string(&ping)?.into())).await.is_err() {
                        return Ok(SessionEnd::Lost(None));
                    }
                }
                () = &mut pending_notification => {
                    if !self.replay_pending_results(ws).await? {
                        return Ok(SessionEnd::Lost(None));
                    }
                    pending_notification =
                        Box::pin(Arc::clone(&pending_ready).notified_owned());
                }
                completed = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = completed
                        && !error.is_cancelled()
                    {
                        warn!(?error, "request task failed");
                    }
                }
                outbound = response_rx.recv() => {
                    if let Some(outbound) = outbound
                        && !Self::send_outbound(ws, outbound).await?
                    {
                        return Ok(SessionEnd::Lost(None));
                    }
                }
                item = ws.next() => {
                    match item {
                        None | Some(Err(_)) => return Ok(SessionEnd::Lost(None)),
                        Some(Ok(WsMessage::Close(frame))) => {
                            let hint = frame
                                .as_ref()
                                .and_then(|frame| parse_retry_after(frame.reason.as_str()));
                            return Ok(if frame.as_ref().is_some_and(|frame| frame.code == CloseCode::RESTART) {
                                SessionEnd::Restart(hint)
                            } else {
                                SessionEnd::Lost(hint)
                            });
                        }
                        Some(Ok(WsMessage::Text(text))) => {
                            if let Some(end) = self
                                .handle_text_message(
                                    ws,
                                    tasks,
                                    &response_tx,
                                    &mut last_pong,
                                    &text,
                                )
                                .await?
                            {
                                return Ok(end);
                            }
                        }
                        Some(Ok(WsMessage::Binary(raw))) => {
                            if !self
                                .handle_binary_frame(
                                    ws,
                                    tasks,
                                    &response_tx,
                                    raw.to_vec(),
                                )
                                .await?
                            {
                                return Ok(SessionEnd::Lost(None));
                            }
                        }
                        Some(Ok(_)) => {}
                    }
                }
            }
        }
    }

    async fn serve_one(
        &self,
        client: &wreq::Client,
        cancel: &CancellationToken,
        tasks: &mut JoinSet<()>,
    ) -> Result<SessionEnd, AgentError> {
        let mut ws = self.open_websocket(client).await?;
        if let Some(end) = self.exchange_welcome(&mut ws, cancel).await? {
            return Ok(end);
        }
        self.post_welcome(client).await?;
        self.session_loop(&mut ws, cancel, tasks).await
    }
}

async fn dispatch_safely<D: Dispatcher>(
    dispatcher: Arc<D>,
    id: String,
    op: Op,
    payload: serde_json::Map<String, serde_json::Value>,
    context: DispatchContext,
) -> DispatchResponse {
    AssertUnwindSafe(dispatcher.dispatch_with_context(&id, op, payload, context))
        .catch_unwind()
        .await
        .unwrap_or_else(|_| {
            warn!(%id, %op, "dispatcher panicked; converting panic into internal_error");
            DispatchResponse::message(Message::Response {
                id,
                ok: false,
                result: None,
                error: Some(sentinel0_proto::ResponseError {
                    code: "internal_error".into(),
                    message: "operation handler panicked".into(),
                    details: None,
                }),
            })
        })
}

async fn drain_pending(upload_base: PathBuf) -> Vec<(PathBuf, serde_json::Value)> {
    match tokio::task::spawn_blocking(move || pending_results::drain(&upload_base)).await {
        Ok(entries) => entries,
        Err(error) => {
            warn!(?error, "pending-result drain task failed");
            Vec::new()
        }
    }
}

async fn record_pending(
    upload_base: PathBuf,
    job_id: String,
    event: serde_json::Value,
) -> Option<PathBuf> {
    match tokio::task::spawn_blocking(move || {
        pending_results::record(&upload_base, &job_id, &event)
    })
    .await
    {
        Ok(path) => path,
        Err(error) => {
            warn!(?error, "pending-result record task failed");
            None
        }
    }
}

async fn clear_pending(path: Option<PathBuf>) {
    if path.is_none() {
        return;
    }
    if let Err(error) =
        tokio::task::spawn_blocking(move || pending_results::clear(path.as_deref())).await
    {
        warn!(?error, "pending-result clear task failed");
    }
}

fn unix_time_seconds() -> f64 {
    sentinel0_proto::clock::unix_seconds(UtcDateTime::now())
}

pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

#[must_use = "the result determines whether a server-requested retry interval is available"]
pub fn parse_retry_after(reason: &str) -> Option<Duration> {
    for part in reason.replace(',', ";").split(';') {
        let Some((key, value)) = part.trim().split_once('=') else {
            continue;
        };
        if key.trim() != "retry_after" {
            continue;
        }

        let seconds = value.trim().parse::<f64>().ok()?;
        if !seconds.is_finite() {
            return None;
        }
        return Some(Duration::from_secs_f64(
            seconds.clamp(0.0, MAX_RETRY_AFTER.as_secs_f64()),
        ));
    }
    None
}
