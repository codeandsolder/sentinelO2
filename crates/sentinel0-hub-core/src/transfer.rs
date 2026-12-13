//! Runtime-independent file-transfer protocol validation and orchestration.

use crate::{HostRegistry, HostResolutionError};
use sentinel0_proto::{Message, Op, ResponseError, TRANSFER_CHUNK_BYTES, decode_binary_frame};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt::Write as _, future::Future, time::Duration};
use thiserror::Error;

pub const HUB_TRANSFER_MAX_BYTES: u64 = 512 * 1024 * 1024;
pub const TRANSFER_DEADLINE: Duration = Duration::from_secs(65);
pub const TRANSFER_CHUNK_ACK_EVENT: &str = "transfer_chunk_ack";

/// A request to transfer a regular file between two enrolled hosts.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferFileRequest {
    pub source_host_id: String,
    pub source_path: String,
    pub destination_host_id: String,
    pub destination_path: String,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub land_in_place: bool,
    #[serde(default)]
    pub opaque_ref: Option<String>,
}

/// The canonical host IDs selected from the current Hub registry.
pub struct TransferRoute {
    pub source: String,
    pub destination: String,
}

impl TransferRoute {
    /// Resolve live runtime connections for the selected route.
    ///
    /// # Errors
    /// Returns an error if either connection is no longer available.
    pub fn connections<T>(
        &self,
        lookup: impl Fn(&str) -> Option<T>,
    ) -> Result<(T, T), TransferFailure> {
        let source = lookup(&self.source).ok_or_else(|| {
            TransferFailure::new(
                502,
                "agent_disconnected",
                "source host has no active agent connection",
            )
        })?;
        let destination = lookup(&self.destination).ok_or_else(|| {
            TransferFailure::new(
                502,
                "agent_disconnected",
                "destination host has no active agent connection",
            )
        })?;
        Ok((source, destination))
    }
}

#[derive(Debug, Error)]
#[error("{message}")]
pub struct TransferFailure {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl TransferFailure {
    #[must_use = "the returned error describes the failed transfer operation"]
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    #[must_use = "the returned error maps the shared protocol failure to a transfer response"]
    pub fn protocol(error: TransferProtocolError) -> Self {
        match error {
            TransferProtocolError::TooLarge(size) => Self::new(
                413,
                "file_too_large",
                format!("source file is {size} bytes; Hub transfer limit is 512 MiB"),
            ),
            TransferProtocolError::AgentRejected(error) => Self::new(
                400,
                "agent_rejected",
                format!("{}: {}", error.code, error.message),
            ),
            other => Self::new(502, "transfer_protocol_error", other.to_string()),
        }
    }

    fn ack(error: TransferAckError) -> Self {
        match error {
            TransferAckError::Rejected(message) => {
                Self::new(502, "destination_chunk_rejected", message)
            }
            other @ TransferAckError::IncorrectBytes { .. } => {
                Self::new(502, "transfer_protocol_error", other.to_string())
            }
        }
    }
}

impl TransferFileRequest {
    /// Validate request-level metadata before accessing the runtime.
    ///
    /// # Errors
    /// Returns an error when the trace correlation reference is too long.
    pub fn validate(&self) -> Result<(), TransferFailure> {
        if self
            .opaque_ref
            .as_deref()
            .is_some_and(|value| value.chars().count() > 256)
        {
            return Err(TransferFailure::new(
                400,
                "invalid_opaque_ref",
                "opaque_ref must be at most 256 characters",
            ));
        }
        Ok(())
    }

    /// Resolve both endpoints from the same registry snapshot.
    ///
    /// # Errors
    /// Returns an error when either endpoint cannot be selected, or both are the same host.
    pub fn resolve_route(&self, registry: &HostRegistry) -> Result<TransferRoute, TransferFailure> {
        let source = resolve_host(registry, &self.source_host_id)?;
        let destination = resolve_host(registry, &self.destination_host_id)?;
        if source == destination {
            return Err(TransferFailure::new(
                400,
                "same_host",
                "source and destination must be different hosts",
            ));
        }
        Ok(TransferRoute {
            source,
            destination,
        })
    }
}

fn resolve_host(registry: &HostRegistry, selector: &str) -> Result<String, TransferFailure> {
    registry
        .resolve(Some(selector))
        .map(|host| host.host_id.clone())
        .map_err(|error| {
            let (status, code) = match error {
                HostResolutionError::NotFound(_) | HostResolutionError::NoEligibleHost => {
                    (404, "agent_offline")
                }
                HostResolutionError::Ambiguous(_) | HostResolutionError::AmbiguousDefault => {
                    (400, "ambiguous_host")
                }
                HostResolutionError::DefaultOffline(_) => (409, "default_host_offline"),
            };
            TransferFailure::new(status, code, error.to_string())
        })
}

/// The correlated response awaited by a runtime adapter.
#[derive(Clone, Copy)]
pub enum TransferWait {
    SourceBinary,
    DestinationAck,
    AgentResponse,
}

impl TransferWait {
    const fn closed(self) -> &'static str {
        match self {
            Self::SourceBinary => "source binary transfer channel closed",
            Self::DestinationAck => "destination transfer acknowledgement channel closed",
            Self::AgentResponse => "agent response channel closed",
        }
    }

    const fn deadline(self) -> &'static str {
        match self {
            Self::SourceBinary => "source binary chunk deadline exceeded",
            Self::DestinationAck => "destination transfer acknowledgement deadline exceeded",
            Self::AgentResponse => "agent transfer operation deadline exceeded",
        }
    }
}

/// Interpret a runtime's correlated receive result, removing abandoned
/// waiters on both timeout and channel closure.
///
/// # Errors
/// Returns the transfer's disconnected or timeout error when no reply arrives.
pub async fn finish_transfer_wait<T, E>(
    wait: impl Future<Output = Option<Result<T, E>>>,
    remove_waiter: impl Future<Output = ()>,
    kind: TransferWait,
) -> Result<T, TransferFailure> {
    let failure = match wait.await {
        Some(Ok(reply)) => return Ok(reply),
        Some(Err(_)) => TransferFailure::new(502, "agent_disconnected", kind.closed()),
        None => TransferFailure::new(504, "timeout", kind.deadline()),
    };
    remove_waiter.await;
    Err(failure)
}

#[derive(Clone, Copy)]
pub enum TransferSide {
    Source,
    Destination,
}

/// Execute the protocol once, independently of the transport runtime.
///
/// The adapters own socket selection, correlated waiters, deadlines and logging;
/// this engine owns operation order, validation, and source-session cleanup.
/// At most one binary chunk is in flight.
///
/// # Errors
/// Returns the first transport or protocol failure, after attempting to close
/// the source export session after receiving an initialization response.
pub async fn execute_transfer<RpcFuture, ReceiveFuture, ForwardFuture>(
    request: &TransferFileRequest,
    route: &TransferRoute,
    transfer_id: &str,
    rpc: impl Fn(TransferSide, Op, BTreeMap<String, Value>) -> RpcFuture,
    receive: impl Fn(String, u32) -> ReceiveFuture,
    forward: impl Fn(String, u32, Vec<u8>) -> ForwardFuture,
    cleanup_failed: impl FnOnce(&TransferFailure),
) -> Result<Value, TransferFailure>
where
    RpcFuture: Future<Output = Result<Message, TransferFailure>>,
    ReceiveFuture: Future<Output = Result<(Vec<u8>, ExportChunkResult), TransferFailure>>,
    ForwardFuture: Future<Output = Result<TransferChunkAck, TransferFailure>>,
{
    let init = rpc(
        TransferSide::Source,
        Op::FileExportInit,
        export_init_payload(transfer_id, &request.source_path),
    )
    .await?;
    let result = async {
        let plan = parse_export_plan(&init, transfer_id).map_err(TransferFailure::protocol)?;
        let destination_init = rpc(
            TransferSide::Destination,
            Op::UploadInit,
            upload_init_payload(
                &plan,
                &request.destination_path,
                request.overwrite,
                request.land_in_place,
            ),
        )
        .await?;
        validate_upload_init(&destination_init, transfer_id).map_err(TransferFailure::protocol)?;

        for ordinal in 0..plan.num_chunks {
            let index = u32::try_from(ordinal).map_err(|_| {
                TransferFailure::new(
                    502,
                    "transfer_protocol_error",
                    "source chunk index exceeds protocol range",
                )
            })?;
            let (binary, chunk) = receive(transfer_id.to_owned(), index).await?;
            validate_export_chunk_binary(&binary, &plan, index, &chunk)
                .map_err(TransferFailure::protocol)?;
            let ack = forward(transfer_id.to_owned(), index, binary).await?;
            validate_destination_chunk_ack(&ack, index, chunk.bytes)
                .map_err(TransferFailure::ack)?;
        }

        let source_complete = rpc(
            TransferSide::Source,
            Op::FileExportComplete,
            export_complete_payload(&plan),
        )
        .await?;
        let digest =
            parse_export_digest(&source_complete, &plan).map_err(TransferFailure::protocol)?;
        let destination_complete = rpc(
            TransferSide::Destination,
            Op::UploadComplete,
            upload_complete_payload(&plan, &digest),
        )
        .await?;
        let upload = parse_upload_result(
            &destination_complete,
            transfer_id,
            plan.size,
            &digest.sha256,
        )
        .map_err(TransferFailure::protocol)?;
        Ok(transfer_success_result(
            &plan,
            &route.source,
            &route.destination,
            &request.source_path,
            &upload,
        ))
    }
    .await;
    if result.is_err()
        && let Err(error) = rpc(
            TransferSide::Source,
            Op::FileExportComplete,
            export_session_payload(transfer_id),
        )
        .await
    {
        cleanup_failed(&error);
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportPlan {
    pub transfer_id: String,
    pub filename: String,
    pub size: u64,
    pub chunk_size: u64,
    pub num_chunks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportChunkResult {
    pub bytes: u64,
    pub eof: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferChunkAck {
    pub transfer_id: String,
    pub chunk_index: u32,
    pub ok: bool,
    pub bytes: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportDigest {
    pub size: u64,
    pub chunks_read: u64,
    pub num_chunks: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadResult {
    pub size: u64,
    pub sha256: String,
    pub target_path: String,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum TransferProtocolError {
    #[error("unexpected agent message; expected response")]
    UnexpectedMessage,
    #[error("agent rejected transfer operation: {0:?}")]
    AgentRejected(ResponseError),
    #[error("successful transfer response is missing result")]
    MissingResult,
    #[error("transfer field {0:?} is missing or has the wrong type")]
    InvalidField(&'static str),
    #[error("transfer field {field:?} mismatch: expected {expected:?}, got {actual:?}")]
    FieldMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
    #[error("transfer size {0} exceeds Hub limit")]
    TooLarge(u64),
    #[error("invalid transfer plan: {0}")]
    InvalidPlan(String),
    #[error("invalid source transfer chunk: {0}")]
    InvalidChunk(String),
}

/// The source-export operations share a single wire protocol across Hub
/// adapters; only their transports and ID generation differ.
#[must_use = "the returned payload initiates the export session"]
pub fn export_init_payload(transfer_id: &str, source_path: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([
        (
            "transfer_id".to_owned(),
            Value::String(transfer_id.to_owned()),
        ),
        (
            "source_path".to_owned(),
            Value::String(source_path.to_owned()),
        ),
        (
            "chunk_size".to_owned(),
            Value::from(u64::try_from(TRANSFER_CHUNK_BYTES).unwrap_or(u64::MAX)),
        ),
    ])
}

#[must_use = "the returned payload requests the indicated export chunk"]
pub fn export_chunk_payload(transfer_id: &str, chunk_index: u32) -> BTreeMap<String, Value> {
    BTreeMap::from([
        (
            "transfer_id".to_owned(),
            Value::String(transfer_id.to_owned()),
        ),
        (
            "chunk_index".to_owned(),
            Value::from(u64::from(chunk_index)),
        ),
    ])
}

#[must_use = "the returned payload identifies the export session"]
pub fn export_session_payload(transfer_id: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([(
        "transfer_id".to_owned(),
        Value::String(transfer_id.to_owned()),
    )])
}

#[must_use = "the returned string encodes the transfer identifier for the protocol"]
pub fn hex_transfer_id(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Runtime-neutral payload sent to the destination before streaming begins.
#[must_use = "the returned payload initializes the upload session"]
pub fn upload_init_payload(
    plan: &ExportPlan,
    destination_path: &str,
    overwrite: bool,
    land_in_place: bool,
) -> BTreeMap<String, Value> {
    BTreeMap::from([
        (
            "upload_id".to_owned(),
            Value::String(plan.transfer_id.clone()),
        ),
        (
            "target_path".to_owned(),
            Value::String(destination_path.to_owned()),
        ),
        ("total_size".to_owned(), Value::from(plan.size)),
        ("overwrite".to_owned(), Value::Bool(overwrite)),
        ("land_in_place".to_owned(), Value::Bool(land_in_place)),
        ("filename".to_owned(), Value::String(plan.filename.clone())),
    ])
}

#[must_use = "the returned payload communicates export completion"]
pub fn export_complete_payload(plan: &ExportPlan) -> BTreeMap<String, Value> {
    export_session_payload(&plan.transfer_id)
}

#[must_use = "the returned payload communicates upload completion"]
pub fn upload_complete_payload(
    plan: &ExportPlan,
    digest: &ExportDigest,
) -> BTreeMap<String, Value> {
    BTreeMap::from([
        (
            "upload_id".to_owned(),
            Value::String(plan.transfer_id.clone()),
        ),
        ("sha256".to_owned(), Value::String(digest.sha256.clone())),
    ])
}

#[must_use = "the returned object describes the successful transfer to the caller"]
pub fn transfer_success_result(
    plan: &ExportPlan,
    source_host_id: &str,
    destination_host_id: &str,
    source_path: &str,
    upload: &UploadResult,
) -> Value {
    json!({
        "ok": true,
        "transfer_id": plan.transfer_id,
        "source_host_id": source_host_id,
        "destination_host_id": destination_host_id,
        "source_path": source_path,
        "destination_path": upload.target_path,
        "size": upload.size,
        "sha256": upload.sha256,
        "chunks": plan.num_chunks,
    })
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum TransferAckError {
    #[error("{0}")]
    Rejected(String),
    #[error("destination acknowledged {actual:?} bytes for chunk {index}, expected {expected}")]
    IncorrectBytes {
        index: u32,
        actual: Option<u64>,
        expected: u64,
    },
}

/// Check a destination acknowledgement without coupling protocol validation to
/// the native or Worker HTTP error type.
///
/// # Errors
/// Returns the exact rejection or byte-count mismatch.
pub fn validate_destination_chunk_ack(
    ack: &TransferChunkAck,
    index: u32,
    expected_bytes: u64,
) -> Result<(), TransferAckError> {
    if !ack.ok {
        return Err(TransferAckError::Rejected(
            ack.error
                .clone()
                .unwrap_or_else(|| "destination rejected chunk".to_owned()),
        ));
    }
    if ack.bytes != Some(expected_bytes) {
        return Err(TransferAckError::IncorrectBytes {
            index,
            actual: ack.bytes,
            expected: expected_bytes,
        });
    }
    Ok(())
}

fn successful_result(message: &Message) -> Result<&BTreeMap<String, Value>, TransferProtocolError> {
    let Message::Response {
        ok, result, error, ..
    } = message
    else {
        return Err(TransferProtocolError::UnexpectedMessage);
    };
    if !ok {
        return Err(error.clone().map_or_else(
            || {
                TransferProtocolError::InvalidPlan(
                    "agent rejected request without error".to_owned(),
                )
            },
            TransferProtocolError::AgentRejected,
        ));
    }
    result.as_ref().ok_or(TransferProtocolError::MissingResult)
}

fn string_field<'a>(
    result: &'a BTreeMap<String, Value>,
    field: &'static str,
) -> Result<&'a str, TransferProtocolError> {
    result
        .get(field)
        .and_then(Value::as_str)
        .ok_or(TransferProtocolError::InvalidField(field))
}

fn u64_field(
    result: &BTreeMap<String, Value>,
    field: &'static str,
) -> Result<u64, TransferProtocolError> {
    result
        .get(field)
        .and_then(Value::as_u64)
        .ok_or(TransferProtocolError::InvalidField(field))
}

fn bool_field(
    result: &BTreeMap<String, Value>,
    field: &'static str,
) -> Result<bool, TransferProtocolError> {
    result
        .get(field)
        .and_then(Value::as_bool)
        .ok_or(TransferProtocolError::InvalidField(field))
}

fn require_string_match(
    result: &BTreeMap<String, Value>,
    field: &'static str,
    expected: &str,
) -> Result<(), TransferProtocolError> {
    let actual = string_field(result, field)?;
    if actual == expected {
        return Ok(());
    }
    Err(TransferProtocolError::FieldMismatch {
        field,
        expected: expected.to_owned(),
        actual: actual.to_owned(),
    })
}

/// Validate the source agent's `file_export_init` response.
///
/// # Errors
/// Returns an error for rejected, malformed, inconsistent, or oversized exports.
pub fn parse_export_plan(
    message: &Message,
    expected_transfer_id: &str,
) -> Result<ExportPlan, TransferProtocolError> {
    let result = successful_result(message)?;
    require_string_match(result, "transfer_id", expected_transfer_id)?;
    let filename = string_field(result, "filename")?.to_owned();
    let size = u64_field(result, "size")?;
    if size > HUB_TRANSFER_MAX_BYTES {
        return Err(TransferProtocolError::TooLarge(size));
    }
    let chunk_size = u64_field(result, "chunk_size")?;
    let num_chunks = u64_field(result, "num_chunks")?;
    let max_chunk = u64::try_from(TRANSFER_CHUNK_BYTES).unwrap_or(u64::MAX);
    if chunk_size == 0 || chunk_size > max_chunk || num_chunks == 0 {
        return Err(TransferProtocolError::InvalidPlan(format!(
            "chunk_size={chunk_size}, num_chunks={num_chunks}"
        )));
    }
    let expected_chunks = size.div_ceil(chunk_size).max(1);
    if num_chunks != expected_chunks {
        return Err(TransferProtocolError::InvalidPlan(format!(
            "num_chunks={num_chunks}, expected={expected_chunks}"
        )));
    }
    Ok(ExportPlan {
        transfer_id: expected_transfer_id.to_owned(),
        filename,
        size,
        chunk_size,
        num_chunks,
    })
}

/// Validate the JSON response paired with one source binary chunk.
///
/// # Errors
/// Returns an error for rejected, malformed, or mismatched responses.
pub fn parse_export_chunk_result(
    message: &Message,
    expected_transfer_id: &str,
    expected_index: u32,
) -> Result<ExportChunkResult, TransferProtocolError> {
    let result = successful_result(message)?;
    require_string_match(result, "transfer_id", expected_transfer_id)?;
    let index = u64_field(result, "chunk_index")?;
    if index != u64::from(expected_index) {
        return Err(TransferProtocolError::FieldMismatch {
            field: "chunk_index",
            expected: expected_index.to_string(),
            actual: index.to_string(),
        });
    }
    Ok(ExportChunkResult {
        bytes: u64_field(result, "bytes")?,
        eof: bool_field(result, "eof")?,
    })
}

/// Validate one binary source chunk against its declared response and export plan.
///
/// Verifies the transfer identity, sequence index, exact planned byte count,
/// and EOF marker. This prevents individually self-consistent response/frame
/// pairs from violating the total file size negotiated at export initiation.
///
/// # Errors
///
/// Returns [`TransferProtocolError::InvalidChunk`] for malformed binary,
/// mismatched metadata, out-of-range indices, or incorrect chunk sizes.
pub fn validate_export_chunk_binary(
    binary: &[u8],
    plan: &ExportPlan,
    index: u32,
    chunk: &ExportChunkResult,
) -> Result<(), TransferProtocolError> {
    let frame = decode_binary_frame(binary)
        .map_err(|error| TransferProtocolError::InvalidChunk(error.to_string()))?;

    let hex_bytes = plan.transfer_id.as_bytes();
    let expected_id = hex_bytes.as_chunks::<2>().0.iter().map(|digits| {
        std::str::from_utf8(digits)
            .ok()
            .and_then(|digits| u8::from_str_radix(digits, 16).ok())
    });
    if hex_bytes.len() != 32 || !expected_id.eq(frame.transfer_id.into_iter().map(Some)) {
        return Err(TransferProtocolError::InvalidChunk(
            "frame transfer_id does not match export plan".to_owned(),
        ));
    }

    let ordinal = u64::from(index);
    if plan.chunk_size == 0 || ordinal >= plan.num_chunks {
        return Err(TransferProtocolError::InvalidChunk(format!(
            "chunk index {index} is outside the export plan"
        )));
    }
    let offset = ordinal
        .checked_mul(plan.chunk_size)
        .and_then(|value| plan.size.checked_sub(value))
        .ok_or_else(|| {
            TransferProtocolError::InvalidChunk("chunk offset exceeds export size".to_owned())
        })?;
    let expected_bytes = offset.min(plan.chunk_size);
    let payload_bytes = u64::try_from(frame.payload.len()).unwrap_or(u64::MAX);
    if frame.chunk_index != index || payload_bytes != chunk.bytes {
        return Err(TransferProtocolError::InvalidChunk(format!(
            "source binary metadata mismatch at chunk {index}: frame_index={}, payload_bytes={payload_bytes}, response_bytes={}",
            frame.chunk_index, chunk.bytes
        )));
    }
    if chunk.bytes != expected_bytes {
        return Err(TransferProtocolError::InvalidChunk(format!(
            "source chunk {index} contains {} bytes, expected {expected_bytes} from export plan",
            chunk.bytes
        )));
    }
    if chunk.eof != (ordinal + 1 == plan.num_chunks) {
        return Err(TransferProtocolError::InvalidChunk(format!(
            "source eof mismatch at chunk {index}"
        )));
    }
    Ok(())
}

/// Parse a destination agent's asynchronous binary-ingest acknowledgement.
/// Unrelated messages return `Ok(None)`.
///
/// # Errors
/// Returns an error when a transfer acknowledgement is structurally invalid.
pub fn parse_transfer_chunk_ack(
    message: &Message,
) -> Result<Option<TransferChunkAck>, TransferProtocolError> {
    let Message::Event { kind, data, .. } = message else {
        return Ok(None);
    };
    if kind != TRANSFER_CHUNK_ACK_EVENT {
        return Ok(None);
    }
    let transfer_id = string_field(data, "transfer_id")?.to_owned();
    if transfer_id.len() != 32 || !transfer_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(TransferProtocolError::InvalidField("transfer_id"));
    }
    let index = u64_field(data, "chunk_index")?;
    let chunk_index =
        u32::try_from(index).map_err(|_| TransferProtocolError::InvalidField("chunk_index"))?;
    let ok = bool_field(data, "ok")?;
    let bytes = data.get("bytes").and_then(Value::as_u64);
    let error = data.get("error").and_then(Value::as_str).map(str::to_owned);
    if ok && bytes.is_none() {
        return Err(TransferProtocolError::InvalidField("bytes"));
    }
    if !ok && error.is_none() {
        return Err(TransferProtocolError::InvalidField("error"));
    }
    Ok(Some(TransferChunkAck {
        transfer_id: transfer_id.to_ascii_lowercase(),
        chunk_index,
        ok,
        bytes,
        error,
    }))
}

/// Validate the source agent's final digest.
///
/// # Errors
/// Returns an error when the source did not hash every chunk or returned inconsistent metadata.
pub fn parse_export_digest(
    message: &Message,
    plan: &ExportPlan,
) -> Result<ExportDigest, TransferProtocolError> {
    let result = successful_result(message)?;
    require_string_match(result, "transfer_id", &plan.transfer_id)?;
    let size = u64_field(result, "size")?;
    let chunks_read = u64_field(result, "chunks_read")?;
    let num_chunks = u64_field(result, "num_chunks")?;
    if size != plan.size || chunks_read != plan.num_chunks || num_chunks != plan.num_chunks {
        return Err(TransferProtocolError::InvalidPlan(format!(
            "source completion size={size}, chunks_read={chunks_read}, num_chunks={num_chunks}"
        )));
    }
    if !bool_field(result, "sha256_complete")? {
        return Err(TransferProtocolError::InvalidPlan(
            "source SHA-256 is incomplete".to_owned(),
        ));
    }
    let sha256 = string_field(result, "sha256")?.to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(TransferProtocolError::InvalidField("sha256"));
    }
    Ok(ExportDigest {
        size,
        chunks_read,
        num_chunks,
        sha256,
    })
}

/// Validate destination upload initialization.
///
/// # Errors
/// Returns an error for a rejected or mismatched upload session.
pub fn validate_upload_init(
    message: &Message,
    expected_transfer_id: &str,
) -> Result<(), TransferProtocolError> {
    let result = successful_result(message)?;
    require_string_match(result, "upload_id", expected_transfer_id)
}

/// Validate destination upload completion and checksum.
///
/// # Errors
/// Returns an error for rejected, malformed, or checksum-mismatched completion.
pub fn parse_upload_result(
    message: &Message,
    expected_transfer_id: &str,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<UploadResult, TransferProtocolError> {
    let result = successful_result(message)?;
    require_string_match(result, "upload_id", expected_transfer_id)?;
    let size = u64_field(result, "size")?;
    if size != expected_size {
        return Err(TransferProtocolError::FieldMismatch {
            field: "size",
            expected: expected_size.to_string(),
            actual: size.to_string(),
        });
    }
    let sha256 = string_field(result, "sha256")?.to_ascii_lowercase();
    if sha256 != expected_sha256 {
        return Err(TransferProtocolError::FieldMismatch {
            field: "sha256",
            expected: expected_sha256.to_owned(),
            actual: sha256,
        });
    }
    Ok(UploadResult {
        size,
        sha256: expected_sha256.to_owned(),
        target_path: string_field(result, "target_path")?.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel0_proto::Message;

    fn response(result: BTreeMap<String, Value>) -> Message {
        Message::Response {
            id: "r".to_owned(),
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    #[test]
    fn transfer_route_rejects_aliases_of_same_host() -> Result<(), Box<dyn std::error::Error>> {
        let registry = HostRegistry::from_records(
            [crate::HostRecord {
                host_id: "host-1".into(),
                hostname: "machine".into(),
                label: Some("alias".into()),
                connected: true,
                disabled: false,
            }],
            None,
        );
        let request: TransferFileRequest = serde_json::from_value(json!({
            "source_host_id": "host-1",
            "source_path": "/source",
            "destination_host_id": "alias",
            "destination_path": "/destination"
        }))?;
        let error = request
            .resolve_route(&registry)
            .err()
            .ok_or("expected same-host rejection")?;
        assert_eq!(error.code, "same_host");
        assert_eq!(error.status, 400);
        Ok(())
    }

    #[test]
    fn transfer_request_rejects_unknown_fields_and_long_opaque_reference()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut body = json!({
            "source_host_id": "source",
            "source_path": "/source",
            "destination_host_id": "destination",
            "destination_path": "/destination",
            "opaque_ref": "x".repeat(257),
        });
        let request: TransferFileRequest = serde_json::from_value(body.clone())?;
        let error = request
            .validate()
            .err()
            .ok_or("expected invalid trace reference")?;
        assert_eq!(error.code, "invalid_opaque_ref");
        body["opaque_ref"] = json!("x");
        body["unknown"] = json!(true);
        assert!(serde_json::from_value::<TransferFileRequest>(body).is_err());
        Ok(())
    }

    #[test]
    fn shared_transfer_requests_and_result_keep_wire_contract() {
        let plan = ExportPlan {
            transfer_id: "feed".to_owned(),
            filename: "source.bin".to_owned(),
            size: 9,
            chunk_size: 4,
            num_chunks: 3,
        };
        let digest = ExportDigest {
            size: 9,
            chunks_read: 3,
            num_chunks: 3,
            sha256: "abcdef".to_owned(),
        };
        let upload = UploadResult {
            size: 9,
            sha256: "abcdef".to_owned(),
            target_path: "/dst".to_owned(),
        };
        assert_eq!(
            export_init_payload("feed", "/src"),
            BTreeMap::from([
                ("transfer_id".to_owned(), json!("feed")),
                ("source_path".to_owned(), json!("/src")),
                ("chunk_size".to_owned(), json!(TRANSFER_CHUNK_BYTES)),
            ])
        );
        assert_eq!(
            export_chunk_payload("feed", 2),
            BTreeMap::from([
                ("transfer_id".to_owned(), json!("feed")),
                ("chunk_index".to_owned(), json!(2)),
            ])
        );
        assert_eq!(
            export_session_payload("feed"),
            BTreeMap::from([("transfer_id".to_owned(), json!("feed"))])
        );
        assert_eq!(
            hex_transfer_id(&[0_u8; 16]),
            "00000000000000000000000000000000"
        );
        assert_eq!(
            hex_transfer_id(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 254, 255]),
            "000102030405060708090a0b0c0dfeff"
        );
        let init = upload_init_payload(&plan, "/dst", true, false);
        assert_eq!(init.len(), 6);
        assert_eq!(init["upload_id"], "feed");
        assert_eq!(init["target_path"], "/dst");
        assert_eq!(init["overwrite"], true);
        assert_eq!(init["land_in_place"], false);
        assert_eq!(init["total_size"], 9);
        assert_eq!(init["filename"], "source.bin");
        assert_eq!(
            export_complete_payload(&plan),
            BTreeMap::from([("transfer_id".to_owned(), json!("feed"))])
        );
        assert_eq!(
            upload_complete_payload(&plan, &digest),
            BTreeMap::from([
                ("upload_id".to_owned(), json!("feed")),
                ("sha256".to_owned(), json!("abcdef")),
            ])
        );
        assert_eq!(
            transfer_success_result(&plan, "source", "destination", "/src", &upload),
            json!({
                "ok": true,
                "transfer_id": "feed",
                "source_host_id": "source",
                "destination_host_id": "destination",
                "source_path": "/src",
                "destination_path": "/dst",
                "size": 9,
                "sha256": "abcdef",
                "chunks": 3,
            })
        );
    }

    #[test]
    fn chunk_ack_rejection_and_size_mismatch_have_distinct_errors() {
        let mut ack = TransferChunkAck {
            transfer_id: "feed".to_owned(),
            chunk_index: 4,
            ok: true,
            bytes: Some(7),
            error: None,
        };
        assert_eq!(validate_destination_chunk_ack(&ack, 4, 7), Ok(()));
        assert_eq!(
            validate_destination_chunk_ack(&ack, 4, 8),
            Err(TransferAckError::IncorrectBytes {
                index: 4,
                actual: Some(7),
                expected: 8
            })
        );
        ack.ok = false;
        ack.error = Some("invalid frame".to_owned());
        assert_eq!(
            validate_destination_chunk_ack(&ack, 4, 7),
            Err(TransferAckError::Rejected("invalid frame".to_owned()))
        );
    }

    #[test]
    fn export_plan_rejects_inconsistent_chunks() {
        let transfer_id = "00112233445566778899aabbccddeeff";
        let message = response(BTreeMap::from([
            ("transfer_id".into(), Value::String(transfer_id.into())),
            ("filename".into(), Value::String("x".into())),
            ("size".into(), Value::from(10_u64)),
            ("chunk_size".into(), Value::from(4_u64)),
            ("num_chunks".into(), Value::from(2_u64)),
        ]));
        assert!(matches!(
            parse_export_plan(&message, transfer_id),
            Err(TransferProtocolError::InvalidPlan(_))
        ));
    }

    #[test]
    fn binary_chunks_respect_negotiated_size_identity_and_eof() {
        let transfer_id = [0_u8; 16];
        let plan = ExportPlan {
            transfer_id: "00".repeat(16),
            filename: "source.bin".to_owned(),
            size: 9,
            chunk_size: 4,
            num_chunks: 3,
        };
        let first = ExportChunkResult {
            bytes: 4,
            eof: false,
        };
        let final_chunk = ExportChunkResult {
            bytes: 1,
            eof: true,
        };
        let valid_first = sentinel0_proto::encode_binary_frame(transfer_id, 0, b"abcd");
        let valid_last = sentinel0_proto::encode_binary_frame(transfer_id, 2, b"i");
        assert_eq!(
            validate_export_chunk_binary(&valid_first, &plan, 0, &first),
            Ok(())
        );
        assert_eq!(
            validate_export_chunk_binary(&valid_last, &plan, 2, &final_chunk),
            Ok(())
        );

        // The response and binary agree with each other, but not with the
        // planned size. A pairwise-only check would incorrectly accept it.
        let wrong_size = sentinel0_proto::encode_binary_frame(transfer_id, 0, b"abc");
        assert!(matches!(
            validate_export_chunk_binary(
                &wrong_size,
                &plan,
                0,
                &ExportChunkResult {
                    bytes: 3,
                    eof: false
                },
            ),
            Err(TransferProtocolError::InvalidChunk(_))
        ));
        let wrong_final_size = sentinel0_proto::encode_binary_frame(transfer_id, 2, b"ij");
        assert!(matches!(
            validate_export_chunk_binary(
                &wrong_final_size,
                &plan,
                2,
                &ExportChunkResult {
                    bytes: 2,
                    eof: true
                },
            ),
            Err(TransferProtocolError::InvalidChunk(_))
        ));
        let wrong_id = sentinel0_proto::encode_binary_frame([1_u8; 16], 0, b"abcd");
        assert!(matches!(
            validate_export_chunk_binary(&wrong_id, &plan, 0, &first),
            Err(TransferProtocolError::InvalidChunk(_))
        ));
        let wrong_index = sentinel0_proto::encode_binary_frame(transfer_id, 1, b"abcd");
        assert!(matches!(
            validate_export_chunk_binary(&wrong_index, &plan, 0, &first),
            Err(TransferProtocolError::InvalidChunk(_))
        ));
        assert!(matches!(
            validate_export_chunk_binary(&valid_first, &plan, 3, &first),
            Err(TransferProtocolError::InvalidChunk(_))
        ));
        assert!(matches!(
            validate_export_chunk_binary(
                &valid_first,
                &plan,
                0,
                &ExportChunkResult {
                    bytes: 4,
                    eof: true,
                }
            ),
            Err(TransferProtocolError::InvalidChunk(_))
        ));
        assert!(matches!(
            validate_export_chunk_binary(b"short", &plan, 0, &first),
            Err(TransferProtocolError::InvalidChunk(_))
        ));

        // Empty files still use one zero-byte EOF chunk in this protocol.
        let empty = ExportPlan {
            size: 0,
            num_chunks: 1,
            ..plan
        };
        let empty_frame = sentinel0_proto::encode_binary_frame(transfer_id, 0, b"");
        assert_eq!(
            validate_export_chunk_binary(
                &empty_frame,
                &empty,
                0,
                &ExportChunkResult {
                    bytes: 0,
                    eof: true
                },
            ),
            Ok(())
        );
    }

    #[test]
    fn transfer_ack_parses_success() -> Result<(), TransferProtocolError> {
        let message = serde_json::from_value::<Message>(serde_json::json!({
            "type": "event",
            "kind": TRANSFER_CHUNK_ACK_EVENT,
            "data": {
                "transfer_id": "00112233445566778899aabbccddeeff",
                "chunk_index": 7,
                "ok": true,
                "bytes": 123
            },
            "timestamp": "2026-10-07T00:00:00Z"
        }))
        .map_err(|error| TransferProtocolError::InvalidPlan(error.to_string()))?;
        let ack = parse_transfer_chunk_ack(&message)?
            .ok_or_else(|| TransferProtocolError::InvalidPlan("missing parsed ack".to_owned()))?;
        assert_eq!(ack.chunk_index, 7);
        assert_eq!(ack.bytes, Some(123));
        Ok(())
    }
}
