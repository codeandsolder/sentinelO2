//! Native adapter for bounded host-to-host file transfer.

use super::{AgentSession, AppState, PendingRequest, api_error};
use axum::{
    Json, extract::State, http::StatusCode, response::IntoResponse as _, response::Response,
};
pub use sentinel0_hub_core::TransferFileRequest;
use sentinel0_hub_core::{
    ExportChunkResult, TransferChunkAck, TransferFailure, TransferSide, execute_transfer,
    export_chunk_payload, hex_transfer_id, parse_export_chunk_result, parse_transfer_chunk_ack,
};
use sentinel0_proto::{Message, Op, decode_binary_frame};
use serde_json::Value;
use std::{collections::BTreeMap, time::Duration};
use tokio::sync::oneshot;
use tracing::warn;
use uuid::Uuid;

pub type TransferChunkKey = (String, String, u32);
pub type BinaryWaiters = std::collections::HashMap<TransferChunkKey, oneshot::Sender<Vec<u8>>>;
pub type AckWaiters =
    std::collections::HashMap<TransferChunkKey, oneshot::Sender<TransferChunkAck>>;

pub async fn v1_transfer_file(
    State(state): State<AppState>,
    Json(request): Json<TransferFileRequest>,
) -> Response {
    match transfer_file(&state, &request).await {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(error) => api_error(
            StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            error.code,
            error.message,
        ),
    }
}

async fn transfer_file(
    state: &AppState,
    request: &TransferFileRequest,
) -> Result<Value, TransferFailure> {
    request.validate()?;
    let route = {
        let registry = state.hub.registry.read().await;
        request.resolve_route(&registry)?
    };

    let (source, destination) = {
        let sessions = state.hub.sessions.read().await;
        let source = sessions.get(&route.source).cloned().ok_or_else(|| {
            TransferFailure::new(
                502,
                "agent_disconnected",
                "source host has no active agent session",
            )
        })?;
        let destination = sessions.get(&route.destination).cloned().ok_or_else(|| {
            TransferFailure::new(
                502,
                "agent_disconnected",
                "destination host has no active agent session",
            )
        })?;
        drop(sessions);
        (source, destination)
    };

    let transfer_id = Uuid::now_v7().simple().to_string();
    let source = &source;
    let destination = &destination;
    let opaque_ref = request.opaque_ref.as_deref();
    let source_id = route.source.as_str();
    let destination_id = route.destination.as_str();
    execute_transfer(
        request, &route, &transfer_id,
        |side, op, payload| internal_request(state, match side {
            TransferSide::Source => source,
            TransferSide::Destination => destination,
        }, op, payload, opaque_ref),
        |id, index| async move {
            receive_source_chunk(state, source_id, source, &id, index, opaque_ref).await
        },
        |id, index, binary| async move {
            forward_destination_chunk(state, destination_id, destination, &id, index, binary).await
        },
        |error| warn!(%transfer_id, message = %error.message, "failed to clean source export session"),
    ).await
}

async fn receive_source_chunk(
    state: &AppState,
    source_host_id: &str,
    source: &AgentSession,
    transfer_id: &str,
    index: u32,
    opaque_ref: Option<&str>,
) -> Result<(Vec<u8>, ExportChunkResult), TransferFailure> {
    let key = (source_host_id.to_owned(), transfer_id.to_owned(), index);
    let (binary_tx, binary_rx) = oneshot::channel();
    state
        .hub
        .transfer_binary_waiters
        .lock()
        .await
        .insert(key.clone(), binary_tx);

    let response = internal_request(
        state,
        source,
        Op::FileExportChunk,
        export_chunk_payload(transfer_id, index),
        opaque_ref,
    )
    .await;
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            state.hub.transfer_binary_waiters.lock().await.remove(&key);
            return Err(error);
        }
    };
    let chunk = match parse_export_chunk_result(&response, transfer_id, index) {
        Ok(chunk) => chunk,
        Err(error) => {
            state.hub.transfer_binary_waiters.lock().await.remove(&key);
            return Err(TransferFailure::protocol(error));
        }
    };

    let binary = match tokio::time::timeout(Duration::from_secs(65), binary_rx).await {
        Ok(Ok(binary)) => binary,
        Ok(Err(_)) => {
            return Err(TransferFailure::new(
                502,
                "agent_disconnected",
                "source binary transfer channel closed",
            ));
        }
        Err(_) => {
            state.hub.transfer_binary_waiters.lock().await.remove(&key);
            return Err(TransferFailure::new(
                504,
                "timeout",
                "source binary chunk deadline exceeded",
            ));
        }
    };
    Ok((binary, chunk))
}

async fn forward_destination_chunk(
    state: &AppState,
    destination_host_id: &str,
    destination: &AgentSession,
    transfer_id: &str,
    index: u32,
    binary: Vec<u8>,
) -> Result<TransferChunkAck, TransferFailure> {
    let key = (
        destination_host_id.to_owned(),
        transfer_id.to_owned(),
        index,
    );
    let (ack_tx, ack_rx) = oneshot::channel();
    state
        .hub
        .transfer_ack_waiters
        .lock()
        .await
        .insert(key.clone(), ack_tx);
    if destination
        .tx
        .send(axum::extract::ws::Message::Binary(binary.into()))
        .await
        .is_err()
    {
        state.hub.transfer_ack_waiters.lock().await.remove(&key);
        return Err(TransferFailure::new(
            502,
            "agent_disconnected",
            "destination agent disconnected while forwarding chunk",
        ));
    }
    let ack = match tokio::time::timeout(Duration::from_secs(65), ack_rx).await {
        Ok(Ok(ack)) => ack,
        Ok(Err(_)) => {
            return Err(TransferFailure::new(
                502,
                "agent_disconnected",
                "destination transfer acknowledgement channel closed",
            ));
        }
        Err(_) => {
            state.hub.transfer_ack_waiters.lock().await.remove(&key);
            return Err(TransferFailure::new(
                504,
                "timeout",
                "destination transfer acknowledgement deadline exceeded",
            ));
        }
    };
    Ok(ack)
}

async fn internal_request(
    state: &AppState,
    session: &AgentSession,
    op: Op,
    payload: BTreeMap<String, Value>,
    opaque_ref: Option<&str>,
) -> Result<Message, TransferFailure> {
    let request_id = format!("hreq_{}", Uuid::now_v7().simple());
    let wire = Message::Request {
        id: request_id.clone(),
        op,
        payload,
        deadline: None,
        opaque_ref: opaque_ref.map(str::to_owned),
    };
    let text = serde_json::to_string(&wire)
        .map_err(|error| TransferFailure::new(500, "serialization_error", error.to_string()))?;
    let (tx, rx) = oneshot::channel();
    state.hub.pending.lock().await.insert(
        request_id.clone(),
        PendingRequest {
            waiter: tx,
            client_request_id: None,
            host_id: session.host_id.clone(),
        },
    );
    if session
        .tx
        .send(axum::extract::ws::Message::Text(text.into()))
        .await
        .is_err()
    {
        state.hub.pending.lock().await.remove(&request_id);
        return Err(TransferFailure::new(
            502,
            "agent_disconnected",
            "agent disconnected while dispatching transfer operation",
        ));
    }
    match tokio::time::timeout(Duration::from_secs(65), rx).await {
        Ok(Ok(message)) => Ok(message),
        Ok(Err(_)) => Err(TransferFailure::new(
            502,
            "agent_disconnected",
            "agent response channel closed",
        )),
        Err(_) => {
            state.hub.pending.lock().await.remove(&request_id);
            Err(TransferFailure::new(
                504,
                "timeout",
                "agent transfer operation deadline exceeded",
            ))
        }
    }
}

pub async fn handle_binary_frame(state: &AppState, host_id: &str, raw: Vec<u8>) {
    let frame = match decode_binary_frame(&raw) {
        Ok(frame) => frame,
        Err(error) => {
            warn!(%host_id, %error, "agent sent malformed binary transfer frame");
            return;
        }
    };
    let transfer_id = hex_transfer_id(&frame.transfer_id);
    let key = (host_id.to_owned(), transfer_id.clone(), frame.chunk_index);
    let waiter = state.hub.transfer_binary_waiters.lock().await.remove(&key);
    if let Some(waiter) = waiter {
        let _ = waiter.send(raw);
    } else {
        warn!(%host_id, %transfer_id, chunk_index = frame.chunk_index, "unexpected binary transfer frame");
    }
}

pub async fn handle_transfer_event(state: &AppState, host_id: &str, message: &Message) {
    let ack = match parse_transfer_chunk_ack(message) {
        Ok(Some(ack)) => ack,
        Ok(None) => return,
        Err(error) => {
            warn!(%host_id, %error, "invalid transfer_chunk_ack event");
            return;
        }
    };
    let key = (host_id.to_owned(), ack.transfer_id.clone(), ack.chunk_index);
    let waiter = state.hub.transfer_ack_waiters.lock().await.remove(&key);
    if let Some(waiter) = waiter {
        let _ = waiter.send(ack);
    } else {
        warn!(%host_id, transfer_id = %ack.transfer_id, chunk_index = ack.chunk_index, "unexpected transfer_chunk_ack event");
    }
}
