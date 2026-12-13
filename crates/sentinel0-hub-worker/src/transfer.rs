//! Cloudflare Durable Object adapter for bounded host-to-host file transfer.

use super::{PendingRequest, TenantHub, json_error};
use futures_channel::oneshot;
use futures_util::future::{Either, select};
pub use sentinel0_hub_core::TransferFileRequest;
use sentinel0_hub_core::{
    ExportChunkResult, TransferChunkAck, TransferFailure, TransferSide, execute_transfer,
    export_chunk_payload, hex_transfer_id, parse_export_chunk_result, parse_transfer_chunk_ack,
};
use sentinel0_proto::{Message, Op, decode_binary_frame};
use serde_json::Value;
use std::{collections::BTreeMap, time::Duration};
use worker::{Delay, Response, Result, WebSocket, console_warn};

pub type TransferChunkKey = (String, String, u32);
pub type BinaryWaiters = std::collections::HashMap<TransferChunkKey, oneshot::Sender<Vec<u8>>>;
pub type AckWaiters =
    std::collections::HashMap<TransferChunkKey, oneshot::Sender<TransferChunkAck>>;

impl TenantHub {
    pub(super) async fn transfer_file(&self, request: TransferFileRequest) -> Result<Response> {
        match self.transfer_file_inner(&request).await {
            Ok(body) => Response::from_json(&body),
            Err(error) => json_error(error.status, error.code, &error.message),
        }
    }

    async fn transfer_file_inner(
        &self,
        request: &TransferFileRequest,
    ) -> std::result::Result<Value, TransferFailure> {
        request.validate()?;
        let live = self.live_sockets().map_err(|error| {
            TransferFailure::new(503, "hub_state_unavailable", error.to_string())
        })?;
        let registry = self.load_registry(&live).map_err(|error| {
            TransferFailure::new(503, "hub_state_unavailable", error.to_string())
        })?;
        let route = request.resolve_route(&registry)?;
        let source = live.get(&route.source).cloned().ok_or_else(|| {
            TransferFailure::new(
                502,
                "agent_disconnected",
                "source host has no active agent socket",
            )
        })?;
        let destination = live.get(&route.destination).cloned().ok_or_else(|| {
            TransferFailure::new(
                502,
                "agent_disconnected",
                "destination host has no active agent socket",
            )
        })?;

        let transfer_id = format!(
            "{:016x}{:016x}",
            super::now_millis(),
            self.next_transfer_nonce()
        );
        let source = &source;
        let destination = &destination;
        let opaque_ref = request.opaque_ref.as_deref();
        let source_id = route.source.as_str();
        let destination_id = route.destination.as_str();
        execute_transfer(
            request,
            &route,
            &transfer_id,
            |side, op, payload| {
                self.transfer_internal_request(
                    match side {
                        TransferSide::Source => source,
                        TransferSide::Destination => destination,
                    },
                    op,
                    payload,
                    opaque_ref,
                )
            },
            |id, index| async move {
                self.receive_source_chunk(source_id, source, &id, index, opaque_ref)
                    .await
            },
            |id, index, binary| async move {
                self.forward_destination_chunk(destination_id, destination, &id, index, &binary)
                    .await
            },
            |error| {
                console_warn!(
                    "failed to clean source export session {transfer_id}: {}",
                    error.message
                )
            },
        )
        .await
    }

    async fn receive_source_chunk(
        &self,
        source_host_id: &str,
        source: &WebSocket,
        transfer_id: &str,
        index: u32,
        opaque_ref: Option<&str>,
    ) -> std::result::Result<(Vec<u8>, ExportChunkResult), TransferFailure> {
        let key = (source_host_id.to_owned(), transfer_id.to_owned(), index);
        let (binary_tx, binary_rx) = oneshot::channel();
        self.transfer_binary_waiters
            .borrow_mut()
            .insert(key.clone(), binary_tx);
        let response = self
            .transfer_internal_request(
                source,
                Op::FileExportChunk,
                export_chunk_payload(transfer_id, index),
                opaque_ref,
            )
            .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                self.transfer_binary_waiters.borrow_mut().remove(&key);
                return Err(error);
            }
        };
        let chunk = match parse_export_chunk_result(&response, transfer_id, index) {
            Ok(chunk) => chunk,
            Err(error) => {
                self.transfer_binary_waiters.borrow_mut().remove(&key);
                return Err(TransferFailure::protocol(error));
            }
        };
        let binary = match select(binary_rx, Delay::from(Duration::from_secs(65))).await {
            Either::Left((Ok(binary), _)) => binary,
            Either::Left((Err(_), _)) => {
                return Err(TransferFailure::new(
                    502,
                    "agent_disconnected",
                    "source binary transfer channel closed",
                ));
            }
            Either::Right(((), _)) => {
                self.transfer_binary_waiters.borrow_mut().remove(&key);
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
        &self,
        destination_host_id: &str,
        destination: &WebSocket,
        transfer_id: &str,
        index: u32,
        binary: &[u8],
    ) -> std::result::Result<TransferChunkAck, TransferFailure> {
        let key = (
            destination_host_id.to_owned(),
            transfer_id.to_owned(),
            index,
        );
        let (ack_tx, ack_rx) = oneshot::channel();
        self.transfer_ack_waiters
            .borrow_mut()
            .insert(key.clone(), ack_tx);
        if let Err(error) = destination.send_with_bytes(binary) {
            self.transfer_ack_waiters.borrow_mut().remove(&key);
            return Err(TransferFailure::new(
                502,
                "agent_disconnected",
                format!("destination send failed: {error}"),
            ));
        }
        let ack = match select(ack_rx, Delay::from(Duration::from_secs(65))).await {
            Either::Left((Ok(ack), _)) => ack,
            Either::Left((Err(_), _)) => {
                return Err(TransferFailure::new(
                    502,
                    "agent_disconnected",
                    "destination transfer acknowledgement channel closed",
                ));
            }
            Either::Right(((), _)) => {
                self.transfer_ack_waiters.borrow_mut().remove(&key);
                return Err(TransferFailure::new(
                    504,
                    "timeout",
                    "destination transfer acknowledgement deadline exceeded",
                ));
            }
        };
        Ok(ack)
    }

    async fn transfer_internal_request(
        &self,
        socket: &WebSocket,
        op: Op,
        payload: BTreeMap<String, Value>,
        opaque_ref: Option<&str>,
    ) -> std::result::Result<Message, TransferFailure> {
        let request_id = self.next_request_id();
        let wire = Message::Request {
            id: request_id.clone(),
            op,
            payload,
            deadline: None,
            opaque_ref: opaque_ref.map(str::to_owned),
        };
        let host_id = socket
            .deserialize_attachment::<super::SocketAttachment>()
            .map_err(|error| TransferFailure::new(502, "agent_disconnected", error.to_string()))?
            .and_then(|attachment| attachment.host_id)
            .ok_or_else(|| {
                TransferFailure::new(
                    502,
                    "agent_disconnected",
                    "agent socket has no host identity",
                )
            })?;
        let (tx, rx) = oneshot::channel();
        self.pending.borrow_mut().insert(
            request_id.clone(),
            PendingRequest {
                waiter: tx,
                client_request_id: None,
                host_id,
            },
        );
        if let Err(error) = socket.send(&wire) {
            self.pending.borrow_mut().remove(&request_id);
            return Err(TransferFailure::new(
                502,
                "agent_disconnected",
                format!("agent send failed: {error}"),
            ));
        }
        match select(rx, Delay::from(Duration::from_secs(65))).await {
            Either::Left((Ok(message), _)) => Ok(message),
            Either::Left((Err(_), _)) => Err(TransferFailure::new(
                502,
                "agent_disconnected",
                "agent response channel closed",
            )),
            Either::Right(((), _)) => {
                self.pending.borrow_mut().remove(&request_id);
                Err(TransferFailure::new(
                    504,
                    "timeout",
                    "agent transfer operation deadline exceeded",
                ))
            }
        }
    }

    pub(super) fn handle_transfer_binary(&self, host_id: &str, raw: Vec<u8>) {
        let frame = match decode_binary_frame(&raw) {
            Ok(frame) => frame,
            Err(error) => {
                console_warn!("agent {host_id} sent malformed binary frame: {error}");
                return;
            }
        };
        let transfer_id = hex_transfer_id(&frame.transfer_id);
        let key = (host_id.to_owned(), transfer_id.clone(), frame.chunk_index);
        if let Some(waiter) = self.transfer_binary_waiters.borrow_mut().remove(&key) {
            let _ = waiter.send(raw);
        } else {
            console_warn!(
                "unexpected binary transfer frame host={host_id} transfer={transfer_id} chunk={}",
                frame.chunk_index
            );
        }
    }

    pub(super) fn handle_transfer_event(&self, host_id: &str, message: &Message) {
        let ack = match parse_transfer_chunk_ack(message) {
            Ok(Some(ack)) => ack,
            Ok(None) => return,
            Err(error) => {
                console_warn!("invalid transfer_chunk_ack from {host_id}: {error}");
                return;
            }
        };
        let key = (host_id.to_owned(), ack.transfer_id.clone(), ack.chunk_index);
        if let Some(waiter) = self.transfer_ack_waiters.borrow_mut().remove(&key) {
            let _ = waiter.send(ack);
        } else {
            console_warn!(
                "unexpected transfer ack host={host_id} transfer={} chunk={}",
                ack.transfer_id,
                ack.chunk_index
            );
        }
    }

    fn next_transfer_nonce(&self) -> u64 {
        let mut counter = self.request_counter.borrow_mut();
        *counter = counter.wrapping_add(1);
        *counter
    }
}
