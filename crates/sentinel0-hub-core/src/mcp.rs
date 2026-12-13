//! Stateless MCP 2026-07-28 wire helpers shared by Hub adapters.

use crate::{
    DirectResponse, HubToolKind, direct_tool_by_public_name, hub_tool_by_public_name,
    model_tool_catalog,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use thiserror::Error;

pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const MCP_HEADER_MISMATCH: i64 = -32_020;
pub const JSONRPC_INVALID_REQUEST: i64 = -32_600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32_601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32_602;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpRequest {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpDirectCall {
    pub tool_name: String,
    pub op_name: String,
    pub host_selector: Option<String>,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpHubCall {
    pub tool_name: String,
    pub kind: HubToolKind,
    pub arguments: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpToolCall {
    Direct(McpDirectCall),
    Hub(McpHubCall),
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum McpRequestError {
    #[error("jsonrpc must be exactly 2.0")]
    InvalidJsonRpc,
    #[error("MCP-Protocol-Version must be 2026-07-28")]
    ProtocolVersion,
    #[error("mcp-method header does not match the request body's method")]
    MethodHeaderMismatch,
    #[error("mcp-name header does not match the request body's name")]
    NameHeaderMismatch,
    #[error("request _meta protocol version does not match 2026-07-28")]
    MetaProtocolVersion,
    #[error("method not supported: {0}")]
    MethodNotFound(String),
    #[error("tools/call params must be an object")]
    InvalidCallParams,
    #[error("tools/call requires a string name")]
    MissingToolName,
    #[error("unknown tool: {0}")]
    UnknownTool(String),
    #[error("tools/call arguments must be an object")]
    InvalidToolArguments,
    #[error("host_id must be a string or null")]
    InvalidHostSelector,
}

impl McpRequestError {
    /// HTTP status for a rejected MCP envelope, shared by both adapters.
    #[must_use = "the result determines the HTTP status"]
    pub const fn requires_http_bad_request(&self) -> bool {
        matches!(
            self,
            Self::MethodHeaderMismatch
                | Self::NameHeaderMismatch
                | Self::ProtocolVersion
                | Self::MetaProtocolVersion
                | Self::InvalidJsonRpc
        )
    }

    #[must_use = "the returned code determines the JSON-RPC error classification"]
    pub const fn jsonrpc_code(&self) -> i64 {
        match self {
            Self::MethodHeaderMismatch | Self::NameHeaderMismatch => MCP_HEADER_MISMATCH,
            Self::MethodNotFound(_) => JSONRPC_METHOD_NOT_FOUND,
            Self::InvalidCallParams
            | Self::MissingToolName
            | Self::UnknownTool(_)
            | Self::InvalidToolArguments
            | Self::InvalidHostSelector
            | Self::MetaProtocolVersion
            | Self::ProtocolVersion => JSONRPC_INVALID_PARAMS,
            Self::InvalidJsonRpc => JSONRPC_INVALID_REQUEST,
        }
    }
}

#[must_use = "the returned object describes the MCP server identity"]
pub fn mcp_server_info() -> Value {
    json!({
        "name": "sentinel0-hub",
        "version": env!("CARGO_PKG_VERSION")
    })
}

#[must_use = "the returned metadata accompanies the MCP response"]
pub fn mcp_response_meta() -> Value {
    json!({
        "io.modelcontextprotocol/serverInfo": mcp_server_info()
    })
}

#[must_use = "the returned JSON object is the successful JSON-RPC response"]
pub fn mcp_jsonrpc_result(id: &Value, mut result: Value) -> Value {
    if let Value::Object(values) = &mut result {
        values
            .entry("resultType".to_owned())
            .or_insert_with(|| Value::String("complete".to_owned()));
        values
            .entry("_meta".to_owned())
            .or_insert_with(mcp_response_meta);
    }
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

#[must_use = "the returned JSON object is the JSON-RPC error response"]
pub fn mcp_jsonrpc_error(id: &Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message.into()}
    })
}

#[must_use = "the returned object answers the MCP discovery request"]
pub fn mcp_discover_response(id: &Value) -> Value {
    mcp_jsonrpc_result(
        id,
        json!({
            "supportedVersions": [MCP_PROTOCOL_VERSION],
            "capabilities": {"tools": {"listChanged": false}},
            "instructions": "Sentinel0² exposes policy-gated host operations. Host policy and OS permissions remain independent enforcement boundaries.",
            "ttlMs": 0,
            "cacheScope": "private"
        }),
    )
}

#[must_use = "the returned response communicates the tool catalog to the client"]
pub fn mcp_tools_list_response(id: &Value) -> Value {
    mcp_jsonrpc_result(
        id,
        json!({
            "tools": model_tool_catalog(),
            "ttlMs": 0,
            "cacheScope": "private"
        }),
    )
}

/// Validate the 2026-07-28 per-request envelope and routable headers.
///
/// # Errors
/// Returns a stable MCP request error when the body or routing headers disagree.
pub fn validate_modern_mcp_request(
    request: &McpRequest,
    protocol_header: Option<&str>,
    method_header: Option<&str>,
    name_header: Option<&str>,
) -> Result<(), McpRequestError> {
    if request.jsonrpc != "2.0" {
        return Err(McpRequestError::InvalidJsonRpc);
    }
    if protocol_header != Some(MCP_PROTOCOL_VERSION) {
        return Err(McpRequestError::ProtocolVersion);
    }
    if method_header != Some(request.method.as_str()) {
        return Err(McpRequestError::MethodHeaderMismatch);
    }
    let meta_version = request
        .params
        .as_object()
        .and_then(|params| params.get("_meta"))
        .and_then(Value::as_object)
        .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str);
    if meta_version != Some(MCP_PROTOCOL_VERSION) {
        return Err(McpRequestError::MetaProtocolVersion);
    }
    if request.method == "tools/call" {
        let body_name = request
            .params
            .as_object()
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str);
        if name_header != body_name {
            return Err(McpRequestError::NameHeaderMismatch);
        }
    }
    Ok(())
}

/// Convert one model-facing tool call into either a direct-agent invocation or a Hub composition.
///
/// # Errors
/// Returns an MCP parameter/tool error before any host operation is dispatched.
pub fn parse_mcp_tool_call(request: &McpRequest) -> Result<McpToolCall, McpRequestError> {
    if request.method != "tools/call" {
        return Err(McpRequestError::MethodNotFound(request.method.clone()));
    }
    let params = request
        .params
        .as_object()
        .ok_or(McpRequestError::InvalidCallParams)?;
    let tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or(McpRequestError::MissingToolName)?;
    let mut arguments = match params.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(values)) => values.clone(),
        Some(_) => return Err(McpRequestError::InvalidToolArguments),
    };

    if let Some(tool) = direct_tool_by_public_name(tool_name) {
        let host_selector = match arguments.remove("host_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(value),
            Some(_) => return Err(McpRequestError::InvalidHostSelector),
        };
        return Ok(McpToolCall::Direct(McpDirectCall {
            tool_name: tool_name.to_owned(),
            op_name: tool.op.as_str().to_owned(),
            host_selector,
            payload: Value::Object(arguments),
        }));
    }

    if let Some(tool) = hub_tool_by_public_name(tool_name) {
        return Ok(McpToolCall::Hub(McpHubCall {
            tool_name: tool_name.to_owned(),
            kind: tool.kind,
            arguments: Value::Object(arguments),
        }));
    }

    Err(McpRequestError::UnknownTool(tool_name.to_owned()))
}

/// Parse only a direct-agent MCP tool call.
///
/// # Errors
/// Returns [`McpRequestError::UnknownTool`] for Hub compositions or unknown names.
pub fn parse_mcp_direct_call(request: &McpRequest) -> Result<McpDirectCall, McpRequestError> {
    match parse_mcp_tool_call(request)? {
        McpToolCall::Direct(call) => Ok(call),
        McpToolCall::Hub(call) => Err(McpRequestError::UnknownTool(call.tool_name)),
    }
}

#[must_use = "the returned object contains the MCP success result"]
pub fn mcp_tool_success(result: &Value) -> Value {
    let text = serde_json::to_string(result).unwrap_or_else(|_| "null".to_owned());
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": result,
        "isError": false
    })
}

#[must_use = "the returned object contains the MCP error result"]
pub fn mcp_tool_error(message: impl Into<String>, structured: Option<Value>) -> Value {
    let message = message.into();
    let mut result = json!({
        "content": [{"type": "text", "text": message}],
        "isError": true
    });
    if let (Value::Object(values), Some(structured)) = (&mut result, structured) {
        values.insert("structuredContent".to_owned(), structured);
    }
    result
}

/// Convert a direct Hub response to the structured payload used by composed
/// tools, preserving error details and defaulting the success flag only when
/// the agent omitted it.
///
/// Callers must handle non-successful HTTP responses before passing the body.
///
/// # Examples
/// `direct_response_part(json!({"ok": true, "result": {"bytes": 4}}))`
/// returns `{"ok": true, "bytes": 4}`.
#[must_use = "the returned value is the converted direct response payload"]
pub fn direct_response_part(value: Value) -> Value {
    let response = match serde_json::from_value::<DirectResponse>(value) {
        Ok(response) => response,
        Err(error) => {
            return json!({
                "ok": false,
                "error": "invalid_hub_response",
                "message": error.to_string(),
            });
        }
    };
    if response.ok {
        return response.result.map_or_else(
            || json!({"ok": true}),
            |result| {
                let mut result = result.into_iter().collect::<Map<String, Value>>();
                result.entry("ok".to_owned()).or_insert(Value::Bool(true));
                Value::Object(result)
            },
        );
    }
    match response.error {
        Some(error) => json!({
            "ok": false,
            "error": error.code,
            "message": error.message,
            "details": error.details,
        }),
        None => json!({"ok": false, "error": "agent_error", "message": "agent operation failed"}),
    }
}

#[must_use = "the returned MCP result preserves the direct response outcome"]
pub fn mcp_tool_result_from_direct(response: &DirectResponse) -> Value {
    if response.ok {
        let result = response.result.as_ref().map_or_else(
            || json!({"ok": true}),
            |values| {
                Value::Object(
                    values
                        .iter()
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect(),
                )
            },
        );
        return mcp_tool_success(&result);
    }
    let error = response.error.as_ref();
    let message = error.map_or_else(
        || "agent operation failed".to_owned(),
        |error| format!("{}: {}", error.code, error.message),
    );
    let structured = error.map(|error| {
        json!({
            "ok": false,
            "error": {
                "code": error.code,
                "message": error.message,
                "details": error.details
            }
        })
    });
    mcp_tool_error(message, structured)
}

/// Read a required string argument.
///
/// # Errors
/// Returns an MCP tool error for absent or non-string values.
pub fn required_string(arguments: &Value, name: &str) -> Result<String, Value> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| mcp_tool_error(format!("{name} must be a string"), None))
}

/// Read a nullable string argument.
///
/// # Errors
/// Returns an MCP tool error for non-string, non-null values.
pub fn optional_string(arguments: &Value, name: &str) -> Result<Option<String>, Value> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(mcp_tool_error(
            format!("{name} must be a string or null"),
            None,
        )),
    }
}

fn http_error_to_tool_result(value: Value) -> Value {
    let code = value
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("hub_error");
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("Hub operation failed");
    mcp_tool_error(format!("{code}: {message}"), Some(value))
}

/// Select the MCP representation of a Hub HTTP response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpResponseKind {
    Direct,
    Hub,
    ComposedPart,
}

/// Convert a decoded HTTP response independently of the transport adapter.
#[must_use = "the returned value is the MCP response"]
pub fn mcp_http_response(kind: McpResponseKind, success: bool, value: Value) -> Value {
    if !success {
        return if kind == McpResponseKind::ComposedPart {
            value
        } else {
            http_error_to_tool_result(value)
        };
    }
    match kind {
        McpResponseKind::Direct => match serde_json::from_value::<DirectResponse>(value.clone()) {
            Ok(response) => mcp_tool_result_from_direct(&response),
            Err(error) => mcp_tool_error(
                format!("Hub returned an invalid direct response: {error}"),
                Some(value),
            ),
        },
        McpResponseKind::Hub => mcp_tool_success(&value),
        McpResponseKind::ComposedPart => direct_response_part(value),
    }
}

/// Compose the service-status tool from its three ordered protocol calls.
///
/// # Errors
/// Returns the dispatch adapter's error if any operation cannot be dispatched.
pub async fn compose_service_status<F, Fut, E>(
    arguments: &Value,
    mut dispatch: F,
) -> Result<Value, E>
where
    F: FnMut(Option<String>, Value) -> Fut,
    Fut: std::future::Future<Output = Result<Value, E>>,
{
    let service = match required_string(arguments, "service") {
        Ok(value) => value,
        Err(error) => return Ok(error),
    };
    let host_selector = match optional_string(arguments, "host_id") {
        Ok(value) => value,
        Err(error) => return Ok(error),
    };
    let opaque_ref = match optional_string(arguments, "opaque_ref") {
        Ok(value) => value,
        Err(error) => return Ok(error),
    };
    let mut base = Map::new();
    base.insert("service".to_owned(), Value::String(service.clone()));
    if let Some(opaque_ref) = opaque_ref {
        base.insert("opaque_ref".to_owned(), Value::String(opaque_ref));
    }
    let mut parts = Map::new();
    for (action, field) in [
        ("status", "status"),
        ("is-active", "is_active"),
        ("is-enabled", "is_enabled"),
    ] {
        let mut payload = base.clone();
        payload.insert("action".to_owned(), Value::String(action.to_owned()));
        parts.insert(
            field.to_owned(),
            dispatch(host_selector.clone(), Value::Object(payload)).await?,
        );
    }
    parts.insert("ok".to_owned(), Value::Bool(true));
    parts.insert("service".to_owned(), Value::String(service));
    Ok(mcp_tool_success(&Value::Object(parts)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DIRECT_TOOLS;
    use sentinel0_proto::ResponseError;
    use std::collections::BTreeMap;

    fn request(method: &str, params: Value) -> McpRequest {
        McpRequest {
            jsonrpc: "2.0".to_owned(),
            id: json!(1),
            method: method.to_owned(),
            params,
        }
    }

    fn composed_part_with_envelope(mut response: Value) -> Value {
        if let Some(fields) = response.as_object_mut() {
            fields.insert("hub_request_id".to_owned(), json!("hreq"));
            fields.insert("replayed".to_owned(), json!(false));
        }
        direct_response_part(response)
    }

    #[test]
    fn composed_direct_response_preserves_success_and_errors() {
        assert_eq!(
            composed_part_with_envelope(json!({"ok": true, "result": {"size": 7}})),
            json!({"ok": true, "size": 7})
        );
        assert_eq!(
            composed_part_with_envelope(json!({"ok": true, "result": {"ok": false}})),
            json!({"ok": false})
        );
        assert_eq!(
            composed_part_with_envelope(json!({"ok": true, "result": null})),
            json!({"ok": true})
        );
        assert_eq!(
            composed_part_with_envelope(
                json!({"ok": false, "error": {"code": "failed", "message": "no", "details": {"which": 3}}})
            ),
            json!({"ok": false, "error": "failed", "message": "no", "details": {"which": 3}})
        );
        assert_eq!(
            composed_part_with_envelope(json!({"ok": false})),
            json!({"ok": false, "error": "agent_error", "message": "agent operation failed"})
        );
        assert_eq!(
            composed_part_with_envelope(json!({"unrecognised": true}))["error"],
            "invalid_hub_response"
        );
    }

    #[test]
    fn http_response_classification_preserves_error_and_payload_contracts() {
        let failure =
            json!({"ok": false, "error": "host_not_found", "message": "unknown", "extra": 7});
        for kind in [McpResponseKind::Direct, McpResponseKind::Hub] {
            let result = mcp_http_response(kind, false, failure.clone());
            assert_eq!(result["isError"], true);
            assert_eq!(result["content"][0]["text"], "host_not_found: unknown");
            assert_eq!(result["structuredContent"], failure);
        }
        assert_eq!(
            mcp_http_response(McpResponseKind::ComposedPart, false, failure.clone()),
            failure
        );

        let direct = json!({"ok": true, "result": {"bytes": 7}, "hub_request_id": "hreq", "replayed": false});
        let result = mcp_http_response(McpResponseKind::Direct, true, direct.clone());
        assert_eq!(result["structuredContent"], json!({"bytes": 7}));
        assert_eq!(result["isError"], false);
        assert_eq!(
            mcp_http_response(McpResponseKind::ComposedPart, true, direct),
            json!({"ok": true, "bytes": 7})
        );
        let body = json!({"ok": true, "hosts": []});
        assert_eq!(
            mcp_http_response(McpResponseKind::Hub, true, body.clone())["structuredContent"],
            body
        );

        let invalid = json!({"unexpected": "body"});
        let result = mcp_http_response(McpResponseKind::Direct, true, invalid.clone());
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"], invalid);
        assert_eq!(
            mcp_http_response(McpResponseKind::ComposedPart, true, invalid)["error"],
            "invalid_hub_response"
        );
    }

    #[test]
    fn required_and_optional_arguments_have_distinct_null_contracts() -> Result<(), Value> {
        let args = json!({"service": "network", "host_id": null, "wrong": 7});
        assert_eq!(required_string(&args, "service")?, "network");
        assert_eq!(optional_string(&args, "host_id")?, None);
        assert_eq!(optional_string(&args, "missing")?, None);
        assert_eq!(
            optional_string(&args, "service")?,
            Some("network".to_owned())
        );
        for name in ["host_id", "missing", "wrong"] {
            assert!(required_string(&args, name).is_err());
        }
        assert!(optional_string(&args, "wrong").is_err());
        Ok(())
    }

    #[test]
    fn modern_headers_are_cross_checked() {
        let req = request(
            "tools/call",
            json!({
                "name": "sentinel_ping",
                "arguments": {},
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION
                }
            }),
        );
        assert_eq!(
            validate_modern_mcp_request(
                &req,
                Some(MCP_PROTOCOL_VERSION),
                Some("tools/call"),
                Some("sentinel_ping")
            ),
            Ok(())
        );
        assert_eq!(
            validate_modern_mcp_request(
                &req,
                Some(MCP_PROTOCOL_VERSION),
                Some("tools/list"),
                Some("sentinel_ping")
            ),
            Err(McpRequestError::MethodHeaderMismatch)
        );
    }

    #[test]
    fn direct_call_lifts_host_but_keeps_opaque_ref_in_payload() -> Result<(), McpRequestError> {
        let req = request(
            "tools/call",
            json!({
                "name": "sentinel_exec",
                "arguments": {
                    "host_id": "build",
                    "command": "true",
                    "opaque_ref": "trace"
                },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION
                }
            }),
        );
        let call = parse_mcp_direct_call(&req)?;
        assert_eq!(call.op_name, "exec");
        assert_eq!(call.host_selector.as_deref(), Some("build"));
        assert_eq!(call.payload["command"], "true");
        assert_eq!(call.payload["opaque_ref"], "trace");
        assert!(call.payload.get("host_id").is_none());
        Ok(())
    }

    #[test]
    fn tools_list_is_modern_cacheable_result() {
        let id = json!(7);
        let response = mcp_tools_list_response(&id);
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["result"]["resultType"], "complete");
        assert_eq!(response["result"]["ttlMs"], 0);
        assert_eq!(response["result"]["cacheScope"], "private");
        assert_eq!(
            response["result"]["tools"].as_array().map(Vec::len),
            Some(DIRECT_TOOLS.len() + crate::HUB_TOOLS.len())
        );
    }

    #[test]
    fn agent_failure_becomes_tool_error_result() {
        let response = DirectResponse {
            ok: false,
            result: None,
            error: Some(ResponseError {
                code: "denied".to_owned(),
                message: "nope".to_owned(),
                details: Some(BTreeMap::from([("retryable".to_owned(), json!(false))])),
            }),
            hub_request_id: "hreq".to_owned(),
            client_request_id: None,
            replayed: false,
        };
        let result = mcp_tool_result_from_direct(&response);
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"]["error"]["code"], "denied");
    }
}
