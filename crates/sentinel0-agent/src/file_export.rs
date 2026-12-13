use crate::{
    handler_error::{HandlerError, HandlerResult, require_str},
    policy::Policy,
};
use sentinel0_proto::TRANSFER_CHUNK_BYTES;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const SESSION_TTL: Duration = Duration::from_secs(3600);
const MAX_EXPORT_SESSIONS: usize = 256;

#[derive(Debug)]
struct ExportSession {
    path: PathBuf,
    size: u64,
    chunk_size: usize,
    num_chunks: u64,
    filename: String,
    created_at: Instant,
    hasher: Sha256,
    next_index: u64,
}

type SessionMap = HashMap<[u8; 16], Arc<Mutex<ExportSession>>>;

pub struct ExportChunk {
    pub result: BTreeMap<String, Value>,
    pub binary_frame: Vec<u8>,
}

fn sessions() -> &'static Mutex<SessionMap> {
    static SESSIONS: OnceLock<Mutex<SessionMap>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

// Decode once at the protocol boundary. Session keys and frame identifiers
// then use the same bytes, regardless of the hexadecimal spelling.
fn parse_transfer_id(payload: &Map<String, Value>) -> Result<[u8; 16], HandlerError> {
    let id = require_str(payload, "transfer_id")?;
    let invalid = || {
        HandlerError::new(
            "invalid_payload",
            "transfer_id must be a 32-char hex string (16 bytes)",
        )
    };
    let mut bytes = [0; 16];
    if id.len() != bytes.len() * 2 {
        return Err(invalid());
    }
    for (slot, [high, low]) in bytes.iter_mut().zip(id.as_bytes().as_chunks::<2>().0) {
        let digit = |byte| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        *slot = (digit(*high).ok_or_else(invalid)? << 4) | digit(*low).ok_or_else(invalid)?;
    }
    Ok(bytes)
}

fn sweep(map: &mut SessionMap) {
    map.retain(|_, session| {
        session
            .lock()
            .is_ok_and(|session| session.created_at.elapsed() <= SESSION_TTL)
    });
}

fn ensure_session_capacity(map: &SessionMap, transfer_id: &[u8; 16]) -> Result<(), HandlerError> {
    if map.contains_key(transfer_id) || map.len() < MAX_EXPORT_SESSIONS {
        return Ok(());
    }
    Err(HandlerError::with_details(
        "busy",
        format!("too many active file-export sessions (limit {MAX_EXPORT_SESSIONS}); retry later"),
        Map::from_iter([
            ("retryable".into(), Value::Bool(true)),
            ("limit".into(), Value::from(MAX_EXPORT_SESSIONS as u64)),
        ]),
    ))
}

/// # Errors
/// Returns an error when the requested export path is invalid, disallowed, or unreadable.
pub fn init(policy: &Policy, payload: &Map<String, Value>) -> HandlerResult {
    let transfer_id = parse_transfer_id(payload)?;
    let source = require_str(payload, "source_path")?;
    let mut chunk_size = payload
        .get("chunk_size")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(TRANSFER_CHUNK_BYTES);
    if chunk_size == 0 || chunk_size > TRANSFER_CHUNK_BYTES {
        chunk_size = TRANSFER_CHUNK_BYTES;
    }

    let resolved = policy.resolve_path(source, false).ok_or_else(|| {
        HandlerError::new(
            "path_not_allowed",
            format!("source_path {source:?} is outside file_ops paths"),
        )
    })?;
    let metadata = fs::metadata(&resolved).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => HandlerError::new(
            "not_found",
            format!("source file not found: {}", resolved.display()),
        ),
        std::io::ErrorKind::PermissionDenied => HandlerError::new(
            "permission_denied",
            format!("cannot stat source: {}", resolved.display()),
        ),
        _ => HandlerError::new("io_error", error.to_string()),
    })?;
    if metadata.is_dir() {
        return Err(HandlerError::new(
            "is_directory",
            format!("source is a directory: {}", resolved.display()),
        ));
    }
    if !metadata.is_file() {
        return Err(HandlerError::new(
            "not_a_file",
            format!("source is not a regular file: {}", resolved.display()),
        ));
    }

    let size = metadata.len();
    let num_chunks = size.div_ceil(chunk_size as u64).max(1);
    let filename = resolved
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file")
        .to_owned();

    let session = ExportSession {
        path: resolved.clone(),
        size,
        chunk_size,
        num_chunks,
        filename: filename.clone(),
        created_at: Instant::now(),
        hasher: Sha256::new(),
        next_index: 0,
    };
    {
        let mut map = sessions()
            .lock()
            .map_err(|_| HandlerError::new("internal_error", "export session lock poisoned"))?;
        sweep(&mut map);
        ensure_session_capacity(&map, &transfer_id)?;
        map.insert(transfer_id, Arc::new(Mutex::new(session)));
    }

    Ok(BTreeMap::from([
        (
            "transfer_id".into(),
            Value::String(crate::hex_lower(&transfer_id)),
        ),
        ("filename".into(), Value::String(filename)),
        (
            "source_path".into(),
            Value::String(resolved.display().to_string()),
        ),
        ("size".into(), Value::from(size)),
        ("chunk_size".into(), Value::from(chunk_size as u64)),
        ("num_chunks".into(), Value::from(num_chunks)),
    ]))
}

/// # Errors
/// Returns an error when the export session is invalid or the requested chunk cannot be read.
pub async fn chunk(payload: &Map<String, Value>) -> Result<ExportChunk, HandlerError> {
    let transfer_id = parse_transfer_id(payload)?;
    let index = payload
        .get("chunk_index")
        .and_then(Value::as_i64)
        .ok_or_else(|| HandlerError::new("invalid_payload", "chunk_index must be an int"))?;
    if index < 0 {
        return Err(HandlerError::new(
            "invalid_payload",
            "chunk_index must be >= 0",
        ));
    }
    let index = u64::try_from(index)
        .map_err(|_| HandlerError::new("invalid_payload", "chunk_index must be >= 0"))?;
    let frame_index = u32::try_from(index).map_err(|_| {
        HandlerError::new(
            "invalid_payload",
            "chunk_index exceeds the binary transfer protocol limit",
        )
    })?;

    let session = {
        let map = sessions()
            .lock()
            .map_err(|_| HandlerError::new("internal_error", "export session lock poisoned"))?;
        map.get(&transfer_id).cloned()
    }
    .ok_or_else(|| {
        HandlerError::new(
            "not_found",
            format!(
                "no export session for transfer_id {}",
                crate::hex_lower(&transfer_id)
            ),
        )
    })?;

    let (data, eof, bytes) = tokio::task::spawn_blocking(move || {
        let mut session = session
            .lock()
            .map_err(|_| HandlerError::new("internal_error", "export session lock poisoned"))?;
        if index >= session.num_chunks {
            return Err(HandlerError::new(
                "invalid_payload",
                format!(
                    "chunk_index {index} out of range (num_chunks={})",
                    session.num_chunks
                ),
            ));
        }
        let mut file = fs::File::open(&session.path).map_err(|e| {
            HandlerError::new("io_error", format!("cannot open export source: {e}"))
        })?;
        file.seek(SeekFrom::Start(index * session.chunk_size as u64))
            .map_err(|e| {
                HandlerError::new("io_error", format!("cannot seek export source: {e}"))
            })?;
        let mut data = vec![0_u8; session.chunk_size];
        let count = file.read(&mut data).map_err(|e| {
            HandlerError::new("io_error", format!("cannot read export source: {e}"))
        })?;
        data.truncate(count);
        if index == session.next_index {
            session.hasher.update(&data);
            session.next_index += 1;
        }
        let eof = index + 1 >= session.num_chunks;
        drop(session);
        Ok::<_, HandlerError>((data, eof, count))
    })
    .await
    .map_err(|e| HandlerError::new("internal_error", format!("export worker failed: {e}")))??;

    let binary_frame = sentinel0_proto::encode_binary_frame(transfer_id, frame_index, &data);

    Ok(ExportChunk {
        result: BTreeMap::from([
            (
                "transfer_id".into(),
                Value::String(crate::hex_lower(&transfer_id)),
            ),
            ("chunk_index".into(), Value::from(index)),
            (
                "bytes".into(),
                Value::from(u64::try_from(bytes).unwrap_or(u64::MAX)),
            ),
            ("eof".into(), Value::Bool(eof)),
        ]),
        binary_frame,
    })
}

/// # Errors
/// Returns an error when the export session is invalid or cannot be finalized.
pub fn complete(payload: &Map<String, Value>) -> HandlerResult {
    let transfer_id = parse_transfer_id(payload)?;
    let session = {
        let mut map = sessions()
            .lock()
            .map_err(|_| HandlerError::new("internal_error", "export session lock poisoned"))?;
        map.remove(&transfer_id)
    }
    .ok_or_else(|| {
        HandlerError::new(
            "not_found",
            format!(
                "no export session for transfer_id {}",
                crate::hex_lower(&transfer_id)
            ),
        )
    })?;

    let session = session
        .lock()
        .map_err(|_| HandlerError::new("internal_error", "export session lock poisoned"))?;
    let complete = session.next_index == session.num_chunks;
    let digest = complete.then(|| {
        let digest = session.hasher.clone().finalize();
        crate::hex_lower(digest.as_ref())
    });

    Ok(BTreeMap::from([
        (
            "transfer_id".into(),
            Value::String(crate::hex_lower(&transfer_id)),
        ),
        ("size".into(), Value::from(session.size)),
        ("chunks_read".into(), Value::from(session.next_index)),
        ("num_chunks".into(), Value::from(session.num_chunks)),
        ("sha256".into(), digest.map_or(Value::Null, Value::String)),
        ("sha256_complete".into(), Value::Bool(complete)),
        ("filename".into(), Value::String(session.filename.clone())),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{FileAccess, FileOpsPath};
    use crate::test_support::{TestError as _, TestResult, TestValue as _};
    use tempfile::tempdir;

    #[test]
    fn export_session_store_is_bounded_but_replacement_is_allowed() -> TestResult {
        let session = Arc::new(Mutex::new(ExportSession {
            path: PathBuf::from("/tmp/x"),
            size: 0,
            chunk_size: 1,
            num_chunks: 1,
            filename: "x".into(),
            created_at: Instant::now(),
            hasher: Sha256::new(),
            next_index: 0,
        }));
        let mut map = SessionMap::new();
        for index in 0..MAX_EXPORT_SESSIONS {
            map.insert((index as u128).to_be_bytes(), Arc::clone(&session));
        }
        let error = ensure_session_capacity(&map, &[255; 16]).test_error()?;
        assert_eq!(error.code, "busy");
        assert!(ensure_session_capacity(&map, &[0; 16]).is_ok());

        Ok(())
    }

    #[test]
    fn rejects_non_hex_transfer_ids_without_panicking() -> TestResult {
        for id in [
            "",
            "+0112233445566778899aabbccddeeff",
            "aéaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "gg112233445566778899aabbccddeeff",
        ] {
            let error = parse_transfer_id(&Map::from_iter([(
                "transfer_id".into(),
                Value::String(id.into()),
            )]))
            .test_error()?;
            assert_eq!(error.code, "invalid_payload");
        }
        Ok(())
    }

    #[tokio::test]
    async fn export_hashes_only_in_order_and_returns_binary_payload() -> TestResult {
        let dir = tempdir().test_value()?;
        let source = dir.path().join("x.bin");
        fs::write(&source, b"abcdef").test_value()?;
        let policy = Policy {
            file_ops_paths: vec![FileOpsPath {
                path: dir.path().to_owned(),
                access: FileAccess::Read,
            }],
            ..Policy::default()
        };
        let transfer_id = "00112233445566778899AABBCCDDEEFF";
        let start = init(
            &policy,
            &Map::from_iter([
                ("transfer_id".into(), Value::String(transfer_id.into())),
                (
                    "source_path".into(),
                    Value::String(source.display().to_string()),
                ),
                ("chunk_size".into(), Value::from(3)),
            ]),
        )
        .test_value()?;
        assert_eq!(start["num_chunks"], 2);
        assert_eq!(start["transfer_id"], transfer_id.to_ascii_lowercase());

        let first = chunk(&Map::from_iter([
            ("transfer_id".into(), Value::String(transfer_id.into())),
            ("chunk_index".into(), Value::from(0)),
        ]))
        .await
        .test_value()?;
        let frame = sentinel0_proto::decode_binary_frame(&first.binary_frame).test_value()?;
        assert_eq!(frame.payload, b"abc");
        assert_eq!(
            crate::hex_lower(&frame.transfer_id),
            transfer_id.to_ascii_lowercase()
        );
        assert_eq!(first.result["chunk_index"], 0);

        let _ = chunk(&Map::from_iter([
            (
                "transfer_id".into(),
                Value::String(transfer_id.to_ascii_lowercase()),
            ),
            ("chunk_index".into(), Value::from(1)),
        ]))
        .await
        .test_value()?;
        let done = complete(&Map::from_iter([(
            "transfer_id".into(),
            Value::String(transfer_id.into()),
        )]))
        .test_value()?;
        assert_eq!(done["sha256_complete"], true);
        assert_eq!(done["chunks_read"], 2);

        Ok(())
    }
}
