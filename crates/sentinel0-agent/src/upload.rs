use crate::{
    fsutil::install_file_no_replace,
    handler_error::{HandlerError, HandlerResult, require_str},
    policy::Policy,
    staging,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::StreamExt;
use sentinel0_transport::BodyError;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Component, Path, PathBuf},
    time::Duration,
};
use tokio::{fs as async_fs, io::AsyncWriteExt, net::lookup_host};

pub const MAX_UPLOAD_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const MAX_CHUNK_INDEX: u32 = 100_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UploadMeta {
    upload_id: String,
    target_path: String,
    #[serde(default)]
    landed_in_place: bool,
    overwrite: bool,
    total_size: u64,
    filename: Option<String>,
}

fn valid_upload_id(value: Option<&Value>) -> Result<String, HandlerError> {
    match value {
        None | Some(Value::Null) => Ok(staging::random_upload_id()),
        Some(Value::String(id))
            if (16..=64).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            Ok(id.to_ascii_lowercase())
        }
        _ => Err(HandlerError::new(
            "invalid_payload",
            "upload_id, when provided, must be a 16-64 char hex string",
        )),
    }
}

fn upload_dir(policy: &Policy, upload_id: &str) -> Result<PathBuf, HandlerError> {
    staging::upload_session_dir(&policy.upload_base, upload_id, Some("parts"))
}

fn meta_path(dir: &Path) -> PathBuf {
    dir.join("meta.json")
}

fn safe_dest(upload_base: &Path, target: &str) -> Result<PathBuf, HandlerError> {
    if target.trim().is_empty() {
        return Err(HandlerError::new(
            "invalid_payload",
            "missing 'target_path'",
        ));
    }
    let mut relative = PathBuf::new();
    let mut has_file_component = false;
    #[cfg(windows)]
    let mut components = Path::new(target.trim()).components();
    #[cfg(unix)]
    let components = Path::new(target.trim()).components();
    // Windows absolute targets may be used as staging labels, never as an
    // authority to write outside upload_base. Hashing the root identifier
    // keeps UNC/device prefixes and drive names separate without illegal
    // colon/backslash characters in the destination path.
    #[cfg(windows)]
    if let Some(Component::Prefix(prefix)) = components.clone().next() {
        let encoded = hex_bytes(Sha256::digest(prefix.as_os_str().as_encoded_bytes()));
        relative.push(format!("windows-root-{encoded}"));
        components.next();
    }

    for part in components {
        match part {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                #[cfg(windows)]
                if name.to_string_lossy().contains(':') {
                    return Err(HandlerError::new(
                        "path_traversal",
                        "upload target contains an alternate data stream or invalid name",
                    ));
                }
                relative.push(name);
                has_file_component = true;
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(HandlerError::new(
                    "path_traversal",
                    "target_path must remain under upload_base and must not contain '..'",
                ));
            }
        }
    }
    if !has_file_component {
        return Err(HandlerError::new(
            "path_traversal",
            "target_path must name a file under upload_base",
        ));
    }
    if relative.components().next().is_some_and(|part| {
        part.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(".sentinelx_uploads")
    }) {
        return Err(HandlerError::new(
            "path_not_allowed",
            "target_path must not address the reserved .sentinelx_uploads staging area",
        ));
    }

    let base = soft_canonicalize::soft_canonicalize(upload_base)
        .map_err(|e| HandlerError::new("io_error", format!("cannot resolve upload_base: {e}")))?;
    let joined = base.join(relative);
    let resolved = soft_canonicalize::soft_canonicalize(&joined)
        .map_err(|e| HandlerError::new("io_error", format!("cannot resolve upload target: {e}")))?;
    if resolved != base && !resolved.starts_with(&base) {
        return Err(HandlerError::new(
            "path_traversal",
            "target_path resolves outside upload_base",
        ));
    }
    Ok(resolved)
}

fn hex_bytes(bytes: impl AsRef<[u8]>) -> String {
    crate::hex_lower(bytes.as_ref())
}

fn hash_bytes(data: &[u8]) -> String {
    hex_bytes(Sha256::digest(data))
}

fn is_safe_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified()
                || ip.octets()[0] == 0
                || ip.octets()[0] >= 240
                || is_cgnat(ip))
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || is_ipv6_documentation(ip))
        }
    }
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

const fn is_ipv6_documentation(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0x2001 && segments[1] == 0x0db8
}

async fn validate_fetch_url(
    policy: &Policy,
    raw: &str,
) -> Result<(url::Url, String, Vec<std::net::SocketAddr>), HandlerError> {
    let url = url::Url::parse(raw)
        .map_err(|e| HandlerError::new("invalid_payload", format!("bad file_url: {e}")))?;
    if url.scheme() != "https" {
        return Err(HandlerError::new(
            "invalid_payload",
            "file_url must be https",
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| HandlerError::new("invalid_payload", "file_url has no hostname"))?
        .to_ascii_lowercase();
    if policy.trusted_fetch_hosts.is_empty() {
        return Err(HandlerError::new(
            "fetch_blocked",
            "file_url fetching is disabled because trusted_fetch_hosts is empty",
        ));
    }
    if !policy
        .trusted_fetch_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        return Err(HandlerError::new(
            "fetch_blocked",
            format!("hostname {host:?} is not in security.trusted_fetch_hosts"),
        ));
    }

    let port = url.port_or_known_default().unwrap_or(443);
    let addresses = lookup_host((host.as_str(), port))
        .await
        .map_err(|e| HandlerError::new("fetch_failed", format!("DNS resolution failed: {e}")))?
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(HandlerError::new(
            "fetch_failed",
            "DNS resolution returned no addresses",
        ));
    }
    for address in &addresses {
        if !is_safe_ip(address.ip()) {
            return Err(HandlerError::new(
                "fetch_blocked",
                format!(
                    "hostname {host:?} resolved to non-public IP {}",
                    address.ip()
                ),
            ));
        }
    }
    Ok((url, host, addresses))
}

fn fetch_body_error(error: BodyError) -> HandlerError {
    match error {
        BodyError::TooLarge => HandlerError::new(
            "file_too_large",
            format!("file exceeds upload cap of {MAX_UPLOAD_BYTES} bytes"),
        ),
        BodyError::Transport(error) => HandlerError::new("fetch_failed", error.to_string()),
    }
}

async fn fetch_to(
    policy: &Policy,
    raw: &str,
    destination: &Path,
) -> Result<(u64, String), HandlerError> {
    let (url, host, addresses) = validate_fetch_url(policy, raw).await?;
    let client = sentinel0_transport::client_builder()
        .https_only(true)
        .timeout(Duration::from_secs(policy.file_url_timeout_seconds))
        // Use the exact public addresses we just vetted. Otherwise the HTTP client
        // performs a second DNS lookup between the policy check and connect.
        .resolve_to_addrs(host, addresses)
        .build()
        .map_err(|e| HandlerError::new("fetch_failed", e.to_string()))?;
    let response = client
        .get(url.as_str())
        .send()
        .await
        .map_err(|e| HandlerError::new("fetch_failed", format!("could not fetch URL: {e}")))?;
    if !response.status().is_success() {
        return Err(HandlerError::new(
            "fetch_failed",
            format!("remote returned HTTP {}", response.status()),
        ));
    }

    let mut stream = std::pin::pin!(
        sentinel0_transport::bounded_body(response, MAX_UPLOAD_BYTES).map_err(fetch_body_error)?
    );
    let mut file = async_fs::File::create(destination)
        .await
        .map_err(|e| HandlerError::new("io_error", format!("cannot create staged upload: {e}")))?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(fetch_body_error)?;
        size = size.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(|e| {
            HandlerError::new("io_error", format!("failed writing staged upload: {e}"))
        })?;
    }
    Ok((size, hex_bytes(hasher.finalize())))
}

async fn prepare_single_destination(
    policy: &Policy,
    target: &str,
    overwrite: bool,
) -> Result<PathBuf, HandlerError> {
    async_fs::create_dir_all(&policy.upload_base)
        .await
        .map_err(|e| HandlerError::new("io_error", format!("cannot create upload_base: {e}")))?;
    let upload_base = policy.upload_base.clone();
    let target_owned = target.to_owned();
    let destination = tokio::task::spawn_blocking(move || safe_dest(&upload_base, &target_owned))
        .await
        .map_err(|e| HandlerError::new("internal_error", format!("path resolver failed: {e}")))??;
    if async_fs::try_exists(&destination)
        .await
        .map_err(|e| HandlerError::new("io_error", format!("cannot stat upload target: {e}")))?
        && !overwrite
    {
        return Err(HandlerError::new(
            "conflict",
            format!("a file already exists at {}", destination.display()),
        ));
    }
    if let Some(parent) = destination.parent() {
        async_fs::create_dir_all(parent).await.map_err(|e| {
            HandlerError::new("io_error", format!("cannot create destination parent: {e}"))
        })?;
    }
    Ok(destination)
}

async fn stage_single_upload(
    policy: &Policy,
    content: Option<&str>,
    file_url: Option<&str>,
    temp: &Path,
) -> Result<(u64, String), HandlerError> {
    if let Some(encoded) = content {
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|e| HandlerError::new("invalid_payload", format!("bad base64: {e}")))?;
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > MAX_UPLOAD_BYTES {
            return Err(HandlerError::new(
                "file_too_large",
                "decoded file exceeds upload cap",
            ));
        }
        async_fs::write(temp, &bytes).await.map_err(|error| {
            HandlerError::new("io_error", format!("failed staging upload: {error}"))
        })?;
        Ok((size, hash_bytes(&bytes)))
    } else {
        fetch_to(policy, file_url.unwrap_or_default(), temp).await
    }
}

fn finalize_staged_upload(
    source: &Path,
    destination: &Path,
    overwrite: bool,
) -> std::io::Result<()> {
    let first = if overwrite {
        fs::rename(source, destination)
    } else {
        install_file_no_replace(source, destination)
    };
    match first {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() != std::io::ErrorKind::CrossesDevices => return Err(error),
        Err(_) => {}
    }

    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = destination
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("upload");
    let prefix = format!(".{name}.sentinel-upload-");
    let adjacent = tempfile::Builder::new()
        .prefix(&prefix)
        .suffix(".tmp")
        .tempfile_in(parent)?;
    fs::copy(source, adjacent.path())?;
    adjacent.as_file().sync_all()?;
    let adjacent = adjacent.into_temp_path();
    if overwrite {
        fs::rename(&adjacent, destination)?;
    } else {
        install_file_no_replace(&adjacent, destination)?;
    }
    fs::remove_file(source)
}

fn finalization_error(error: &std::io::Error, source: &Path, destination: &Path) -> HandlerError {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        return HandlerError::new("conflict", format!("failed finalizing upload: {error}"));
    }
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        let folder = destination.parent().unwrap_or(destination);
        return HandlerError::with_details(
            "permission_denied",
            format!(
                "permission denied writing {:?}: the agent's OS user cannot write into {:?}, even though policy allows it; grant that user write and execute permission on the directory or choose a writable destination",
                destination.display(),
                folder.display()
            ),
            Map::from_iter([
                (
                    "path".into(),
                    Value::String(destination.display().to_string()),
                ),
                ("source".into(), Value::String(source.display().to_string())),
            ]),
        );
    }
    HandlerError::new("io_error", format!("failed finalizing upload: {error}"))
}

async fn finalize_single_upload(
    temp: &Path,
    destination: &Path,
    overwrite: bool,
) -> Result<(), HandlerError> {
    let staged = temp.to_owned();
    let target = destination.to_owned();
    let finalize =
        tokio::task::spawn_blocking(move || finalize_staged_upload(&staged, &target, overwrite))
            .await
            .map_err(|error| {
                HandlerError::new(
                    "internal_error",
                    format!("upload finalization task failed: {error}"),
                )
            })?;
    if let Err(error) = finalize {
        let cleanup = match async_fs::remove_file(temp).await {
            Ok(()) => None,
            Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => None,
            Err(cleanup) => Some(cleanup),
        };
        let mut mapped = finalization_error(&error, temp, destination);
        if let Some(cleanup) = cleanup {
            mapped.details.insert(
                "cleanup_error".into(),
                Value::String(format!("failed cleaning staged upload: {cleanup}")),
            );
            let _ = write!(
                mapped.message,
                "; staged-file cleanup also failed: {cleanup}"
            );
        }
        return Err(mapped);
    }
    Ok(())
}

/// # Errors
/// Returns an error when the upload request is invalid, disallowed, cannot be fetched, or cannot be finalized safely.
pub async fn upload_file(policy: &Policy, payload: &Map<String, Value>) -> HandlerResult {
    let target = require_str(payload, "target_path")?;
    let overwrite = payload
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let content = payload.get("content_base64").and_then(Value::as_str);
    let file_url = payload.get("file_url").and_then(Value::as_str);
    if content.is_some() == file_url.is_some() {
        return Err(HandlerError::new(
            "invalid_payload",
            "provide exactly one of 'content_base64' or 'file_url'",
        ));
    }

    let destination = prepare_single_destination(policy, target, overwrite).await?;
    let upload_base = policy.upload_base.clone();
    let staging = tokio::task::spawn_blocking(move || staging::staging_root(&upload_base))
        .await
        .map_err(|e| HandlerError::new("internal_error", format!("staging setup failed: {e}")))?
        .map_err(|e| HandlerError::new("io_error", e.to_string()))?;
    let temp = staging.join(format!("single-{:016x}.upload", rand::random::<u64>()));
    let staged = stage_single_upload(policy, content, file_url, &temp).await;
    let (size, sha256) = match staged {
        Ok(value) => value,
        Err(mut error) => {
            if let Err(cleanup) = async_fs::remove_file(&temp).await
                && cleanup.kind() != std::io::ErrorKind::NotFound
            {
                error.details.insert(
                    "cleanup_error".into(),
                    Value::String(format!("failed cleaning staged upload: {cleanup}")),
                );
            }
            return Err(error);
        }
    };
    finalize_single_upload(&temp, &destination, overwrite).await?;

    Ok(BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("mode".into(), Value::String("single".into())),
        (
            "target_path".into(),
            Value::String(destination.display().to_string()),
        ),
        ("size".into(), Value::from(size)),
        ("sha256".into(), Value::String(sha256)),
        (
            "filename".into(),
            payload.get("filename").cloned().unwrap_or(Value::Null),
        ),
    ]))
}

/// # Errors
/// Returns an error when upload metadata is invalid or the staging area cannot be prepared.
pub fn upload_init(policy: &Policy, payload: &Map<String, Value>) -> HandlerResult {
    let target = require_str(payload, "target_path")?;
    let overwrite = payload
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let total_size = payload
        .get("total_size")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if total_size > MAX_UPLOAD_BYTES {
        return Err(HandlerError::new(
            "file_too_large",
            format!("declared total_size exceeds upload cap of {MAX_UPLOAD_BYTES} bytes"),
        ));
    }
    let land_in_place = payload
        .get("land_in_place")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (destination, landed_in_place) = if land_in_place {
        if let Some(resolved) = policy.resolve_path(target, true) {
            (resolved, true)
        } else {
            (safe_dest(&policy.upload_base, target)?, false)
        }
    } else {
        (safe_dest(&policy.upload_base, target)?, false)
    };
    if destination.exists() && !overwrite {
        return Err(HandlerError::new(
            "conflict",
            format!("a file already exists at {}", destination.display()),
        ));
    }
    let upload_id = valid_upload_id(payload.get("upload_id"))?;
    let dir = upload_dir(policy, &upload_id)?;
    let meta = UploadMeta {
        upload_id: upload_id.clone(),
        target_path: destination.display().to_string(),
        landed_in_place,
        overwrite,
        total_size,
        filename: payload
            .get("filename")
            .and_then(Value::as_str)
            .map(str::to_owned),
    };
    fs::write(
        meta_path(&dir),
        serde_json::to_vec(&meta)
            .map_err(|e| HandlerError::new("internal_error", e.to_string()))?,
    )
    .map_err(|e| HandlerError::new("io_error", format!("failed writing upload metadata: {e}")))?;

    Ok(BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("mode".into(), Value::String("chunked".into())),
        ("upload_id".into(), Value::String(upload_id)),
        (
            "target_path".into(),
            Value::String(destination.display().to_string()),
        ),
        ("total_size".into(), Value::from(total_size)),
    ]))
}

/// # Errors
/// Returns an error when the transfer identifier or chunk is invalid, or the part cannot be written.
pub fn write_transfer_part_at(
    upload_base: &Path,
    upload_id: &str,
    index: u32,
    data: &[u8],
) -> Result<usize, HandlerError> {
    if index >= MAX_CHUNK_INDEX {
        return Err(HandlerError::new(
            "invalid_payload",
            format!("index must be between 0 and {}", MAX_CHUNK_INDEX - 1),
        ));
    }
    let id = valid_upload_id(Some(&Value::String(upload_id.into())))?;
    let root = staging::staging_root(upload_base)
        .map_err(|e| HandlerError::new("io_error", e.to_string()))?;
    let dir = root.join(&id);
    if !meta_path(&dir).exists() {
        return Err(HandlerError::new(
            "not_found",
            format!("upload_id not found: {id}"),
        ));
    }
    let parts = dir.join("parts");
    fs::create_dir_all(&parts)
        .map_err(|e| HandlerError::new("io_error", format!("failed creating parts dir: {e}")))?;
    let part = parts.join(format!("{index:08}.part"));
    fs::write(&part, data)
        .map_err(|e| HandlerError::new("io_error", format!("failed writing transfer part: {e}")))?;
    Ok(data.len())
}

/// # Errors
/// Returns an error when the transfer is invalid, disallowed, or the part cannot be written.
pub fn write_transfer_part(
    policy: &Policy,
    upload_id: &str,
    index: u32,
    data: &[u8],
) -> Result<usize, HandlerError> {
    write_transfer_part_at(&policy.upload_base, upload_id, index, data)
}

/// # Errors
/// Returns an error when the upload chunk payload is invalid or cannot be written.
pub fn upload_chunk(policy: &Policy, payload: &Map<String, Value>) -> HandlerResult {
    let id = require_str(payload, "upload_id")?;
    let index = payload
        .get("index")
        .and_then(Value::as_i64)
        .ok_or_else(|| HandlerError::new("invalid_payload", "index must be int"))?;
    if index < 0 {
        return Err(HandlerError::new("invalid_payload", "index must be >= 0"));
    }
    let index = u32::try_from(index).map_err(|_| {
        HandlerError::new(
            "invalid_payload",
            format!("index must be between 0 and {}", MAX_CHUNK_INDEX - 1),
        )
    })?;
    if index >= MAX_CHUNK_INDEX {
        return Err(HandlerError::new(
            "invalid_payload",
            format!("index must be between 0 and {}", MAX_CHUNK_INDEX - 1),
        ));
    }
    let encoded = require_str(payload, "content_base64")?;
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|e| HandlerError::new("invalid_payload", format!("bad base64: {e}")))?;
    write_transfer_part(policy, id, index, &bytes)?;

    Ok(BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("upload_id".into(), Value::String(id.into())),
        ("index".into(), Value::from(index)),
        ("chunk_size".into(), Value::from(bytes.len() as u64)),
    ]))
}

fn assemble_upload_parts(
    parts: Vec<PathBuf>,
    assembled: &Path,
) -> Result<(u64, String), HandlerError> {
    let mut output = fs::File::create(assembled).map_err(|e| {
        HandlerError::new("io_error", format!("cannot create assembled upload: {e}"))
    })?;
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = vec![0_u8; 1024 * 1024];
    for part in parts {
        let mut input = fs::File::open(&part)
            .map_err(|e| HandlerError::new("io_error", format!("cannot read part: {e}")))?;
        loop {
            let n = input
                .read(&mut buffer)
                .map_err(|e| HandlerError::new("io_error", format!("cannot read part: {e}")))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if total > MAX_UPLOAD_BYTES {
                return Err(HandlerError::new(
                    "file_too_large",
                    "reassembled upload exceeds cap",
                ));
            }
            hasher.update(&buffer[..n]);
            output.write_all(&buffer[..n]).map_err(|e| {
                HandlerError::new("io_error", format!("cannot assemble upload: {e}"))
            })?;
        }
    }
    Ok((total, hex_bytes(hasher.finalize())))
}

fn authorised_persisted_destination(
    policy: &Policy,
    meta: &UploadMeta,
) -> Result<PathBuf, HandlerError> {
    let target = PathBuf::from(&meta.target_path);
    if meta.landed_in_place {
        return policy.resolve_path(&meta.target_path, true).ok_or_else(|| {
            HandlerError::new(
                "path_not_allowed",
                format!(
                    "persisted target_path {} is no longer inside a writable file_ops path",
                    target.display()
                ),
            )
        });
    }

    let base = soft_canonicalize::soft_canonicalize(&policy.upload_base).map_err(|error| {
        HandlerError::new("io_error", format!("failed resolving upload_base: {error}"))
    })?;
    let destination = soft_canonicalize::soft_canonicalize(&target).map_err(|error| {
        HandlerError::new(
            "io_error",
            format!("failed resolving upload target: {error}"),
        )
    })?;
    if destination != base && !destination.starts_with(&base) {
        return Err(HandlerError::new(
            "path_traversal",
            format!(
                "persisted target_path {} is not under upload_base {}",
                target.display(),
                base.display()
            ),
        ));
    }
    Ok(destination)
}

fn finalize_chunked_upload(
    assembled: &Path,
    destination: &Path,
    overwrite: bool,
) -> Result<(), HandlerError> {
    if destination.exists() && !overwrite {
        return Err(HandlerError::new(
            "conflict",
            format!("a file already exists at {}", destination.display()),
        ));
    }
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            HandlerError::new("io_error", format!("cannot create destination parent: {e}"))
        })?;
    }
    finalize_staged_upload(assembled, destination, overwrite)
        .map_err(|error| finalization_error(&error, assembled, destination))
}

fn validated_upload_parts(dir: &Path) -> Result<Vec<PathBuf>, HandlerError> {
    let mut indexed_parts = Vec::new();
    for entry in fs::read_dir(dir.join("parts")).map_err(|error| {
        HandlerError::new(
            "invalid_state",
            format!("cannot read upload parts: {error}"),
        )
    })? {
        let entry = entry.map_err(|error| {
            HandlerError::new(
                "invalid_state",
                format!("cannot read upload part entry: {error}"),
            )
        })?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("part") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            return Err(HandlerError::new(
                "invalid_state",
                "unexpected files among the upload chunks",
            ));
        };
        let index = stem.parse::<u32>().map_err(|_| {
            HandlerError::new("invalid_state", "unexpected files among the upload chunks")
        })?;
        if index >= MAX_CHUNK_INDEX || stem != format!("{index:08}") {
            return Err(HandlerError::new(
                "invalid_state",
                "unexpected files among the upload chunks",
            ));
        }
        indexed_parts.push((index, path));
    }
    indexed_parts.sort_unstable_by_key(|(index, _)| *index);
    if indexed_parts.is_empty() {
        return Err(HandlerError::new("invalid_state", "no chunks uploaded"));
    }
    require_contiguous_parts(&indexed_parts)?;
    Ok(indexed_parts.into_iter().map(|(_, path)| path).collect())
}

fn require_contiguous_parts(indexed_parts: &[(u32, PathBuf)]) -> Result<(), HandlerError> {
    let mut missing = Vec::new();
    let mut expected = 0_u32;
    for (index, _) in indexed_parts {
        while expected < *index && missing.len() < 100 {
            missing.push(expected);
            expected = expected.saturating_add(1);
        }
        if missing.len() >= 100 {
            break;
        }
        expected = index.saturating_add(1);
    }
    if missing.is_empty() {
        return Ok(());
    }
    let shown = missing.iter().take(20).copied().collect::<Vec<_>>();
    Err(HandlerError::with_details(
        "incomplete_upload",
        format!("chunks must be numbered 0..N-1 with none missing; missing: {shown:?}"),
        Map::from_iter([(
            "missing".into(),
            Value::Array(missing.into_iter().map(Value::from).collect()),
        )]),
    ))
}

fn validate_completed_upload(
    meta: &UploadMeta,
    payload: &Map<String, Value>,
    total: u64,
    sha256: &str,
) -> Result<(), HandlerError> {
    if meta.total_size != 0 && meta.total_size != total {
        return Err(HandlerError::new(
            "size_mismatch",
            format!("expected {}, got {total}", meta.total_size),
        ));
    }
    let Some(expected) = payload.get("sha256").and_then(Value::as_str) else {
        return Ok(());
    };
    let expected = expected.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(HandlerError::new(
            "invalid_sha256",
            "expected a 64-character hexadecimal SHA-256 digest",
        ));
    }
    if expected != sha256 {
        return Err(HandlerError::new(
            "checksum_mismatch",
            format!("sha256 mismatch: assembled={sha256}, expected={expected}"),
        ));
    }
    Ok(())
}

/// # Errors
/// Returns an error when the staged upload cannot be validated or finalized safely.
pub fn upload_complete(policy: &Policy, payload: &Map<String, Value>) -> HandlerResult {
    let id = require_str(payload, "upload_id")?;
    let id = valid_upload_id(Some(&Value::String(id.into())))?;
    let dir = upload_dir(policy, &id)?;
    let meta_bytes = fs::read(meta_path(&dir))
        .map_err(|_| HandlerError::new("not_found", format!("upload_id not found: {id}")))?;
    let meta: UploadMeta = serde_json::from_slice(&meta_bytes)
        .map_err(|e| HandlerError::new("invalid_state", format!("bad upload metadata: {e}")))?;

    let parts = validated_upload_parts(&dir)?;
    let assembled = dir.join("assembled.bin");
    let (total, sha256) = assemble_upload_parts(parts, &assembled)?;
    validate_completed_upload(&meta, payload, total, &sha256)?;

    let destination = authorised_persisted_destination(policy, &meta)?;
    finalize_chunked_upload(&assembled, &destination, meta.overwrite)?;
    let cleanup_warning = match fs::remove_dir_all(&dir) {
        Ok(()) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            let message = format!(
                "upload committed but session cleanup failed for {}: {error}",
                dir.display()
            );
            tracing::warn!(%message);
            Some(message)
        }
    };

    let mut result = BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("mode".into(), Value::String("chunked".into())),
        ("upload_id".into(), Value::String(id)),
        (
            "target_path".into(),
            Value::String(destination.display().to_string()),
        ),
        ("size".into(), Value::from(total)),
        ("sha256".into(), Value::String(sha256)),
        (
            "filename".into(),
            meta.filename.map_or(Value::Null, Value::String),
        ),
    ]);
    if let Some(warning) = cleanup_warning {
        result.insert("cleanup_warning".into(), Value::String(warning));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestError as _, TestResult, TestValue as _};
    use tempfile::tempdir;

    fn policy(root: &Path) -> Policy {
        Policy {
            upload_base: root.to_owned(),
            ..Policy::default()
        }
    }

    #[test]
    fn chunk_index_cap_applies_to_shared_binary_write_path() -> TestResult {
        let dir = tempdir().test_value()?;
        let policy = policy(dir.path());
        let upload_id = "0011223344556677";
        upload_init(
            &policy,
            &Map::from_iter([
                ("upload_id".into(), Value::String(upload_id.into())),
                ("target_path".into(), Value::String("x.bin".into())),
            ]),
        )
        .test_value()?;
        write_transfer_part_at(&policy.upload_base, upload_id, MAX_CHUNK_INDEX - 1, b"x")
            .test_value()?;
        let error = write_transfer_part_at(&policy.upload_base, upload_id, MAX_CHUNK_INDEX, b"x")
            .test_error()?;
        assert_eq!(error.code, "invalid_payload");
        Ok(())
    }

    #[test]
    fn upload_complete_reports_gaps_without_allocating_to_largest_index() -> TestResult {
        let dir = tempdir().test_value()?;
        let policy = policy(dir.path());
        let upload_id = "8899aabbccddeeff";
        upload_init(
            &policy,
            &Map::from_iter([
                ("upload_id".into(), Value::String(upload_id.into())),
                ("target_path".into(), Value::String("x.bin".into())),
            ]),
        )
        .test_value()?;
        write_transfer_part(&policy, upload_id, 0, b"a").test_value()?;
        write_transfer_part(&policy, upload_id, MAX_CHUNK_INDEX - 1, b"z").test_value()?;
        let error = upload_complete(
            &policy,
            &Map::from_iter([("upload_id".into(), Value::String(upload_id.into()))]),
        )
        .test_error()?;
        assert_eq!(error.code, "incomplete_upload");
        assert_eq!(error.details["missing"].as_array().map(Vec::len), Some(100));
        assert_eq!(error.details["missing"][0], 1);
        assert_eq!(error.details["missing"][99], 100);
        Ok(())
    }

    #[test]
    fn legacy_json_chunk_index_must_fit_binary_protocol_width() -> TestResult {
        let dir = tempdir().test_value()?;
        let policy = policy(dir.path());
        let init = upload_init(
            &policy,
            &Map::from_iter([
                ("target_path".into(), Value::String("x.bin".into())),
                ("total_size".into(), Value::from(1)),
            ]),
        )
        .test_value()?;
        let id = init["upload_id"].as_str().test_value()?;
        let error = upload_chunk(
            &policy,
            &Map::from_iter([
                ("upload_id".into(), Value::String(id.into())),
                ("index".into(), Value::from(u64::from(u32::MAX) + 1)),
                (
                    "content_base64".into(),
                    Value::String(STANDARD.encode(b"x")),
                ),
            ]),
        )
        .test_error()?;
        assert_eq!(error.code, "invalid_payload");

        Ok(())
    }

    #[test]
    fn chunked_upload_reassembles_and_verifies_case_insensitive_hash() -> TestResult {
        let dir = tempdir().test_value()?;
        let policy = policy(dir.path());
        let init = upload_init(
            &policy,
            &Map::from_iter([
                ("target_path".into(), Value::String("nested/x.bin".into())),
                ("total_size".into(), Value::from(6)),
            ]),
        )
        .test_value()?;
        let id = init["upload_id"].as_str().test_value()?;
        for (index, bytes) in [(0, b"abc".as_slice()), (1, b"def".as_slice())] {
            upload_chunk(
                &policy,
                &Map::from_iter([
                    ("upload_id".into(), Value::String(id.into())),
                    ("index".into(), Value::from(index)),
                    (
                        "content_base64".into(),
                        Value::String(STANDARD.encode(bytes)),
                    ),
                ]),
            )
            .test_value()?;
        }
        let expected = hash_bytes(b"abcdef").to_ascii_uppercase();
        let done = upload_complete(
            &policy,
            &Map::from_iter([
                ("upload_id".into(), Value::String(id.into())),
                ("sha256".into(), Value::String(expected)),
            ]),
        )
        .test_value()?;
        assert_eq!(done["size"], 6);
        assert_eq!(
            fs::read(dir.path().join("nested/x.bin")).test_value()?,
            b"abcdef"
        );

        Ok(())
    }

    fn landing_policy(
        upload_base: &Path,
        entries: Vec<(PathBuf, crate::policy::FileAccess)>,
    ) -> Policy {
        Policy {
            upload_base: upload_base.to_owned(),
            file_ops_paths: entries
                .into_iter()
                .map(|(path, access)| crate::policy::FileOpsPath { path, access })
                .collect(),
            ..Policy::default()
        }
    }

    fn upload_meta(policy: &Policy, init: &BTreeMap<String, Value>) -> TestResult<UploadMeta> {
        let id = init["upload_id"].as_str().test_value()?;
        let dir = upload_dir(policy, id).test_value()?;
        let bytes = fs::read(meta_path(&dir)).test_value()?;
        serde_json::from_slice(&bytes).test_value()
    }

    #[test]
    fn land_in_place_under_rw_path() -> TestResult {
        let uploads = tempdir().test_value()?;
        let workspace = tempdir().test_value()?;
        let target = workspace.path().join("canary.txt");
        let policy = landing_policy(
            uploads.path(),
            vec![(
                workspace.path().to_owned(),
                crate::policy::FileAccess::ReadWrite,
            )],
        );
        let init = upload_init(
            &policy,
            &Map::from_iter([
                (
                    "target_path".into(),
                    Value::String(target.display().to_string()),
                ),
                ("total_size".into(), Value::from(10)),
                ("land_in_place".into(), Value::Bool(true)),
            ]),
        )
        .test_value()?;
        let meta = upload_meta(&policy, &init)?;
        assert!(meta.landed_in_place);
        assert_eq!(
            PathBuf::from(meta.target_path),
            soft_canonicalize::soft_canonicalize(&target).test_value()?
        );

        Ok(())
    }

    #[test]
    fn land_in_place_outside_rw_falls_back_to_staging() -> TestResult {
        let uploads = tempdir().test_value()?;
        let workspace = tempdir().test_value()?;
        let elsewhere = tempdir().test_value()?;
        let target = elsewhere.path().join("x.txt");
        let policy = landing_policy(
            uploads.path(),
            vec![(
                workspace.path().to_owned(),
                crate::policy::FileAccess::ReadWrite,
            )],
        );
        let init = upload_init(
            &policy,
            &Map::from_iter([
                (
                    "target_path".into(),
                    Value::String(target.display().to_string()),
                ),
                ("land_in_place".into(), Value::Bool(true)),
            ]),
        )
        .test_value()?;
        let meta = upload_meta(&policy, &init)?;
        assert!(!meta.landed_in_place);
        assert!(
            PathBuf::from(meta.target_path)
                .starts_with(soft_canonicalize::soft_canonicalize(uploads.path()).test_value()?)
        );

        Ok(())
    }

    #[test]
    fn land_in_place_is_opt_in_even_under_rw_path() -> TestResult {
        let uploads = tempdir().test_value()?;
        let workspace = tempdir().test_value()?;
        let target = workspace.path().join("default-staged.txt");
        let policy = landing_policy(
            uploads.path(),
            vec![(
                workspace.path().to_owned(),
                crate::policy::FileAccess::ReadWrite,
            )],
        );
        let init = upload_init(
            &policy,
            &Map::from_iter([(
                "target_path".into(),
                Value::String(target.display().to_string()),
            )]),
        )
        .test_value()?;
        let meta = upload_meta(&policy, &init)?;
        assert!(!meta.landed_in_place);
        assert!(
            PathBuf::from(meta.target_path)
                .starts_with(soft_canonicalize::soft_canonicalize(uploads.path()).test_value()?)
        );

        Ok(())
    }

    #[test]
    fn read_only_path_does_not_land_in_place() -> TestResult {
        let uploads = tempdir().test_value()?;
        let readonly = tempdir().test_value()?;
        let target = readonly.path().join("z.txt");
        let policy = landing_policy(
            uploads.path(),
            vec![(readonly.path().to_owned(), crate::policy::FileAccess::Read)],
        );
        let init = upload_init(
            &policy,
            &Map::from_iter([
                (
                    "target_path".into(),
                    Value::String(target.display().to_string()),
                ),
                ("land_in_place".into(), Value::Bool(true)),
            ]),
        )
        .test_value()?;
        let meta = upload_meta(&policy, &init)?;
        assert!(!meta.landed_in_place);
        assert!(
            PathBuf::from(meta.target_path)
                .starts_with(soft_canonicalize::soft_canonicalize(uploads.path()).test_value()?)
        );

        Ok(())
    }

    #[test]
    fn land_in_place_traversal_outside_rw_is_still_refused() -> TestResult {
        let uploads = tempdir().test_value()?;
        let workspace = tempdir().test_value()?;
        let policy = landing_policy(
            uploads.path(),
            vec![(
                workspace.path().to_owned(),
                crate::policy::FileAccess::ReadWrite,
            )],
        );
        let error = upload_init(
            &policy,
            &Map::from_iter([
                (
                    "target_path".into(),
                    Value::String("../../etc/passwd".into()),
                ),
                ("land_in_place".into(), Value::Bool(true)),
            ]),
        )
        .test_error()?;
        assert_eq!(error.code, "path_traversal");

        Ok(())
    }

    #[test]
    fn absolute_staging_target_is_rooted_under_upload_base() -> TestResult {
        let uploads = tempdir().test_value()?;
        let policy = policy(uploads.path());
        let init = upload_init(
            &policy,
            &Map::from_iter([(
                "target_path".into(),
                Value::String("/srv/elsewhere/x.txt".into()),
            )]),
        )
        .test_value()?;
        let meta = upload_meta(&policy, &init)?;
        assert!(!meta.landed_in_place);
        assert_eq!(
            PathBuf::from(meta.target_path),
            soft_canonicalize::soft_canonicalize(uploads.path().join("srv/elsewhere/x.txt"))
                .test_value()?
        );

        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_absolute_target_is_staged_under_upload_root() -> TestResult {
        let uploads = tempdir().test_value()?;
        let elsewhere = tempdir().test_value()?;
        let absolute = elsewhere.path().join("example.txt");
        let resolved = safe_dest(uploads.path(), &absolute.display().to_string()).test_value()?;
        assert!(
            resolved
                .starts_with(soft_canonicalize::soft_canonicalize(uploads.path()).test_value()?)
        );
        assert_eq!(
            resolved.file_name().and_then(|name| name.to_str()),
            Some("example.txt")
        );
        let attempt = format!("{}\\..\\escape", absolute.display());
        assert_eq!(
            safe_dest(uploads.path(), &attempt).test_error()?.code,
            "path_traversal"
        );
        Ok(())
    }

    #[test]
    fn upload_target_cannot_escape_upload_base() -> TestResult {
        let dir = tempdir().test_value()?;
        let error = upload_init(
            &policy(dir.path()),
            &Map::from_iter([("target_path".into(), Value::String("../escape".into()))]),
        )
        .test_error()?;
        assert_eq!(error.code, "path_traversal");

        Ok(())
    }

    #[test]
    fn refused_upload_finalization_names_destination_not_staging_file() {
        let source = Path::new("/var/lib/sentinelx/uploads/.sentinelx_uploads/abc/assembled.bin");
        let destination = Path::new("/home/alex/Downloads/ci.tar.gz");
        let error = finalization_error(
            &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            source,
            destination,
        );

        assert_eq!(error.code, "permission_denied");
        assert!(error.message.contains("/home/alex/Downloads/ci.tar.gz"));
        assert!(error.message.contains("/home/alex/Downloads"));
        assert!(!error.message.contains("assembled.bin"));
        assert_eq!(error.details["path"], destination.display().to_string());
        assert_eq!(error.details["source"], source.display().to_string());
    }

    #[tokio::test]
    async fn single_upload_finalize_failure_cleans_staged_file() -> TestResult {
        let dir = tempdir().test_value()?;
        let policy = policy(dir.path());
        fs::create_dir(dir.path().join("target-dir")).test_value()?;

        let error = upload_file(
            &policy,
            &Map::from_iter([
                ("target_path".into(), Value::String("target-dir".into())),
                ("overwrite".into(), Value::Bool(true)),
                (
                    "content_base64".into(),
                    Value::String(STANDARD.encode(b"payload")),
                ),
            ]),
        )
        .await
        .test_error()?;
        #[cfg(unix)]
        assert_eq!(error.code, "io_error");
        #[cfg(windows)]
        assert_eq!(error.code, "permission_denied");

        let staging = dir.path().join(crate::staging::STAGING_DIRNAME);
        let leaked = fs::read_dir(staging)
            .test_value()?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".upload"))
            .collect::<Vec<_>>();
        assert!(leaked.is_empty(), "failed upload leaked staged file");

        Ok(())
    }
}
