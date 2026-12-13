use std::{
    fs,
    path::{Path, PathBuf},
};
use tracing::warn;

pub const STAGING_DIRNAME: &str = ".sentinelx_uploads";

pub(crate) fn random_upload_id() -> String {
    format!("{:032x}", rand::random::<u128>())
}

/// Create the validated session directory and any required child directory.
/// The caller owns validation of its session identifier.
pub(crate) fn upload_session_dir(
    upload_base: &Path,
    name: &str,
    child: Option<&str>,
) -> Result<PathBuf, crate::handler_error::HandlerError> {
    use crate::handler_error::HandlerError;
    let dir = staging_root(upload_base)
        .map_err(|e| HandlerError::new("io_error", e.to_string()))?
        .join(name);
    let required = child.map_or_else(|| dir.clone(), |child| dir.join(child));
    fs::create_dir_all(required)
        .map_err(|e| HandlerError::new("io_error", format!("failed creating upload dir: {e}")))?;
    Ok(dir)
}

fn writable_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    tempfile::Builder::new()
        .prefix(".write-probe-")
        .tempfile_in(path)?;
    Ok(())
}

#[must_use = "the returned path identifies the fallback staging root"]
pub fn fallback_root() -> PathBuf {
    std::env::temp_dir()
        .join("sentinelx-staging")
        .join(STAGING_DIRNAME)
}

/// # Errors
/// Returns an I/O error when a usable staging directory cannot be created or resolved.
pub fn staging_root(upload_base: &Path) -> std::io::Result<PathBuf> {
    let primary = upload_base.join(STAGING_DIRNAME);
    match writable_dir(&primary) {
        Ok(()) => Ok(primary),
        Err(primary_error) => {
            let fallback = fallback_root();
            writable_dir(&fallback).map_err(|fallback_error| {
                std::io::Error::other(format!(
                    "no writable staging directory: {} ({primary_error}) and {} ({fallback_error})",
                    primary.display(),
                    fallback.display()
                ))
            })?;
            warn!(
                primary = %primary.display(),
                fallback = %fallback.display(),
                error = %primary_error,
                "configured staging root is unusable; using temporary fallback"
            );
            Ok(fallback)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestResult, TestValue as _};
    use tempfile::tempdir;

    #[test]
    fn configured_upload_base_gets_hidden_staging_child() -> TestResult {
        let dir = tempdir().test_value()?;
        let root = staging_root(dir.path()).test_value()?;
        assert_eq!(root, dir.path().join(STAGING_DIRNAME));
        assert!(root.is_dir());

        Ok(())
    }
}
