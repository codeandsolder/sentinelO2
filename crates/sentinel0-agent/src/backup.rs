//! Durable, collision-safe recovery copies for destructive file operations.

use crate::{
    fsutil::{copy_entry, rename_no_replace, sync_parent},
    handler_error::HandlerError,
};
use flate2::{Compression, write::GzEncoder};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use time::UtcDateTime;

#[derive(Clone, Copy)]
pub(crate) enum BackupFormat {
    Entry,
    DirectoryArchive,
}

impl BackupFormat {
    fn create(self, source: &Path, staged: &Path) -> io::Result<()> {
        match self {
            Self::Entry => copy_entry(source, staged),
            Self::DirectoryArchive => {
                let file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(staged)?;
                let encoder = GzEncoder::new(file, Compression::default());
                let mut tar = tar::Builder::new(encoder);
                tar.follow_symlinks(false);
                tar.append_dir_all(source.file_name().unwrap_or_default(), source)?;
                tar.into_inner()?.finish()?.sync_all()
            }
        }
    }

    const fn suffix(self) -> &'static str {
        match self {
            Self::Entry => "",
            Self::DirectoryArchive => ".tar.gz",
        }
    }

    const fn fallback_name(self) -> &'static str {
        match self {
            Self::Entry => "file",
            Self::DirectoryArchive => "dir",
        }
    }
}

/// Write to an exclusively owned staging directory, then publish the complete
/// recovery copy without replacing an existing entry. A failed publication must
/// never remove an existing backup, even if its name happens to collide.
fn publish_backup(source: &Path, destination: &Path, format: BackupFormat) -> io::Result<()> {
    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    let staging = tempfile::Builder::new()
        .prefix(".sentinel-backup-")
        .tempdir_in(parent)?;
    let staged = staging.path().join("backup");
    let result = format
        .create(source, &staged)
        .and_then(|()| rename_no_replace(&staged, destination))
        .and_then(|()| sync_parent(destination));
    // Only the private staging directory belongs to this invocation. In
    // particular, never unlink the destination on an exclusive-rename error.
    match (result, staging.close()) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(cleanup)) => {
            tracing::warn!(%cleanup, "backup committed but temporary directory cleanup failed");
            Ok(())
        }
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(cleanup)) => Err(io::Error::new(
            error.kind(),
            format!("{error}; partial backup cleanup also failed: {cleanup}"),
        )),
    }
}

pub(crate) fn create_backup(
    source: &Path,
    directory: Option<&Path>,
    format: BackupFormat,
) -> Result<PathBuf, HandlerError> {
    let parent = directory.unwrap_or_else(|| source.parent().unwrap_or_else(|| Path::new(".")));
    let name = source
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(format.fallback_name());
    let stamp = sentinel0_proto::clock::backup_stamp(UtcDateTime::now());
    let nonce = rand::random::<u64>();
    let destination = parent.join(format!(
        "{name}.bak.{stamp}-{nonce:016x}{}",
        format.suffix()
    ));
    let result = (|| {
        if directory.is_some() {
            fs::create_dir_all(parent)?;
        }
        publish_backup(source, &destination, format)
    })();
    result.map_err(|error: io::Error| {
        HandlerError::new("backup_failed", format!("backup failed: {error}"))
    })?;
    Ok(destination)
}

pub(crate) fn is_own_backup(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some((_, suffix)) = name.rsplit_once(".bak.") else {
        return false;
    };
    let stamp = suffix.strip_suffix(".tar.gz").unwrap_or(suffix);

    // Legacy SentinelX backups were timestamp-only. Hardened backups append a
    // 16-hex random nonce so create_new() can guarantee collision safety.
    let timestamp = if stamp.len() >= 17 {
        let split = stamp.len() - 17;
        let bytes = stamp.as_bytes();
        if bytes[split] == b'-' && bytes[split + 1..].iter().all(u8::is_ascii_hexdigit) {
            &stamp[..split]
        } else {
            stamp
        }
    } else {
        stamp
    };
    let bytes = timestamp.as_bytes();

    if bytes.len() != 15 && bytes.len() != 22 {
        return false;
    }
    if bytes[8] != b'-' {
        return false;
    }
    if bytes.len() == 22 && bytes[15] != b'.' {
        return false;
    }

    bytes.iter().enumerate().all(|(index, byte)| {
        index == 8 || (bytes.len() == 22 && index == 15) || byte.is_ascii_digit()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestError as _, TestResult, TestValue as _};

    #[test]
    fn backup_collision_preserves_existing_recovery_copy() -> TestResult {
        let root = tempfile::tempdir().test_value()?;
        let source = root.path().join("source");
        fs::write(&source, b"current").test_value()?;
        let directory = root.path().join("directory");
        fs::create_dir(&directory).test_value()?;
        fs::write(directory.join("child"), b"child").test_value()?;
        for (input, format) in [
            (&source, BackupFormat::Entry),
            (&directory, BackupFormat::DirectoryArchive),
        ] {
            let destination = root.path().join("existing");
            fs::write(&destination, b"previous").test_value()?;
            let error = publish_backup(input, &destination, format).test_error()?;
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read(&destination).test_value()?, b"previous");
            assert!(input.exists());
        }
        assert_eq!(fs::read_dir(root.path()).test_value()?.count(), 3);
        Ok(())
    }

    #[test]
    fn missing_backup_source_never_publishes_partial_file() -> TestResult {
        let root = tempfile::tempdir().test_value()?;
        let missing = root.path().join("missing");
        let target = root.path().join("backup");
        for format in [BackupFormat::Entry, BackupFormat::DirectoryArchive] {
            assert!(publish_backup(&missing, &target, format).is_err());
            assert!(!target.exists());
        }
        assert_eq!(fs::read_dir(root.path()).test_value()?.count(), 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn backup_preserves_relative_symlink_entry() -> TestResult {
        let root = tempfile::tempdir().test_value()?;
        let original = root.path().join("link");
        std::os::unix::fs::symlink("missing-target", &original).test_value()?;
        let backup = create_backup(&original, None, BackupFormat::Entry).test_value()?;
        assert_eq!(
            fs::read_link(backup).test_value()?,
            Path::new("missing-target")
        );
        Ok(())
    }
}
