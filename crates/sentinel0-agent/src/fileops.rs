use crate::{
    handler_error::{HandlerError, HandlerResult, require_str},
    policy::Policy,
};
use glob::Pattern;
use grep_matcher::Matcher;
use grep_regex::{RegexMatcher, RegexMatcherBuilder};
use grep_searcher::{BinaryDetection, Searcher, SearcherBuilder, sinks::Bytes};
use serde_json::{Map, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Seek},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};
use walkdir::WalkDir;

const PROBE: usize = 8192;
const PREVIEW_CHARS: usize = 200;
const MAX_SEARCH_ERRORS: usize = 32;
const UNREADABLE_CAP: usize = 50;
pub(crate) const FILEOPS_TIME_BUDGET: Duration = Duration::from_secs(50);
const NOT_STARTED_NOTE: &str = "Other scans kept every scan worker busy until the time budget ran out, so this one did not start. Retry it, or narrow the path or glob.";
const SKIP_DIRS: &[&str] = &[
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "target",
];
const SKIP_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "pdf", "zip", "gz", "xz", "bz2", "7z", "tar", "so", "dll",
    "dylib", "exe", "bin", "woff", "woff2", "ttf", "otf", "class", "jar",
];

fn mtime(modified: io::Result<SystemTime>) -> Option<String> {
    let dt = sentinel0_proto::clock::from_system_time(modified.ok()?)?;
    Some(sentinel0_proto::clock::timestamp(
        dt,
        sentinel0_proto::clock::UtcSuffix::Compact,
        false,
    ))
}

fn kind(meta: &walkdir::Metadata) -> &'static str {
    let ty = meta.file_type();
    if ty.is_dir() {
        "dir"
    } else if ty.is_file() {
        "file"
    } else if ty.is_symlink() {
        "symlink"
    } else {
        "other"
    }
}

fn resolve(policy: &Policy, raw: &str) -> Result<PathBuf, HandlerError> {
    policy.resolve_path(raw, false).ok_or_else(|| {
        HandlerError::new(
            "path_not_allowed",
            format!("path {raw:?} is outside file_ops.paths"),
        )
    })
}

fn access_error(raw: &str, error: &std::io::Error) -> HandlerError {
    match error.kind() {
        std::io::ErrorKind::NotFound => {
            HandlerError::new("not_found", format!("path does not exist: {raw:?}"))
        }
        std::io::ErrorKind::PermissionDenied => HandlerError::new(
            "permission_denied",
            format!("cannot access {raw:?}: {error}"),
        ),
        _ => HandlerError::new("io_error", format!("cannot access {raw:?}: {error}")),
    }
}

fn cannot_list_error(raw: &str) -> HandlerError {
    HandlerError::new(
        "permission_denied",
        format!(
            "cannot list {raw:?}: the agent OS user can reach this directory but cannot read its contents, so they are unknown (not empty); read/list/search never use sudo"
        ),
    )
}

fn partial_note(dirs: usize, items: u64, item_word: &str, absence: &str) -> String {
    let mut parts = Vec::new();
    if dirs != 0 {
        parts.push(format!(
            "{dirs} director{} (see unreadable_dirs)",
            if dirs == 1 { "y" } else { "ies" }
        ));
    }
    if items != 0 {
        parts.push(format!(
            "{items} {item_word}{}",
            if items == 1 { "" } else { "s" }
        ));
    }
    format!(
        "Partial result: the agent OS user could not read {}. {absence} Grant read+execute to the agent user to see everything.",
        parts.join(" and ")
    )
}

fn record_unreadable_dir(root: &Path, path: &Path, dirs: &mut Vec<String>, count: &mut u64) {
    let relative = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned();
    if relative.is_empty() || dirs.contains(&relative) {
        return;
    }
    *count = count.saturating_add(1);
    if dirs.len() < UNREADABLE_CAP {
        dirs.push(relative);
    }
}

fn append_note(result: &mut BTreeMap<String, Value>, note: &str) {
    let combined = result
        .get("note")
        .and_then(Value::as_str)
        .map_or_else(|| note.to_owned(), |existing| format!("{existing} {note}"));
    result.insert("note".into(), Value::String(combined));
}

/// Attach incomplete-scan context without conflating unreadable entries
/// with the independent result-count and time truncation limits.
fn append_partial_access(
    result: &mut BTreeMap<String, Value>,
    unreadable_dirs: &[String],
    unreadable_dir_count: u64,
    uninspectable: u64,
    item_word: &str,
    absence: &str,
) {
    if unreadable_dir_count == 0 && uninspectable == 0 {
        return;
    }
    result.insert("partial".into(), Value::Bool(true));
    if !unreadable_dirs.is_empty() {
        result.insert(
            "unreadable_dirs".into(),
            Value::Array(unreadable_dirs.iter().cloned().map(Value::String).collect()),
        );
    }
    append_note(
        result,
        &partial_note(
            usize::try_from(unreadable_dir_count).unwrap_or(usize::MAX),
            uninspectable,
            item_word,
            absence,
        ),
    );
}

fn record_search_error(
    errors: &mut Vec<Value>,
    count: &mut u64,
    file: Option<&Path>,
    message: impl Into<String>,
) {
    *count = count.saturating_add(1);
    if errors.len() >= MAX_SEARCH_ERRORS {
        return;
    }
    let mut error = Map::from_iter([("error".into(), Value::String(message.into()))]);
    if let Some(file) = file {
        error.insert("file".into(), Value::String(file.display().to_string()));
    }
    errors.push(Value::Object(error));
}

fn line_count(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.lines().count()
    }
}

fn clip(mut text: String, cap: usize) -> String {
    text.truncate(text.floor_char_boundary(cap));
    text
}

fn parse_range(
    payload: &Map<String, Value>,
) -> Result<Option<(usize, Option<usize>)>, HandlerError> {
    let Some(value) = payload.get("view_range") else {
        return Ok(None);
    };
    let Some(items) = value.as_array() else {
        return Err(HandlerError::new(
            "invalid_payload",
            "view_range must be [start, end]",
        ));
    };
    if items.len() != 2 {
        return Err(HandlerError::new(
            "invalid_payload",
            "view_range must be [start, end]",
        ));
    }
    let Some(start_raw) = items[0].as_i64() else {
        return Err(HandlerError::new(
            "invalid_payload",
            "view_range values must be integers",
        ));
    };
    let Some(end_raw) = items[1].as_i64() else {
        return Err(HandlerError::new(
            "invalid_payload",
            "view_range values must be integers",
        ));
    };
    let start = usize::try_from(start_raw.max(1)).unwrap_or(1);
    let end = if end_raw == -1 {
        None
    } else {
        Some(usize::try_from(end_raw.max(start_raw.max(1))).unwrap_or(start))
    };
    Ok(Some((start, end)))
}

type ScanResult = (String, usize, bool, bool, usize);

const SCAN_SAW_ANY: u8 = 1 << 0;
const SCAN_LAST_NEWLINE: u8 = 1 << 1;
const SCAN_TRUNCATED: u8 = 1 << 2;
const SCAN_STOPPED_EARLY: u8 = 1 << 3;

/// Shared line selection and bounded capture for ASCII-compatible code units.
/// Decoding and the UTF-16 BOM belong to the encoding adapters, not this state.
struct LineScan<Unit> {
    units: Vec<Unit>,
    start: usize,
    end: Option<usize>,
    cap: usize,
    line: usize,
    last_selected: usize,
    flags: u8,
}

impl<Unit: Copy + Eq + From<u8>> LineScan<Unit> {
    fn new(start: usize, end: Option<usize>, cap: usize) -> Self {
        Self {
            units: Vec::with_capacity(cap.min(64 * 1024)),
            start,
            end,
            cap,
            line: 1,
            last_selected: start.saturating_sub(1),
            flags: 0,
        }
    }

    const fn flag(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    const fn set_flag(&mut self, flag: u8, enabled: bool) {
        if enabled {
            self.flags |= flag;
        } else {
            self.flags &= !flag;
        }
    }

    fn selected(&self, line: usize) -> bool {
        line >= self.start && self.end.is_none_or(|last| line <= last)
    }

    fn push_selected(&mut self, unit: Unit) -> bool {
        if self.units.len() >= self.cap {
            self.flags |= SCAN_TRUNCATED | SCAN_STOPPED_EARLY;
            true
        } else {
            self.units.push(unit);
            false
        }
    }

    fn push_unit(&mut self, unit: Unit) -> bool {
        let newline = unit == Unit::from(b'\n');
        self.set_flag(SCAN_SAW_ANY, true);
        self.set_flag(SCAN_LAST_NEWLINE, newline);
        let selected = self.selected(self.line);
        if selected {
            self.last_selected = self.line;
        }

        if newline {
            let next = self.line.saturating_add(1);
            if selected && self.selected(next) && self.push_selected(unit) {
                return true;
            }
            if self.end.is_some_and(|last| self.line >= last) {
                self.set_flag(SCAN_STOPPED_EARLY, true);
                return true;
            }
            self.line = next;
            false
        } else {
            selected && self.push_selected(unit)
        }
    }

    fn finish(self, decode: impl FnOnce(&[Unit]) -> String) -> ScanResult {
        let stopped_early = self.flag(SCAN_STOPPED_EARLY);
        let total_lines = if !self.flag(SCAN_SAW_ANY) {
            0
        } else if stopped_early {
            self.line
        } else if self.flag(SCAN_LAST_NEWLINE) {
            self.line.saturating_sub(1)
        } else {
            self.line
        };
        let content = decode(&self.units);
        let before = content.len();
        let content = clip(content, self.cap);
        let truncated = self.flag(SCAN_TRUNCATED) || content.len() < before;
        (
            content,
            total_lines,
            !stopped_early,
            truncated,
            self.last_selected,
        )
    }
}

fn scan_chunks(path: &Path, mut consume: impl FnMut(&[u8]) -> bool) -> Result<(), HandlerError> {
    let read_error = |e| HandlerError::new("io_error", format!("failed to read file: {e}"));
    let mut file = fs::File::open(path).map_err(read_error)?;
    let mut buf = [0_u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(read_error)?;
        if n == 0 || consume(&buf[..n]) {
            return Ok(());
        }
    }
}

fn scan_utf8(
    path: &Path,
    start: usize,
    end: Option<usize>,
    cap: usize,
) -> Result<ScanResult, HandlerError> {
    let mut state = LineScan::new(start, end, cap);
    scan_chunks(path, |chunk| {
        chunk.iter().copied().any(|unit| state.push_unit(unit))
    })?;
    Ok(state.finish(|units| String::from_utf8_lossy(units).into_owned()))
}

const fn utf16_unit(pair: [u8; 2], little_endian: bool) -> u16 {
    if little_endian {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    }
}

fn scan_utf16(
    path: &Path,
    start: usize,
    end: Option<usize>,
    cap: usize,
    little_endian: bool,
) -> Result<ScanResult, HandlerError> {
    let mut carry: Option<u8> = None;
    let mut first_unit = true;
    let mut state = LineScan::new(start, end, cap);
    let mut consume_unit = |pair| {
        let unit = utf16_unit(pair, little_endian);
        if std::mem::take(&mut first_unit) && unit == 0xfeff {
            false
        } else {
            state.push_unit(unit)
        }
    };
    scan_chunks(path, |mut chunk| {
        if let Some(first) = carry.take()
            && let Some((&second, remaining)) = chunk.split_first()
        {
            chunk = remaining;
            if consume_unit([first, second]) {
                return true;
            }
        }
        let (pairs, remainder) = chunk.as_chunks::<2>();
        carry = remainder.first().copied();
        pairs.iter().copied().any(&mut consume_unit)
    })?;
    Ok(state.finish(String::from_utf16_lossy))
}

/// # Errors
/// Returns an error when the path is invalid, disallowed, unreadable, or the payload is malformed.
pub fn read(policy: &Policy, payload: &Map<String, Value>) -> HandlerResult {
    let raw = require_str(payload, "path")?;
    let path = resolve(policy, raw)?;
    let meta = fs::metadata(&path).map_err(|error| access_error(raw, &error))?;
    if meta.is_dir() {
        return Err(HandlerError::new(
            "is_directory",
            format!("{raw:?} is a directory. Use list instead."),
        ));
    }
    if !meta.is_file() {
        return Err(HandlerError::new(
            "invalid_payload",
            format!("{raw:?} is not a regular file"),
        ));
    }

    let mut cap = policy.file_ops_max_read_bytes;
    if let Some(requested) = payload.get("max_bytes").and_then(Value::as_u64)
        && requested > 0
    {
        cap = cap.min(usize::try_from(requested).unwrap_or(usize::MAX));
    }
    let range = parse_range(payload)?;
    let mut probe = vec![0_u8; PROBE.min(usize::try_from(meta.len()).unwrap_or(PROBE))];
    let mut file = fs::File::open(&path).map_err(|error| {
        let code = if error.kind() == std::io::ErrorKind::PermissionDenied {
            "permission_denied"
        } else {
            "io_error"
        };
        HandlerError::new(code, format!("cannot read {raw:?}: {error}"))
    })?;
    let n = file
        .read(&mut probe)
        .map_err(|e| HandlerError::new("io_error", format!("cannot read {raw:?}: {e}")))?;
    probe.truncate(n);

    let utf16_little_endian = probe.starts_with(&[0xff, 0xfe]);
    let has_utf16_bom = utf16_little_endian || probe.starts_with(&[0xfe, 0xff]);
    if !has_utf16_bom && probe.contains(&0) {
        let preview = crate::hex_lower(&probe[..probe.len().min(256)]);
        return Ok(BTreeMap::from([
            ("ok".into(), Value::Bool(true)),
            ("path".into(), Value::String(path.display().to_string())),
            ("encoding".into(), Value::String("binary".into())),
            ("size_bytes".into(), Value::from(meta.len())),
            ("preview_hex".into(), Value::String(preview)),
            (
                "modified_at".into(),
                mtime(meta.modified()).map_or(Value::Null, Value::String),
            ),
            ("truncated".into(), Value::Bool(true)),
        ]));
    }

    let (start, end) = range.unwrap_or((1, None));
    let (content, total_lines, total_exact, truncated, last) = if has_utf16_bom {
        scan_utf16(&path, start, end, cap, utf16_little_endian)?
    } else {
        scan_utf8(&path, start, end, cap)?
    };

    let mut result = BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("path".into(), Value::String(path.display().to_string())),
        (
            "encoding".into(),
            Value::String(if has_utf16_bom { "utf-16" } else { "utf-8" }.into()),
        ),
        ("content".into(), Value::String(content.clone())),
        ("total_lines".into(), Value::from(total_lines as u64)),
        ("total_lines_exact".into(), Value::Bool(total_exact)),
        (
            "lines_returned".into(),
            Value::from(line_count(&content) as u64),
        ),
        ("size_bytes".into(), Value::from(meta.len())),
        ("truncated".into(), Value::Bool(truncated)),
        (
            "modified_at".into(),
            mtime(meta.modified()).map_or(Value::Null, Value::String),
        ),
    ]);
    if range.is_some() {
        result.insert("view_range".into(), serde_json::json!([start, last]));
    }
    Ok(result)
}

/// # Errors
/// Returns an error when the directory request is invalid, disallowed, or cannot be read.
pub fn list(policy: &Policy, payload: &Map<String, Value>) -> HandlerResult {
    list_until(
        policy,
        payload,
        Instant::now() + FILEOPS_TIME_BUDGET,
        FILEOPS_TIME_BUDGET,
    )
}

fn list_not_started(root: &Path) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("path".into(), Value::String(root.display().to_string())),
        ("entries".into(), Value::Array(Vec::new())),
        ("total".into(), Value::from(0_u64)),
        ("truncated".into(), Value::Bool(true)),
        (
            "truncated_reason".into(),
            Value::String("time_budget".into()),
        ),
        ("not_started".into(), Value::Bool(true)),
        ("note".into(), Value::String(NOT_STARTED_NOTE.into())),
    ])
}

#[derive(Default)]
struct ListAccessGaps {
    unreadable_dirs: Vec<String>,
    unreadable_dir_count: u64,
    uninspectable: u64,
}

struct ListOptions {
    depth: usize,
    hidden: bool,
    pattern: Option<Pattern>,
}

#[derive(Default)]
struct ListScanResult {
    entries: Vec<Value>,
    truncated: bool,
    timed_out: bool,
    gaps: ListAccessGaps,
}

fn finish_list_result(
    root: &Path,
    entries: Vec<Value>,
    truncated: bool,
    timed_out: bool,
    budget: Duration,
    gaps: &ListAccessGaps,
) -> BTreeMap<String, Value> {
    let total = entries.len();
    let mut result = BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("path".into(), Value::String(root.display().to_string())),
        ("entries".into(), Value::Array(entries)),
        ("total".into(), Value::from(total as u64)),
        ("truncated".into(), Value::Bool(truncated || timed_out)),
    ]);
    if timed_out {
        result.insert(
            "truncated_reason".into(),
            Value::String("time_budget".into()),
        );
        result.insert(
            "note".into(),
            Value::String(format!(
                "Stopped after {:.0} s; these are the entries found so far. Narrow the path, depth or glob for the rest.",
                budget.as_secs_f64()
            )),
        );
    } else if truncated {
        result.insert(
            "truncated_reason".into(),
            Value::String("max_entries".into()),
        );
    }
    append_partial_access(
        &mut result,
        &gaps.unreadable_dirs,
        gaps.unreadable_dir_count,
        gaps.uninspectable,
        "entry shown as type unknown",
        "A directory or entry missing from this listing may still exist.",
    );
    result
}

fn list_options(payload: &Map<String, Value>) -> Result<ListOptions, HandlerError> {
    let depth = payload
        .get("depth")
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .clamp(1, 5);
    let depth = usize::try_from(depth).unwrap_or(5);
    let hidden = payload
        .get("show_hidden")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pattern = match payload.get("glob") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(Pattern::new(text).map_err(|error| {
            HandlerError::new("invalid_payload", format!("invalid glob: {error}"))
        })?),
        _ => {
            return Err(HandlerError::new(
                "invalid_payload",
                "glob must be a string",
            ));
        }
    };
    Ok(ListOptions {
        depth,
        hidden,
        pattern,
    })
}

#[derive(Clone, Copy)]
enum Traversal {
    List { depth: usize, hidden: bool },
    Search,
}

fn scan_entries(
    root: &Path,
    traversal: Traversal,
) -> impl Iterator<Item = Result<walkdir::DirEntry, walkdir::Error>> {
    let mut walk = WalkDir::new(root).follow_root_links(false);
    if let Traversal::List { depth, .. } = traversal {
        walk = walk.min_depth(1).max_depth(depth).sort_by_file_name();
    }
    walk.into_iter().filter_entry(move |entry| {
        // An explicitly requested root is never a prunable descendant.
        if entry.depth() == 0 {
            return true;
        }
        let name = entry.file_name().to_string_lossy();
        let noise = SKIP_DIRS.contains(&name.as_ref());
        match traversal {
            Traversal::List { hidden, .. } => !noise && (hidden || !name.starts_with('.')),
            Traversal::Search => !entry.file_type().is_dir() || !noise,
        }
    })
}

fn scan_list(
    policy: &Policy,
    root: &Path,
    raw: &str,
    options: &ListOptions,
    deadline: Instant,
) -> Result<ListScanResult, HandlerError> {
    let mut scan = ListScanResult::default();
    for entry in scan_entries(
        root,
        Traversal::List {
            depth: options.depth,
            hidden: options.hidden,
        },
    ) {
        if Instant::now() >= deadline {
            scan.timed_out = true;
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                if error
                    .io_error()
                    .is_some_and(|io_error| io_error.kind() == io::ErrorKind::PermissionDenied)
                {
                    if let Some(path) = error.path() {
                        if path == root {
                            return Err(cannot_list_error(raw));
                        }
                        record_unreadable_dir(
                            root,
                            path,
                            &mut scan.gaps.unreadable_dirs,
                            &mut scan.gaps.unreadable_dir_count,
                        );
                    } else {
                        scan.gaps.uninspectable = scan.gaps.uninspectable.saturating_add(1);
                    }
                }
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy();
        if options
            .pattern
            .as_ref()
            .is_some_and(|pattern| !pattern.matches(&name))
        {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or_else(|_| entry.path())
            .to_string_lossy()
            .into_owned();
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(error)
                if error
                    .io_error()
                    .is_some_and(|io_error| io_error.kind() == io::ErrorKind::PermissionDenied) =>
            {
                scan.gaps.uninspectable = scan.gaps.uninspectable.saturating_add(1);
                scan.entries.push(serde_json::json!({
                    "name": rel,
                    "type": "unknown",
                    "size": Value::Null,
                    "mtime": Value::Null,
                }));
                if scan.entries.len() >= policy.file_ops_max_list_entries {
                    scan.truncated = true;
                    break;
                }
                continue;
            }
            Err(_) => continue,
        };
        scan.entries.push(serde_json::json!({
            "name": rel,
            "type": kind(&meta),
            "size": meta.len(),
            "mtime": mtime(meta.modified()),
        }));
        if scan.entries.len() >= policy.file_ops_max_list_entries {
            scan.truncated = true;
            break;
        }
    }
    Ok(scan)
}

pub(crate) fn list_until(
    policy: &Policy,
    payload: &Map<String, Value>,
    deadline: Instant,
    budget: Duration,
) -> HandlerResult {
    let raw = require_str(payload, "path")?;
    let root = resolve(policy, raw)?;
    let meta = fs::metadata(&root).map_err(|error| access_error(raw, &error))?;
    if !meta.is_dir() {
        return Err(HandlerError::new(
            "is_file",
            format!("{raw:?} is not a directory. Use read instead."),
        ));
    }
    let options = list_options(payload)?;
    if Instant::now() > deadline {
        return Ok(list_not_started(&root));
    }
    match fs::read_dir(&root) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return Err(cannot_list_error(raw));
        }
        Err(error) => return Err(access_error(raw, &error)),
    }

    let ListScanResult {
        entries,
        truncated,
        timed_out,
        gaps,
    } = scan_list(policy, &root, raw, &options, deadline)?;
    Ok(finish_list_result(
        &root, entries, truncated, timed_out, budget, &gaps,
    ))
}

fn skip_search_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|ext| SKIP_EXTS.contains(&ext.as_str()))
}

struct SearchState {
    matches: Vec<Value>,
    files_searched: u64,
    errors: Vec<Value>,
    error_count: u64,
    unreadable_dirs: Vec<String>,
    unreadable_dir_count: u64,
    unreadable_files: u64,
    cap: usize,
    timed_out: bool,
}

struct DeadlineReader<R> {
    inner: R,
    deadline: Instant,
    timed_out: bool,
}

impl<R: Read> Read for DeadlineReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            self.timed_out = true;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "file-ops search time budget exceeded",
            ));
        }
        self.inner.read(buf)
    }
}

fn build_search_matcher(
    pattern: &str,
    is_regex: bool,
    case_sensitive: bool,
) -> Result<RegexMatcher, HandlerError> {
    let mut builder = RegexMatcherBuilder::new();
    builder.case_insensitive(!case_sensitive);
    if is_regex {
        builder.build(pattern).map_err(|e| {
            HandlerError::new(
                "invalid_payload",
                format!("pattern is not a valid regex: {e}"),
            )
        })
    } else {
        builder.build_literals(&[pattern]).map_err(|e| {
            HandlerError::new(
                "invalid_payload",
                format!("pattern could not be compiled: {e}"),
            )
        })
    }
}

fn record_search_match(
    path: &Path,
    rel: &str,
    matcher: &RegexMatcher,
    state: &mut SearchState,
    line_number: u64,
    line: &[u8],
) -> bool {
    let line = match std::str::from_utf8(line) {
        Ok(line) => line,
        Err(error) => {
            record_search_error(
                &mut state.errors,
                &mut state.error_count,
                Some(path),
                format!("line {line_number} is not UTF-8: {error}"),
            );
            return true;
        }
    };
    let found = match matcher.find(line.as_bytes()) {
        Ok(Some(found)) => found,
        Ok(None) => return true,
        Err(error) => {
            record_search_error(
                &mut state.errors,
                &mut state.error_count,
                Some(path),
                format!("matcher failed on line {line_number}: {error}"),
            );
            return true;
        }
    };
    let mut preview = line.trim().to_owned();
    if preview.chars().count() > PREVIEW_CHARS {
        preview = preview.chars().take(PREVIEW_CHARS).collect::<String>() + "…";
    }
    let byte_column = found.start() + 1;
    let column = line
        .char_indices()
        .take_while(|(index, _)| *index < found.start())
        .count()
        + 1;
    state.matches.push(serde_json::json!({
        "file": rel,
        "line": line_number,
        "column": column,
        "byte_column": byte_column,
        "text": preview,
    }));
    state.matches.len() < state.cap
}

fn search_candidate(
    path: &Path,
    rel: &str,
    matcher: &RegexMatcher,
    searcher: &mut Searcher,
    state: &mut SearchState,
    deadline: Instant,
) -> bool {
    if Instant::now() >= deadline {
        state.timed_out = true;
        return true;
    }
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) => {
            if error.kind() == io::ErrorKind::PermissionDenied {
                state.unreadable_files = state.unreadable_files.saturating_add(1);
            } else {
                record_search_error(
                    &mut state.errors,
                    &mut state.error_count,
                    Some(path),
                    format!("open failed: {error}"),
                );
            }
            return false;
        }
    };
    let mut probe = [0_u8; PROBE];
    let n = match file.read(&mut probe) {
        Ok(n) => n,
        Err(error) => {
            if error.kind() == io::ErrorKind::PermissionDenied {
                state.unreadable_files = state.unreadable_files.saturating_add(1);
            } else {
                record_search_error(
                    &mut state.errors,
                    &mut state.error_count,
                    Some(path),
                    format!("probe read failed: {error}"),
                );
            }
            return false;
        }
    };
    if probe[..n].contains(&0) {
        return false;
    }
    if let Err(error) = file.rewind() {
        record_search_error(
            &mut state.errors,
            &mut state.error_count,
            Some(path),
            format!("rewind failed: {error}"),
        );
        return false;
    }
    state.files_searched += 1;
    let mut reader = DeadlineReader {
        inner: &mut file,
        deadline,
        timed_out: false,
    };
    let result = searcher.search_reader(
        matcher,
        &mut reader,
        Bytes(|line_number, line| {
            Ok(record_search_match(
                path,
                rel,
                matcher,
                state,
                line_number,
                line,
            ))
        }),
    );
    if reader.timed_out {
        state.timed_out = true;
        return true;
    }
    if let Err(error) = result {
        record_search_error(
            &mut state.errors,
            &mut state.error_count,
            Some(path),
            format!("search failed: {error}"),
        );
    }
    state.matches.len() >= state.cap
}

fn search_file_glob(payload: &Map<String, Value>) -> Result<Option<Pattern>, HandlerError> {
    match payload.get("file_glob") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Pattern::new(text)
            .map(Some)
            .map_err(|e| HandlerError::new("invalid_payload", format!("invalid file_glob: {e}"))),
        _ => Err(HandlerError::new(
            "invalid_payload",
            "file_glob must be a string",
        )),
    }
}

fn relative_search_path(root: &Path, raw: &str, path: &Path) -> String {
    if root.is_file() {
        root.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(raw)
            .to_owned()
    } else {
        path.strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned()
    }
}

fn finish_search_result(
    root: &Path,
    needle: &str,
    state: SearchState,
    budget: Duration,
) -> BTreeMap<String, Value> {
    let hit_cap = state.matches.len() >= state.cap;
    let mut result = BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("path".into(), Value::String(root.display().to_string())),
        ("pattern".into(), Value::String(needle.into())),
        ("matches".into(), Value::Array(state.matches)),
        ("files_searched".into(), Value::from(state.files_searched)),
        ("search_error_count".into(), Value::from(state.error_count)),
        ("search_errors".into(), Value::Array(state.errors)),
        ("truncated".into(), Value::Bool(hit_cap || state.timed_out)),
    ]);
    if state.timed_out {
        result.insert(
            "truncated_reason".into(),
            Value::String("time_budget".into()),
        );
        result.insert(
            "note".into(),
            Value::String(format!(
                "Stopped after {:.0} s; these are the matches found so far. Narrow the path or file_glob for the rest.",
                budget.as_secs_f64()
            )),
        );
    } else if hit_cap {
        result.insert(
            "truncated_reason".into(),
            Value::String("max_results".into()),
        );
    }
    append_partial_access(
        &mut result,
        &state.unreadable_dirs,
        state.unreadable_dir_count,
        state.unreadable_files,
        "file",
        "Matches there, if any, are not included: no match is not proof of absence.",
    );
    result
}

/// # Errors
/// Returns an error when the search request is invalid, disallowed, or cannot be executed.
pub fn search(policy: &Policy, payload: &Map<String, Value>) -> HandlerResult {
    search_until(
        policy,
        payload,
        Instant::now() + FILEOPS_TIME_BUDGET,
        FILEOPS_TIME_BUDGET,
    )
}

fn search_not_started(root: &Path, needle: &str) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("ok".into(), Value::Bool(true)),
        ("path".into(), Value::String(root.display().to_string())),
        ("pattern".into(), Value::String(needle.into())),
        ("matches".into(), Value::Array(Vec::new())),
        ("files_searched".into(), Value::from(0_u64)),
        ("search_error_count".into(), Value::from(0_u64)),
        ("search_errors".into(), Value::Array(Vec::new())),
        ("truncated".into(), Value::Bool(true)),
        (
            "truncated_reason".into(),
            Value::String("time_budget".into()),
        ),
        ("not_started".into(), Value::Bool(true)),
        ("note".into(), Value::String(NOT_STARTED_NOTE.into())),
    ])
}

fn run_search_walk(
    root: &Path,
    raw: &str,
    file_glob: Option<&Pattern>,
    matcher: &RegexMatcher,
    state: &mut SearchState,
    deadline: Instant,
) -> Result<(), HandlerError> {
    let mut searcher = SearcherBuilder::new()
        .line_number(true)
        .binary_detection(BinaryDetection::none())
        .build();

    for entry in scan_entries(root, Traversal::Search) {
        if Instant::now() >= deadline {
            state.timed_out = true;
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                if error
                    .io_error()
                    .is_some_and(|io_error| io_error.kind() == io::ErrorKind::PermissionDenied)
                {
                    if let Some(path) = error.path() {
                        if path == root {
                            return Err(cannot_list_error(raw));
                        }
                        record_unreadable_dir(
                            root,
                            path,
                            &mut state.unreadable_dirs,
                            &mut state.unreadable_dir_count,
                        );
                    } else {
                        state.unreadable_files = state.unreadable_files.saturating_add(1);
                    }
                } else {
                    record_search_error(
                        &mut state.errors,
                        &mut state.error_count,
                        None,
                        format!("walk failed: {error}"),
                    );
                }
                continue;
            }
        };
        if !entry.file_type().is_file() || skip_search_file(entry.path()) {
            continue;
        }
        if file_glob.is_some_and(|pattern| !pattern.matches(&entry.file_name().to_string_lossy())) {
            continue;
        }
        let rel = relative_search_path(root, raw, entry.path());
        if search_candidate(entry.path(), &rel, matcher, &mut searcher, state, deadline) {
            break;
        }
    }
    Ok(())
}

pub(crate) fn search_until(
    policy: &Policy,
    payload: &Map<String, Value>,
    deadline: Instant,
    budget: Duration,
) -> HandlerResult {
    let raw = require_str(payload, "path")?;
    let needle = require_str(payload, "pattern")?;
    let root = resolve(policy, raw)?;
    let root_meta = fs::metadata(&root).map_err(|error| access_error(raw, &error))?;
    let case_sensitive = payload
        .get("case_sensitive")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_regex = payload
        .get("regex")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let file_glob = search_file_glob(payload)?;
    let cap = payload
        .get("max_results")
        .and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value > 0)
        .unwrap_or(policy.file_ops_max_search_results)
        .min(policy.file_ops_max_search_results);
    let matcher = build_search_matcher(needle, is_regex, case_sensitive)?;
    let mut state = SearchState {
        matches: Vec::new(),
        files_searched: 0,
        errors: Vec::new(),
        error_count: 0,
        unreadable_dirs: Vec::new(),
        unreadable_dir_count: 0,
        unreadable_files: 0,
        cap,
        timed_out: false,
    };
    if Instant::now() > deadline {
        return Ok(search_not_started(&root, needle));
    }
    if root_meta.is_dir() {
        match fs::read_dir(&root) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(cannot_list_error(raw));
            }
            Err(error) => return Err(access_error(raw, &error)),
        }
    }
    run_search_walk(
        &root,
        raw,
        file_glob.as_ref(),
        &matcher,
        &mut state,
        deadline,
    )?;
    Ok(finish_search_result(&root, needle, state, budget))
}

#[cfg(test)]
mod tests {
    #[test]
    fn text_range_and_cap_agree_across_utf8_and_utf16() -> crate::test_support::TestResult {
        use crate::test_support::TestValue as _;
        let root = tempfile::tempdir().test_value()?;
        for text in ["", "a", "a\n", "\n", "a\nbb\nccc", "a\nbb\nccc\n"] {
            let utf8 = root.path().join("utf8.txt");
            std::fs::write(&utf8, text).test_value()?;
            for little in [false, true] {
                let utf16 = root.path().join("utf16.txt");
                let bytes = std::iter::once(0xfeff_u16)
                    .chain(text.encode_utf16())
                    .flat_map(|unit| {
                        if little {
                            unit.to_le_bytes()
                        } else {
                            unit.to_be_bytes()
                        }
                    })
                    .collect::<Vec<_>>();
                std::fs::write(&utf16, bytes).test_value()?;
                for (start, end) in [(1, None), (1, Some(1)), (2, Some(3)), (4, None)] {
                    for cap in [0, 1, 2, 4, 1024] {
                        assert_eq!(
                            super::scan_utf8(&utf8, start, end, cap).test_value()?,
                            super::scan_utf16(&utf16, start, end, cap, little).test_value()?,
                            "text={text:?}, range={start}..={end:?}, cap={cap}"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    use super::*;
    use crate::policy::{FileAccess, FileOpsPath};
    use crate::test_support::{TestError as _, TestResult, TestValue as _};
    use std::fmt::Write as _;
    use tempfile::tempdir;

    fn policy(root: &Path) -> Policy {
        Policy {
            file_ops_paths: vec![FileOpsPath {
                path: root.to_owned(),
                access: FileAccess::Read,
            }],
            ..Policy::default()
        }
    }

    #[test]
    fn partial_list_names_unreadable_directories_without_calling_it_truncated() {
        let root = Path::new("/fixture");
        let result = finish_list_result(
            root,
            Vec::new(),
            false,
            false,
            Duration::from_secs(50),
            &ListAccessGaps {
                unreadable_dirs: vec!["private".into()],
                unreadable_dir_count: 1,
                uninspectable: 1,
            },
        );
        assert_eq!(result["partial"], true);
        assert_eq!(result["truncated"], false);
        assert_eq!(result["unreadable_dirs"][0], "private");
        assert!(
            result["note"]
                .as_str()
                .is_some_and(|note| note.contains("may still exist"))
        );
    }

    #[test]
    fn partial_search_says_no_match_is_not_proof_of_absence() {
        let result = finish_search_result(
            Path::new("/fixture"),
            "needle",
            SearchState {
                matches: Vec::new(),
                files_searched: 0,
                errors: Vec::new(),
                error_count: 0,
                unreadable_dirs: vec!["private".into()],
                unreadable_dir_count: 1,
                unreadable_files: 2,
                cap: 10,
                timed_out: false,
            },
            Duration::from_secs(50),
        );
        assert_eq!(result["partial"], true);
        assert_eq!(result["truncated"], false);
        assert!(
            result["note"]
                .as_str()
                .is_some_and(|note| note.contains("not proof of absence"))
        );
    }

    #[test]
    fn permission_denied_is_not_reported_as_internal_io_error() {
        let error = access_error(
            "/restricted/tree",
            &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert_eq!(error.code, "permission_denied");
        assert!(error.message.contains("/restricted/tree"));
    }

    #[test]
    fn read_range_and_search_contracts() -> TestResult {
        let dir = tempdir().test_value()?;
        let file = dir.path().join("a.txt");
        fs::write(&file, "one\ntwo needle\nthree\n").test_value()?;
        let policy = policy(dir.path());
        let read_result = read(
            &policy,
            &Map::from_iter([
                ("path".into(), Value::String(file.display().to_string())),
                ("view_range".into(), serde_json::json!([2, 3])),
            ]),
        )
        .test_value()?;
        assert_eq!(read_result["content"], "two needle\nthree");

        let search_result = search(
            &policy,
            &Map::from_iter([
                (
                    "path".into(),
                    Value::String(dir.path().display().to_string()),
                ),
                ("pattern".into(), Value::String("needle".into())),
            ]),
        )
        .test_value()?;
        assert_eq!(search_result["matches"][0]["line"], 2);

        Ok(())
    }

    fn search_payload(root: &Path, pattern: &str) -> Map<String, Value> {
        Map::from_iter([
            ("path".into(), Value::String(root.display().to_string())),
            ("pattern".into(), Value::String(pattern.into())),
        ])
    }

    #[test]
    fn search_is_case_insensitive_by_default_and_reports_byte_column() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::write(dir.path().join("a.txt"), "prefix NeEdLe suffix\n").test_value()?;
        let result =
            search(&policy(dir.path()), &search_payload(dir.path(), "needle")).test_value()?;
        assert_eq!(result["matches"][0]["line"], 1);
        assert_eq!(result["matches"][0]["column"], 8);
        assert_eq!(result["matches"][0]["text"], "prefix NeEdLe suffix");

        Ok(())
    }

    #[test]
    fn search_case_sensitive_mode_rejects_case_mismatch() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::write(dir.path().join("a.txt"), "NeEdLe\n").test_value()?;
        let mut payload = search_payload(dir.path(), "needle");
        payload.insert("case_sensitive".into(), Value::Bool(true));
        let result = search(&policy(dir.path()), &payload).test_value()?;
        assert_eq!(result["matches"], serde_json::json!([]));

        Ok(())
    }

    #[test]
    fn search_regex_mode_uses_ripgrep_matcher() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::write(dir.path().join("a.txt"), "abc 123 xyz\n").test_value()?;
        let mut payload = search_payload(dir.path(), r"\d{3}");
        payload.insert("regex".into(), Value::Bool(true));
        let result = search(&policy(dir.path()), &payload).test_value()?;
        assert_eq!(result["matches"][0]["column"], 5);

        Ok(())
    }

    #[test]
    fn search_skips_binary_noise_dirs_and_nonmatching_globs() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::create_dir(dir.path().join("target")).test_value()?;
        fs::write(dir.path().join("target").join("hidden.txt"), "needle\n").test_value()?;
        fs::write(dir.path().join("keep.rs"), "needle\n").test_value()?;
        fs::write(dir.path().join("wrong.txt"), "needle\n").test_value()?;
        fs::write(dir.path().join("binary.rs"), b"needle\0more\n").test_value()?;

        let mut payload = search_payload(dir.path(), "needle");
        payload.insert("file_glob".into(), Value::String("*.rs".into()));
        let result = search(&policy(dir.path()), &payload).test_value()?;
        let matches = result["matches"].as_array().test_value()?;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["file"], "keep.rs");
        assert_eq!(result["files_searched"], 1);

        Ok(())
    }

    #[test]
    fn traversal_preserves_distinct_list_and_search_policies() -> TestResult {
        let dir = tempdir().test_value()?;
        let root = dir.path().join("target");
        fs::create_dir(&root).test_value()?;
        fs::write(root.join(".gitignore"), "ignored.txt\n").test_value()?;
        fs::write(root.join("ignored.txt"), "needle\n").test_value()?;
        fs::write(root.join(".hidden"), "needle\n").test_value()?;
        fs::create_dir(root.join("node_modules")).test_value()?;
        fs::write(root.join("node_modules/a.txt"), "needle\n").test_value()?;

        let policy = policy(dir.path());
        let search_result = search(&policy, &search_payload(&root, "needle")).test_value()?;
        let matches = search_result["matches"].as_array().test_value()?;
        let mut files: Vec<_> = matches.iter().filter_map(|m| m["file"].as_str()).collect();
        files.sort_unstable();
        assert_eq!(files, [".hidden", "ignored.txt"]);

        let mut payload =
            Map::from_iter([("path".into(), Value::String(root.display().to_string()))]);
        let visible = list(&policy, &payload).test_value()?;
        assert_eq!(visible["total"], 1);
        assert_eq!(visible["entries"][0]["name"], "ignored.txt");
        payload.insert("show_hidden".into(), Value::Bool(true));
        let all = list(&policy, &payload).test_value()?;
        assert_eq!(all["total"], 3);
        assert_eq!(all["entries"][0]["name"], ".gitignore");
        assert_eq!(all["entries"][1]["name"], ".hidden");
        assert_eq!(all["entries"][2]["name"], "ignored.txt");
        Ok(())
    }

    #[test]
    fn search_global_result_cap_sets_truncated() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::write(dir.path().join("a.txt"), "needle\nneedle\n").test_value()?;
        let mut payload = search_payload(dir.path(), "needle");
        payload.insert("max_results".into(), Value::from(1));
        let result = search(&policy(dir.path()), &payload).test_value()?;
        assert_eq!(result["matches"].as_array().test_value()?.len(), 1);
        assert_eq!(result["truncated"], true);
        assert_eq!(result["truncated_reason"], "max_results");

        Ok(())
    }

    #[test]
    fn expired_search_budget_returns_partial_contract() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::write(dir.path().join("big.txt"), "x\n".repeat(200_000)).test_value()?;
        let result = search_until(
            &policy(dir.path()),
            &search_payload(dir.path(), "needle"),
            Instant::now(),
            Duration::ZERO,
        )
        .test_value()?;

        assert_eq!(result["truncated"], true);
        assert_eq!(result["truncated_reason"], "time_budget");
        assert_eq!(result["not_started"], true);
        assert!(
            result["note"]
                .as_str()
                .test_value()?
                .contains("did not start")
        );
        Ok(())
    }

    #[test]
    fn deadline_reader_interrupts_file_io_after_deadline() -> TestResult {
        let mut reader = DeadlineReader {
            inner: std::io::Cursor::new(b"needle".as_slice()),
            deadline: Instant::now(),
            timed_out: false,
        };
        let mut buf = [0_u8; 16];
        let error = reader.read(&mut buf).err().test_value()?;

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(reader.timed_out);
        Ok(())
    }

    #[test]
    fn list_time_budget_returns_partial_contract() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::create_dir(dir.path().join("child")).test_value()?;
        let payload = Map::from_iter([(
            "path".into(),
            Value::String(dir.path().display().to_string()),
        )]);
        let result = list_until(
            &policy(dir.path()),
            &payload,
            Instant::now(),
            Duration::ZERO,
        )
        .test_value()?;

        assert_eq!(result["truncated"], true);
        assert_eq!(result["truncated_reason"], "time_budget");
        assert_eq!(result["not_started"], true);
        assert!(
            result["note"]
                .as_str()
                .test_value()?
                .contains("did not start")
        );
        Ok(())
    }

    #[test]
    fn list_result_cap_reports_max_entries() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::write(dir.path().join("a.txt"), "a").test_value()?;
        fs::write(dir.path().join("b.txt"), "b").test_value()?;
        let mut capped = policy(dir.path());
        capped.file_ops_max_list_entries = 1;
        let payload = Map::from_iter([(
            "path".into(),
            Value::String(dir.path().display().to_string()),
        )]);
        let result = list(&capped, &payload).test_value()?;

        assert_eq!(result["entries"].as_array().test_value()?.len(), 1);
        assert_eq!(result["truncated"], true);
        assert_eq!(result["truncated_reason"], "max_entries");
        Ok(())
    }

    #[test]
    fn search_single_file_preserves_basename_contract() -> TestResult {
        let dir = tempdir().test_value()?;
        let file = dir.path().join("a.txt");
        fs::write(&file, "needle\n").test_value()?;
        let result = search(&policy(dir.path()), &search_payload(&file, "needle")).test_value()?;
        assert_eq!(result["matches"][0]["file"], "a.txt");

        Ok(())
    }

    #[test]
    fn invalid_regex_is_a_payload_error() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::write(dir.path().join("a.txt"), "needle\n").test_value()?;
        let mut payload = search_payload(dir.path(), "(");
        payload.insert("regex".into(), Value::Bool(true));
        let error = search(&policy(dir.path()), &payload).test_error()?;
        assert_eq!(error.code, "invalid_payload");
        assert!(error.message.contains("valid regex"));

        Ok(())
    }

    #[test]
    fn search_column_is_character_based_and_byte_column_is_explicit() -> TestResult {
        let dir = tempdir().test_value()?;
        fs::write(dir.path().join("utf8.txt"), "żółw needle\n").test_value()?;
        let result =
            search(&policy(dir.path()), &search_payload(dir.path(), "needle")).test_value()?;
        let first = &result["matches"].as_array().test_value()?[0];
        assert_eq!(first["column"], 6);
        assert_eq!(first["byte_column"], 9);

        Ok(())
    }

    #[test]
    fn read_max_bytes_below_probe_is_a_hard_ceiling() -> TestResult {
        let dir = tempdir().test_value()?;
        let file = dir.path().join("fourteen_k.txt");
        fs::write(&file, "a".repeat(14_000)).test_value()?;
        let result = read(
            &policy(dir.path()),
            &Map::from_iter([
                ("path".into(), Value::String(file.display().to_string())),
                ("max_bytes".into(), Value::from(257)),
            ]),
        )
        .test_value()?;

        assert_eq!(result["content"].as_str().test_value()?.len(), 257);
        assert_eq!(result["size_bytes"], 14_000);
        assert_eq!(result["truncated"], true);
        Ok(())
    }

    #[test]
    fn read_late_range_reaches_beyond_default_prefix_cap() -> TestResult {
        let dir = tempdir().test_value()?;
        let file = dir.path().join("big.txt");
        let mut body = String::new();
        for line in 1..=1_200 {
            writeln!(&mut body, "line {line:04} {}", "x".repeat(90)).test_value()?;
        }
        fs::write(&file, body).test_value()?;

        let result = read(
            &policy(dir.path()),
            &Map::from_iter([
                ("path".into(), Value::String(file.display().to_string())),
                ("view_range".into(), serde_json::json!([900, 905])),
            ]),
        )
        .test_value()?;
        let lines: Vec<_> = result["content"].as_str().test_value()?.lines().collect();

        assert_eq!(lines.len(), 6);
        assert!(lines[0].starts_with("line 0900"));
        assert!(lines[5].starts_with("line 0905"));
        assert_eq!(result["view_range"], serde_json::json!([900, 905]));
        assert_eq!(result["lines_returned"], 6);
        assert_eq!(result["truncated"], false);
        Ok(())
    }

    #[test]
    fn read_binary_probe_is_independent_of_small_response_cap() -> TestResult {
        let dir = tempdir().test_value()?;
        let file = dir.path().join("blob.bin");
        fs::write(&file, b"\0\x01\x02".repeat(4_000)).test_value()?;
        let result = read(
            &policy(dir.path()),
            &Map::from_iter([
                ("path".into(), Value::String(file.display().to_string())),
                ("max_bytes".into(), Value::from(257)),
            ]),
        )
        .test_value()?;

        assert_eq!(result["encoding"], "binary");
        assert!(!result.contains_key("content"));
        assert!(
            result["preview_hex"]
                .as_str()
                .test_value()?
                .starts_with("000102")
        );
        Ok(())
    }
}
