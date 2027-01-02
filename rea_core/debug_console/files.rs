//! The file statements of the shared debug console command set.
//!
//! The statements read the filesystem through the platform's own calls. They
//! never write, and every one of them states the bound it applied: how many
//! entries a listing showed, how many bytes a read took, and whether the
//! text was text at all.

use super::decode;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The most directory entries one listing reports.
const LIST_LIMIT: usize = 512;
/// The most bytes one read reports.
const READ_LIMIT: u64 = 65_536;

/// Print the console's working directory.
pub(crate) fn working_directory(working_directory: &Option<PathBuf>) -> Result<String, String> {
    Ok(format!(
        "Working directory {}.",
        shown_path(&base(working_directory)?)
    ))
}

/// Move the console's working directory.
pub(crate) fn change_working_directory(
    argument: &str,
    working_directory: &mut Option<PathBuf>,
) -> Result<String, String> {
    let text = argument.trim();
    if text.is_empty() {
        return Err("the cd statement requires a directory path".into());
    }
    let path = resolve(working_directory, text)?;
    let metadata = fs::metadata(&path)
        .map_err(|error| format!("the path {} could not be read: {error}", shown_path(&path)))?;
    if !metadata.is_dir() {
        return Err(format!("the path {} is not a directory", shown_path(&path)));
    }
    *working_directory = Some(path.clone());
    Ok(format!("Working directory {}.", shown_path(&path)))
}

/// List the entries of one directory.
pub(crate) fn list(argument: &str, working_directory: &Option<PathBuf>) -> Result<String, String> {
    let path = resolve(working_directory, argument.trim())?;
    let entries = fs::read_dir(&path)
        .map_err(|error| format!("the directory {} could not be read: {error}", shown_path(&path)))?;
    let mut rows: Vec<(String, String, String, String)> = Vec::new();
    let mut total = 0usize;
    for entry in entries {
        total += 1;
        if rows.len() >= LIST_LIMIT {
            continue;
        }
        let entry = entry.map_err(|error| {
            format!("the directory {} could not be read: {error}", shown_path(&path))
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = match entry.file_type() {
            Ok(kind) if kind.is_dir() => "directory".to_owned(),
            Ok(kind) if kind.is_symlink() => "symlink".to_owned(),
            Ok(_) => "file".to_owned(),
            Err(_) => "unknown".to_owned(),
        };
        let metadata = entry.metadata().ok();
        let size = metadata
            .as_ref()
            .map(|metadata| metadata.len().to_string())
            .unwrap_or_else(|| "-".to_owned());
        let modified = metadata
            .as_ref()
            .and_then(|metadata| metadata.modified().ok())
            .map(timestamp)
            .unwrap_or_else(|| "-".to_owned());
        rows.push((kind, size, modified, name));
    }
    rows.sort_by(|left, right| left.3.cmp(&right.3));
    let kind_width = rows
        .iter()
        .map(|row| row.0.len())
        .chain(std::iter::once(4))
        .max()
        .unwrap_or(4);
    let size_width = rows
        .iter()
        .map(|row| row.1.len())
        .chain(std::iter::once(4))
        .max()
        .unwrap_or(4);
    let mut text = format!(
        "directory {}\nentries {} of {}\n",
        shown_path(&path),
        rows.len(),
        total
    );
    text.push_str(&format!(
        "{:<kind_width$}  {:<size_width$}  {:<20}  {}\n",
        "kind", "size", "modified", "name"
    ));
    for (kind, size, modified, name) in &rows {
        text.push_str(&format!(
            "{:<kind_width$}  {:<size_width$}  {:<20}  {}\n",
            kind,
            size,
            modified,
            shown(name)
        ));
    }
    Ok(text)
}

/// Read one file.
pub(crate) fn read(argument: &str, working_directory: &Option<PathBuf>) -> Result<String, String> {
    let text = argument.trim();
    if text.is_empty() {
        return Err("the cat statement requires a file path".into());
    }
    let path = resolve(working_directory, text)?;
    let metadata = fs::metadata(&path)
        .map_err(|error| format!("the file {} could not be read: {error}", shown_path(&path)))?;
    if metadata.is_dir() {
        return Err(format!(
            "the path {} is a directory; the cat statement reads one file",
            shown_path(&path)
        ));
    }
    let length = metadata.len();
    let file = open_file(&path, working_directory)
        .map_err(|error| format!("the file {} could not be opened: {error}", shown_path(&path)))?;
    let mut bytes = Vec::new();
    file.take(READ_LIMIT)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("the file {} could not be read: {error}", shown_path(&path)))?;
    let read = bytes.len() as u64;
    let (content, invalid) = decode(&bytes);
    let mut text = format!("file {}\n", shown_path(&path));
    if read < length {
        text.push_str(&format!(
            "bytes {read} of {length} read (truncated at the {READ_LIMIT} byte limit)\n"
        ));
    } else {
        text.push_str(&format!("bytes {read} of {length} read\n"));
    }
    if invalid > 0 {
        text.push_str(&format!(
            "text {invalid} invalid byte sequences replaced\n"
        ));
    }
    text.push_str(&content);
    Ok(text)
}

/// Open one file through the working directory handle when it sits under the
/// working directory, descending one checked segment at a time with
/// `host_fs::open_at`. A path that does not sit under the working directory,
/// or that carries a segment the handle cannot take, is opened by path.
fn open_file(path: &Path, working_directory: &Option<PathBuf>) -> std::io::Result<fs::File> {
    let Ok(base) = base(working_directory) else {
        return fs::File::open(path);
    };
    let Ok(relative) = path.strip_prefix(&base) else {
        return fs::File::open(path);
    };
    let mut segments: Vec<Vec<u8>> = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(name) => segments.push(segment_bytes(name)),
            _ => return fs::File::open(path),
        }
    }
    if segments.is_empty() {
        return fs::File::open(path);
    }
    let mut current = fs::File::open(&base)?;
    let last = segments.len() - 1;
    for (index, segment) in segments.iter().enumerate() {
        // Intermediate segments must be directories; the last segment is the
        // file the cat statement reads.
        let flags = if index == last { 0 } else { 0x10_000 };
        current = crate::host_fs::open_at(&current, segment, flags)?;
    }
    Ok(current)
}

/// One path segment as the bytes the operating-system open call takes.
#[cfg(unix)]
fn segment_bytes(name: &std::ffi::OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    name.as_bytes().to_vec()
}

/// One path segment as the bytes the operating-system open call takes.
#[cfg(not(unix))]
fn segment_bytes(name: &std::ffi::OsStr) -> Vec<u8> {
    name.to_string_lossy().into_owned().into_bytes()
}

/// Describe one path.
pub(crate) fn describe(argument: &str, working_directory: &Option<PathBuf>) -> Result<String, String> {
    let text = argument.trim();
    if text.is_empty() {
        return Err("the stat statement requires a file path".into());
    }
    let path = resolve(working_directory, text)?;
    let metadata = fs::metadata(&path)
        .map_err(|error| format!("the path {} could not be read: {error}", shown_path(&path)))?;
    let kind = if metadata.is_dir() {
        "directory"
    } else if metadata.is_file() {
        "file"
    } else {
        "other"
    };
    let link = fs::symlink_metadata(&path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false);
    let modified = metadata
        .modified()
        .ok()
        .map(timestamp)
        .unwrap_or_else(|| "-".to_owned());
    let mut text = format!("file {}\n", shown_path(&path));
    text.push_str(&format!("kind {kind}\n"));
    text.push_str(&format!("size {} bytes\n", metadata.len()));
    text.push_str(&format!("modified {modified}\n"));
    if link {
        text.push_str("symlink yes\n");
    }
    Ok(text)
}

/// Show one value on the console's own lines.
///
/// A path or a name may carry a control character. The console answers in
/// lines, so such a character is shown escaped instead of breaking the
/// line it was written on.
fn shown(value: &str) -> String {
    let mut text = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            text.extend(character.escape_debug());
        } else {
            text.push(character);
        }
    }
    text
}

/// Show one path on the console's own lines.
fn shown_path(path: &Path) -> String {
    shown(&path.display().to_string())
}

/// The directory a relative path is resolved against.
fn base(working_directory: &Option<PathBuf>) -> Result<PathBuf, String> {
    match working_directory {
        Some(directory) => Ok(directory.clone()),
        None => std::env::current_dir()
            .map_err(|error| format!("the working directory could not be read: {error}")),
    }
}

/// Resolve one path argument against the console's working directory.
fn resolve(working_directory: &Option<PathBuf>, argument: &str) -> Result<PathBuf, String> {
    let text = unquote(argument.trim());
    if text.contains('\0') {
        return Err("the path argument contains a NUL byte".into());
    }
    if text.is_empty() {
        return base(working_directory);
    }
    let candidate = Path::new(&text);
    if candidate.is_absolute() {
        return Ok(candidate.to_path_buf());
    }
    Ok(base(working_directory)?.join(candidate))
}

/// Remove one pair of surrounding quotes from a path argument.
///
/// The consoles keep the quotes a caller wrote, so a path with a space in it
/// arrives as one argument either way.
fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        value[1..value.len() - 1].to_owned()
    } else {
        value.to_owned()
    }
}

/// One file time as a UTC stamp.
fn timestamp(time: SystemTime) -> String {
    let seconds = match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_secs() as i64,
        Err(error) => -(error.duration().as_secs() as i64),
    };
    let days = seconds.div_euclid(86_400);
    let clock = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        clock / 3600,
        (clock / 60) % 60,
        clock % 60
    )
}

/// Days since the Unix epoch to a civil date.
///
/// The standard era arithmetic: the day count is shifted into an era of
/// 146097 days, and the year, the day of the year and the month follow
/// from it.
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 { shifted } else { shifted - 146_096 } / 146_097;
    let day_of_era = (shifted - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}
