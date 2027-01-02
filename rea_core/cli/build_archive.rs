use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: &str = crate::mcp_server::PACKAGE_VERSION;
const PACKAGE_NAME: &str = "rea-agents";
const XZ_CHUNK_BYTES: usize = 32_768;

pub(super) fn find_source() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = std::env::var_os("REA_BUILD_COMPUTER_REA_SOURCE") {
        candidates.push(PathBuf::from(path));
    }
    if let Ok(current) = std::env::current_dir() {
        candidates.extend(current.ancestors().map(Path::to_path_buf));
    }
    if let Ok(executable) = std::env::current_exe() {
        candidates.extend(executable.ancestors().map(Path::to_path_buf));
    }
    if let Some(home) = home_directory() {
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local").join("share"));
        candidates.extend([
            local.join("rea-runtime").join("npm-global").join("node_modules").join(PACKAGE_NAME),
            home.join(".npm-global").join("lib").join("node_modules").join(PACKAGE_NAME),
            home.join(".local").join("lib").join("node_modules").join(PACKAGE_NAME),
            home.join(".local").join("share").join("rea-runtime").join("npm-global").join("node_modules").join(PACKAGE_NAME),
        ]);
    }
    for prefix in ["NPM_CONFIG_PREFIX", "npm_config_prefix"] {
        if let Some(prefix) = std::env::var_os(prefix) {
            let prefix = PathBuf::from(prefix);
            candidates.extend([
                prefix.join("node_modules").join(PACKAGE_NAME),
                prefix.join("lib").join("node_modules").join(PACKAGE_NAME),
            ]);
        }
    }
    let mut seen = BTreeSet::new();
    candidates.into_iter().filter_map(|path| absolute_lexical(&path))
        .filter(|path| !forbidden_package_source(path) && seen.insert(path.to_string_lossy().replace('/', "\\").to_ascii_lowercase()))
        .find(|path| is_package_source(path))
}

pub(super) fn pack(source: &Path, destination: &Path) -> Result<u64, String> {
    if forbidden_package_source(source) || !is_package_source(source) {
        return Err(format!("No compatible {PACKAGE_NAME} package source with its locked production dependencies is available."));
    }
    let parent = destination.parent().ok_or("The build-computer archive has no parent directory.")?;
    fs::create_dir_all(parent).map_err(|error| format!("Cannot create archive directory {}: {error}", parent.display()))?;
    let partial = parent.join(format!(".rea-{}-{}.partial.tar.xz", std::process::id(), nonce()));
    let result = pack_to_file(source, &partial).and_then(|size| {
        if destination.exists() {
            return Err(format!("Build-computer archive appeared while packing: {}", destination.display()));
        }
        fs::rename(&partial, destination).map_err(|error| format!("Cannot publish build-computer archive {}: {error}", destination.display()))?;
        Ok(size)
    });
    if result.is_err() { let _ = fs::remove_file(&partial); }
    result
}

fn pack_to_file(source: &Path, partial: &Path) -> Result<u64, String> {
    let package_text = fs::read_to_string(source.join("package.json"))
        .map_err(|error| format!("Cannot read {}: {error}", source.join("package.json").display()))?;
    let package = crate::parse(&package_text).map_err(|error| format!("Cannot parse REA package metadata: {error}"))?;
    let files = package.get("files").ok().and_then(|value| value.array().ok())
        .ok_or("The REA package does not declare its published file set.")?;
    let mut entries = BTreeMap::<String, PathBuf>::new();
    entries.insert(String::new(), source.to_path_buf());
    for name in ["package.json", "README.md", "LICENSE", "DISCLAIMER.md", "THIRD_PARTY_NOTICES.md", "npm-shrinkwrap.json", "package-lock.json"] {
        include_package_path(source, Path::new(name), &mut entries)?;
    }
    for item in files {
        let name = item.text().map_err(|_| "The REA package file list contains a non-text path.")?;
        let relative = safe_relative(name)?;
        include_package_path(source, &relative, &mut entries)?;
    }
    include_production_dependencies(source, &mut entries)?;
    let file = OpenOptions::new().write(true).create_new(true).open(partial)
        .map_err(|error| format!("Cannot create partial build-computer archive {}: {error}", partial.display()))?;
    let mut writer = XzWriter::new(file).map_err(|error| format!("Cannot start native XZ encoding: {error}"))?;
    let mut tar = TarWriter::new(&mut writer);
    tar.directory("rea-prod", 0o755, 0)?;
    let mut pax_id = 0u64;
    for (relative, path) in entries {
        if relative.is_empty() { continue; }
        let archive_path = format!("rea-prod/{relative}");
        append_path(&mut tar, &archive_path, &path, &mut pax_id)?;
    }
    tar.finish()?;
    drop(tar);
    let file = writer.finish().map_err(|error| format!("Cannot finish native XZ stream: {error}"))?;
    file.sync_all().map_err(|error| format!("Cannot flush build-computer archive: {error}"))?;
    let size = file.metadata().map_err(|error| format!("Cannot inspect build-computer archive: {error}"))?.len();
    Ok(size)
}

fn is_package_source(path: &Path) -> bool {
    if !is_real_directory(path) || !is_real_directory(&path.join("dist")) || !is_real_directory(&path.join("node_modules")) { return false; }
    let metadata = path.join("package.json");
    if !is_regular_file(&metadata) { return false; }
    let Ok(text) = fs::read_to_string(metadata) else { return false; };
    let Ok(package) = crate::parse(&text) else { return false; };
    package.get("name").ok().and_then(|value| value.text().ok()) == Some(PACKAGE_NAME)
        && package.get("version").ok().and_then(|value| value.text().ok()) == Some(VERSION)
        && (is_regular_file(&path.join("package-lock.json")) || is_regular_file(&path.join("npm-shrinkwrap.json")))
}

fn forbidden_package_source(path: &Path) -> bool {
    let local = match std::env::var_os("LOCALAPPDATA") { Some(value) => PathBuf::from(value), None => return false };
    let local = absolute_lexical(&local).unwrap_or(local);
    let forbidden_root = local.join("rllm");
    let is_within_forbidden = |candidate: &Path| {
        let candidate = candidate.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        let mut forbidden = forbidden_root.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        if !forbidden.ends_with('\\') { forbidden.push('\\'); }
        candidate == forbidden.trim_end_matches('\\') || candidate.starts_with(&forbidden)
    };
    is_within_forbidden(path)
        || fs::canonicalize(path).ok().is_some_and(|canonical| is_within_forbidden(&canonical))
}

fn absolute_lexical(path: &Path) -> Option<PathBuf> {
    let path = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().ok()?.join(path) };
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => normalized.push(component.as_os_str()),
            Component::CurDir => {},
            Component::ParentDir => { normalized.pop(); },
        }
    }
    Some(normalized)
}

fn is_real_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
}

fn home_directory() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from)
}

fn include_package_path(source: &Path, relative: &Path, entries: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    let relative = safe_relative(&relative.to_string_lossy())?;
    if relative.components().any(|part| matches!(part, Component::Normal(name) if name == ".git" || name == "node_modules")) { return Ok(()); }
    let path = source.join(&relative);
    if fs::symlink_metadata(&path).is_err() { return Ok(()); }
    walk_package_tree(&path, &relative, entries)
}

fn safe_relative(value: &str) -> Result<PathBuf, String> {
    let path = Path::new(value);
    if path.as_os_str().is_empty() || path.is_absolute()
        || path.components().any(|part| !matches!(part, Component::Normal(_)))
        || value.contains('\0') {
        return Err(format!("Unsafe package path in REA metadata: {value}"));
    }
    Ok(path.to_path_buf())
}

fn walk_package_tree(path: &Path, relative: &Path, entries: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(|error| format!("Cannot inspect package path {}: {error}", path.display()))?;
    let key = relative.to_string_lossy().replace('\\', "/");
    if key.split('/').any(|part| part == ".git") { return Ok(()); }
    entries.insert(key, path.to_path_buf());
    if metadata.file_type().is_dir() {
        let mut children = fs::read_dir(path).map_err(|error| format!("Cannot list package path {}: {error}", path.display()))?
            .map(|entry| entry.map_err(|error| format!("Cannot read package directory {}: {error}", path.display())))
            .collect::<Result<Vec<_>, _>>()?;
        children.sort_by_key(|entry| entry.file_name());
        for entry in children {
            let name = entry.file_name();
            if name == ".git" || name == "node_modules" { continue; }
            let child_relative = relative.join(&name);
            walk_package_tree(&entry.path(), &child_relative, entries)?;
        }
    }
    Ok(())
}

fn include_production_dependencies(source: &Path, entries: &mut BTreeMap<String, PathBuf>) -> Result<(), String> {
    let node_modules = source.join("node_modules");
    let lock_path = if source.join("package-lock.json").is_file() { source.join("package-lock.json") } else { source.join("npm-shrinkwrap.json") };
    let lock_text = fs::read_to_string(&lock_path).map_err(|error| format!("Cannot read production dependency lock {}: {error}", lock_path.display()))?;
    let lock = crate::parse(&lock_text).map_err(|error| format!("Cannot parse production dependency lock: {error}"))?;
    let packages = lock.get("packages").ok().and_then(|value| match value { crate::Json::Obj(object) => Some(object), _ => None });
    let packages = packages.ok_or("The production dependency lock has no package table; a clean lockfile-driven production archive cannot be assembled.")?;
    entries.insert("node_modules".into(), node_modules.clone());
    let mut production_roots = BTreeSet::new();
    for (name, record) in packages.iter() {
        let Some(relative) = name.strip_prefix("node_modules/") else { continue; };
        let dev = matches!(record.get("dev"), Ok(crate::Json::Bool(true)));
        let optional = matches!(record.get("optional"), Ok(crate::Json::Bool(true)))
            || matches!(record.get("devOptional"), Ok(crate::Json::Bool(true)));
        if dev || optional { continue; }
        let relative = safe_relative(relative)?;
        let package_path = node_modules.join(&relative);
        let metadata = fs::symlink_metadata(&package_path).map_err(|error| {
            format!("Required production package {name} from the lockfile is missing at {}: {error}", package_path.display())
        })?;
        if !metadata.is_dir() && !metadata.file_type().is_symlink() {
            return Err(format!("Required production package {name} is not a directory at {}.", package_path.display()));
        }
        if !package_path.is_dir() {
            return Err(format!("Required production package {name} is not available as a directory at {}.", package_path.display()));
        }
        let expected_version = record.get("version").and_then(crate::Json::text).map_err(|_| {
            format!("Required production package {name} has no text version in the lockfile.")
        })?;
        let package_metadata_path = package_path.join("package.json");
        let package_text = fs::read_to_string(&package_metadata_path).map_err(|error| {
            format!("Required production package {name} has no readable package.json at {}: {error}", package_metadata_path.display())
        })?;
        let package_metadata = crate::parse(&package_text).map_err(|error| format!("Cannot parse {}: {error}", package_metadata_path.display()))?;
        let actual_version = package_metadata.get("version").and_then(crate::Json::text).map_err(|_| {
            format!("Required production package {name} has no text version in {}.", package_metadata_path.display())
        })?;
        if actual_version != expected_version {
            return Err(format!("Required production package {name} is version {actual_version}, while the lockfile requires {expected_version}."));
        }
        let archive_root = Path::new("node_modules").join(&relative);
        production_roots.insert(archive_root.clone());
        walk_package_tree(&package_path, &archive_root, entries)?;
    }
    let bin = node_modules.join(".bin");
    if is_real_directory(&bin) {
        let mut children = fs::read_dir(&bin).map_err(|error| format!("Cannot list production executable links in {}: {error}", bin.display()))?
            .map(|entry| entry.map_err(|error| format!("Cannot read production executable link in {}: {error}", bin.display())))
            .collect::<Result<Vec<_>, _>>()?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            let metadata = fs::symlink_metadata(child.path()).map_err(|error| format!("Cannot inspect production executable link {}: {error}", child.path().display()))?;
            if !metadata.file_type().is_symlink() { continue; }
            let target = fs::read_link(child.path()).map_err(|error| format!("Cannot read production executable link {}: {error}", child.path().display()))?;
            let resolved = absolute_lexical(&bin.join(target)).ok_or("Cannot normalize a production executable link target.")?;
            let included = production_roots.iter().any(|root| {
                let root = absolute_lexical(&source.join(root)).unwrap_or_else(|| source.join(root));
                resolved.starts_with(root)
            });
            if included {
                walk_package_tree(&child.path(), &Path::new("node_modules/.bin").join(child.file_name()), entries)?;
            }
        }
    }
    Ok(())
}

fn append_path<W: Write>(tar: &mut TarWriter<W>, archive_path: &str, source: &Path, pax_id: &mut u64) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source).map_err(|error| format!("Cannot inspect archive input {}: {error}", source.display()))?;
    let mode = file_mode(&metadata);
    let mtime = metadata.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok()).map_or(0, |duration| duration.as_secs());
    if metadata.file_type().is_symlink() {
        let target = fs::read_link(source).map_err(|error| format!("Cannot read package link {}: {error}", source.display()))?;
        tar.symlink(archive_path, &target.to_string_lossy(), mode, mtime, pax_id)?;
    } else if metadata.is_dir() {
        tar.directory(archive_path, mode, mtime)?;
    } else if metadata.is_file() {
        tar.file(archive_path, source, mode, mtime, metadata.len(), pax_id)?;
    }
    Ok(())
}

#[cfg(unix)]
fn file_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn file_mode(metadata: &fs::Metadata) -> u32 {
    if metadata.is_dir() { 0o755 } else { 0o644 }
}

fn nonce() -> u128 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() }

struct TarWriter<W: Write> { output: W }

impl<W: Write> TarWriter<W> {
    fn new(output: W) -> Self { Self { output } }

    fn directory(&mut self, name: &str, mode: u32, mtime: u64) -> Result<(), String> {
        let name = if name.ends_with('/') { name.to_owned() } else { format!("{name}/") };
        self.entry(&name, "", mode, 0, mtime, b'5', None, None)
    }

    fn symlink(&mut self, name: &str, target: &str, mode: u32, mtime: u64, pax_id: &mut u64) -> Result<(), String> {
        self.entry(name, target, mode, 0, mtime, b'2', None, Some(pax_id))
    }

    fn file(&mut self, name: &str, path: &Path, mode: u32, mtime: u64, size: u64, pax_id: &mut u64) -> Result<(), String> {
        let mut file = File::open(path).map_err(|error| format!("Cannot read package file {}: {error}", path.display()))?;
        self.header_with_pax(name, "", mode, size, mtime, b'0', Some(pax_id))?;
        let mut remaining = size;
        let mut buffer = [0u8; 64 * 1024];
        while remaining > 0 {
            let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
            let count = file.read(&mut buffer[..wanted]).map_err(|error| format!("Cannot read package file {}: {error}", path.display()))?;
            if count == 0 { return Err(format!("Package file changed while packing: {}", path.display())); }
            self.output.write_all(&buffer[..count]).map_err(|error| format!("Cannot write tar payload: {error}"))?;
            remaining -= count as u64;
        }
        self.pad(size)
    }

    fn entry(&mut self, name: &str, link: &str, mode: u32, size: u64, mtime: u64, kind: u8, body: Option<&[u8]>, pax_id: Option<&mut u64>) -> Result<(), String> {
        self.header_with_pax(name, link, mode, size, mtime, kind, pax_id)?;
        if let Some(body) = body {
            self.output.write_all(body).map_err(|error| format!("Cannot write tar metadata: {error}"))?;
            self.pad(body.len() as u64)?;
        }
        Ok(())
    }

    fn header_with_pax(&mut self, name: &str, link: &str, mode: u32, size: u64, mtime: u64, kind: u8, mut pax_id: Option<&mut u64>) -> Result<(), String> {
        let (ustar_name, prefix) = split_ustar_path(name).unwrap_or_else(|| (format!("entry-{}", pax_id.as_ref().map_or(0, |value| **value)), String::new()));
        let mut records = Vec::new();
        if split_ustar_path(name).is_none() { records.extend(pax_record("path", name)); }
        if link.len() > 100 { records.extend(pax_record("linkpath", link)); }
        if !records.is_empty() {
            let id = pax_id.as_deref_mut().map_or(0, |value| { *value += 1; *value });
            let pax_name = format!("PaxHeaders/{id}");
            self.write_header(&pax_name, "", 0o644, records.len() as u64, mtime, b'x', "", "")?;
            self.output.write_all(&records).map_err(|error| format!("Cannot write tar path metadata: {error}"))?;
            self.pad(records.len() as u64)?;
        }
        let (name, prefix) = if split_ustar_path(name).is_some() { (ustar_name, prefix) } else { (format!("entry-{}", pax_id.as_ref().map_or(0, |value| **value)), String::new()) };
        let link = if link.len() > 100 { "" } else { link };
        self.write_header(&name, link, mode, size, mtime, kind, &prefix, "")
    }

    fn write_header(&mut self, name: &str, link: &str, mode: u32, size: u64, mtime: u64, kind: u8, prefix: &str, _unused: &str) -> Result<(), String> {
        let mut header = [0u8; 512];
        put_bytes(&mut header[0..100], name.as_bytes())?;
        put_octal(&mut header[100..108], mode as u64)?;
        put_octal(&mut header[108..116], 0)?;
        put_octal(&mut header[116..124], 0)?;
        put_octal(&mut header[124..136], size)?;
        put_octal(&mut header[136..148], mtime)?;
        header[148..156].fill(b' ');
        header[156] = kind;
        put_bytes(&mut header[157..257], link.as_bytes())?;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        put_bytes(&mut header[345..500], prefix.as_bytes())?;
        let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        let checksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(checksum.as_bytes());
        self.output.write_all(&header).map_err(|error| format!("Cannot write tar header: {error}"))
    }

    fn pad(&mut self, size: u64) -> Result<(), String> {
        let padding = ((512 - (size % 512)) % 512) as usize;
        if padding != 0 { self.output.write_all(&[0u8; 512][..padding]).map_err(|error| format!("Cannot pad tar entry: {error}"))?; }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), String> {
        self.output.write_all(&[0u8; 1024]).map_err(|error| format!("Cannot finish tar stream: {error}"))
    }
}

fn split_ustar_path(path: &str) -> Option<(String, String)> {
    if path.as_bytes().len() <= 100 { return Some((path.to_owned(), String::new())); }
    for (index, _) in path.bytes().enumerate().filter(|(_, byte)| *byte == b'/').rev() {
        let prefix = &path[..index];
        let name = &path[index + 1..];
        if prefix.as_bytes().len() <= 155 && name.as_bytes().len() <= 100 { return Some((name.to_owned(), prefix.to_owned())); }
    }
    None
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let tail = format!(" {key}={value}\n");
    let mut length = tail.len() + 1;
    loop {
        let next = tail.len() + length.to_string().len();
        if next == length { break; }
        length = next;
    }
    format!("{length}{tail}").into_bytes()
}

fn put_bytes(field: &mut [u8], value: &[u8]) -> Result<(), String> {
    if value.len() > field.len() { return Err("Tar field exceeds its fixed header size.".into()); }
    field[..value.len()].copy_from_slice(value);
    Ok(())
}

fn put_octal(field: &mut [u8], value: u64) -> Result<(), String> {
    let text = format!("{:0width$o}\0", value, width = field.len() - 1);
    if text.len() > field.len() { return Err("Tar numeric field exceeds its fixed header size.".into()); }
    field.fill(0);
    field[..text.len()].copy_from_slice(text.as_bytes());
    Ok(())
}

struct XzWriter<W: Write> {
    output: W,
    chunk: Vec<u8>,
    crc64: u64,
    uncompressed_size: u64,
    compressed_size: u64,
}

impl<W: Write> XzWriter<W> {
    fn new(mut output: W) -> io::Result<Self> {
        let flags = [0u8, 4u8];
        output.write_all(b"\xfd7zXZ\0")?;
        output.write_all(&flags)?;
        output.write_all(&crc32(&flags).to_le_bytes())?;
        let mut header = [0x02, 0x00, 0x21, 0x01, 0x00, 0x00, 0x00, 0x00];
        let checksum = crc32(&header);
        output.write_all(&header)?;
        output.write_all(&checksum.to_le_bytes())?;
        header.fill(0);
        Ok(Self { output, chunk: Vec::with_capacity(XZ_CHUNK_BYTES), crc64: u64::MAX, uncompressed_size: 0, compressed_size: 0 })
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.chunk.is_empty() { return Ok(()); }
        let compressed = encode_lzma2_chunk(&self.chunk)?;
        self.output.write_all(&compressed)?;
        self.compressed_size = self.compressed_size.checked_add(compressed.len() as u64)
            .ok_or_else(|| io::Error::other("XZ compressed size overflow"))?;
        self.chunk.clear();
        Ok(())
    }

    fn finish(mut self) -> io::Result<W> {
        self.flush_chunk()?;
        self.output.write_all(&[0x00])?;
        self.compressed_size += 1;
        let check = !self.crc64;
        self.output.write_all(&check.to_le_bytes())?;
        let unpadded = 12u64 + self.compressed_size + 8;
        let padding = ((4 - unpadded % 4) % 4) as usize;
        self.output.write_all(&[0u8; 3][..padding])?;
        let mut index = vec![0u8];
        put_vli(&mut index, 1);
        put_vli(&mut index, unpadded);
        put_vli(&mut index, self.uncompressed_size);
        while index.len() % 4 != 0 { index.push(0); }
        let index_crc = crc32(&index);
        index.extend_from_slice(&index_crc.to_le_bytes());
        let index_size = index.len() as u64;
        self.output.write_all(&index)?;
        let backward = u32::try_from(index_size / 4 - 1).map_err(|_| io::Error::other("XZ index is too large"))?;
        let mut footer = Vec::with_capacity(6);
        footer.extend_from_slice(&backward.to_le_bytes());
        footer.extend_from_slice(&[0, 4]);
        self.output.write_all(&crc32(&footer).to_le_bytes())?;
        self.output.write_all(&footer)?;
        self.output.write_all(b"YZ")?;
        self.output.flush()?;
        Ok(self.output)
    }
}

impl<W: Write> Write for XzWriter<W> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let original = bytes.len();
        while !bytes.is_empty() {
            let count = (XZ_CHUNK_BYTES - self.chunk.len()).min(bytes.len());
            let part = &bytes[..count];
            self.crc64 = crc64_update(self.crc64, part);
            self.uncompressed_size = self.uncompressed_size.saturating_add(count as u64);
            self.chunk.extend_from_slice(part);
            bytes = &bytes[count..];
            if self.chunk.len() == XZ_CHUNK_BYTES { self.flush_chunk()?; }
        }
        Ok(original)
    }

    fn flush(&mut self) -> io::Result<()> { self.flush_chunk()?; self.output.flush() }
}

const LZMA_PROBABILITY_TOTAL: u32 = 1 << 11;
const LZMA_PROBABILITY_MOVE_BITS: u32 = 5;
const LZMA_LITERAL_CONTEXT_BITS: usize = 3;
const LZMA_POSITION_STATE_BITS: usize = 2;
const LZMA_STATE_COUNT: usize = 12;
const LZMA_LITERAL_MODEL_SIZE: usize = 0x300;

struct LzmaRangeEncoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    output: Vec<u8>,
}

impl LzmaRangeEncoder {
    fn new() -> Self {
        Self { low: 0, range: u32::MAX, cache: 0, cache_size: 1, output: Vec::new() }
    }

    fn encode_bit(&mut self, probability: &mut u16, bit: u32) {
        let bound = (self.range >> 11) * u32::from(*probability);
        if bit == 0 {
            self.range = bound;
            *probability = (*probability).saturating_add(((LZMA_PROBABILITY_TOTAL as u16 - *probability) >> LZMA_PROBABILITY_MOVE_BITS) as u16);
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
            *probability -= *probability >> LZMA_PROBABILITY_MOVE_BITS;
        }
        if self.range < (1 << 24) {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn encode_tree(&mut self, probabilities: &mut [u16], symbol: usize, bits: usize) {
        let mut model = 1usize;
        for bit_index in (0..bits).rev() {
            let bit = ((symbol >> bit_index) & 1) as u32;
            self.encode_bit(&mut probabilities[model], bit);
            model = (model << 1) | bit as usize;
        }
    }

    fn shift_low(&mut self) {
        let low32 = self.low as u32;
        let carry = (self.low >> 32) as u8;
        if low32 < 0xff00_0000 || carry != 0 {
            let mut cached = self.cache;
            loop {
                self.output.push(cached.wrapping_add(carry));
                cached = 0xff;
                self.cache_size -= 1;
                if self.cache_size == 0 { break; }
            }
            self.cache = (low32 >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = u64::from(low32 << 8);
    }

    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 { self.shift_low(); }
        self.output
    }
}

struct LzmaLiteralEncoder {
    range: LzmaRangeEncoder,
    is_match: Vec<u16>,
    is_rep: Vec<u16>,
    length_choice: u16,
    length_low: Vec<u16>,
    position_slot: Vec<u16>,
    literal: Vec<u16>,
}

impl LzmaLiteralEncoder {
    fn new() -> Self {
        Self {
            range: LzmaRangeEncoder::new(),
            is_match: vec![1024; LZMA_STATE_COUNT * (1 << LZMA_POSITION_STATE_BITS)],
            is_rep: vec![1024; LZMA_STATE_COUNT],
            length_choice: 1024,
            length_low: vec![1024; (1 << LZMA_POSITION_STATE_BITS) * 8],
            position_slot: vec![1024; (1 << LZMA_POSITION_STATE_BITS) * 64],
            literal: vec![1024; (1 << LZMA_LITERAL_CONTEXT_BITS) * LZMA_LITERAL_MODEL_SIZE],
        }
    }

    fn encode(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut position = 0usize;
        let mut state = 0usize;
        let mut previous = 0u8;
        while position < bytes.len() {
            let position_state = position & ((1 << LZMA_POSITION_STATE_BITS) - 1);
            let match_index = state * (1 << LZMA_POSITION_STATE_BITS) + position_state;
            let run = if position > 0 && bytes[position] == previous {
                bytes[position..].iter().take_while(|byte| **byte == previous).count().min(9)
            } else { 0 };
            if run >= 3 {
                self.range.encode_bit(&mut self.is_match[match_index], 1);
                self.range.encode_bit(&mut self.is_rep[state], 0);
                self.range.encode_bit(&mut self.length_choice, 0);
                let length_code = run - 2;
                let low_start = position_state * 8;
                self.range.encode_tree(&mut self.length_low[low_start..low_start + 8], length_code, 3);
                let length_to_position_state = length_code.min(3);
                let slot_start = length_to_position_state * 64;
                self.range.encode_tree(&mut self.position_slot[slot_start..slot_start + 64], 0, 6);
                previous = bytes[position + run - 1];
                state = if state < 7 { 7 } else { 10 };
                position += run;
            } else {
                self.range.encode_bit(&mut self.is_match[match_index], 0);
                let context = usize::from(previous >> (8 - LZMA_LITERAL_CONTEXT_BITS));
                let base = context * LZMA_LITERAL_MODEL_SIZE;
                let mut symbol = 1usize;
                let byte = bytes[position];
                for bit_index in (0..8).rev() {
                    let bit = u32::from((byte >> bit_index) & 1);
                    self.range.encode_bit(&mut self.literal[base + symbol], bit);
                    symbol = (symbol << 1) | bit as usize;
                }
                previous = byte;
                state = if state < 4 { 0 } else if state < 10 { state - 3 } else { state - 6 };
                position += 1;
            }
        }
        std::mem::replace(&mut self.range, LzmaRangeEncoder::new()).finish()
    }
}

fn encode_lzma2_chunk(bytes: &[u8]) -> io::Result<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > (1 << 21) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "LZMA2 chunk input is outside the format bounds"));
    }
    let encoded = LzmaLiteralEncoder::new().encode(bytes);
    if encoded.is_empty() || encoded.len() > (1 << 16) {
        return Err(io::Error::other("Native LZMA2 encoder produced an invalid compressed chunk size"));
    }
    let uncompressed_minus_one = (bytes.len() - 1) as u32;
    let compressed_minus_one = (encoded.len() - 1) as u16;
    let control = 0xe0 | ((uncompressed_minus_one >> 16) as u8 & 0x1f);
    let mut output = Vec::with_capacity(encoded.len() + 6);
    output.push(control);
    output.push((uncompressed_minus_one >> 8) as u8);
    output.push(uncompressed_minus_one as u8);
    output.push((compressed_minus_one >> 8) as u8);
    output.push(compressed_minus_one as u8);
    output.push(((2 * 5 + 0) * 9 + LZMA_LITERAL_CONTEXT_BITS) as u8);
    output.extend_from_slice(&encoded);
    Ok(output)
}

fn put_vli(output: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        output.push((value as u8) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 { crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 }; }
    }
    !crc
}

fn crc64_update(mut crc: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        crc ^= u64::from(*byte);
        for _ in 0..8 { crc = if crc & 1 != 0 { (crc >> 1) ^ 0xc96c_5795_d787_0f42 } else { crc >> 1 }; }
    }
    crc
}
