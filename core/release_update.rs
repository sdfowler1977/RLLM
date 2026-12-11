//! Staging and verifying GitHub release assets is independent of the installer.
use super::{Json, Result};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub const FEED: &str = "https://api.github.com/repos/sdfowler1977/RLLM/releases?per_page=100";
const PREFIX: &str = "https://github.com/sdfowler1977/RLLM/releases/download/";
pub const LIMIT: u64 = 256 * 1024 * 1024;
const META_LIMIT: u64 = 4 * 1024 * 1024;
#[path = "incremental_digest.rs"]
mod hashing;

#[derive(Clone)]
pub struct Release {
    pub tag: String,
    pub name: String,
    pub digest: String,
    pub size: u64,
}
impl Release {
    fn from_json(row: &Json) -> Option<Self> {
        let string = |key| row.get(key).ok()?.text().ok().map(str::to_owned);
        Some(Self {
            tag: string("tag")?,
            name: string("name")?,
            digest: string("digest")?,
            size: row.get("size").ok()?.string().parse().ok()?,
        })
    }
    fn json(&self) -> Json {
        super::obj(vec![
            ("tag", super::s(&self.tag)),
            ("name", super::s(&self.name)),
            ("digest", super::s(&self.digest)),
            ("size", Json::Num(self.size.to_string())),
        ])
    }
    fn eligible(&self, os: &str, arch: &str, floor: &str, version: u64) -> bool {
        let prefix = match os {
            "android" => "RLLM__Android-Lab__",
            "windows" => "RLLM__Windows-Desktop__",
            "linux" => "RLLM__Linux-Desktop__",
            _ => return false,
        };
        let Some(stamp) = self.tag.strip_prefix(prefix) else {
            return false;
        };
        let pattern = b"0000-00-00__00-00-00Z";
        if stamp.len() != pattern.len()
            || !stamp.bytes().zip(pattern).all(|(a, &b)| {
                if b == b'0' {
                    a.is_ascii_digit()
                } else {
                    a == b
                }
            })
        {
            return false;
        }
        if self.size == 0
            || self.size > LIMIT
            || self.digest.len() != 64
            || !self.digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return false;
        }
        if os == "android" {
            self.name
                .strip_prefix("RLLM-Lab-")
                .and_then(|s| s.strip_suffix(".apk"))
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|v| v > version)
        } else {
            let name = match (os, arch) {
                ("windows", "x86_64") => "RLLM-Setup-x64.exe",
                ("windows", "aarch64") => "RLLM-Setup.exe",
                ("linux", "x86_64") => "RLLM-Desktop-linux-x86_64",
                ("linux", "aarch64") => "RLLM-Desktop-linux-aarch64",
                _ => return false,
            };
            stamp > floor && self.name == name
        }
    }
}

fn releases(feed: &[u8]) -> Result<Vec<Release>> {
    let doc = super::parse(std::str::from_utf8(feed).map_err(|e| e.to_string())?)?;
    let mut releases = Vec::new();
    for row in doc.array()? {
        if row.get("draft") != Ok(&Json::Bool(false))
            || row.get("prerelease") != Ok(&Json::Bool(false))
        {
            continue;
        }
        let tag = row.get("tag_name")?.text()?;
        for item in row.get("assets")?.array()? {
            let Some(digest) = item
                .get("digest")
                .ok()
                .and_then(|j| j.text().ok())
                .and_then(|s| s.strip_prefix("sha256:"))
            else {
                continue;
            };
            let asset = Release {
                tag: tag.into(),
                name: item.get("name")?.text()?.into(),
                size: item
                    .get("size")?
                    .string()
                    .parse()
                    .map_err(|_| "Invalid release size")?,
                digest: digest.to_ascii_lowercase(),
            };
            releases.push(asset);
        }
    }
    Ok(releases)
}

// A browser inserts " (1)" before the extension when downloading another copy.
fn original_name(name: &str) -> String {
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let stem = stem.rsplit_once(" (").and_then(|(base, suffix)| {
        let digits = suffix.strip_suffix(')')?;
        (!digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit())).then_some(base)
    }).unwrap_or(stem);
    if extension.is_empty() { stem.to_owned() } else { format!("{stem}.{extension}") }
}
fn io(e: std::io::Error) -> String {
    e.to_string()
}
fn hash_file(path: &Path, size: u64) -> Result<String> {
    let mut file = fs::File::open(path).map_err(io)?;
    if file.metadata().map_err(io)?.len() != size {
        return Err("Update size mismatch".into());
    }
    let mut hash = hashing::Digest::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer).map_err(io)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count])?;
    }
    Ok(hash.finish())
}
pub struct Cache<'a> {
    pub directory: &'a Path,
    pub os: &'a str,
    pub arch: &'a str,
    pub floor: &'a str,
    pub version: u64,
}
impl Cache<'_> {
    pub fn lock(&self) -> Result<fs::File> {
        fs::create_dir_all(self.directory).map_err(io)?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.directory.join("update.lock"))
            .map_err(io)?;
        lock.try_lock()
            .map_err(|_| "Another update check is in progress".to_string())?;
        Ok(lock)
    }
    fn record(&self) -> PathBuf {
        self.directory.join("ready.json")
    }
    fn payload(&self, asset: &Release) -> PathBuf {
        self.directory
            .join(format!("{}-{}", asset.digest, asset.name))
    }
    pub fn ready(&self) -> Result<Option<(PathBuf, Release)>> {
        let data = match fs::read_to_string(self.record()) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let asset = Release::from_json(&super::parse(&data)?).ok_or("Unreadable update record")?;
        if !asset.eligible(self.os, self.arch, self.floor, self.version) {
            return Ok(None);
        }
        if fs::read_to_string(self.directory.join("offered"))
            .ok()
            .as_deref()
            == Some(&asset.digest)
        {
            return Ok(None);
        }
        let path = self.payload(&asset);
        if hash_file(&path, asset.size)? != asset.digest {
            return Err("The saved update failed SHA-256 verification".into());
        }
        Ok(Some((path, asset)))
    }
    pub fn accepted(&self, asset: &Release) -> Result<()> {
        // Launching an installer does not prove installation. Keep the ready
        // record until the running version confirms that it was replaced.
        fs::write(self.directory.join("offered"), &asset.digest).map_err(io)
    }
    /// Called with update.lock held. Only inspect direct children of our private cache.
    pub fn clean(&self) -> Result<()> {
        let keep = match fs::read_to_string(self.record()) {
            Ok(record) => {
                let asset = Release::from_json(&super::parse(&record)?).ok_or("Unreadable update record")?;
                if !asset.eligible(self.os, self.arch, "", 0) {
                    return Err("Unrecognized staged update".into());
                }
                if self.floor == "unstamped" || asset.eligible(self.os, self.arch, self.floor, self.version) {
                    Some(self.payload(&asset))
                } else {
                    fs::remove_file(self.record()).map_err(io)?;
                    None
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(io(e)),
        };
        for entry in fs::read_dir(self.directory).map_err(io)? {
            let entry = entry.map_err(io)?;
            if Some(&entry.path()) == keep.as_ref() || !entry.file_type().map_err(io)?.is_file() { continue; }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let owned = name.split_once('-').is_some_and(|(digest, file)| {
                digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit())
                    && match self.os {
                        "windows" => matches!(file, "RLLM-Setup.exe" | "RLLM-Setup-x64.exe"),
                        "linux" => matches!(file, "RLLM-Desktop-linux-x86_64" | "RLLM-Desktop-linux-aarch64"),
                        "android" => file.strip_prefix("RLLM-Lab-").and_then(|v| v.strip_suffix(".apk"))
                            .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())),
                        _ => false,
                    }
            });
            if owned || matches!(name, "download.part" | "record.part") {
                fs::remove_file(entry.path()).map_err(io)?;
            }
        }
        Ok(())
    }
    pub fn stage(
        &self,
        download: impl FnMut(&str, u64, &mut dyn Write) -> Result<()>,
    ) -> Result<String> {
        self.stage_with_downloads(download, None)
    }
    fn obsolete_downloads(&self, directory: &Path, assets: &[Release]) -> Result<()> {
        let (older, current_or_newer): (Vec<_>, Vec<_>) = assets.iter()
            .filter(|r| r.eligible(self.os, self.arch, "", 0)).partition(|r| {
            if self.os == "android" {
                r.name.strip_prefix("RLLM-Lab-").and_then(|n| n.strip_suffix(".apk"))
                    .and_then(|n| n.parse::<u64>().ok()).is_some_and(|v| v < self.version)
            } else {
                self.floor != "unstamped" && r.tag.rsplit_once("Desktop__").is_some_and(|(_, t)| t < self.floor)
            }
        });
        if older.is_empty() { return Ok(()); }
        let current = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok());
        for entry in fs::read_dir(directory).map_err(io)? {
            let entry = entry.map_err(io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|n| n.starts_with("RLLM")) else { continue };
            let name = original_name(name);
            if !entry.file_type().map_err(io)?.is_file() { continue; }
            let path = entry.path();
            let before = entry.metadata().map_err(io)?;
            let size = before.len();
            let mut matches = older.iter().filter(|r| r.name == name && r.size == size).peekable();
            if matches.peek().is_none() || current.as_ref().is_some_and(|p| path.canonicalize().as_ref().ok() == Some(p)) { continue; }
            let digest = hash_file(&path, size)?;
            let after = fs::symlink_metadata(&path).map_err(io)?;
            if matches.any(|r| r.digest == digest) && !current_or_newer.iter().any(|r| r.digest == digest)
                && after.is_file() && before.len() == after.len() && before.modified().map_err(io)? == after.modified().map_err(io)? {
                fs::remove_file(path).map_err(io)?;
            }
        }
        Ok(())
    }
    pub fn stage_with_downloads(
        &self, mut download: impl FnMut(&str, u64, &mut dyn Write) -> Result<()>, downloads: Option<&Path>,
    ) -> Result<String> {
        let mut feed = Vec::new();
        download(FEED, META_LIMIT, &mut feed)?;
        let assets = releases(&feed)?;
        let cleanup = downloads.filter(|d| d.is_dir()).and_then(|dir| self.obsolete_downloads(dir, &assets).err());
        let message = |status: &str| match &cleanup {
            Some(error) => format!("{status}. Downloads cleanup: {error}"),
            None => status.to_owned(),
        };
        let Some(asset) = assets.into_iter().filter(|r| r.eligible(self.os, self.arch, self.floor, self.version))
            .max_by(|a,b| a.tag.cmp(&b.tag)) else {
            return Ok(message("Up to date"));
        };
        if fs::read_to_string(self.directory.join("offered"))
            .ok()
            .as_deref()
            == Some(&asset.digest)
        {
            return Ok(message("Update already offered"));
        }
        if self
            .ready()
            .ok()
            .flatten()
            .is_some_and(|(_, previous)| previous.digest == asset.digest)
        {
            return Ok(message("Update ready for next opening"));
        }
        let partial = self.directory.join("download.part");
        let mut output = fs::File::create(&partial).map_err(io)?;
        download(
            &format!("{PREFIX}{}/{}", asset.tag, asset.name),
            asset.size,
            &mut output,
        )?;
        output.sync_all().map_err(io)?;
        drop(output);
        if hash_file(&partial, asset.size)? != asset.digest {
            return Err("Downloaded update failed SHA-256 verification".into());
        }
        let path = self.payload(&asset);
        fs::rename(partial, path).map_err(io)?;
        let record = self.directory.join("record.part");
        fs::write(&record, asset.json().string()).map_err(io)?;
        fs::rename(record, self.record()).map_err(io)?;
        self.clean()?;
        Ok(message("Update ready for next opening"))
    }
}

#[cfg(target_os = "android")]
pub fn android(request: &Json) -> Result<Json> {
    let dir = Path::new(request.get("directory")?.text()?);
    let version = request
        .get("version")?
        .string()
        .parse()
        .map_err(|_| "Invalid installed version")?;
    let cache = Cache {
        directory: dir,
        os: "android",
        arch: std::env::consts::ARCH,
        floor: "",
        version,
    };
    let _lock = cache.lock()?;
    match request.get("action")?.text()? {
        "clean" => { cache.clean()?; Ok(Json::Null) }
        "ready" => Ok(match cache.ready()? {
            Some((path, _)) => super::s(path.to_str().ok_or("Invalid update path")?),
            None => Json::Null,
        }),
        "stage" | "enable" => {
            if request.get("action")?.text()? == "enable" {
                let _ = fs::remove_file(dir.join("offered"));
            }
            let downloads = request.get("downloads").ok().and_then(|v| v.text().ok()).map(Path::new);
            Ok(super::s(&cache.stage_with_downloads(crate::release_https::download, downloads)?))
        }
        "accepted" => {
            if let Some((_, asset)) = cache.ready()? {
                if asset.digest == request.get("digest")?.text()? {
                    cache.accepted(&asset)?
                }
            }
            Ok(Json::Null)
        }
        _ => Err("Unknown update operation".into()),
    }
}
