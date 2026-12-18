//! Per-source intake marker. The marker advances only after a usable page.
//! A failed page leaves the previous marker in place. Nothing here dials a network.

pub const MAX_SOURCES: usize = 64;
pub const MAX_NAME: usize = 80;
pub const MAX_MARKER: usize = 256;
pub const MAX_ERROR: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub marker: String,
    pub status: String,
    pub error: String,
}

fn bounded(value: &str, max: usize, label: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) || value.len() > max {
        return Err(format!("{label} must be at most {max} characters without control characters"));
    }
    Ok(())
}

pub fn accept_name(name: &str) -> Result<(), String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("name must be 1 to 80 characters without control characters".into());
    }
    bounded(name, MAX_NAME, "name")
}

pub fn apply(previous: Option<&Source>, name: &str, marker: &str, status: &str, error: &str) -> Result<Source, String> {
    accept_name(name)?;
    bounded(marker, MAX_MARKER, "marker")?;
    bounded(error, MAX_ERROR, "error")?;
    let name = name.trim().to_string();
    match status {
        "ok" | "partial" => {
            if marker.trim().is_empty() {
                return Err("a usable page needs a marker".into());
            }
            Ok(Source { name, marker: marker.trim().to_string(), status: status.to_string(), error: String::new() })
        }
        "failed" => {
            if error.trim().is_empty() {
                return Err("a failed page needs an error".into());
            }
            let kept = previous.map(|source| source.marker.clone()).unwrap_or_default();
            Ok(Source { name, marker: kept, status: "failed".into(), error: error.trim().to_string() })
        }
        _ => Err("status must be ok, partial, or failed".into()),
    }
}

