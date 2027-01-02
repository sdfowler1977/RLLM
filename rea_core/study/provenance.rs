//! Provenance for every studied artifact. Every claim in the study carries one.
//!
//! A source says where it was fetched from, when it was fetched, the digest
//! of the bytes as served, and the licence class the artifact itself
//! declares. REA never stores a licence *text* and never decides, in code,
//! whether a licence permits something: the decision is a human's, taken in
//! the study record's adopt/not-adopt trail.

use crate::Json::*;
use crate::{obj, s, Json};
use std::time::{SystemTime, UNIX_EPOCH};

/// The licence class a source is recorded under. A class is what the
/// artifact declares, reduced to the question a human has to answer; the
/// licence text itself never enters the product.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenseClass {
    Permissive,
    WeakCopyleft,
    Unlicensed,
    Unknown,
}

impl LicenseClass {
    pub fn label(&self) -> &'static str {
        match self {
            LicenseClass::Permissive => "permissive",
            LicenseClass::WeakCopyleft => "weak-copyleft",
            LicenseClass::Unlicensed => "unlicensed",
            LicenseClass::Unknown => "unknown",
        }
    }

    /// The class a recorded label names. An unknown label reads as unknown;
    /// it never guesses.
    pub fn parse(label: &str) -> LicenseClass {
        match label.trim() {
            "permissive" => LicenseClass::Permissive,
            "weak-copyleft" => LicenseClass::WeakCopyleft,
            "unlicensed" => LicenseClass::Unlicensed,
            _ => LicenseClass::Unknown,
        }
    }
}

/// What kind of artifact a source is. The kind tells a reader how much the
/// source can be trusted to describe a wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Integration,
    WriteUp,
    Specification,
    Documentation,
}

impl SourceKind {
    pub fn label(&self) -> &'static str {
        super::grammar::source_kind_label(*self)
    }

    pub fn parse(label: &str) -> SourceKind {
        let label = label.trim();
        for kind in [
            SourceKind::Integration,
            SourceKind::WriteUp,
            SourceKind::Specification,
            SourceKind::Documentation,
        ] {
            if label == super::grammar::source_kind_label(kind) {
                return kind;
            }
        }
        SourceKind::Documentation
    }
}

/// The identity of one studied artifact.
#[derive(Clone, Debug)]
pub struct SourceRef {
    pub title: String,
    pub link: String,
    pub fetched_at: String,
    pub digest: String,
    pub bytes: u64,
    pub license_class: LicenseClass,
    pub kind: SourceKind,
}

impl SourceRef {
    /// The citation string a plan carries: where it came from, when it was
    /// fetched, and what its bytes were.
    pub fn citation(&self) -> String {
        format!("{} (fetched {}, {})", self.link, self.fetched_at, self.digest)
    }

    pub fn to_json(&self) -> Json {
        obj(vec![
            ("title", s(&self.title)),
            ("link", s(&self.link)),
            ("fetched_at", s(&self.fetched_at)),
            ("digest", s(&self.digest)),
            ("bytes", Num(self.bytes.to_string())),
            ("license_class", s(self.license_class.label())),
            ("kind", s(self.kind.label())),
        ])
    }

    pub fn from_json(value: &Json) -> Option<SourceRef> {
        let title = value.get("title").ok()?.text().ok()?.to_owned();
        let link = value.get("link").ok()?.text().ok()?.to_owned();
        let fetched_at = value.get("fetched_at").ok()?.text().ok()?.to_owned();
        let digest = value.get("digest").ok()?.text().ok()?.to_owned();
        let bytes = match value.get("bytes").ok()? {
            Num(raw) | Str(raw) => raw.parse::<u64>().ok()?,
            _ => 0,
        };
        let license_class = LicenseClass::parse(value.get("license_class").ok()?.text().ok()?);
        let kind = SourceKind::parse(value.get("kind").ok()?.text().ok()?);
        Some(SourceRef { title, link, fetched_at, digest, bytes, license_class, kind })
    }
}

/// The digest of the raw bytes as served: "sha256:<64 hex>".
pub fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", crate::plist::sha256(bytes))
}

/// The licence class an SPDX identifier names. REA never guesses: an
/// identifier it does not know reads as unknown, and no licence is inferred
/// from a file name, a repository name or a protocol.
pub fn license_class_of(spdx: Option<&str>) -> LicenseClass {
    let Some(identifier) = spdx else { return LicenseClass::Unknown };
    match identifier.trim() {
        "" => LicenseClass::Unknown,
        "MIT" | "BSD-2-Clause" | "BSD-3-Clause" | "Apache-2.0" | "ISC" | "Zlib" | "Unlicense" | "CC0-1.0" => LicenseClass::Permissive,
        "LGPL-2.1" | "LGPL-3.0" | "EPL-1.0" | "EPL-2.0" | "MPL-2.0" | "CDDL-1.0" => LicenseClass::WeakCopyleft,
        "NONE" | "NOASSERTION" | "Proprietary" => LicenseClass::Unlicensed,
        _ => LicenseClass::Unknown,
    }
}

/// A source can be cited when it says where it came from, when it was
/// fetched, and what its bytes were. A source that cannot be cited is not
/// usable as evidence, so a plan built on one is refused.
pub fn is_citable(source: &SourceRef) -> bool {
    !source.title.trim().is_empty()
        && !source.link.trim().is_empty()
        && !source.fetched_at.trim().is_empty()
        && source.digest.len() == 71
        && source.digest.starts_with("sha256:")
        && source.digest[7..].chars().all(|item| item.is_ascii_hexdigit())
}

/// The current time as an RFC3339 UTC timestamp. The study records every
/// moment in this form, so two rows can be ordered by reading them.
pub fn utc_timestamp() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    format_utc(now.as_secs() as i64)
}

/// Format one moment as an RFC3339 UTC timestamp.
pub fn format_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

/// The civil date of a day count since the unix epoch. This is the standard
/// days-to-civil conversion; it needs no table and no dependency.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 { shifted } else { shifted - 146_096 } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}
