//! UTC-5 peak/off-peak provider routing and secret-free REA workshop hints.
//!
//! Fixed offset UTC-5 year-round (no DST). Schedule windows are half-open.
//! Unclear or invalid clocks are treated as peak.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

/// Local Strata Queen OpenAI-compatible base URL (loopback; never a home path).
pub const DEFAULT_QUEEN_URL: &str = "http://127.0.0.1:8080/v1";
/// Optional override for the Queen base URL (must be a URL, never a filesystem home path).
pub const QUEEN_URL_ENV: &str = "RLLM_QUEEN_URL";

/// Off-peak primary model / tier id.
pub const TIER_DEEPSEEK: &str = "DeepSeek-Flash-off_peak";
/// Peak primary and off-peak first fallback.
pub const TIER_MINIMAX: &str = "MiniMax-M3.1-Flash";
/// Final local fallback tier id (Strata Queen).
pub const TIER_QUEEN: &str = "Queen";

/// Bounded retries on the current tier before falling through the chain.
pub const MAX_BACKOFF_ATTEMPTS: u32 = 3;
/// Initial backoff delay in milliseconds.
pub const BACKOFF_BASE_MS: u64 = 200;
/// Cap on exponential backoff delay in milliseconds.
pub const BACKOFF_MAX_MS: u64 = 5_000;
/// Default REA workshop request timeout hint.
pub const DEFAULT_TIMEOUT_MS: u64 = 60_000;

/// Weekday in UTC-5. Sunday = 0 … Saturday = 6 (Unix epoch day 0 was Thursday).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Weekday {
    Sun = 0,
    Mon = 1,
    Tue = 2,
    Wed = 3,
    Thu = 4,
    Fri = 5,
    Sat = 6,
}

impl Weekday {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Sun),
            1 => Some(Self::Mon),
            2 => Some(Self::Tue),
            3 => Some(Self::Wed),
            4 => Some(Self::Thu),
            5 => Some(Self::Fri),
            6 => Some(Self::Sat),
            _ => None,
        }
    }
}

/// Peak vs off-peak schedule window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleWindow {
    Peak,
    OffPeak,
}

/// Ordered routing tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProviderTier {
    DeepSeekFlashOffPeak,
    MiniMaxM31Flash,
    Queen,
}

impl ProviderTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeepSeekFlashOffPeak => TIER_DEEPSEEK,
            Self::MiniMaxM31Flash => TIER_MINIMAX,
            Self::Queen => TIER_QUEEN,
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::parse_label(id)
    }

    /// Match a model id or profile name against a tier. Exact or substring,
    /// case-insensitive; longest tier id wins when several match.
    pub fn parse_label(label: &str) -> Option<Self> {
        let lower = label.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        let candidates = [
            Self::DeepSeekFlashOffPeak,
            Self::MiniMaxM31Flash,
            Self::Queen,
        ];
        let mut best: Option<(usize, Self)> = None;
        for tier in candidates {
            let needle = tier.as_str().to_ascii_lowercase();
            if lower == needle || lower.contains(&needle) {
                let len = needle.len();
                if best.map(|(prev, _)| len > prev).unwrap_or(true) {
                    best = Some((len, tier));
                }
            }
        }
        best.map(|(_, tier)| tier)
    }
}

/// True when a profile model and/or name identifies `tier`.
pub fn profile_matches_tier(model: &str, name: &str, tier: ProviderTier) -> bool {
    let needle = tier.as_str();
    contains_ignore_ascii_case(model, needle) || contains_ignore_ascii_case(name, needle)
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

/// Tier for a saved profile from its model id, falling back to its name.
pub fn tier_of_profile(model: &str, name: &str) -> Option<ProviderTier> {
    ProviderTier::parse_label(model).or_else(|| ProviderTier::parse_label(name))
}

/// One saved connection considered for schedule selection: index + model + name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileRef {
    pub index: usize,
    pub model: String,
    pub name: String,
}

impl ProfileRef {
    pub fn new(index: usize, model: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            index,
            model: model.into(),
            name: name.into(),
        }
    }

    pub fn matches(&self, tier: ProviderTier) -> bool {
        profile_matches_tier(&self.model, &self.name, tier)
    }

    pub fn tier(&self) -> Option<ProviderTier> {
        tier_of_profile(&self.model, &self.name)
    }
}

/// Extract schedule profile refs from a `profiles` JSON array.
pub fn profile_refs_from_json(profiles: &Json) -> Vec<ProfileRef> {
    let Arr(list) = profiles else {
        return Vec::new();
    };
    list.iter()
        .enumerate()
        .map(|(index, profile)| {
            let model = profile
                .get("model")
                .ok()
                .and_then(|v| v.text().ok())
                .unwrap_or("")
                .to_string();
            let name = profile
                .get("name")
                .ok()
                .and_then(|v| v.text().ok())
                .unwrap_or("")
                .to_string();
            ProfileRef::new(index, model, name)
        })
        .collect()
}

/// Next saved profile on the UTC-5 fallback chain after `failed_index`.
/// Returns `None` when the failed profile is not on the chain or no later tier
/// has a matching usable profile (caller keeps harness failover).
pub fn select_fallback_profile(
    profiles: &[ProfileRef],
    failed_index: usize,
    window: ScheduleWindow,
    failure: FailureClass,
) -> Option<usize> {
    let failed = profiles.iter().find(|p| p.index == failed_index)?;
    let current = failed.tier()?;
    let mut next = next_tier_after_failure(window, current, failure)?;
    loop {
        if let Some(found) = profiles.iter().find(|p| p.index != failed_index && p.matches(next)) {
            return Some(found.index);
        }
        next = next_tier_after_failure(window, next, failure)?;
    }
}

/// When the selected profile is DeepSeek and `window` is peak (or unclear→peak),
/// return the MiniMax (peak primary) profile index if one is saved.
pub fn select_peak_switch_profile(
    profiles: &[ProfileRef],
    current_index: usize,
    window: ScheduleWindow,
) -> Option<usize> {
    let current = profiles.iter().find(|p| p.index == current_index)?;
    let tier = current.tier()?;
    if !should_switch_to_peak_before_turn(tier, window) {
        return None;
    }
    let target = primary_tier(window);
    profiles
        .iter()
        .find(|p| p.index != current_index && p.matches(target))
        .map(|p| p.index)
}

/// Failure classes that advance the fallback chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureClass {
    Http429,
    Http5xx,
    Timeout,
    EmptyWork,
}

/// Off-peak chain: DeepSeek → MiniMax → Queen.
pub const OFF_PEAK_CHAIN: &[ProviderTier] = &[
    ProviderTier::DeepSeekFlashOffPeak,
    ProviderTier::MiniMaxM31Flash,
    ProviderTier::Queen,
];

/// Peak chain: MiniMax → Queen.
pub const PEAK_CHAIN: &[ProviderTier] = &[
    ProviderTier::MiniMaxM31Flash,
    ProviderTier::Queen,
];

/// Non-secret routing hint attached to REA workshop / MCP tool arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaRoutingHint {
    pub preferred_tier: String,
    pub timeout_ms: u64,
    pub local_fallback_url: String,
}

impl ReaRoutingHint {
    pub fn new(preferred_tier: impl Into<String>, timeout_ms: u64, local_fallback_url: impl Into<String>) -> Self {
        Self {
            preferred_tier: preferred_tier.into(),
            timeout_ms,
            local_fallback_url: local_fallback_url.into(),
        }
    }

    /// Hint for the active UTC-5 schedule (wall clock; unclear → peak).
    pub fn for_current_schedule() -> Self {
        Self::for_window(schedule_window_now(), DEFAULT_TIMEOUT_MS)
    }

    pub fn for_window(window: ScheduleWindow, timeout_ms: u64) -> Self {
        Self::new(primary_tier(window).as_str(), timeout_ms, queen_url())
    }

    /// Serialize to the crate Json with ONLY the three allowed fields.
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("preferred_tier", s(&self.preferred_tier)),
            ("timeout_ms", Num(self.timeout_ms.to_string())),
            ("local_fallback_url", s(&self.local_fallback_url)),
        ])
    }
}

/// Queen base URL from env or the loopback default.
pub fn queen_url() -> String {
    match std::env::var(QUEEN_URL_ENV) {
        Ok(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                DEFAULT_QUEEN_URL.to_string()
            } else {
                trimmed.to_string()
            }
        }
        Err(_) => DEFAULT_QUEEN_URL.to_string(),
    }
}

/// Convert Unix seconds to fixed UTC-5 (weekday, hour, minute).
/// Returns `None` when the instant is before the Unix epoch (unclear clock).
/// The first five UTC hours of the epoch map to the previous UTC-5 civil day
/// and remain valid (e.g. unix 0 → Wed 19:00 UTC-5).
pub fn utc5_from_unix(unix_seconds: i64) -> Option<(Weekday, u8, u8)> {
    if unix_seconds < 0 {
        return None;
    }
    let adjusted = unix_seconds - 5 * 3600;
    let days = adjusted.div_euclid(86_400);
    let seconds_in_day = adjusted.rem_euclid(86_400) as u32;
    let hour = (seconds_in_day / 3600) as u8;
    let minute = ((seconds_in_day % 3600) / 60) as u8;
    // 1970-01-01 was Thursday. With Sun=0: Thu=4 → (days + 4) % 7.
    let weekday = Weekday::from_u8(((days.rem_euclid(7) + 4) % 7) as u8)?;
    Some((weekday, hour, minute))
}

/// Pure schedule classification from an explicit UTC-5 civil time.
pub fn schedule_window_at_utc5(weekday: Weekday, hour: u8, minute: u8) -> ScheduleWindow {
    let _ = minute; // half-open windows are hour-granular; minute kept for API clarity
    let morning_peak = matches!(
        weekday,
        Weekday::Mon | Weekday::Tue | Weekday::Wed | Weekday::Thu | Weekday::Fri
    ) && (1..5).contains(&hour);
    let evening_peak = matches!(
        weekday,
        Weekday::Sun | Weekday::Mon | Weekday::Tue | Weekday::Wed | Weekday::Thu
    ) && (20..23).contains(&hour);
    if morning_peak || evening_peak {
        ScheduleWindow::Peak
    } else {
        ScheduleWindow::OffPeak
    }
}

/// Schedule at a Unix timestamp. Invalid/unclear → peak.
pub fn schedule_window_at_unix(unix_seconds: i64) -> ScheduleWindow {
    match utc5_from_unix(unix_seconds) {
        Some((weekday, hour, minute)) => schedule_window_at_utc5(weekday, hour, minute),
        None => ScheduleWindow::Peak,
    }
}

/// Schedule from the system clock. Failed or pre-epoch reads → peak.
pub fn schedule_window_now() -> ScheduleWindow {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => {
            let secs = duration.as_secs();
            if secs > i64::MAX as u64 {
                ScheduleWindow::Peak
            } else {
                schedule_window_at_unix(secs as i64)
            }
        }
        Err(_) => ScheduleWindow::Peak,
    }
}

pub fn chain_for(window: ScheduleWindow) -> &'static [ProviderTier] {
    match window {
        ScheduleWindow::Peak => PEAK_CHAIN,
        ScheduleWindow::OffPeak => OFF_PEAK_CHAIN,
    }
}

pub fn primary_tier(window: ScheduleWindow) -> ProviderTier {
    chain_for(window)[0]
}

pub fn primary_tier_now() -> ProviderTier {
    primary_tier(schedule_window_now())
}

/// Model id string for the schedule-driven primary tier.
pub fn schedule_primary_model_id(window: ScheduleWindow) -> &'static str {
    primary_tier(window).as_str()
}

/// Next tier after a classified failure, or `None` when the chain is exhausted.
pub fn next_tier_after_failure(
    window: ScheduleWindow,
    current: ProviderTier,
    failure: FailureClass,
) -> Option<ProviderTier> {
    let _ = failure; // all listed failure classes advance the same chain
    let chain = chain_for(window);
    let index = chain.iter().position(|tier| *tier == current)?;
    chain.get(index + 1).copied()
}

/// Bounded exponential backoff delay for attempt `0..MAX_BACKOFF_ATTEMPTS`.
/// Returns `None` when attempts are exhausted (caller should fall through the chain).
pub fn backoff_delay_ms(attempt: u32) -> Option<u64> {
    if attempt >= MAX_BACKOFF_ATTEMPTS {
        return None;
    }
    let shift = attempt.min(16);
    Some((BACKOFF_BASE_MS.saturating_mul(1u64 << shift)).min(BACKOFF_MAX_MS))
}

/// Cap on Retry-After waits for same-tier retries (milliseconds).
/// If a server Retry-After exceeds this, the runtime falls back instead of waiting.
/// Documented bound: 30 seconds — longer than BACKOFF_MAX_MS so short Retry-After
/// values still extend the exponential backoff, but never blocks the UI for minutes.
pub const RETRY_AFTER_CAP_MS: u64 = 30_000;

/// Same-tier retry vs fall through after a transient schedule-routing failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryDecision {
    /// Re-dispatch the same tier/profile after `delay_ms`.
    RetrySameTier { delay_ms: u64 },
    /// Same-tier attempts exhausted or Retry-After too large — advance the chain.
    FallBack,
}

/// Pure decision: given a transient failure class, the 0-based same-tier attempt
/// counter, and an optional Retry-After (seconds), either retry the same tier
/// with a delay or fall back to the next schedule tier.
///
/// Transient classes (all of `FailureClass`): 429, 5xx, timeout, empty-work.
/// Delay is `max(backoff_delay_ms(attempt), retry_after_ms)` capped at
/// `RETRY_AFTER_CAP_MS`. If Retry-After alone exceeds the cap → `FallBack`.
pub fn retry_decision(
    failure: FailureClass,
    same_tier_attempt: u32,
    retry_after_seconds: Option<u64>,
) -> RetryDecision {
    let _ = failure; // every FailureClass is treated as transient for same-tier retry
    let Some(backoff) = backoff_delay_ms(same_tier_attempt) else {
        return RetryDecision::FallBack;
    };
    let mut delay_ms = backoff;
    if let Some(seconds) = retry_after_seconds {
        let retry_after_ms = seconds.saturating_mul(1000);
        if retry_after_ms > RETRY_AFTER_CAP_MS {
            return RetryDecision::FallBack;
        }
        delay_ms = delay_ms.max(retry_after_ms);
    }
    delay_ms = delay_ms.min(RETRY_AFTER_CAP_MS);
    RetryDecision::RetrySameTier { delay_ms }
}

/// True when the saved profile at `index` is on the UTC-5 schedule chain for `window`.
pub fn profile_on_schedule_chain(
    profiles: &[ProfileRef],
    index: usize,
    window: ScheduleWindow,
) -> bool {
    let Some(profile) = profiles.iter().find(|p| p.index == index) else {
        return false;
    };
    let Some(tier) = profile.tier() else {
        return false;
    };
    chain_for(window).iter().any(|t| *t == tier)
}

/// True when a DeepSeek off-peak run must switch to MiniMax before the next turn
/// because the current UTC-5 time (or unclear clock) is peak.
pub fn should_switch_to_peak_before_turn(current_tier: ProviderTier, window: ScheduleWindow) -> bool {
    current_tier == ProviderTier::DeepSeekFlashOffPeak && window == ScheduleWindow::Peak
}

/// Same helper using a Unix timestamp (invalid → peak window).
pub fn should_switch_to_peak_before_turn_at(
    current_tier: ProviderTier,
    unix_seconds: Option<i64>,
) -> bool {
    let window = match unix_seconds {
        Some(secs) => schedule_window_at_unix(secs),
        None => ScheduleWindow::Peak,
    };
    should_switch_to_peak_before_turn(current_tier, window)
}

/// Guard: serialized hint contains only the three allowed fields and no secret-like keys.
pub fn routing_hint_is_secret_free(hint: &Json) -> Result<()> {
    let Obj(fields) = hint else {
        return Err("ReaRoutingHint must be a JSON object".into());
    };
    const ALLOWED: &[&str] = &["preferred_tier", "timeout_ms", "local_fallback_url"];
    const FORBIDDEN_SUBSTR: &[&str] = &[
        "key",
        "token",
        "secret",
        "authorization",
        "password",
        "credential",
        "api_key",
        "apikey",
        "bearer",
    ];
    if fields.len() != ALLOWED.len() {
        return Err(format!(
            "ReaRoutingHint must have exactly {} fields, found {}",
            ALLOWED.len(),
            fields.len()
        ));
    }
    for (name, _) in fields.iter() {
        if !ALLOWED.contains(&name.as_str()) {
            return Err(format!("ReaRoutingHint has unexpected field {name}"));
        }
        let lower = name.to_ascii_lowercase();
        for bad in FORBIDDEN_SUBSTR {
            // Allow "preferred_tier" / "local_fallback_url" which do not contain forbidden tokens
            // as whole field-name roles; only reject if the field name itself is secret-like.
            if lower == *bad || lower.starts_with(&format!("{bad}_")) || lower.ends_with(&format!("_{bad}")) {
                return Err(format!("ReaRoutingHint field {name} looks secret-like"));
            }
        }
    }
    for allowed in ALLOWED {
        if fields.get(*allowed).is_none() {
            return Err(format!("ReaRoutingHint missing field {allowed}"));
        }
    }
    Ok(())
}

/// Attach a non-secret routing hint object under `routing_hint` without touching other fields
/// and without inserting API keys. No-op when `routing_hint` is already present.
pub fn attach_routing_hint(arguments: &mut Json, hint: &ReaRoutingHint) {
    let Obj(fields) = arguments else { return; };
    if fields.contains_key("routing_hint") {
        return;
    }
    let json = hint.to_json();
    let _ = routing_hint_is_secret_free(&json);
    fields.insert("routing_hint".into(), json);
}

/// True when a REA tool name is a workshop entry that should receive routing hints.
pub fn is_workshop_tool(name: &str) -> bool {
    name.starts_with("workshop_")
}

