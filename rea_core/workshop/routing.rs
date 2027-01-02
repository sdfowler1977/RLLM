//! G8.4 §2-§3: the routing configuration, the UTC-5 schedule, the
//! fallback chains, and the per-round routing decision.
//!
//! The clock basis is fixed **EST = UTC-5 all year, DST ignored**. Peak
//! windows are Monday-Friday 01:00-05:00 EST and Sunday-Thursday
//! 20:00-23:00 EST (end-exclusive); every other moment — including
//! configured Chinese public holidays — is off-peak. An unclear or
//! unparseable system clock is treated as PEAK, so an unclear clock never
//! silently picks the cheap lane.
//!
//! The chains are Bob's binding schedule:
//! - peak: `minimax` -> `local_queen`
//! - off-peak: `deepseek` -> `minimax` -> `local_queen`
//!
//! Before every round the schedule is re-evaluated; a run that started
//! off-peak on DeepSeek switches to MiniMax the moment peak begins
//! (peak-boundary handoff) and never stays on DeepSeek into peak.
//!
//! Secrets are referenced by environment-variable NAME everywhere: the
//! config file and every persisted byte carries names, never values.

use crate::Json;
use super::read_json;
use std::time::{SystemTime, UNIX_EPOCH};

/// The fixed EST offset: five hours west of UTC, all year.
pub const EST_OFFSET_SECONDS: i64 = -5 * 3600;

/// The provider ids. These are DATA (the wire vocabulary of the routing
/// schedule), never identifiers in generated source.
pub const PROVIDER_MINIMAX: &str = "minimax";
pub const PROVIDER_DEEPSEEK: &str = "deepseek";
pub const PROVIDER_LOCAL_QUEEN: &str = "local_queen";

/// The clock a routing decision is evaluated against. Tests inject a
/// fixed clock; production reads the system clock. An injected clock makes
/// the schedule a pure function of its instant, so the truth table is
/// testable without moving the wall clock.
#[derive(Clone, Copy, Debug)]
pub enum ClockSource {
    System,
    Fixed(SystemTime),
}

impl ClockSource {
    /// The current instant as milliseconds since the unix epoch, or `None`
    /// when the clock is unclear.
    pub fn now_ms(&self) -> Option<i64> {
        match *self {
            ClockSource::Fixed(instant) => instant
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|elapsed| elapsed.as_millis() as i64),
            ClockSource::System => SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|elapsed| elapsed.as_millis() as i64),
        }
    }
}

/// One provider's endpoint configuration. The API key is reached only
/// through its environment-variable name; the value is never stored here,
/// logged, or persisted.
#[derive(Clone, Debug)]
pub struct ProviderConfig {
    pub id: String,
    pub base_url: String,
    pub model: String,
    pub api_key_env: String,
    pub fallback_api_key_env: String,
}

impl ProviderConfig {
    /// The API key value, resolved from the environment at call time.
    /// The primary name is tried first, then the fallback name. An
    /// unauthenticated loopback endpoint may legitimately resolve to
    /// `None`; the Authorization header is then omitted.
    pub fn resolve_api_key(&self) -> Option<String> {
        for name in [&self.api_key_env, &self.fallback_api_key_env] {
            if name.is_empty() {
                continue;
            }
            if let Ok(value) = std::env::var(name) {
                if !value.trim().is_empty() {
                    return Some(value);
                }
            }
        }
        None
    }
}

/// The timeout and retry envelope of one LLM request (G8.4 §1 defaults;
/// every value is configurable).
#[derive(Clone, Debug)]
pub struct LlmEnvelope {
    pub connect_timeout_ms: u64,
    pub read_idle_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub retry_attempts: u64,
    pub retry_backoff_base_ms: u64,
    pub retry_after_cap_ms: u64,
}

impl Default for LlmEnvelope {
    fn default() -> Self {
        LlmEnvelope {
            connect_timeout_ms: 10_000,
            read_idle_timeout_ms: 180_000,
            total_timeout_ms: 600_000,
            retry_attempts: 2,
            retry_backoff_base_ms: 1_000,
            retry_after_cap_ms: 30_000,
        }
    }
}

/// The whole routing configuration: mode, providers, holidays, envelope.
#[derive(Clone, Debug)]
pub struct RoutingConfig {
    /// `schedule` (default), `override`, or `local_only`.
    pub mode: String,
    /// The provider id used when mode is `override`.
    pub override_provider: String,
    pub providers: Vec<ProviderConfig>,
    /// Chinese public holiday dates (`YYYY-MM-DD`) treated as off-peak.
    pub holidays: Vec<String>,
    pub envelope: LlmEnvelope,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        RoutingConfig {
            mode: "schedule".to_owned(),
            override_provider: String::new(),
            providers: vec![
                ProviderConfig {
                    id: PROVIDER_MINIMAX.to_owned(),
                    base_url: "https://api.minimax.io/v1".to_owned(),
                    model: "MiniMax-M3.1-Flash".to_owned(),
                    api_key_env: "CUSTOM_MINIMAX_API_KEY".to_owned(),
                    fallback_api_key_env: "MINIMAX_API_KEY".to_owned(),
                },
                ProviderConfig {
                    id: PROVIDER_DEEPSEEK.to_owned(),
                    base_url: "https://api.minimax.io/v1".to_owned(),
                    model: "DeepSeek-Flash-off_peak".to_owned(),
                    api_key_env: "CUSTOM_MINIMAX_API_KEY".to_owned(),
                    fallback_api_key_env: "DEEPSEEK_API_KEY".to_owned(),
                },
                ProviderConfig {
                    id: PROVIDER_LOCAL_QUEEN.to_owned(),
                    base_url: "http://127.0.0.1:8080/v1".to_owned(),
                    model: "Queen".to_owned(),
                    api_key_env: "REA_LOCAL_LLM_API_KEY".to_owned(),
                    fallback_api_key_env: String::new(),
                },
            ],
            holidays: Vec::new(),
            envelope: LlmEnvelope::default(),
        }
    }
}

impl RoutingConfig {
    pub fn provider(&self, id: &str) -> Option<&ProviderConfig> {
        self.providers.iter().find(|item| item.id == id)
    }
}

// ---------------------------------------------------------------------------
// Config resolution
// ---------------------------------------------------------------------------

/// Resolve the routing configuration through the spec's search order:
/// 1. `REA_WORKSHOP_LLM_CONFIG` (explicit path)
/// 2. `$REA_DATA_DIR/workshop/llm_routing.json`
/// 3. `$XDG_CONFIG_HOME/rea/llm_routing.json` or `$HOME/.config/rea/llm_routing.json`
/// 4. built-in defaults parameterized by the environment variables below.
///
/// Environment overrides are applied last and win over the file:
/// `REA_WORKSHOP_ROUTING_MODE`, `REA_WORKSHOP_OVERRIDE_PROVIDER`,
/// `REA_WORKSHOP_MINIMAX_BASE_URL/_MODEL/_API_KEY_ENV`,
/// `REA_WORKSHOP_DEEPSEEK_BASE_URL/_MODEL/_API_KEY_ENV`,
/// `REA_WORKSHOP_LOCAL_BASE_URL/_MODEL/_API_KEY_ENV`,
/// `REA_WORKSHOP_HOLIDAYS_FILE`.
pub fn resolve_config(data_root: &std::path::Path) -> RoutingConfig {
    let mut config = RoutingConfig::default();
    for path in config_search_paths(data_root) {
        if let Some(value) = read_json(&path) {
            apply_file(&mut config, &value);
            break;
        }
    }
    if let Ok(path) = std::env::var("REA_WORKSHOP_HOLIDAYS_FILE") {
        if !path.trim().is_empty() {
            if let Some(value) = read_json(std::path::Path::new(&path)) {
                if let Json::Arr(items) = &value {
                    config.holidays = items
                        .iter()
                        .filter_map(|item| item.text().ok().map(str::to_owned))
                        .collect();
                }
            }
        }
    }
    apply_env(&mut config);
    config
}

fn config_search_paths(data_root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    if let Ok(value) = std::env::var("REA_WORKSHOP_LLM_CONFIG") {
        if !value.trim().is_empty() {
            paths.push(std::path::PathBuf::from(value));
        }
    }
    paths.push(data_root.join("workshop").join("llm_routing.json"));
    if let Ok(value) = std::env::var("XDG_CONFIG_HOME") {
        if !value.trim().is_empty() {
            paths.push(std::path::Path::new(&value).join("rea").join("llm_routing.json"));
        }
    }
    if let Ok(value) = std::env::var("HOME") {
        if !value.trim().is_empty() {
            paths.push(std::path::Path::new(&value).join(".config").join("rea").join("llm_routing.json"));
        }
    }
    paths
}

fn apply_file(config: &mut RoutingConfig, value: &Json) {
    if let Ok(mode) = value.get("routing_mode").and_then(|item| item.text()) {
        config.mode = mode.to_owned();
    }
    if let Ok(provider) = value.get("override_provider").and_then(|item| item.text()) {
        config.override_provider = provider.to_owned();
    }
    if let Ok(items) = value.get("holidays").and_then(|item| item.array()) {
        config.holidays = items.iter().filter_map(|item| item.text().ok().map(str::to_owned)).collect();
    }
    if let Ok(items) = value.get("providers").and_then(|item| item.array()) {
        for item in items {
            let Ok(id) = item.get("id").and_then(|value| value.text()) else { continue };
            let Some(target) = config.providers.iter_mut().find(|entry| entry.id == id) else {
                continue;
            };
            if let Ok(base_url) = item.get("base_url").and_then(|value| value.text()) {
                target.base_url = base_url.to_owned();
            }
            if let Ok(model) = item.get("model").and_then(|value| value.text()) {
                target.model = model.to_owned();
            }
            if let Ok(api_key_env) = item.get("api_key_env").and_then(|value| value.text()) {
                target.api_key_env = api_key_env.to_owned();
            }
        }
    }
}

fn apply_env(config: &mut RoutingConfig) {
    if let Ok(value) = std::env::var("REA_WORKSHOP_ROUTING_MODE") {
        if !value.trim().is_empty() {
            config.mode = value.trim().to_owned();
        }
    }
    if let Ok(value) = std::env::var("REA_WORKSHOP_OVERRIDE_PROVIDER") {
        if !value.trim().is_empty() {
            config.override_provider = value.trim().to_owned();
        }
    }
    env_override(config, PROVIDER_MINIMAX, "REA_WORKSHOP_MINIMAX");
    env_override(config, PROVIDER_DEEPSEEK, "REA_WORKSHOP_DEEPSEEK");
    env_override(config, PROVIDER_LOCAL_QUEEN, "REA_WORKSHOP_LOCAL");
}

fn env_override(config: &mut RoutingConfig, id: &str, prefix: &str) {
    let Some(target) = config.providers.iter_mut().find(|entry| entry.id == id) else {
        return;
    };
    if let Ok(value) = std::env::var(format!("{prefix}_BASE_URL")) {
        if !value.trim().is_empty() {
            target.base_url = value.trim().to_owned();
        }
    }
    if let Ok(value) = std::env::var(format!("{prefix}_MODEL")) {
        if !value.trim().is_empty() {
            target.model = value.trim().to_owned();
        }
    }
    if let Ok(value) = std::env::var(format!("{prefix}_API_KEY_ENV")) {
        if !value.trim().is_empty() {
            target.api_key_env = value.trim().to_owned();
        }
    }
}

// ---------------------------------------------------------------------------
// The schedule
// ---------------------------------------------------------------------------

/// The civil instant of one moment under fixed EST: seconds since the
/// unix epoch shifted by the EST offset, then split. The day-of-week is
/// computed from the day count (the unix epoch was a Thursday), so the
/// schedule needs no table and no dependency.
pub fn est_instant(utc_ms: i64) -> (i64, i64, i64, i64, i64) {
    let utc_seconds = utc_ms.div_euclid(1000);
    let est_seconds = utc_seconds + EST_OFFSET_SECONDS;
    let days = est_seconds.div_euclid(86_400);
    let rest = est_seconds.rem_euclid(86_400);
    // 1970-01-01 was a Thursday; with 0 = Sunday that is day 4.
    let day_of_week = (days + 4).rem_euclid(7);
    (days, day_of_week, rest / 3600, (rest % 3600) / 60, rest % 60)
}

/// The EST civil date of one moment as `YYYY-MM-DD`, for holiday
/// comparison. A tableless days-to-civil conversion.
pub fn est_date(utc_ms: i64) -> String {
    let (days, _, _, _, _) = est_instant(utc_ms);
    let shifted = days + 719_468;
    let era = if shifted >= 0 { shifted } else { shifted - 146_096 } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 } as u32;
    let year = if year <= 0 { year - 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}")
}

/// Is `utc_ms` inside a peak window under the fixed EST schedule? Peak is
/// Monday-Friday 01:00-05:00 EST plus Sunday-Thursday 20:00-23:00 EST,
/// end-exclusive; a configured holiday forces off-peak even inside a peak
/// window. An unclear clock (`None`) is PEAK.
pub fn is_peak(utc_ms: Option<i64>, holidays: &[String]) -> bool {
    let Some(instant) = utc_ms else {
        return true;
    };
    let date = est_date(instant);
    if holidays.iter().any(|holiday| holiday == &date) {
        return false;
    }
    let (_, day_of_week, hour, _, _) = est_instant(instant);
    let weekday = (1..=5).contains(&day_of_week);
    let sunday_to_thursday = day_of_week <= 4;
    (weekday && (1..5).contains(&hour)) || (sunday_to_thursday && (20..23).contains(&hour))
}

/// The routing decision for one round: whether the clock is peak, the
/// fallback chain to walk, the primary provider, and whether this round
/// hands off from a previous provider because the peak boundary was
/// crossed. The engine re-evaluates before every round and records the
/// decision on the round's ledger row.
#[derive(Clone, Debug)]
pub struct RoutingDecision {
    pub peak: bool,
    pub chain: Vec<String>,
    pub primary: String,
    pub handoff: bool,
    pub handoff_reason: String,
}

/// The chain for the schedule mode: peak is `minimax -> local_queen`,
/// off-peak is `deepseek -> minimax -> local_queen`. `override` replaces
/// the head of the chain with the configured provider (the rest of the
/// default chain follows, de-duplicated); `local_only` is Queen alone.
pub fn chain_for(config: &RoutingConfig, peak: bool) -> Vec<String> {
    match config.mode.as_str() {
        "local_only" => vec![PROVIDER_LOCAL_QUEEN.to_owned()],
        "override" if !config.override_provider.is_empty() => {
            let base = if peak {
                vec![PROVIDER_MINIMAX.to_owned(), PROVIDER_LOCAL_QUEEN.to_owned()]
            } else {
                vec![PROVIDER_DEEPSEEK.to_owned(), PROVIDER_MINIMAX.to_owned(), PROVIDER_LOCAL_QUEEN.to_owned()]
            };
            let mut chain = vec![config.override_provider.clone()];
            for candidate in base {
                if candidate != config.override_provider && !chain.contains(&candidate) {
                    chain.push(candidate);
                }
            }
            chain
        }
        _ => {
            if peak {
                vec![PROVIDER_MINIMAX.to_owned(), PROVIDER_LOCAL_QUEEN.to_owned()]
            } else {
                vec![PROVIDER_DEEPSEEK.to_owned(), PROVIDER_MINIMAX.to_owned(), PROVIDER_LOCAL_QUEEN.to_owned()]
            }
        }
    }
}

/// Evaluate one round's routing decision against `clock`. When `previous`
/// names the provider the last round used and the peak boundary has just
/// been crossed into a chain whose head differs, the decision carries the
/// handoff so the engine switches immediately and the ledger records why.
pub fn decide(config: &RoutingConfig, clock: ClockSource, previous: Option<&str>) -> RoutingDecision {
    let peak = is_peak(clock.now_ms(), &config.holidays);
    let chain = chain_for(config, peak);
    let primary = chain.first().cloned().unwrap_or_else(|| PROVIDER_LOCAL_QUEEN.to_owned());
    let mut handoff = false;
    let mut handoff_reason = String::new();
    if let Some(previous) = previous.filter(|value| !value.is_empty()) {
        if Some(previous) != chain.first().map(String::as_str) {
            handoff = true;
            handoff_reason = if peak {
                format!("peak began; {previous} yields to {}", chain.first().map(String::as_str).unwrap_or(""))
            } else {
                format!("off-peak began; {previous} yields to {}", chain.first().map(String::as_str).unwrap_or(""))
            };
        }
    }
    RoutingDecision { peak, chain, primary, handoff, handoff_reason }
}

#[cfg(test)]
mod inline_tests {
    use super::*;

    /// 2026-12-22T00:00:00Z in MILLISECONDS, measured: 20,809 days after
    /// the unix epoch. The schedule functions take milliseconds — the clock
    /// source reports `now_ms` — so every fixture below is a millisecond
    /// offset from this anchor. The anchor instant is 2026-12-21 19:00 EST,
    /// a Monday evening; Monday-EST instants therefore sit on both sides of
    /// it (the early-morning ones before, the evening ones after).
    const ANCHOR: i64 = 1_797_897_600_000;

    /// The millisecond instant `offset_seconds` away from the anchor.
    fn from_anchor(offset_seconds: i64) -> i64 {
        ANCHOR + offset_seconds * 1000
    }

    #[test]
    fn the_anchor_instant_is_monday_evening_under_fixed_est() {
        let (_, day_of_week, hour, _, _) = est_instant(ANCHOR);
        assert_eq!(day_of_week, 1, "2026-12-22T00:00Z is Monday 19:00 EST");
        assert_eq!(hour, 19);
        assert_eq!(est_date(ANCHOR), "2026-12-21");
    }

    #[test]
    fn the_peak_windows_are_exactly_the_binding_schedule() {
        // Monday 2026-12-21 EST instants as second offsets from the anchor
        // (Mon 19:00 EST): Mon 00:30 is 18h30m before it, Mon 01:00 is 18h
        // before it, Mon 20:00 is 1h after it, and so on.
        let mon_0030 = from_anchor(-(18 * 3600 + 30 * 60)); // Mon 00:30 EST — off-peak
        assert!(!is_peak(Some(mon_0030), &[]));
        let mon_0100 = from_anchor(-18 * 3600); // Mon 01:00 EST — peak
        assert!(is_peak(Some(mon_0100), &[]));
        let mon_0459 = from_anchor(-(14 * 3600 + 60)); // Mon 04:59 EST — peak
        assert!(is_peak(Some(mon_0459), &[]));
        let mon_0500 = from_anchor(-14 * 3600); // Mon 05:00 EST — off-peak (end-exclusive)
        assert!(!is_peak(Some(mon_0500), &[]));
        let mon_1959 = from_anchor(59 * 60); // Mon 19:59 EST — off-peak
        assert!(!is_peak(Some(mon_1959), &[]));
        let mon_2000 = from_anchor(3600); // Mon 20:00 EST — peak
        assert!(is_peak(Some(mon_2000), &[]));
        let mon_2259 = from_anchor(3 * 3600 + 59 * 60); // Mon 22:59 EST — peak
        assert!(is_peak(Some(mon_2259), &[]));
        let mon_2300 = from_anchor(4 * 3600); // Mon 23:00 EST — off-peak (end-exclusive)
        assert!(!is_peak(Some(mon_2300), &[]));
        // Saturday 2026-12-26: neither window applies.
        let sat_0200 = from_anchor(4 * 86_400 + 7 * 3600); // Sat 02:00 EST — off-peak
        assert!(!is_peak(Some(sat_0200), &[]));
        let sat_2100 = from_anchor(5 * 86_400 + 2 * 3600); // Sat 21:00 EST — off-peak
        assert!(!is_peak(Some(sat_2100), &[]));
        // Sunday 2026-12-27 21:00 EST = Mon 2026-12-28 02:00 UTC — peak.
        let sun_2100 = from_anchor(6 * 86_400 + 2 * 3600);
        assert!(is_peak(Some(sun_2100), &[]));
    }

    #[test]
    fn a_configured_holiday_forces_off_peak_inside_a_peak_window() {
        let mon_0100 = from_anchor(-18 * 3600); // Mon 01:00 EST, EST date 2026-12-21
        assert!(is_peak(Some(mon_0100), &[]));
        assert!(!is_peak(Some(mon_0100), &["2026-12-21".to_owned()]));
    }

    #[test]
    fn an_unclear_clock_is_peak() {
        assert!(is_peak(None, &[]));
    }

    #[test]
    fn the_chains_are_the_binding_schedule_in_every_mode() {
        let config = RoutingConfig::default();
        assert_eq!(chain_for(&config, true), vec!["minimax".to_owned(), "local_queen".to_owned()]);
        assert_eq!(
            chain_for(&config, false),
            vec!["deepseek".to_owned(), "minimax".to_owned(), "local_queen".to_owned()]
        );
        let mut local_only = config.clone();
        local_only.mode = "local_only".to_owned();
        assert_eq!(chain_for(&local_only, true), vec!["local_queen".to_owned()]);
        let mut override_config = config.clone();
        override_config.mode = "override".to_owned();
        override_config.override_provider = "local_queen".to_owned();
        assert_eq!(
            chain_for(&override_config, false),
            vec!["local_queen".to_owned(), "deepseek".to_owned(), "minimax".to_owned()]
        );
    }

    #[test]
    fn the_peak_boundary_handoff_switches_away_from_deepseek() {
        let config = RoutingConfig::default();
        let off_peak = ClockSource::Fixed(SystemTime::UNIX_EPOCH);
        // UNIX_EPOCH is Thu 00:00 UTC = Wed 19:00 EST: off-peak, and the
        // head of the off-peak chain is deepseek.
        let decision = decide(&config, off_peak, None);
        assert!(!decision.peak);
        assert_eq!(decision.primary, "deepseek");
        assert!(!decision.handoff);
        // Now the same provider as `previous` with a clock inside a peak
        // window: the chain head is minimax, so the decision hands off.
        let peak_clock = ClockSource::Fixed(SystemTime::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(86_400 * 4 + 6 * 3600))
            .unwrap());
        let decision = decide(&config, peak_clock, Some("deepseek"));
        assert!(decision.peak);
        assert!(decision.handoff);
        assert_eq!(decision.primary, "minimax");
        assert!(decision.handoff_reason.contains("peak began"));
    }
}