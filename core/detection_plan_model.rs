//! Counts for an authorized detection plan. Rates are integer ratios.
//! A zero denominator stays absent instead of becoming a made-up rate.

pub const MAX_PLANS: usize = 32;
pub const MAX_ROWS: usize = 256;
pub const MAX_NAME: usize = 80;
pub const MAX_TEXT: usize = 512;
const MAX_WINDOW: u64 = 366 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub case_id: String,
    pub detected: bool,
    pub false_positive: bool,
    pub latency_ms: u64,
    pub evidence: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub id: String,
    pub name: String,
    pub owner_label: String,
    pub window_start: u64,
    pub window_end: u64,
    pub scope: String,
    pub stop_text: String,
    pub approved: bool,
    pub stopped: Option<String>,
    pub rows: Vec<Observation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rates {
    pub cases: u64,
    pub detected: u64,
    pub missed: u64,
    pub false_positives: u64,
    pub evidence_rows: u64,
    pub latency_rows: u64,
    pub latency_sum_ms: u64,
    pub detection_thousandths: Option<u64>,
    pub false_positive_thousandths: Option<u64>,
    pub evidence_thousandths: Option<u64>,
    pub mean_latency_ms: Option<u64>,
}

impl Plan {
    pub fn complete(&self) -> bool {
        !self.name.is_empty()
            && !self.owner_label.is_empty()
            && !self.scope.is_empty()
            && !self.stop_text.is_empty()
            && self.window_end > self.window_start
    }

    pub fn rates(&self) -> Rates {
        let cases = self.rows.len() as u64;
        let detected = self.rows.iter().filter(|row| row.detected).count() as u64;
        let false_positives = self.rows.iter().filter(|row| row.false_positive).count() as u64;
        let evidence_rows = self.rows.iter().filter(|row| row.evidence).count() as u64;
        let latency_sum_ms = self.rows.iter().map(|row| row.latency_ms).sum();
        Rates {
            cases,
            detected,
            missed: cases.saturating_sub(detected),
            false_positives,
            evidence_rows,
            latency_rows: cases,
            latency_sum_ms,
            detection_thousandths: thousandths(detected, cases),
            false_positive_thousandths: thousandths(false_positives, cases),
            evidence_thousandths: thousandths(evidence_rows, cases),
            mean_latency_ms: if cases == 0 { None } else { Some(latency_sum_ms / cases) },
        }
    }
}

pub fn accept_window(start: u64, end: u64) -> Result<(), String> {
    if end <= start {
        return Err("window end must be after window start".into());
    }
    if end - start > MAX_WINDOW {
        return Err("window must be at most 366 days".into());
    }
    Ok(())
}

pub fn accept_label(value: &str, max: usize, name: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(format!("{name} must be 1 to {max} characters without control characters"));
    }
    Ok(())
}

pub fn accept_case(value: &str) -> Result<(), String> {
    if (1..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_') {
        Ok(())
    } else {
        Err("case id must be 1 to 64 letters, digits, hyphens, or underscores".into())
    }
}

fn thousandths(part: u64, whole: u64) -> Option<u64> {
    if whole == 0 {
        None
    } else {
        Some(part.saturating_mul(1000) / whole)
    }
}
