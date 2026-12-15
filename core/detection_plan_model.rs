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

const MAX_DOCUMENT: usize = 256 * 1024;

fn line_error(line: usize, reason: &str) -> String {
    format!("line {line}: {reason}")
}

fn flag_text(value: &str) -> Result<bool, String> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err("expected true or false".into()),
    }
}

fn latency_text(value: &str) -> Result<u64, String> {
    if (1..=20).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit()) {
        value.parse().map_err(|_| "latency must be an integer".into())
    } else {
        Err("latency must be an integer".into())
    }
}

fn observation_from(case_id: &str, detected: &str, false_positive: &str, latency: &str, evidence: &str) -> Result<Observation, String> {
    accept_case(case_id)?;
    Ok(Observation {
        case_id: case_id.to_string(),
        detected: flag_text(detected)?,
        false_positive: flag_text(false_positive)?,
        latency_ms: latency_text(latency)?,
        evidence: flag_text(evidence)?,
    })
}

fn split_csv(line: &str) -> Result<Vec<String>, String> {
    let chars: Vec<char> = line.chars().collect();
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if quoted {
            if ch == '"' {
                if chars.get(index + 1) == Some(&'"') {
                    current.push('"');
                    index += 2;
                    continue;
                }
                quoted = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' && current.is_empty() {
            quoted = true;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
        index += 1;
    }
    if quoted {
        return Err("a quoted field was not closed".into());
    }
    fields.push(current);
    Ok(fields)
}

fn parse_csv(document: &str) -> Result<Vec<Observation>, String> {
    let mut rows = Vec::new();
    let mut saw_header = false;
    for (offset, raw) in document.split('\n').enumerate() {
        let line_no = offset + 1;
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let fields = split_csv(line).map_err(|reason| line_error(line_no, &reason))?;
        if !saw_header {
            if fields.as_slice() != ["case_id", "detected", "false_positive", "latency_ms", "evidence"] {
                return Err(line_error(line_no, "header must be case_id,detected,false_positive,latency_ms,evidence"));
            }
            saw_header = true;
            continue;
        }
        if fields.len() != 5 {
            return Err(line_error(line_no, "expected 5 fields"));
        }
        rows.push(observation_from(&fields[0], &fields[1], &fields[2], &fields[3], &fields[4]).map_err(|reason| line_error(line_no, &reason))?);
        if rows.len() > MAX_ROWS {
            return Err(line_error(line_no, "too many rows"));
        }
    }
    if !saw_header {
        return Err("document has no header".into());
    }
    finish_rows(rows)
}

struct Scan<'a> {
    bytes: &'a [u8],
    index: usize,
}

impl<'a> Scan<'a> {
    fn new(text: &'a str) -> Self {
        Self { bytes: text.as_bytes(), index: 0 }
    }
    fn skip(&mut self) {
        while self.index < self.bytes.len() && self.bytes[self.index].is_ascii_whitespace() {
            self.index += 1;
        }
    }
    fn eat(&mut self, byte: u8) -> bool {
        self.skip();
        if self.bytes.get(self.index) == Some(&byte) {
            self.index += 1;
            true
        } else {
            false
        }
    }
    fn string(&mut self) -> Result<String, String> {
        self.skip();
        if self.bytes.get(self.index) != Some(&b'"') {
            return Err("expected a string".into());
        }
        self.index += 1;
        let mut out = String::new();
        while self.index < self.bytes.len() {
            let byte = self.bytes[self.index];
            self.index += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escaped = *self.bytes.get(self.index).ok_or("a string escape was cut off")?;
                    self.index += 1;
                    out.push(match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'n' => '\n',
                        b't' => '\t',
                        _ => return Err("unsupported string escape".into()),
                    });
                }
                b if b < 0x20 => return Err("a string contains a control character".into()),
                b => out.push(b as char),
            }
        }
        Err("a string was not closed".into())
    }
    fn raw(&mut self) -> Result<String, String> {
        self.skip();
        let start = self.index;
        while self.index < self.bytes.len() {
            let byte = self.bytes[self.index];
            if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
                self.index += 1;
            } else {
                break;
            }
        }
        if start == self.index {
            return Err("expected a value".into());
        }
        Ok(std::str::from_utf8(&self.bytes[start..self.index]).unwrap().to_string())
    }
}

fn parse_json_object(line: &str) -> Result<Observation, String> {
    let mut scan = Scan::new(line);
    if !scan.eat(b'{') {
        return Err("expected an object".into());
    }
    let mut case_id = None;
    let mut detected = None;
    let mut false_positive = None;
    let mut latency = None;
    let mut evidence = None;
    scan.skip();
    if scan.eat(b'}') {
        return Err("object is missing fields".into());
    }
    loop {
        let key = scan.string()?;
        if !scan.eat(b':') {
            return Err("expected a colon".into());
        }
        let value = match key.as_str() {
            "case_id" => {
                let text = scan.string()?;
                case_id = Some(text);
                None
            }
            "detected" | "false_positive" | "evidence" => Some(scan.raw()?),
            "latency_ms" => Some(scan.raw()?),
            _ => return Err("unexpected field".into()),
        };
        if key == "detected" {
            detected = value;
        } else if key == "false_positive" {
            false_positive = value;
        } else if key == "latency_ms" {
            latency = value;
        } else if key == "evidence" {
            evidence = value;
        }
        scan.skip();
        if scan.eat(b'}') {
            break;
        }
        if !scan.eat(b',') {
            return Err("expected a comma or the end of the object".into());
        }
    }
    scan.skip();
    if scan.index != scan.bytes.len() {
        return Err("trailing text after the object".into());
    }
    observation_from(
        case_id.as_deref().ok_or("missing case_id")?,
        detected.as_deref().ok_or("missing detected")?,
        false_positive.as_deref().ok_or("missing false_positive")?,
        latency.as_deref().ok_or("missing latency_ms")?,
        evidence.as_deref().ok_or("missing evidence")?,
    )
}

fn parse_jsonl(document: &str) -> Result<Vec<Observation>, String> {
    let mut rows = Vec::new();
    for (offset, raw) in document.split('\n').enumerate() {
        let line_no = offset + 1;
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        rows.push(parse_json_object(line).map_err(|reason| line_error(line_no, &reason))?);
        if rows.len() > MAX_ROWS {
            return Err(line_error(line_no, "too many rows"));
        }
    }
    finish_rows(rows)
}

fn parse_syslog(document: &str) -> Result<Vec<Observation>, String> {
    let mut rows = Vec::new();
    for (offset, raw) in document.split('\n').enumerate() {
        let line_no = offset + 1;
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut case_id = None;
        let mut detected = None;
        let mut false_positive = None;
        let mut latency = None;
        let mut evidence = None;
        for token in line.split_whitespace() {
            let Some((key, value)) = token.split_once('=') else { continue };
            let slot = match key {
                "case_id" | "case" => &mut case_id,
                "detected" => &mut detected,
                "false_positive" => &mut false_positive,
                "latency_ms" | "latency" => &mut latency,
                "evidence" => &mut evidence,
                _ => continue,
            };
            if slot.is_some() {
                return Err(line_error(line_no, "a field is repeated"));
            }
            *slot = Some(value.to_string());
        }
        rows.push(
            observation_from(
                case_id.as_deref().ok_or_else(|| line_error(line_no, "missing case"))?,
                detected.as_deref().ok_or_else(|| line_error(line_no, "missing detected"))?,
                false_positive.as_deref().ok_or_else(|| line_error(line_no, "missing false_positive"))?,
                latency.as_deref().ok_or_else(|| line_error(line_no, "missing latency"))?,
                evidence.as_deref().ok_or_else(|| line_error(line_no, "missing evidence"))?,
            )
            .map_err(|reason| line_error(line_no, &reason))?,
        );
        if rows.len() > MAX_ROWS {
            return Err(line_error(line_no, "too many rows"));
        }
    }
    finish_rows(rows)
}

fn finish_rows(rows: Vec<Observation>) -> Result<Vec<Observation>, String> {
    if rows.is_empty() {
        Err("document has no rows".into())
    } else {
        Ok(rows)
    }
}

pub fn parse_rows(format: &str, document: &str) -> Result<Vec<Observation>, String> {
    if document.len() > MAX_DOCUMENT {
        return Err("document must be at most 262144 bytes".into());
    }
    match format {
        "csv" => parse_csv(document),
        "jsonl" => parse_jsonl(document),
        "syslog" => parse_syslog(document),
        _ => Err("format must be csv, jsonl, or syslog".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_jsonl_and_syslog_parse_and_a_bad_line_returns_nothing() {
        let csv = "case_id,detected,false_positive,latency_ms,evidence\ncase-1,true,false,10,true\ncase-2,false,true,5,false\n";
        let rows = parse_rows("csv", csv).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].latency_ms, 5);
        let bad = "case_id,detected,false_positive,latency_ms,evidence\ncase-1,true,false,10,true\ncase-3,yes,false,1,true\n";
        let error = parse_rows("csv", bad).unwrap_err();
        assert!(error.contains("line 3"));
        let jsonl = "{\"case_id\":\"case-1\",\"detected\":true,\"false_positive\":false,\"latency_ms\":10,\"evidence\":true}\n\n";
        assert_eq!(parse_rows("jsonl", jsonl).unwrap()[0].case_id, "case-1");
        let syslog = "<134>1 host app case=case-9 detected=false false_positive=false latency=4 evidence=true\n";
        let noted = parse_rows("syslog", syslog).unwrap();
        assert_eq!(noted[0].case_id, "case-9");
        assert!(!noted[0].detected);
        assert!(parse_rows("syslog", "case=case-1 detected=true\n").unwrap_err().contains("line 1"));
    }
}
