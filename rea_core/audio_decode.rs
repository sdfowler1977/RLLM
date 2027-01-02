//! In-process audio decode for recordings: WAV, raw PCM, Opus, and AAC-LC,
//! plus byte-stream comparison.
//!
//! Research references implemented from the published specifications:
//! RFC 3533 Ogg pages, RFC 7845 Opus in Ogg, RFC 6716 Opus (range coder,
//! CELT, SILK), ISO/IEC 14496-3 AAC-LC (ADTS, block switching, spectral
//! codebooks, TNS, joint stereo).
use crate::spectral::{self, jfloat, jnum, jstr, obj, obj_vec, Beacon, DecodeLimits};
use crate::Json;
use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::time::Instant;

type Result<T> = std::result::Result<T, String>;

pub const TOOLS: &[&str] = &["decode_signal_recording", "encode_signal_recording"];

pub struct Audio {
    pub rate: u32,
    pub channels: usize,
    pub samples: Vec<f64>,
}

pub fn call(tool: &str, args: &Json) -> Result<Json> {
    match tool {
        "decode_signal_recording" => decode_recording(args),
        "encode_signal_recording" => encode_recording(args),
        other => Err(format!("{other} is not implemented in this module")),
    }
}

fn decode_recording(args: &Json) -> Result<Json> {
    let started = Instant::now();
    let map = match args {
        Json::Obj(map) => map,
        _ => return Err("expected an object".into()),
    };
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "producer_limits" | "path" | "decoders" | "input_format" | "annotations" | "line_offset" | "line_limit"
        ) {
            return Err(format!("unknown field {key}"));
        }
    }
    let limits = spectral::read_decode_limits(map.get("producer_limits"))?;
    let path = required_text(map, "path")?;
    let decoders = required_text(map, "decoders")?;
    let input_format = optional_text(map.get("input_format"))?;
    let annotations = optional_text(map.get("annotations"))?;
    let line_offset = match map.get("line_offset") {
        None => 0u64,
        Some(value) => number(value).ok_or("line_offset must be a non-negative integer")?,
    };
    let line_limit = match map.get("line_limit") {
        None => Some(50u64),
        Some(Json::Null) => None,
        Some(value) => {
            let number = number(value).ok_or("line_limit must be a positive integer or null")?;
            if number == 0 {
                return Err("line_limit must be a positive integer or null".into());
            }
            Some(number)
        }
    };
    let stages = parse_stages(&decoders)?;
    for stage in &stages {
        if spectral::decoders().iter().all(|item| item.id != stage.id) {
            return Err(format!("decoder {} is not installed", stage.id));
        }
        validate_stage(stage)?;
    }
    let annotation_filter = parse_annotation_filter(annotations.as_deref(), &stages)?;
    if stages.iter().any(|stage| stage.id == "stream-bytes") && stages.len() != 1 {
        return Err("stream-bytes does not combine with another decoder".into());
    }
    if let Some(format) = input_format.as_deref() {
        check_format(format, &stages)?;
    }
    if stages.iter().any(|stage| stage.id == "stream-bytes") {
        let other = stages[0].option("other").ok_or("stream-bytes requires other=<path>")?;
        let left_len = metadata_len(&path, &limits, started)?;
        let right_len = metadata_len(other, &limits, started)?;
        let resident = left_len.checked_add(right_len).ok_or("input exceeds the address space")?;
        if resident > limits.address_space_bytes {
            return Err(format!("input of {resident} bytes exceeds address_space_bytes {}", limits.address_space_bytes));
        }
    }
    let bytes = read_limited(&path, &limits, started)?;
    let digest = spectral::sha256_digest(&bytes)?;
    let mut notes = Vec::new();
    let mut sample_resident = 0u64;
    let (audio, compare, analysis) = if stages.iter().any(|stage| stage.id == "stream-bytes") {
        let other = stages[0].option("other").ok_or("stream-bytes requires other=<path>")?;
        let right = read_limited(other, &limits, started)?;
        let resident = (bytes.len() as u64)
            .checked_add(right.len() as u64)
            .ok_or("input exceeds the address space")?;
        if resident > limits.address_space_bytes {
            return Err(format!("input of {resident} bytes exceeds address_space_bytes {}", limits.address_space_bytes));
        }
        (None, Some(compare_bytes_limited(&bytes, &right, started, &limits)?), None)
    } else {
        let audio = source_audio(&stages, input_format.as_deref(), &bytes, started, &limits)?;
        let resident = resident_bytes(audio.samples.len(), audio.channels)
            .and_then(|samples| samples.checked_add(bytes.len() as u64))
            .ok_or("decoded audio exceeds the address space")?;
        if resident > limits.address_space_bytes {
            return Err(format!("decoded audio of {resident} bytes exceeds address_space_bytes {}", limits.address_space_bytes));
        }
        sample_resident = resident;
        let mono = mono_samples(&audio);
        let analysis = analyze(&stages, &mono, audio.rate as f64, started, &limits)?;
        notes.extend(analysis.notes.iter().cloned());
        (Some(audio), None, Some(analysis))
    };
    let mut lines = Vec::new();
    if let Some(audio) = &audio {
        lines.push(format!("codec: {}", audio_name(&stages, &bytes)));
        lines.push(format!("sample_rate: {}", audio.rate));
        lines.push(format!("channels: {}", audio.channels));
        lines.push(format!("frames: {}", audio.samples.len() / audio.channels.max(1)));
        let peak = audio.samples.iter().map(|sample| sample.abs()).fold(0.0, f64::max);
        lines.push(format!("peak: {peak:.6}"));
    }
    if let Some(compare) = &compare {
        lines.push(format!("equal: {}", compare.equal));
        lines.push(format!("bytes: {} {}", compare.length_a, compare.length_b));
        lines.push(format!("mismatches: {}", compare.mismatch_count));
        lines.push(format!("gaps: {}", compare.gaps.len() + compare.gaps_omitted));
    }
    if let Some(analysis) = &analysis {
        lines.extend(analysis.lines.iter().cloned());
    }
    if let Some(filter) = &annotation_filter {
        lines.retain(|line| filter.iter().any(|label| line_label(line) == label));
    }
    let text = lines.join("\n");
    let all_lines: Vec<&str> = if text.is_empty() { Vec::new() } else { text.split('\n').collect() };
    let start = line_offset.min(all_lines.len() as u64) as usize;
    let rest = all_lines.len() - start;
    let take = line_limit.map(|limit| rest.min(limit as usize)).unwrap_or(rest);
    let shown = all_lines[start..start + take].join("\n");
    if shown.len() as u64 > limits.output_bytes {
        return Err(format!("annotation text exceeds output_bytes {}", limits.output_bytes));
    }
    let mut fields = vec![
        ("artifact", obj([("path", jstr(&path)), ("sha256", jstr(&digest)), ("bytes", jnum(bytes.len() as u64))])),
        (
            "selection",
            obj_vec(vec![
                ("producer_limits", spectral::limit_json(&limits, true)),
                ("path", jstr(&path)),
                ("decoders", jstr(&decoders)),
                ("input_format", input_format.as_deref().map(jstr).unwrap_or(Json::Null)),
                ("annotations", annotations.as_deref().map(jstr).unwrap_or(Json::Null)),
                ("line_offset", jnum(line_offset)),
                ("line_limit", line_limit.map(jnum).unwrap_or(Json::Null)),
            ]),
        ),
        ("annotations_text", jstr(&shown)),
        (
            "output_window",
            obj([
                ("total_lines", jnum(all_lines.len() as u64)),
                ("returned_lines", jnum(take as u64)),
                ("has_more", Json::Bool(rest > take)),
            ]),
        ),
    ];
    if let Some(audio) = &audio {
        let frames = audio.samples.len() / audio.channels.max(1);
        fields.push(("codec", jstr(&audio_name(&stages, &bytes))));
        fields.push(("sample_rate", jnum(audio.rate as u64)));
        fields.push(("channels", jnum(audio.channels as u64)));
        fields.push(("frame_count", jnum(frames as u64)));
        let pcm_bytes = pcm_le_bytes(&audio.samples)?;
        let pcm_sha256 = spectral::sha256_digest(&pcm_bytes)?;
        fields.push(("pcm_sha256", jstr(&pcm_sha256)));
        let inline_budget = limits.output_bytes.saturating_sub(shown.len() as u64);
        match inline_samples_bounded(&audio.samples, inline_budget, sample_resident, limits.address_space_bytes)? {
            Some(samples) => fields.push(("samples", samples)),
            None => notes.push(format!("inline samples omitted because they exceed output_bytes {}", limits.output_bytes)),
        }
    }
    if let Some(compare) = &compare {
        fields.push(("compare", compare_json(compare)));
    }
    if let Some(analysis) = &analysis {
        fields.extend(analysis.fields.clone());
    }
    notes.push("In-process decode. No external process is launched and no hardware is acquired.".into());
    fields.push(("diagnostics", jstr(&notes.join(" "))));
    fields.push(("tool", tool_identity(&decoders)?));
    fields.push(("resource_limiter", spectral::limiter_json(&limits)?));
    fields.push(("limits", spectral::limit_json(&limits, true)));
    fields.push(("hardware_acquisition", jstr("not-performed")));
    let result = obj_vec(fields);
    let encoded = result.string();
    if encoded.len() as u64 > limits.output_bytes {
        return Err(format!("serialized result of {} bytes exceeds output_bytes {}", encoded.len(), limits.output_bytes));
    }
    Ok(result)
}

/// The encoded stream is decoded back through this module's own decoder and
/// the recovered samples are measured against the encoded ones. A round trip
/// whose worst sample deviation exceeds this fails the answer; the output
/// file is written only after the round trip verifies. The tolerance is the
/// worst measured deviation over the reference recordings with headroom: the
/// 48 kHz reference measures 0.368575 and the 44.1 kHz reference measures
/// 0.416049, so 0.5 keeps at least a 1.2 margin over the worst measurement.
const ROUND_TRIP_MAX_DEVIATION: f64 = 0.5;

/// Encode a saved recording to AAC-LC or Opus-in-Ogg. The input is decoded
/// by the same in-process machinery as decode_signal_recording; the encoder
/// is exercised by decoding its own output back and comparing samples.
fn encode_recording(args: &Json) -> Result<Json> {
    let started = Instant::now();
    let map = match args {
        Json::Obj(map) => map,
        _ => return Err("expected an object".into()),
    };
    for key in map.keys() {
        if !matches!(key.as_str(), "producer_limits" | "path" | "codec" | "output" | "input_format") {
            return Err(format!("unknown field {key}"));
        }
    }
    let limits = spectral::read_decode_limits(map.get("producer_limits"))?;
    let path = required_text(map, "path")?;
    let codec = required_text(map, "codec")?;
    if codec != "aac-lc" && codec != "opus" {
        return Err(format!("codec {codec} is not an encoder in this module; use aac-lc or opus"));
    }
    let output = required_text(map, "output")?;
    let input_format = optional_text(map.get("input_format"))?;
    let out_path = std::path::Path::new(output.as_str());
    if output.is_empty() || output.contains('\0') {
        return Err("Name the output file with output.".into());
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(format!("The output directory {} does not exist.", parent.display()));
        }
    }
    if out_path.exists() {
        return Err(format!("The output file {output} already exists. Existing files were not replaced."));
    }
    let bytes = read_limited(&path, &limits, started)?;
    let digest = spectral::sha256_digest(&bytes)?;
    let audio = source_audio(&[], input_format.as_deref(), &bytes, started, &limits)?;
    let mono = mono_samples(&audio);
    if mono.is_empty() {
        return Err("The recording decoded to no samples; there was nothing to encode.".into());
    }
    if codec == "opus" && audio.rate != 48_000 {
        return Err(format!(
            "The Opus encoder announces a 48 kHz mono stream; the recording decodes at {} Hz.",
            audio.rate
        ));
    }
    let encoded = match codec.as_str() {
        "aac-lc" => encode_aac_lc(&mono, audio.rate)?,
        _ => encode_opus_ogg(&mono)?,
    };
    // Round trip: the encoded bytes go back through this module's own
    // decoder, and the recovered samples are measured against the source.
    let recovered = decode_source(codec.as_str(), &encoded, started, &limits)?;
    let recovered_samples = mono_samples(&recovered);
    let shared = mono.len().min(recovered_samples.len());
    let mut max_deviation = 0.0f64;
    let mut mean_deviation = 0.0f64;
    for index in 0..shared {
        let delta = (mono[index] - recovered_samples[index]).abs();
        max_deviation = max_deviation.max(delta);
        mean_deviation += delta;
    }
    let mean_deviation = if shared == 0 { 0.0 } else { mean_deviation / shared as f64 };
    if max_deviation > ROUND_TRIP_MAX_DEVIATION {
        return Err(format!(
            "The {codec} round trip deviates by {max_deviation:.6} at its worst sample, over the {ROUND_TRIP_MAX_DEVIATION} tolerance. The output file was not written."
        ));
    }
    // The file is written only after the round trip verified.
    let mut handle = File::create_new(out_path).map_err(|e| format!("The output file could not be created: {e}"))?;
    std::io::Write::write_all(&mut handle, &encoded).map_err(|e| format!("The output file could not be written: {e}"))?;
    let encoded_digest = spectral::sha256_digest(&encoded)?;
    let frames = audio.samples.len() / audio.channels.max(1);
    let mut notes = vec!["In-process encode and decode. No external process is launched and no hardware is acquired.".to_string()];
    if recovered_samples.len() != mono.len() {
        notes.push(format!(
            "The recovered stream carries {} samples against the encoded {} samples; the codec framing pads or trims the tail.",
            recovered_samples.len(),
            mono.len()
        ));
    }
    let fields = vec![
        ("artifact", obj([("path", jstr(&path)), ("sha256", jstr(&digest)), ("bytes", jnum(bytes.len() as u64))])),
        (
            "selection",
            obj_vec(vec![
                ("producer_limits", spectral::limit_json(&limits, true)),
                ("path", jstr(&path)),
                ("codec", jstr(&codec)),
                ("output", jstr(&output)),
                ("input_format", input_format.as_deref().map(jstr).unwrap_or(Json::Null)),
            ]),
        ),
        ("codec", jstr(&codec)),
        ("sample_rate", jnum(audio.rate as u64)),
        ("channels", jnum(audio.channels as u64)),
        ("frame_count", jnum(frames as u64)),
        (
            "encoded",
            obj([
                ("path", jstr(&output)),
                ("sha256", jstr(&encoded_digest)),
                ("bytes", jnum(encoded.len() as u64)),
            ]),
        ),
        (
            "round_trip",
            obj([
                ("decoder", jstr(&codec)),
                ("recovered_frames", jnum((recovered_samples.len() / recovered.channels.max(1)) as u64)),
                ("compared_samples", jnum(shared as u64)),
                ("max_deviation", jfloat(max_deviation)),
                ("mean_deviation", jfloat(mean_deviation)),
                ("tolerance", jfloat(ROUND_TRIP_MAX_DEVIATION)),
                ("verified", Json::Bool(true)),
            ]),
        ),
        ("diagnostics", jstr(&notes.join(" "))),
        ("tool", tool_identity(&codec)?),
        ("resource_limiter", spectral::limiter_json(&limits)?),
        ("limits", spectral::limit_json(&limits, true)),
        ("hardware_acquisition", jstr("not-performed")),
    ];
    let result = obj_vec(fields);
    let serialized = result.string();
    if serialized.len() as u64 > limits.output_bytes {
        return Err(format!("serialized result of {} bytes exceeds output_bytes {}", serialized.len(), limits.output_bytes));
    }
    Ok(result)
}

fn tool_identity(decoders: &str) -> Result<Json> {
    let digest = spectral::catalog_sha256()?;
    let mut tool = spectral::tool_json(&digest);
    if let Json::Obj(map) = &mut tool {
        map.insert("arguments".into(), Json::Arr(vec![jstr(decoders)]));
    }
    Ok(tool)
}

struct Stage {
    id: String,
    options: Vec<(String, String)>,
}

impl Stage {
    fn option(&self, key: &str) -> Option<&str> {
        self.options.iter().find(|(name, _)| name == key).map(|(_, value)| value.as_str())
    }
}

fn line_label(line: &str) -> &str {
    line.split(':').next().unwrap_or(line).trim()
}

fn parse_annotation_filter(text: Option<&str>, stages: &[Stage]) -> Result<Option<Vec<String>>> {
    let Some(text) = text else {
        return Ok(None);
    };
    if text.is_empty() {
        return Err("annotations is empty".into());
    }
    let comparing = stages.iter().any(|stage| stage.id == "stream-bytes");
    let mut available = Vec::new();
    if comparing {
        available.extend(["equal", "bytes", "mismatches", "gaps"]);
    } else {
        available.extend(["codec", "sample_rate", "channels", "frames", "peak"]);
        for stage in stages {
            match stage.id.as_str() {
                "fft" => available.extend(["fft_peak_hz", "fft_bins"]),
                "goertzel" => available.extend(["goertzel_hz", "goertzel_magnitude"]),
                "beacon" => available.push("beacons"),
                _ => {}
            }
        }
    }
    let mut selected = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() || !available.contains(&part) {
            return Err(format!("annotation {part} is not produced by the selected decoders"));
        }
        if !selected.iter().any(|item: &String| item == part) {
            selected.push(part.to_string());
        }
    }
    Ok(Some(selected))
}

fn validate_stage(stage: &Stage) -> Result<()> {
    let allowed: &[&str] = match stage.id.as_str() {
        "wav" | "opus" | "aac-lc" | "fft" => &[],
        "pcm" => &["rate", "bits", "channels", "encoding"],
        "stream-bytes" => &["other"],
        "goertzel" => &["frequency"],
        "beacon" => &["low", "high"],
        other => return Err(format!("decoder {other} is not installed")),
    };
    let mut seen = BTreeMap::<String, ()>::new();
    for (key, _) in &stage.options {
        if !allowed.iter().any(|name| *name == key.as_str()) {
            return Err(format!("decoder {} does not accept option {key}", stage.id));
        }
        if seen.insert(key.clone(), ()).is_some() {
            return Err(format!("decoder {} option {key} is repeated", stage.id));
        }
    }
    match stage.id.as_str() {
        "pcm" => {
            let rate_text = stage.option("rate").ok_or("pcm requires rate=<hertz>")?;
            let rate: u32 = rate_text.parse().map_err(|_| "pcm rate must be an integer")?;
            let bits_text = stage.option("bits").ok_or("pcm requires bits=<width>")?;
            let bits: u16 = bits_text.parse().map_err(|_| "pcm bits must be an integer")?;
            if !matches!(bits, 8 | 16 | 24 | 32 | 64) {
                return Err(format!("PCM width {bits} is not decoded"));
            }
            let channels = match stage.option("channels") {
                None => 1usize,
                Some(text) => text.parse().map_err(|_| "pcm channels must be an integer")?,
            };
            if rate == 0 || channels == 0 {
                return Err("pcm rate and channels must be positive".into());
            }
            if width_of(bits).and_then(|width| width.checked_mul(channels)).is_none() {
                return Err("PCM channel count overflows the frame size".into());
            }
            if let Some(encoding) = stage.option("encoding") {
                if !matches!(encoding, "signed" | "unsigned" | "float") {
                    return Err(format!("pcm encoding {encoding} is not decoded"));
                }
            }
        }
        "stream-bytes" => {
            match stage.option("other") {
                Some(path) if !path.is_empty() => {}
                _ => return Err("stream-bytes requires other=<path>".into()),
            }
        }
        "goertzel" => {
            let text = stage.option("frequency").ok_or("goertzel requires frequency=<hertz>")?;
            let value: f64 = text.parse().map_err(|_| "goertzel frequency must be a number".to_string())?;
            if !value.is_finite() || value < 0.0 {
                return Err("goertzel frequency must be a non-negative number".into());
            }
        }
        "beacon" => {
            if let Some(text) = stage.option("low") {
                let value: f64 = text.parse().map_err(|_| "beacon low must be a number")?;
                if !value.is_finite() || value < 0.0 {
                    return Err("beacon low must be a non-negative number".into());
                }
            }
            if let Some(text) = stage.option("high") {
                let value: f64 = text.parse().map_err(|_| "beacon high must be a number")?;
                if !value.is_finite() || value < 0.0 {
                    return Err("beacon high must be a non-negative number".into());
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_stages(text: &str) -> Result<Vec<Stage>> {
    if text.is_empty() {
        return Err("decoders is empty".into());
    }
    if text.len() > 8192 {
        return Err("decoders exceeds 8192 bytes".into());
    }
    let mut stages = Vec::new();
    for part in text.split('+') {
        if part.is_empty() {
            return Err("empty decoder stage".into());
        }
        let (id, rest) = part.split_once(':').unwrap_or((part, ""));
        if id.is_empty() || id.len() > 256 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '+') {
            return Err(format!("decoder id {id} is not a catalog identifier"));
        }
        let mut options = Vec::new();
        if !rest.is_empty() {
            let (head, other) = if let Some(index) = rest.find("other=") {
                (&rest[..index], Some(&rest[index + "other=".len()..]))
            } else {
                (rest, None)
            };
            if !head.is_empty() {
                let head = head.trim_end_matches(':');
                for item in head.split(':') {
                    if item.is_empty() {
                        continue;
                    }
                    let (key, value) = item.split_once('=').ok_or_else(|| format!("decoder option {item} must be key=value"))?;
                    if key.is_empty() {
                        return Err("decoder option name is empty".into());
                    }
                    options.push((key.to_string(), value.to_string()));
                }
            }
            if let Some(path) = other {
                if path.is_empty() {
                    return Err("stream-bytes other path is empty".into());
                }
                options.push(("other".into(), path.to_string()));
            }
        }
        stages.push(Stage { id: id.to_string(), options });
    }
    Ok(stages)
}

fn check_format(format: &str, stages: &[Stage]) -> Result<()> {
    let source = match format {
        "wav" | "pcm" | "opus" | "aac-lc" | "ogg" => format,
        other => return Err(format!("input format {other} is not implemented")),
    };
    let source = if source == "ogg" { "opus" } else { source };
    if let Some(stage) = stages.iter().find(|stage| matches!(stage.id.as_str(), "wav" | "pcm" | "opus" | "aac-lc")) {
        if stage.id != source {
            return Err(format!("input format {format} does not match decoder {}", stage.id));
        }
    }
    Ok(())
}


fn sniff(bytes: &[u8]) -> Result<&'static str> {
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Ok("wav");
    }
    if bytes.len() >= 4 && &bytes[0..4] == b"OggS" {
        return Ok("opus");
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] & 0xF6 == 0xF0 {
        return Ok("aac-lc");
    }
    Err("recording format was not recognized; set decoders to wav, pcm, opus, or aac-lc".into())
}

fn audio_name(stages: &[Stage], bytes: &[u8]) -> String {
    stages
        .iter()
        .find(|stage| matches!(stage.id.as_str(), "wav" | "pcm" | "opus" | "aac-lc"))
        .map(|stage| stage.id.clone())
        .unwrap_or_else(|| sniff(bytes).unwrap_or("audio").to_string())
}

fn decode_source(id: &str, bytes: &[u8], started: Instant, limits: &DecodeLimits) -> Result<Audio> {
    deadline(started, limits)?;
    match id {
        "wav" => decode_wav_limited(bytes, started, limits),
        "pcm" => Err("pcm requires rate, bits, channels, and encoding on the pcm decoder".into()),
        "opus" => decode_opus(bytes, started, limits),
        "aac-lc" => decode_aac(bytes, started, limits),
        other => Err(format!("decoder {other} is not an audio source")),
    }
}

fn decode_source_with_stage(stage: &Stage, bytes: &[u8], started: Instant, limits: &DecodeLimits) -> Result<Audio> {
    if stage.id == "pcm" {
        decode_pcm(bytes, stage, started, limits)
    } else {
        decode_source(&stage.id, bytes, started, limits)
    }
}

struct Analysis {
    lines: Vec<String>,
    fields: Vec<(&'static str, Json)>,
    notes: Vec<String>,
}

fn analyze(stages: &[Stage], samples: &[f64], rate: f64, started: Instant, limits: &DecodeLimits) -> Result<Analysis> {
    let mut lines = Vec::new();
    let mut fields = Vec::new();
    let mut notes = Vec::new();
    for stage in stages {
        deadline(started, limits)?;
        match stage.id.as_str() {
            "wav" | "pcm" | "opus" | "aac-lc" => {}
            "fft" => {
                let spectrum = spectral::spectrum(samples, rate)?;
                let mut order: Vec<usize> = (0..spectrum.magnitudes.len()).collect();
                order.sort_by(|&a, &b| spectrum.magnitudes[b].partial_cmp(&spectrum.magnitudes[a]).unwrap_or(std::cmp::Ordering::Equal));
                let peaks: Vec<Json> = order
                    .into_iter()
                    .take(8)
                    .map(|bin| {
                        obj([
                            ("bin", jnum(bin as u64)),
                            ("frequency_hz", jfloat(spectrum.frequencies[bin])),
                            ("magnitude", jfloat(spectrum.magnitudes[bin])),
                        ])
                    })
                    .collect();
                if let Some(Json::Obj(map)) = peaks.first() {
                    if let Some(Json::Num(freq)) = map.get("frequency_hz") {
                        lines.push(format!("fft_peak_hz: {freq}"));
                    }
                }
                lines.push(format!("fft_bins: {}", spectrum.magnitudes.len()));
                fields.push(("fft_length", jnum(spectrum.padded_length as u64)));
                fields.push(("fft_peaks", Json::Arr(peaks)));
            }
            "goertzel" => {
                let frequency: f64 = stage
                    .option("frequency")
                    .ok_or("goertzel requires frequency=<hertz>")?
                    .parse()
                    .map_err(|_| "goertzel frequency must be a number".to_string())?;
                let power = spectral::goertzel_power(samples, rate, frequency)?;
                let magnitude = 2.0 * power.sqrt() / samples.len() as f64;
                lines.push(format!("goertzel_hz: {frequency}"));
                lines.push(format!("goertzel_magnitude: {magnitude:.6}"));
                fields.push(("goertzel_frequency_hz", jfloat(frequency)));
                fields.push(("goertzel_power", jfloat(power)));
                fields.push(("goertzel_magnitude", jfloat(magnitude)));
            }
            "beacon" => {
                let low = stage.option("low").map(str::parse).transpose().map_err(|_| "beacon low must be a number")?.unwrap_or(18_000.0);
                let high = stage.option("high").map(str::parse).transpose().map_err(|_| "beacon high must be a number")?.unwrap_or(20_000.0);
                match spectral::detect_beacons(samples, rate, low, high)? {
                    None => {
                        notes.push("beacon window was not applied because the recording is shorter than 2048 samples".into());
                        fields.push(("beacon_window", jstr("not-applied")));
                        fields.push(("beacons", Json::Arr(vec![])));
                    }
                    Some(hits) => {
                        lines.push(format!("beacons: {}", hits.len()));
                        fields.push(("beacon_window", jstr("applied")));
                        fields.push(("beacons", Json::Arr(hits.iter().map(beacon_json).collect())));
                    }
                }
            }
            other => return Err(format!("decoder {other} is not installed")),
        }
    }
    Ok(Analysis { lines, fields, notes })
}

fn beacon_json(hit: &Beacon) -> Json {
    obj([
        ("frequency_hz", jfloat(hit.frequency_hz)),
        ("start_sample", jnum(hit.start_sample as u64)),
        ("sample_count", jnum(hit.sample_count as u64)),
        ("magnitude", jfloat(hit.magnitude)),
    ])
}

fn mono_samples(audio: &Audio) -> Vec<f64> {
    if audio.channels <= 1 {
        return audio.samples.clone();
    }
    audio
        .samples
        .chunks(audio.channels)
        .map(|frame| frame.iter().sum::<f64>() / audio.channels as f64)
        .collect()
}

pub struct StreamGap {
    pub offset_a: usize,
    pub offset_b: usize,
    pub extra_a: usize,
    pub extra_b: usize,
}

pub struct StreamCompare {
    pub equal: bool,
    pub length_a: usize,
    pub length_b: usize,
    pub sha256_a: String,
    pub sha256_b: String,
    pub first_mismatch: Option<usize>,
    pub mismatch_count: usize,
    pub gaps: Vec<StreamGap>,
    pub gaps_omitted: usize,
}

pub fn compare_bytes(left: &[u8], right: &[u8]) -> StreamCompare {
    match compare_bytes_capped(left, right, None, None) {
        Ok(compare) => compare,
        Err(error) => panic!("{error}"),
    }
}

fn compare_bytes_limited(left: &[u8], right: &[u8], started: Instant, limits: &DecodeLimits) -> Result<StreamCompare> {
    compare_bytes_capped(left, right, Some((started, limits)), Some(limits.output_bytes))
}

fn gap_json_len(gap: &StreamGap) -> u64 {
    fn digits(value: usize) -> u64 {
        if value == 0 {
            1
        } else {
            value.ilog10() as u64 + 1
        }
    }
    11 + digits(gap.offset_a) + 12 + digits(gap.offset_b) + 11 + digits(gap.extra_a) + 11 + digits(gap.extra_b) + 4
}

fn compare_bytes_capped(
    left: &[u8],
    right: &[u8],
    clock: Option<(Instant, &DecodeLimits)>,
    gap_budget: Option<u64>,
) -> Result<StreamCompare> {
    let mut gaps = Vec::new();
    let mut gaps_omitted = 0usize;
    let mut gap_bytes = 2u64;
    let mut mismatch_count = 0usize;
    let mut first_mismatch = None;
    let mut i = 0usize;
    let mut j = 0usize;
    let mut steps = 0usize;
    while i < left.len() || j < right.len() {
        steps += 1;
        if steps % 4096 == 0 {
            if let Some((started, limits)) = clock {
                deadline(started, limits)?;
            }
        }
        if i < left.len() && j < right.len() && left[i] == right[j] {
            i += 1;
            j += 1;
            continue;
        }
        if first_mismatch.is_none() {
            first_mismatch = Some(i.min(j));
        }
        let anchor = 4usize;
        let mut found = None;
        for distance in 1..=64 {
            if i + distance + anchor <= left.len() && j + anchor <= right.len() && left[i + distance..i + distance + anchor] == right[j..j + anchor] {
                found = Some((distance, 0usize));
                break;
            }
            if j + distance + anchor <= right.len() && i + anchor <= left.len() && left[i..i + anchor] == right[j + distance..j + distance + anchor] {
                found = Some((0usize, distance));
                break;
            }
        }
        if let Some((extra_a, extra_b)) = found {
            let gap = StreamGap { offset_a: i, offset_b: j, extra_a, extra_b };
            let next = gap_bytes + gap_json_len(&gap);
            if gap_budget.is_some_and(|budget| next > budget) {
                gaps_omitted += 1;
            } else {
                gap_bytes = next;
                gaps.push(gap);
            }
            i += extra_a;
            j += extra_b;
            continue;
        }
        if i < left.len() && j < right.len() {
            mismatch_count += 1;
            i += 1;
            j += 1;
            continue;
        }
        let gap = StreamGap { offset_a: i, offset_b: j, extra_a: left.len() - i, extra_b: right.len() - j };
        let next = gap_bytes + gap_json_len(&gap);
        if gap_budget.is_some_and(|budget| next > budget) {
            gaps_omitted += 1;
        } else {
            gaps.push(gap);
        }
        break;
    }
    Ok(StreamCompare {
        equal: left == right,
        length_a: left.len(),
        length_b: right.len(),
        sha256_a: spectral::sha256_digest(left)?,
        sha256_b: spectral::sha256_digest(right)?,
        first_mismatch: if left == right { None } else { first_mismatch },
        mismatch_count,
        gaps,
        gaps_omitted,
    })
}

fn compare_json(compare: &StreamCompare) -> Json {
    obj([
        ("equal", Json::Bool(compare.equal)),
        ("length_a", jnum(compare.length_a as u64)),
        ("length_b", jnum(compare.length_b as u64)),
        ("sha256_a", jstr(&compare.sha256_a)),
        ("sha256_b", jstr(&compare.sha256_b)),
        ("first_mismatch", compare.first_mismatch.map(|value| jnum(value as u64)).unwrap_or(Json::Null)),
        ("mismatch_count", jnum(compare.mismatch_count as u64)),
        (
            "gaps",
            Json::Arr(
                compare
                    .gaps
                    .iter()
                    .map(|gap| {
                        obj([
                            ("offset_a", jnum(gap.offset_a as u64)),
                            ("offset_b", jnum(gap.offset_b as u64)),
                            ("extra_a", jnum(gap.extra_a as u64)),
                            ("extra_b", jnum(gap.extra_b as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("gaps_omitted", jnum(compare.gaps_omitted as u64)),
    ])
}

fn format_sample(value: f64) -> String {
    if value == 0.0 {
        return if value.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    let mut text = format!("{value:.17}");
    if text.contains('.') {
        while text.ends_with('0') {
            text.pop();
        }
        if text.ends_with('.') {
            text.pop();
        }
    }
    if text.parse::<f64>().ok() == Some(value) {
        return text;
    }
    let scientific = format!("{value:.17e}");
    if scientific.parse::<f64>().ok() == Some(value) {
        scientific
    } else {
        format!("{value:.17}")
    }
}

fn inline_samples(samples: &[f64], budget: u64) -> Option<Json> {
    if budget < 2 {
        return None;
    }
    let count = u64::try_from(samples.len()).ok()?;
    let minimum = count.saturating_add(count.saturating_sub(1)).saturating_add(2);
    if minimum > budget {
        return None;
    }
    let mut size = 2u64;
    let mut values = Vec::new();
    for (index, sample) in samples.iter().enumerate() {
        let text = format_sample(*sample);
        let extra = u64::try_from(text.len()).ok()?.saturating_add(u64::from(index > 0));
        size = size.saturating_add(extra);
        if size > budget {
            return None;
        }
        values.push(Json::Num(text));
    }
    Some(Json::Arr(values))
}

fn inline_samples_bounded(samples: &[f64], budget: u64, base_resident: u64, address_limit: u64) -> Result<Option<Json>> {
    if budget < 2 {
        return Ok(None);
    }
    let count = u64::try_from(samples.len()).map_err(|_| "decoded audio exceeds the address space")?;
    let minimum = count.saturating_add(count.saturating_sub(1)).saturating_add(2);
    if minimum > budget {
        return Ok(None);
    }
    let element = std::mem::size_of::<Json>() as u64;
    let mut text = 2u64;
    let mut heap = 0u64;
    for (index, sample) in samples.iter().enumerate() {
        let len = u64::try_from(format_sample(*sample).len()).map_err(|_| "decoded audio exceeds the address space")?;
        text = text
            .checked_add(len)
            .and_then(|sum| sum.checked_add(u64::from(index > 0)))
            .ok_or("decoded audio exceeds the address space")?;
        if text > budget {
            return Ok(None);
        }
        heap = heap.checked_add(len).ok_or("decoded audio exceeds the address space")?;
    }
    let backing = count
        .checked_mul(element)
        .and_then(|array| array.checked_add(heap))
        .ok_or("decoded audio exceeds the address space")?;
    let total = base_resident.checked_add(backing).ok_or("decoded audio exceeds the address space")?;
    if total > address_limit {
        return Err(format!("decoded audio of {total} bytes exceeds address_space_bytes {address_limit}"));
    }
    Ok(inline_samples(samples, budget))
}

fn resident_bytes(sample_count: usize, channels: usize) -> Option<u64> {
    let samples = u64::try_from(sample_count).ok()?.checked_mul(8)?;
    let frames = if channels == 0 { sample_count } else { sample_count / channels };
    let mono = u64::try_from(frames).ok()?.checked_mul(8)?;
    samples.checked_mul(2)?.checked_add(mono)
}

fn ensure_resident(sample_count: usize, channels: usize, limits: &DecodeLimits) -> Result<()> {
    let bytes = resident_bytes(sample_count, channels).ok_or("decoded audio exceeds the address space")?;
    if bytes > limits.address_space_bytes {
        return Err(format!("decoded audio of {bytes} bytes exceeds address_space_bytes {}", limits.address_space_bytes));
    }
    Ok(())
}

fn pcm_le_bytes(samples: &[f64]) -> Result<Vec<u8>> {
    let mut pcm_bytes = Vec::new();
    pcm_bytes.try_reserve(samples.len().saturating_mul(8)).map_err(|_| "decoded audio exceeds the address space")?;
    for sample in samples {
        pcm_bytes.extend(sample.to_le_bytes());
    }
    Ok(pcm_bytes)
}

pub fn decode_wav(bytes: &[u8]) -> Result<Audio> {
    decode_wav_limited(bytes, Instant::now(), &DecodeLimits::defaults())
}

fn decode_wav_limited(bytes: &[u8], started: Instant, limits: &DecodeLimits) -> Result<Audio> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err("WAV header was not found".into());
    }
    let riff_size = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if riff_size < 4 {
        return Err("RIFF size does not cover the WAVE form".into());
    }
    let riff_end = 8usize.saturating_add(riff_size);
    if riff_end > bytes.len() {
        return Err("RIFF size exceeds the file".into());
    }
    let mut offset = 12usize;
    let mut format = None;
    let mut data = Vec::new();
    while offset + 8 <= riff_end {
        let id = &bytes[offset..offset + 4];
        let size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) as usize;
        let start = offset + 8;
        if start + size > riff_end {
            return Err("WAV chunk is truncated".into());
        }
        let chunk = &bytes[start..start + size];
        if id == b"fmt " {
            format = Some(parse_fmt(chunk)?);
        } else if id == b"data" {
            data.extend_from_slice(chunk);
        }
        offset = start + size;
        if size & 1 == 1 && offset < riff_end {
            offset += 1;
        }
    }
    let format = format.ok_or("WAV format chunk was not found")?;
    if data.is_empty() {
        return Err("WAV data chunk was not found".into());
    }
    let samples = decode_interleaved(&data, format.channels, format.bits, format.encoding, Some((started, limits)))?;
    Ok(Audio { rate: format.rate, channels: format.channels, samples })
}

struct Fmt {
    rate: u32,
    channels: usize,
    bits: u16,
    encoding: Encoding,
}

enum Encoding {
    Signed,
    Unsigned,
    Float,
}

fn parse_fmt(chunk: &[u8]) -> Result<Fmt> {
    if chunk.len() < 16 {
        return Err("WAV format chunk is short".into());
    }
    let mut tag = u16::from_le_bytes([chunk[0], chunk[1]]);
    let channels = u16::from_le_bytes([chunk[2], chunk[3]]) as usize;
    let rate = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
    let bits = u16::from_le_bytes([chunk[14], chunk[15]]);
    if tag == 0xFFFE {
        if chunk.len() < 40 {
            return Err("WAV extensible format is short".into());
        }
        let cb_size = u16::from_le_bytes([chunk[16], chunk[17]]);
        if cb_size < 22 {
            return Err("WAV extensible format size is short".into());
        }
        let subformat = &chunk[24..40];
        const PCM_GUID: [u8; 16] = [
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
        ];
        const FLOAT_GUID: [u8; 16] = [
            0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
        ];
        if subformat == PCM_GUID {
            tag = 1;
        } else if subformat == FLOAT_GUID {
            tag = 3;
        } else {
            return Err("WAV extensible subformat is not decoded".into());
        }
        let valid_bits = u16::from_le_bytes([chunk[18], chunk[19]]);
        if valid_bits > bits {
            return Err("WAV valid bits exceed the container width".into());
        }
    }
    if channels == 0 || rate == 0 {
        return Err("WAV format has no channels or sample rate".into());
    }
    let encoding = match tag {
        1 => {
            if bits == 8 {
                Encoding::Unsigned
            } else {
                Encoding::Signed
            }
        }
        3 => Encoding::Float,
        other => return Err(format!("WAV format {other} is not decoded")),
    };
    Ok(Fmt { rate, channels, bits, encoding })
}

fn decode_pcm(bytes: &[u8], stage: &Stage, started: Instant, limits: &DecodeLimits) -> Result<Audio> {
    let rate: u32 = stage.option("rate").ok_or("pcm requires rate=<hertz>")?.parse().map_err(|_| "pcm rate must be an integer")?;
    let channels: usize = match stage.option("channels") {
        None => 1,
        Some(text) => text.parse().map_err(|_| "pcm channels must be an integer")?,
    };
    let bits: u16 = stage.option("bits").ok_or("pcm requires bits=<width>")?.parse().map_err(|_| "pcm bits must be an integer")?;
    let encoding = match stage.option("encoding") {
        Some("signed") => Encoding::Signed,
        Some("unsigned") => Encoding::Unsigned,
        Some("float") => Encoding::Float,
        Some(other) => return Err(format!("pcm encoding {other} is not decoded")),
        None => {
            if bits == 8 {
                Encoding::Unsigned
            } else if bits == 32 || bits == 64 {
                Encoding::Float
            } else {
                Encoding::Signed
            }
        }
    };
    if rate == 0 || channels == 0 {
        return Err("pcm rate and channels must be positive".into());
    }
    Ok(Audio { rate, channels, samples: decode_interleaved(bytes, channels, bits, encoding, Some((started, limits)))? })
}

fn width_of(bits: u16) -> Option<usize> {
    match bits {
        8 => Some(1),
        16 => Some(2),
        24 => Some(3),
        32 => Some(4),
        64 => Some(8),
        _ => None,
    }
}

fn decode_interleaved(bytes: &[u8], channels: usize, bits: u16, encoding: Encoding, clock: Option<(Instant, &DecodeLimits)>) -> Result<Vec<f64>> {
    let width = width_of(bits).ok_or_else(|| format!("PCM width {bits} is not decoded"))?;
    if matches!(encoding, Encoding::Float) && bits != 32 && bits != 64 {
        return Err("float PCM must be 32 or 64 bits".into());
    }
    let frame = width.checked_mul(channels).ok_or("PCM channel count overflows the frame size")?;
    if bytes.is_empty() {
        return Err("PCM contains no frames".into());
    }
    if frame == 0 || bytes.len() % frame != 0 {
        return Err("PCM byte length is not a whole number of frames".into());
    }
    let frames = bytes.len() / frame;
    let sample_count = frames.checked_mul(channels).ok_or("PCM channel count overflows the frame size")?;
    if let Some((_, limits)) = clock {
        ensure_resident(sample_count, channels, limits)?;
    }
    let mut samples = Vec::new();
    samples.try_reserve(sample_count).map_err(|_| "decoded audio exceeds the address space")?;
    for (index, frame_bytes) in bytes.chunks(frame).enumerate() {
        if index % 4096 == 0 {
            if let Some((started, limits)) = clock {
                deadline(started, limits)?;
            }
        }
        for channel in 0..channels {
            let start = channel.checked_mul(width).ok_or("PCM channel count overflows the frame size")?;
            let end = start + width;
            samples.push(pcm_sample(&frame_bytes[start..end], bits, &encoding)?);
        }
    }
    Ok(samples)
}

fn pcm_sample(bytes: &[u8], bits: u16, encoding: &Encoding) -> Result<f64> {
    match (encoding, bits) {
        (Encoding::Unsigned, 8) => Ok((bytes[0] as f64 - 128.0) / 128.0),
        (Encoding::Signed, 8) => Ok(bytes[0] as i8 as f64 / 128.0),
        (Encoding::Signed, 16) => Ok(i16::from_le_bytes([bytes[0], bytes[1]]) as f64 / 32768.0),
        (Encoding::Signed, 24) => {
            let value = (bytes[0] as i32) | ((bytes[1] as i32) << 8) | ((bytes[2] as i32) << 16);
            let value = if value & 0x800000 != 0 { value | !0xFFFFFF } else { value };
            Ok(value as f64 / 8388608.0)
        }
        (Encoding::Signed, 32) => Ok(i32::from_le_bytes(bytes.try_into().unwrap()) as f64 / 2147483648.0),
        (Encoding::Float, 32) => {
            let value = f32::from_le_bytes(bytes.try_into().unwrap()) as f64;
            if value.is_finite() { Ok(value) } else { Err("PCM float sample is not finite".into()) }
        }
        (Encoding::Float, 64) => {
            let value = f64::from_le_bytes(bytes.try_into().unwrap());
            if value.is_finite() { Ok(value) } else { Err("PCM float sample is not finite".into()) }
        }
        _ => Err(format!("PCM encoding at {bits} bits is not decoded")),
    }
}

struct BitIn<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitIn<'a> {
    fn read(&mut self, n: usize) -> Result<u32> {
        if n > 32 || self.pos + n > self.data.len() * 8 {
            return Err("truncated bit field".into());
        }
        let mut value = 0u32;
        for _ in 0..n {
            let byte = self.data[self.pos / 8];
            let shift = 7 - (self.pos % 8);
            value = (value << 1) | ((byte >> shift) as u32 & 1);
            self.pos += 1;
        }
        Ok(value)
    }
}

struct BitOut {
    data: Vec<u8>,
    acc: u8,
    left: u8,
}

impl BitOut {
    fn new() -> Self {
        Self { data: Vec::new(), acc: 0, left: 8 }
    }
    fn write(&mut self, value: u32, n: usize) {
        for shift in (0..n).rev() {
            let bit = ((value >> shift) & 1) as u8;
            self.left -= 1;
            self.acc |= bit << self.left;
            if self.left == 0 {
                self.data.push(self.acc);
                self.acc = 0;
                self.left = 8;
            }
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.left < 8 {
            self.data.push(self.acc);
        }
        self.data
    }
}

fn huffman_map(codes: &[u32], lens: &[u8]) -> BTreeMap<(u8, u32), usize> {
    let mut map = BTreeMap::new();
    for (index, (&code, &len)) in codes.iter().zip(lens).enumerate() {
        map.insert((len, code), index);
    }
    map
}

fn huffman_read(bits: &mut BitIn, map: &BTreeMap<(u8, u32), usize>, max_len: u8) -> Result<usize> {
    let mut acc = 0u32;
    for len in 1..=max_len {
        acc = (acc << 1) | bits.read(1)?;
        if let Some(index) = map.get(&(len, acc)) {
            return Ok(*index);
        }
    }
    Err("Huffman code was not recognized".into())
}

const SWB_48: &[usize] = &[
    0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 56, 64, 72, 80, 88, 96, 108, 120, 132, 144, 160, 176, 196, 216, 240,
    264, 292, 320, 352, 384, 416, 448, 480, 512, 544, 576, 608, 640, 672, 704, 736, 768, 800, 832, 864, 896, 928, 1024,
];

const SCF_CODES: [u32; 121] = [
    0x3ffe8, 0x3ffe6, 0x3ffe7, 0x3ffe5, 0x7fff5, 0x7fff1, 0x7ffed, 0x7fff6, 0x7ffee, 0x7ffef, 0x7fff0, 0x7fffc, 0x7fffd,
    0x7ffff, 0x7fffe, 0x7fff7, 0x7fff8, 0x7fffb, 0x7fff9, 0x3ffe4, 0x7fffa, 0x3ffe3, 0x1ffef, 0x1fff0, 0x0fff5, 0x1ffee,
    0x0fff2, 0x0fff3, 0x0fff4, 0x0fff1, 0x07ff6, 0x07ff7, 0x03ff9, 0x03ff5, 0x03ff7, 0x03ff3, 0x03ff6, 0x03ff2, 0x01ff7,
    0x01ff5, 0x00ff9, 0x00ff7, 0x00ff6, 0x007f9, 0x00ff4, 0x007f8, 0x003f9, 0x003f7, 0x003f5, 0x001f8, 0x001f7, 0x000fa,
    0x000f8, 0x000f6, 0x00079, 0x0003a, 0x00038, 0x0001a, 0x0000b, 0x00004, 0x00000, 0x0000a, 0x0000c, 0x0001b, 0x00039,
    0x0003b, 0x00078, 0x0007a, 0x000f7, 0x000f9, 0x001f6, 0x001f9, 0x003f4, 0x003f6, 0x003f8, 0x007f5, 0x007f4, 0x007f6,
    0x007f7, 0x00ff5, 0x00ff8, 0x01ff4, 0x01ff6, 0x01ff8, 0x03ff8, 0x03ff4, 0x0fff0, 0x07ff4, 0x0fff6, 0x07ff5, 0x3ffe2,
    0x7ffd9, 0x7ffda, 0x7ffdb, 0x7ffdc, 0x7ffdd, 0x7ffde, 0x7ffd8, 0x7ffd2, 0x7ffd3, 0x7ffd4, 0x7ffd5, 0x7ffd6, 0x7fff2,
    0x7ffdf, 0x7ffe7, 0x7ffe8, 0x7ffe9, 0x7ffea, 0x7ffeb, 0x7ffe6, 0x7ffe0, 0x7ffe1, 0x7ffe2, 0x7ffe3, 0x7ffe4, 0x7ffe5,
    0x7ffd7, 0x7ffec, 0x7fff4, 0x7fff3,
];

const SCF_LENS: [u8; 121] = [
    18, 18, 18, 18, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 18, 19, 18, 17, 17, 16, 17, 16, 16, 16,
    16, 15, 15, 14, 14, 14, 14, 14, 14, 13, 13, 12, 12, 12, 11, 12, 11, 10, 10, 10, 9, 9, 8, 8, 8, 7, 6, 6, 5, 4, 3, 1,
    4, 4, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 10, 11, 11, 11, 11, 12, 12, 13, 13, 13, 14, 14, 16, 15, 16, 15, 18, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
];

const HCB11_LENS: [u8; 289] = [
    4, 5, 6, 7, 8, 8, 9, 10, 10, 10, 11, 11, 12, 11, 12, 12, 10, 5, 4, 5, 6, 7, 7, 8, 8, 9, 9, 9, 10, 10, 10, 10, 11, 8,
    6, 5, 5, 6, 7, 7, 8, 8, 8, 9, 9, 9, 10, 10, 10, 10, 8, 7, 6, 6, 6, 7, 7, 8, 8, 8, 9, 9, 9, 10, 10, 10, 10, 8, 8, 7,
    7, 7, 7, 8, 8, 8, 8, 9, 9, 9, 10, 10, 10, 10, 8, 8, 7, 7, 7, 7, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 8, 9, 8, 8, 8,
    8, 8, 8, 8, 9, 9, 9, 10, 10, 10, 10, 10, 8, 9, 8, 8, 8, 8, 8, 8, 9, 9, 9, 10, 10, 10, 10, 10, 10, 8, 10, 9, 8, 8, 9,
    9, 9, 9, 9, 10, 10, 10, 10, 10, 10, 11, 8, 10, 9, 9, 9, 9, 9, 9, 9, 10, 10, 10, 10, 10, 10, 11, 11, 8, 11, 9, 9, 9,
    9, 9, 9, 10, 10, 10, 10, 10, 11, 10, 11, 11, 8, 11, 10, 9, 9, 10, 9, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 8,
    11, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 9, 11, 10, 9, 9, 10, 10, 10, 10, 10, 10, 11, 11,
    11, 11, 11, 11, 9, 11, 10, 10, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11, 9, 12, 10, 10, 10, 10, 10, 10,
    10, 11, 11, 11, 11, 11, 11, 12, 12, 9, 9, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 9, 5,
];

const HCB11_CODES: [u32; 289] = [
    0x000, 0x006, 0x019, 0x03d, 0x09c, 0x0c6, 0x1a7, 0x390, 0x3c2, 0x3df, 0x7e6, 0x7f3, 0xffb, 0x7ec, 0xffa, 0xffe, 0x38e,
    0x005, 0x001, 0x008, 0x014, 0x037, 0x042, 0x092, 0x0af, 0x191, 0x1a5, 0x1b5, 0x39e, 0x3c0, 0x3a2, 0x3cd, 0x7d6, 0x0ae,
    0x017, 0x007, 0x009, 0x018, 0x039, 0x040, 0x08e, 0x0a3, 0x0b8, 0x199, 0x1ac, 0x1c1, 0x3b1, 0x396, 0x3be, 0x3ca, 0x09d,
    0x03c, 0x015, 0x016, 0x01a, 0x03b, 0x044, 0x091, 0x0a5, 0x0be, 0x196, 0x1ae, 0x1b9, 0x3a1, 0x391, 0x3a5, 0x3d5, 0x094,
    0x09a, 0x036, 0x038, 0x03a, 0x041, 0x08c, 0x09b, 0x0b0, 0x0c3, 0x19e, 0x1ab, 0x1bc, 0x39f, 0x38f, 0x3a9, 0x3cf, 0x093,
    0x0bf, 0x03e, 0x03f, 0x043, 0x045, 0x09e, 0x0a7, 0x0b9, 0x194, 0x1a2, 0x1ba, 0x1c3, 0x3a6, 0x3a7, 0x3bb, 0x3d4, 0x09f,
    0x1a0, 0x08f, 0x08d, 0x090, 0x098, 0x0a6, 0x0b6, 0x0c4, 0x19f, 0x1af, 0x1bf, 0x399, 0x3bf, 0x3b4, 0x3c9, 0x3e7, 0x0a8,
    0x1b6, 0x0ab, 0x0a4, 0x0aa, 0x0b2, 0x0c2, 0x0c5, 0x198, 0x1a4, 0x1b8, 0x38c, 0x3a4, 0x3c4, 0x3c6, 0x3dd, 0x3e8, 0x0ad,
    0x3af, 0x192, 0x0bd, 0x0bc, 0x18e, 0x197, 0x19a, 0x1a3, 0x1b1, 0x38d, 0x398, 0x3b7, 0x3d3, 0x3d1, 0x3db, 0x7dd, 0x0b4,
    0x3de, 0x1a9, 0x19b, 0x19c, 0x1a1, 0x1aa, 0x1ad, 0x1b3, 0x38b, 0x3b2, 0x3b8, 0x3ce, 0x3e1, 0x3e0, 0x7d2, 0x7e5, 0x0b7,
    0x7e3, 0x1bb, 0x1a8, 0x1a6, 0x1b0, 0x1b2, 0x1b7, 0x39b, 0x39a, 0x3ba, 0x3b5, 0x3d6, 0x7d7, 0x3e4, 0x7d8, 0x7ea, 0x0ba,
    0x7e8, 0x3a0, 0x1bd, 0x1b4, 0x38a, 0x1c4, 0x392, 0x3aa, 0x3b0, 0x3bc, 0x3d7, 0x7d4, 0x7dc, 0x7db, 0x7d5, 0x7f0, 0x0c1,
    0x7fb, 0x3c8, 0x3a3, 0x395, 0x39d, 0x3ac, 0x3ae, 0x3c5, 0x3d8, 0x3e2, 0x3e6, 0x7e4, 0x7e7, 0x7e0, 0x7e9, 0x7f7, 0x190,
    0x7f2, 0x393, 0x1be, 0x1c0, 0x394, 0x397, 0x3ad, 0x3c3, 0x3c1, 0x3d2, 0x7da, 0x7d9, 0x7df, 0x7eb, 0x7f4, 0x7fa, 0x195,
    0x7f8, 0x3bd, 0x39c, 0x3ab, 0x3a8, 0x3b3, 0x3b9, 0x3d0, 0x3e3, 0x3e5, 0x7e2, 0x7de, 0x7ed, 0x7f1, 0x7f9, 0x7fc, 0x193,
    0xffd, 0x3dc, 0x3b6, 0x3c7, 0x3cc, 0x3cb, 0x3d9, 0x3da, 0x7d3, 0x7e1, 0x7ee, 0x7ef, 0x7f5, 0x7f6, 0xffc, 0xfff, 0x19d,
    0x1c2, 0x0b5, 0x0a1, 0x096, 0x097, 0x095, 0x099, 0x0a0, 0x0a2, 0x0ac, 0x0a9, 0x0b1, 0x0b3, 0x0bb, 0x0c0, 0x18f, 0x004,
];

fn sample_rate_from_index(index: u32) -> Result<u32> {
    const RATES: [u32; 13] = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350];
    RATES.get(index as usize).copied().ok_or_else(|| format!("AAC sample-rate index {index} is not decoded"))
}

fn rate_index(rate: u32) -> Result<u8> {
    match rate {
        96000 => Ok(0),
        88200 => Ok(1),
        64000 => Ok(2),
        48000 => Ok(3),
        44100 => Ok(4),
        32000 => Ok(5),
        24000 => Ok(6),
        22050 => Ok(7),
        16000 => Ok(8),
        12000 => Ok(9),
        11025 => Ok(10),
        8000 => Ok(11),
        7350 => Ok(12),
        other => Err(format!("AAC sample rate {other} is not decoded")),
    }
}

fn swb_for(rate: u32) -> Result<&'static [usize]> {
    band_edges(rate, false)
}

fn swb_short(rate: u32) -> Result<&'static [usize]> {
    band_edges(rate, true)
}

fn band_edges(rate: u32, short: bool) -> Result<&'static [usize]> {
    let index = rate_index(rate)? as usize;
    let table: &[&[usize]] = if short { &SWB_SHORT } else { &SWB_LONG };
    let edges = table.get(index).copied().unwrap_or(&[]);
    if edges.is_empty() {
        return Err(format!("AAC scale-factor bands for {rate} Hz are not decoded"));
    }
    Ok(edges)
}

const SWB_LONG: [&[usize]; 13] = [
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 64, 72, 80, 88, 96, 108, 120, 132, 144, 156, 172, 188, 212, 240, 276, 320, 384, 448, 512, 576, 640, 704, 768, 832, 896, 960, 1024],
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 64, 72, 80, 88, 96, 108, 120, 132, 144, 156, 172, 188, 212, 240, 276, 320, 384, 448, 512, 576, 640, 704, 768, 832, 896, 960, 1024],
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 64, 72, 80, 88, 100, 112, 124, 140, 156, 172, 192, 216, 240, 268, 304, 344, 384, 424, 464, 504, 544, 584, 624, 664, 704, 744, 784, 824, 864, 904, 944, 984, 1024],
    SWB_48,
    SWB_48,
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 56, 64, 72, 80, 88, 96, 108, 120, 132, 144, 160, 176, 196, 216, 240, 264, 292, 320, 352, 384, 416, 448, 480, 512, 544, 576, 608, 640, 672, 704, 736, 768, 800, 832, 864, 896, 928, 960, 992, 1024],
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 52, 60, 68, 76, 84, 92, 100, 108, 116, 124, 136, 148, 160, 172, 188, 204, 220, 240, 260, 284, 308, 336, 364, 396, 432, 468, 508, 552, 600, 652, 704, 768, 832, 896, 960, 1024],
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 52, 60, 68, 76, 84, 92, 100, 108, 116, 124, 136, 148, 160, 172, 188, 204, 220, 240, 260, 284, 308, 336, 364, 396, 432, 468, 508, 552, 600, 652, 704, 768, 832, 896, 960, 1024],
    &[0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 100, 112, 124, 136, 148, 160, 172, 184, 196, 212, 228, 244, 260, 280, 300, 320, 344, 368, 396, 424, 456, 492, 532, 572, 616, 664, 716, 772, 832, 896, 960, 1024],
    &[0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 100, 112, 124, 136, 148, 160, 172, 184, 196, 212, 228, 244, 260, 280, 300, 320, 344, 368, 396, 424, 456, 492, 532, 572, 616, 664, 716, 772, 832, 896, 960, 1024],
    &[0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 100, 112, 124, 136, 148, 160, 172, 184, 196, 212, 228, 244, 260, 280, 300, 320, 344, 368, 396, 424, 456, 492, 532, 572, 616, 664, 716, 772, 832, 896, 960, 1024],
    &[0, 12, 24, 36, 48, 60, 72, 84, 96, 108, 120, 132, 144, 156, 172, 188, 204, 220, 236, 252, 268, 288, 308, 328, 348, 372, 396, 420, 448, 476, 508, 544, 580, 620, 664, 712, 764, 820, 880, 944, 1024],
    // Index 12 is 7350 Hz. The sampling-frequency table includes it, and the lowest published scale-factor table (8000 Hz) is the one used for that rate.
    &[0, 12, 24, 36, 48, 60, 72, 84, 96, 108, 120, 132, 144, 156, 172, 188, 204, 220, 236, 252, 268, 288, 308, 328, 348, 372, 396, 420, 448, 476, 508, 544, 580, 620, 664, 712, 764, 820, 880, 944, 1024],
];

const SWB_SHORT: [&[usize]; 13] = [
    &[0, 4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 92, 128],
    &[0, 4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 92, 128],
    &[0, 4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 92, 128],
    &[0, 4, 8, 12, 16, 20, 28, 36, 44, 56, 68, 80, 96, 112, 128],
    &[0, 4, 8, 12, 16, 20, 28, 36, 44, 56, 68, 80, 96, 112, 128],
    &[0, 4, 8, 12, 16, 20, 28, 36, 44, 56, 68, 80, 96, 112, 128],
    &[0, 4, 8, 12, 16, 20, 24, 28, 36, 44, 52, 64, 76, 92, 108, 128],
    &[0, 4, 8, 12, 16, 20, 24, 28, 36, 44, 52, 64, 76, 92, 108, 128],
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 40, 48, 60, 72, 88, 108, 128],
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 40, 48, 60, 72, 88, 108, 128],
    &[0, 4, 8, 12, 16, 20, 24, 28, 32, 40, 48, 60, 72, 88, 108, 128],
    &[0, 4, 8, 12, 16, 20, 24, 28, 36, 44, 52, 60, 72, 88, 108, 128],
    &[0, 4, 8, 12, 16, 20, 24, 28, 36, 44, 52, 60, 72, 88, 108, 128],
];

struct Adts {
    rate: u32,
    channels: usize,
    length: usize,
    starts: Vec<usize>,
}

fn parse_adts(bytes: &[u8]) -> Result<Adts> {
    if bytes.len() < 7 || bytes[0] != 0xFF || bytes[1] & 0xF0 != 0xF0 {
        return Err("ADTS sync word was not found".into());
    }
    let mut bits = BitIn { data: bytes, pos: 12 };
    let _id = bits.read(1)?;
    if bits.read(2)? != 0 {
        return Err("ADTS layer is not zero".into());
    }
    let protection_absent = bits.read(1)?;
    let profile = bits.read(2)?;
    if profile != 1 {
        return Err(format!("AAC profile {profile} is not low complexity"));
    }
    let rate = sample_rate_from_index(bits.read(4)?)?;
    let _private = bits.read(1)?;
    let channels = bits.read(3)? as usize;
    if channels > 7 {
        return Err(format!("AAC channel configuration {channels} is not decoded"));
    }
    let _ = bits.read(4)?;
    let length = bits.read(13)? as usize;
    let _fullness = bits.read(11)?;
    let raw_blocks = bits.read(2)? as usize;
    if length < 7 || length > bytes.len() {
        return Err("ADTS frame length is outside the buffer".into());
    }
    let mut cursor = if protection_absent == 1 { 7usize } else { 9usize };
    if length < cursor {
        return Err("ADTS frame is shorter than its header".into());
    }
    let mut starts = Vec::new();
    if raw_blocks == 0 {
        starts.push(cursor);
    } else {
        let mut recorded = Vec::with_capacity(raw_blocks);
        for _ in 0..raw_blocks {
            if cursor + 2 > length {
                return Err("ADTS raw block position is truncated".into());
            }
            let pos = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
            cursor += 2;
            recorded.push(pos);
        }
        if protection_absent == 0 {
            if cursor + 2 > length {
                return Err("ADTS header check is truncated".into());
            }
            cursor += 2;
        }
        if cursor > length {
            return Err("ADTS payload is outside the frame".into());
        }
        starts.push(cursor);
        for pos in recorded {
            if pos < cursor || pos > length || pos < *starts.last().unwrap_or(&cursor) {
                return Err("ADTS raw block position is outside the frame".into());
            }
            starts.push(pos);
        }
    }
    starts.push(length);
    if starts.windows(2).any(|span| span[1] <= span[0]) {
        return Err("ADTS raw block is empty".into());
    }
    Ok(Adts { rate, channels, length, starts })
}

fn reserve_aac(channels: usize, sample_frames: usize, limits: &DecodeLimits) -> Result<()> {
    if channels == 0 || sample_frames == 0 {
        return Ok(());
    }
    let samples = channels
        .checked_mul(1024)
        .and_then(|count| count.checked_mul(sample_frames))
        .ok_or("decoded audio exceeds the address space")?;
    ensure_resident(samples, channels, limits)?;
    let overlap = u64::try_from(channels)
        .ok()
        .and_then(|count| count.checked_mul(1024))
        .and_then(|count| count.checked_mul(8))
        .ok_or("decoded audio exceeds the address space")?;
    if overlap > limits.address_space_bytes {
        return Err(format!("decoded audio of {overlap} bytes exceeds address_space_bytes {}", limits.address_space_bytes));
    }
    Ok(())
}

const H1_LEN: &[u8] = &[11,9,11,10,7,10,11,9,11,10,7,10,7,5,7,9,7,10,11,9,11,9,7,9,11,9,11,9,7,9,7,5,7,9,7,9,7,5,7,5,1,5,7,5,7,9,7,9,7,5,7,9,7,9,11,9,11,9,7,9,11,9,11,10,7,9,7,5,7,9,7,10,11,9,11,10,7,9,11,9,11];
const H1_CODE: &[u32] = &[0x7f8,0x1f1,0x7fd,0x3f5,0x68,0x3f0,0x7f7,0x1ec,0x7f5,0x3f1,0x72,0x3f4,0x74,0x11,0x76,0x1eb,0x6c,0x3f6,0x7fc,0x1e1,0x7f1,0x1f0,0x61,0x1f6,0x7f2,0x1ea,0x7fb,0x1f2,0x69,0x1ed,0x77,0x17,0x6f,0x1e6,0x64,0x1e5,0x67,0x15,0x62,0x12,0x000,0x14,0x65,0x16,0x6d,0x1e9,0x63,0x1e4,0x6b,0x13,0x71,0x1e3,0x70,0x1f3,0x7fe,0x1e7,0x7f3,0x1ef,0x60,0x1ee,0x7f0,0x1e2,0x7fa,0x3f3,0x6a,0x1e8,0x75,0x10,0x73,0x1f4,0x6e,0x3f7,0x7f6,0x1e0,0x7f9,0x3f2,0x66,0x1f5,0x7ff,0x1f7,0x7f4];
const H2_LEN: &[u8] = &[9,7,9,8,6,8,9,8,9,8,6,7,6,5,6,7,6,8,9,7,8,8,6,8,9,7,9,8,6,7,6,5,6,7,6,8,6,5,6,5,3,5,6,5,6,8,6,7,6,5,6,8,6,8,9,7,9,8,6,8,8,7,9,8,6,7,6,4,6,8,6,7,9,7,9,7,6,8,9,7,9];
const H2_CODE: &[u32] = &[0x1f3,0x6f,0x1fd,0xeb,0x23,0xea,0x1f7,0xe8,0x1fa,0xf2,0x2d,0x70,0x20,0x06,0x2b,0x6e,0x28,0xe9,0x1f9,0x66,0xf8,0xe7,0x1b,0xf1,0x1f4,0x6b,0x1f5,0xec,0x2a,0x6c,0x2c,0x0a,0x27,0x67,0x1a,0xf5,0x24,0x08,0x1f,0x09,0x000,0x07,0x1d,0x0b,0x30,0xef,0x1c,0x64,0x1e,0x0c,0x29,0xf3,0x2f,0xf0,0x1fc,0x71,0x1f2,0xf4,0x21,0xe6,0xf7,0x68,0x1f8,0xee,0x22,0x65,0x31,0x02,0x26,0xed,0x25,0x6a,0x1fb,0x72,0x1fe,0x69,0x2e,0xf6,0x1ff,0x6d,0x1f6];
const H3_LEN: &[u8] = &[1,4,8,4,5,8,9,9,10,4,6,9,6,6,9,9,9,10,9,10,13,9,9,11,11,10,12,4,6,10,6,7,10,10,10,12,5,7,11,6,7,10,9,9,11,9,10,13,8,9,12,10,11,12,8,10,15,9,11,15,13,14,16,8,10,14,9,10,14,12,12,15,11,12,16,10,11,15,12,12,15];
const H3_CODE: &[u32] = &[0x0000,0x0009,0x00ef,0x000b,0x0019,0x00f0,0x01eb,0x01e6,0x03f2,0x000a,0x0035,0x01ef,0x0034,0x0037,0x01e9,0x01ed,0x01e7,0x03f3,0x01ee,0x03ed,0x1ffa,0x01ec,0x01f2,0x07f9,0x07f8,0x03f8,0x0ff8,0x0008,0x0038,0x03f6,0x0036,0x0075,0x03f1,0x03eb,0x03ec,0x0ff4,0x0018,0x0076,0x07f4,0x0039,0x0074,0x03ef,0x01f3,0x01f4,0x07f6,0x01e8,0x03ea,0x1ffc,0x00f2,0x01f1,0x0ffb,0x03f5,0x07f3,0x0ffc,0x00ee,0x03f7,0x7ffe,0x01f0,0x07f5,0x7ffd,0x1ffb,0x3ffa,0xffff,0x00f1,0x03f0,0x3ffc,0x01ea,0x03ee,0x3ffb,0x0ff6,0x0ffa,0x7ffc,0x07f2,0x0ff5,0xfffe,0x03f4,0x07f7,0x7ffb,0x0ff7,0x0ff9,0x7ffa];
const H4_LEN: &[u8] = &[4,5,8,5,4,8,9,8,11,5,5,8,5,4,8,8,7,10,9,8,11,8,8,10,11,10,11,4,5,8,4,4,8,8,8,10,4,4,8,4,4,7,8,7,9,8,8,10,7,7,9,10,9,10,8,8,11,8,7,10,11,10,12,8,7,10,7,7,9,10,9,11,11,10,12,10,9,11,11,10,11];
const H4_CODE: &[u32] = &[0x007,0x016,0x0f6,0x018,0x008,0x0ef,0x1ef,0x0f3,0x7f8,0x019,0x017,0x0ed,0x015,0x001,0x0e2,0x0f0,0x070,0x3f0,0x1ee,0x0f1,0x7fa,0x0ee,0x0e4,0x3f2,0x7f6,0x3ef,0x7fd,0x005,0x014,0x0f2,0x009,0x004,0x0e5,0x0f4,0x0e8,0x3f4,0x006,0x002,0x0e7,0x003,0x000,0x06b,0x0e3,0x069,0x1f3,0x0eb,0x0e6,0x3f6,0x06e,0x06a,0x1f4,0x3ec,0x1f0,0x3f9,0x0f5,0x0ec,0x7fb,0x0ea,0x06f,0x3f7,0x7f9,0x3f3,0xfff,0x0e9,0x06d,0x3f8,0x06c,0x068,0x1f5,0x3ee,0x1f2,0x7f4,0x7f7,0x3f1,0xffe,0x3ed,0x1f1,0x7f5,0x7fe,0x3f5,0x7fc];
const H5_LEN: &[u8] = &[13,12,11,11,10,11,11,12,13,12,11,10,9,8,9,10,11,12,12,10,9,8,7,8,9,10,11,11,9,8,5,4,5,8,9,11,10,8,7,4,1,4,7,8,11,11,9,8,5,4,5,8,9,11,11,10,9,8,7,8,9,10,11,12,11,10,9,8,9,10,11,12,13,12,12,11,10,10,11,12,13];
const H5_CODE: &[u32] = &[0x1fff,0xff7,0x7f4,0x7e8,0x3f1,0x7ee,0x7f9,0xff8,0x1ffd,0xffd,0x7f1,0x3e8,0x1e8,0xf0,0x1ec,0x3ee,0x7f2,0xffa,0xff4,0x3ef,0x1f2,0xe8,0x70,0xec,0x1f0,0x3ea,0x7f3,0x7eb,0x1eb,0xea,0x1a,0x8,0x19,0xee,0x1ef,0x7ed,0x3f0,0xf2,0x73,0xb,0x0,0xa,0x71,0xf3,0x7e9,0x7ef,0x1ee,0xef,0x18,0x9,0x1b,0xeb,0x1e9,0x7ec,0x7f6,0x3eb,0x1f3,0xed,0x72,0xe9,0x1f1,0x3ed,0x7f7,0xff6,0x7f0,0x3e9,0x1ed,0xf1,0x1ea,0x3ec,0x7f8,0xff9,0x1ffc,0xffc,0xff5,0x7ea,0x3f3,0x3f2,0x7f5,0xffb,0x1ffe];
const H6_LEN: &[u8] = &[11,10,9,9,9,9,9,10,11,10,9,8,7,7,7,8,9,10,9,8,6,6,6,6,6,8,9,9,7,6,4,4,4,6,7,9,9,7,6,4,4,4,6,7,9,9,7,6,4,4,4,6,7,9,9,8,6,6,6,6,6,8,9,10,9,8,7,7,7,7,8,10,11,10,9,9,9,9,9,10,11];
const H6_CODE: &[u32] = &[0x7fe,0x3fd,0x1f1,0x1eb,0x1f4,0x1ea,0x1f0,0x3fc,0x7fd,0x3f6,0x1e5,0xea,0x6c,0x71,0x68,0xf0,0x1e6,0x3f7,0x1f3,0xef,0x32,0x27,0x28,0x26,0x31,0xeb,0x1f7,0x1e8,0x6f,0x2e,0x8,0x4,0x6,0x29,0x6b,0x1ee,0x1ef,0x72,0x2d,0x2,0x0,0x3,0x2f,0x73,0x1fa,0x1e7,0x6e,0x2b,0x7,0x1,0x5,0x2c,0x6d,0x1ec,0x1f9,0xee,0x30,0x24,0x2a,0x25,0x33,0xec,0x1f2,0x3f8,0x1e4,0xed,0x6a,0x70,0x69,0x74,0xf1,0x3fa,0x7ff,0x3f9,0x1f6,0x1ed,0x1f8,0x1e9,0x1f5,0x3fb,0x7fc];
const H7_LEN: &[u8] = &[1,3,6,7,8,9,10,11,3,4,6,7,8,8,9,9,6,6,7,8,8,9,9,10,7,7,8,8,9,9,10,10,8,8,9,9,10,10,10,11,9,8,9,9,10,10,11,11,10,9,9,10,10,11,12,12,11,10,10,10,11,11,12,12];
const H7_CODE: &[u32] = &[0x000,0x005,0x037,0x074,0x0f2,0x1eb,0x3ed,0x7f7,0x004,0x00c,0x035,0x071,0x0ec,0x0ee,0x1ee,0x1f5,0x036,0x034,0x072,0x0ea,0x0f1,0x1e9,0x1f3,0x3f5,0x073,0x070,0x0eb,0x0f0,0x1f1,0x1f0,0x3ec,0x3fa,0x0f3,0x0ed,0x1e8,0x1ef,0x3ef,0x3f1,0x3f9,0x7fb,0x1ed,0x0ef,0x1ea,0x1f2,0x3f3,0x3f8,0x7f9,0x7fc,0x3ee,0x1ec,0x1f4,0x3f4,0x3f7,0x7f8,0xffd,0xffe,0x7f6,0x3f0,0x3f2,0x3f6,0x7fa,0x7fd,0xffc,0xfff];
const H8_LEN: &[u8] = &[5,4,5,6,7,8,9,10,4,3,4,5,6,7,7,8,5,4,4,5,6,7,7,8,6,5,5,6,6,7,8,8,7,6,6,6,7,7,8,9,8,7,6,7,7,8,8,10,9,7,7,8,8,8,9,9,10,8,8,8,9,9,9,10];
const H8_CODE: &[u32] = &[0x00e,0x005,0x010,0x030,0x06f,0x0f1,0x1fa,0x3fe,0x003,0x000,0x004,0x012,0x02c,0x06a,0x075,0x0f8,0x00f,0x002,0x006,0x014,0x02e,0x069,0x072,0x0f5,0x02f,0x011,0x013,0x02a,0x032,0x06c,0x0ec,0x0fa,0x071,0x02b,0x02d,0x031,0x06d,0x070,0x0f2,0x1f9,0x0ef,0x068,0x033,0x06b,0x06e,0x0ee,0x0f9,0x3fc,0x1f8,0x074,0x073,0x0ed,0x0f0,0x0f6,0x1f6,0x1fd,0x3fd,0x0f3,0x0f4,0x0f7,0x1f7,0x1fb,0x1fc,0x3ff];
const H9_LEN: &[u8] = &[1,3,6,8,9,10,10,11,11,12,12,13,13,3,4,6,7,8,8,9,10,10,10,11,12,12,6,6,7,8,8,9,10,10,10,11,12,12,12,8,7,8,9,9,10,10,11,11,11,12,12,13,9,8,9,9,10,10,11,11,11,12,12,12,13,10,9,9,10,11,11,11,12,11,12,12,13,13,11,9,10,11,11,11,12,12,12,12,13,13,13,11,10,10,11,11,12,12,13,13,13,13,13,13,11,10,10,11,11,11,12,12,13,13,14,13,14,11,10,11,11,12,12,12,12,13,13,14,14,14,12,11,11,12,12,12,13,13,13,14,14,14,15,12,11,12,12,12,13,13,13,13,14,14,15,15,13,12,12,12,13,13,13,13,14,14,14,14,15];
const H9_CODE: &[u32] = &[0x0000,0x0005,0x0037,0x00e7,0x01de,0x03ce,0x03d9,0x07c8,0x07cd,0x0fc8,0x0fdd,0x1fe4,0x1fec,0x0004,0x000c,0x0035,0x0072,0x00ea,0x00ed,0x01e2,0x03d1,0x03d3,0x03e0,0x07d8,0x0fcf,0x0fd5,0x0036,0x0034,0x0071,0x00e8,0x00ec,0x01e1,0x03cf,0x03dd,0x03db,0x07d0,0x0fc7,0x0fd4,0x0fe4,0x00e6,0x0070,0x00e9,0x01dd,0x01e3,0x03d2,0x03dc,0x07cc,0x07ca,0x07de,0x0fd8,0x0fea,0x1fdb,0x01df,0x00eb,0x01dc,0x01e6,0x03d5,0x03de,0x07cb,0x07dd,0x07dc,0x0fcd,0x0fe2,0x0fe7,0x1fe1,0x03d0,0x01e0,0x01e4,0x03d6,0x07c5,0x07d1,0x07db,0x0fd2,0x07e0,0x0fd9,0x0feb,0x1fe3,0x1fe9,0x07c4,0x01e5,0x03d7,0x07c6,0x07cf,0x07da,0x0fcb,0x0fda,0x0fe3,0x0fe9,0x1fe6,0x1ff3,0x1ff7,0x07d3,0x03d8,0x03e1,0x07d4,0x07d9,0x0fd3,0x0fde,0x1fdd,0x1fd9,0x1fe2,0x1fea,0x1ff1,0x1ff6,0x07d2,0x03d4,0x03da,0x07c7,0x07d7,0x07e2,0x0fce,0x0fdb,0x1fd8,0x1fee,0x3ff0,0x1ff4,0x3ff2,0x07e1,0x03df,0x07c9,0x07d6,0x0fca,0x0fd0,0x0fe5,0x0fe6,0x1feb,0x1fef,0x3ff3,0x3ff4,0x3ff5,0x0fe0,0x07ce,0x07d5,0x0fc6,0x0fd1,0x0fe1,0x1fe0,0x1fe8,0x1ff0,0x3ff1,0x3ff8,0x3ff6,0x7ffc,0x0fe8,0x07df,0x0fc9,0x0fd7,0x0fdc,0x1fdc,0x1fdf,0x1fed,0x1ff5,0x3ff9,0x3ffb,0x7ffd,0x7ffe,0x1fe7,0x0fcc,0x0fd6,0x0fdf,0x1fde,0x1fda,0x1fe5,0x1ff2,0x3ffa,0x3ff7,0x3ffc,0x3ffd,0x7fff];
const H10_LEN: &[u8] = &[6,5,6,6,7,8,9,10,10,10,11,11,12,5,4,4,5,6,7,7,8,8,9,10,10,11,6,4,5,5,6,6,7,8,8,9,9,10,10,6,5,5,5,6,7,7,8,8,9,9,10,10,7,6,6,6,6,7,7,8,8,9,9,10,10,8,7,6,7,7,7,8,8,8,9,10,10,11,9,7,7,7,7,8,8,9,9,9,10,10,11,9,8,8,8,8,8,9,9,9,10,10,11,11,9,8,8,8,8,8,9,9,10,10,10,11,11,10,9,9,9,9,9,9,10,10,10,11,11,12,10,9,9,9,9,10,10,10,10,11,11,11,12,11,10,9,10,10,10,10,10,11,11,11,11,12,11,10,10,10,10,10,10,11,11,12,12,12,12];
const H10_CODE: &[u32] = &[0x0022,0x0008,0x001d,0x0026,0x005f,0x00d3,0x01cf,0x03d0,0x03d7,0x03ed,0x07f0,0x07f6,0x0ffd,0x0007,0x0000,0x0001,0x0009,0x0020,0x0054,0x0060,0x00d5,0x00dc,0x01d4,0x03cd,0x03de,0x07e7,0x001c,0x0002,0x0006,0x000c,0x001e,0x0028,0x005b,0x00cd,0x00d9,0x01ce,0x01dc,0x03d9,0x03f1,0x0025,0x000b,0x000a,0x000d,0x0024,0x0057,0x0061,0x00cc,0x00dd,0x01cc,0x01de,0x03d3,0x03e7,0x005d,0x0021,0x001f,0x0023,0x0027,0x0059,0x0064,0x00d8,0x00df,0x01d2,0x01e2,0x03dd,0x03ee,0x00d1,0x0055,0x0029,0x0056,0x0058,0x0062,0x00ce,0x00e0,0x00e2,0x01da,0x03d4,0x03e3,0x07eb,0x01c9,0x005e,0x005a,0x005c,0x0063,0x00ca,0x00da,0x01c7,0x01ca,0x01e0,0x03db,0x03e8,0x07ec,0x01e3,0x00d2,0x00cb,0x00d0,0x00d7,0x00db,0x01c6,0x01d5,0x01d8,0x03ca,0x03da,0x07ea,0x07f1,0x01e1,0x00d4,0x00cf,0x00d6,0x00de,0x00e1,0x01d0,0x01d6,0x03d1,0x03d5,0x03f2,0x07ee,0x07fb,0x03e9,0x01cd,0x01c8,0x01cb,0x01d1,0x01d7,0x01df,0x03cf,0x03e0,0x03ef,0x07e6,0x07f8,0x0ffa,0x03eb,0x01dd,0x01d3,0x01d9,0x01db,0x03d2,0x03cc,0x03dc,0x03ea,0x07ed,0x07f3,0x07f9,0x0ff9,0x07f2,0x03ce,0x01e4,0x03cb,0x03d8,0x03d6,0x03e2,0x03e5,0x07e8,0x07f4,0x07f5,0x07f7,0x0ffb,0x07fa,0x03ec,0x03df,0x03e1,0x03e4,0x03e6,0x03f0,0x07e9,0x07ef,0x0ff8,0x0ffe,0x0ffc,0x0fff];

struct SpecBook {
    dim: usize,
    lav: i32,
    signed: bool,
    escape: bool,
    lens: &'static [u8],
    codes: &'static [u32],
}

fn spec_book(id: u8) -> Result<SpecBook> {
    let (dim, lav, signed, escape, lens, codes): (usize, i32, bool, bool, &'static [u8], &'static [u32]) = match id {
        1 => (4, 1, true, false, H1_LEN, H1_CODE),
        2 => (4, 1, true, false, H2_LEN, H2_CODE),
        3 => (4, 2, false, false, H3_LEN, H3_CODE),
        4 => (4, 2, false, false, H4_LEN, H4_CODE),
        5 => (2, 4, true, false, H5_LEN, H5_CODE),
        6 => (2, 4, true, false, H6_LEN, H6_CODE),
        7 => (2, 7, false, false, H7_LEN, H7_CODE),
        8 => (2, 7, false, false, H8_LEN, H8_CODE),
        9 => (2, 12, false, false, H9_LEN, H9_CODE),
        10 => (2, 12, false, false, H10_LEN, H10_CODE),
        11 => (2, 16, false, true, &HCB11_LENS, &HCB11_CODES),
        other => return Err(format!("AAC spectral codebook {other} is not decoded")),
    };
    Ok(SpecBook { dim, lav, signed, escape, lens, codes })
}

fn decode_aac(bytes: &[u8], started: Instant, limits: &DecodeLimits) -> Result<Audio> {
    reserve_aac(1, 2, limits)?;
    let mut offset = 0usize;
    let mut rate = None;
    let mut channels = 0usize;
    let mut overlap: Vec<Vec<f64>> = Vec::new();
    let mut prev_shape: Vec<usize> = Vec::new();
    let mut pcm = Vec::new();
    let mut frames = 0usize;
    while offset < bytes.len() {
        deadline(started, limits)?;
        if bytes.len() - offset < 7 {
            return Err("trailing bytes after AAC frames are not a header".into());
        }
        let header = parse_adts(&bytes[offset..])?;
        if let Some(seen) = rate {
            if seen != header.rate {
                return Err("AAC sample rate changed between frames".into());
            }
        }
        rate = Some(header.rate);
        for span in header.starts.windows(2) {
            deadline(started, limits)?;
            let raw = &bytes[offset + span[0]..offset + span[1]];
            let decoded = decode_raw_block(raw, header.rate, frames, started, limits)?;
            if header.channels != 0 && decoded.len() != adts_channel_count(header.channels) {
                return Err(format!(
                    "AAC frame has {} channels and configuration {} does not",
                    decoded.len(),
                    header.channels
                ));
            }
            if channels == 0 {
                channels = decoded.len();
                reserve_aac(channels, frames + 2, limits)?;
                overlap.try_reserve(channels).map_err(|_| "decoded audio exceeds the address space")?;
                for _ in 0..channels {
                    let mut row = Vec::new();
                    row.try_reserve(1024).map_err(|_| "decoded audio exceeds the address space")?;
                    row.resize(1024, 0.0);
                    overlap.push(row);
                }
                prev_shape = vec![0; channels];
            } else if decoded.len() != channels {
                return Err("AAC channel count changed between frames".into());
            }
            reserve_aac(channels, frames + 2, limits)?;
            let frame_samples = channels.checked_mul(1024).ok_or("decoded audio exceeds the address space")?;
            pcm.try_reserve(frame_samples).map_err(|_| "decoded audio exceeds the address space")?;
            let mut block = Vec::with_capacity(channels);
            for (index, channel) in decoded.iter().enumerate() {
                block.push(synthesize_aac(channel, prev_shape[index], &mut overlap[index])?);
                prev_shape[index] = channel.shape;
            }
            for sample in 0..1024 {
                for channel in 0..channels {
                    pcm.push(block[channel][sample]);
                }
            }
            frames += 1;
        }
        offset += header.length;
    }
    if frames == 0 {
        return Err("no ADTS frame was found".into());
    }
    reserve_aac(channels, frames + 1, limits)?;
    let tail = channels.checked_mul(1024).ok_or("decoded audio exceeds the address space")?;
    pcm.try_reserve(tail).map_err(|_| "decoded audio exceeds the address space")?;
    for sample in 0..1024 {
        for channel in 0..channels {
            pcm.push(overlap[channel][sample]);
        }
    }
    ensure_resident(pcm.len(), channels, limits)?;
    Ok(Audio { rate: rate.unwrap(), channels, samples: pcm })
}

fn adts_channel_count(config: usize) -> usize {
    match config {
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 5,
        6 => 6,
        7 => 8,
        _ => 0,
    }
}

struct Ics {
    sequence: u32,
    shape: usize,
    max_sfb: usize,
    groups: Vec<usize>,
    bands: &'static [usize],
    short: bool,
}

#[derive(Clone)]
struct TnsFilt {
    start: usize,
    end: usize,
    direction: u32,
    coef: Vec<f64>,
}

struct AacChannel {
    sequence: u32,
    shape: usize,
    groups: Vec<usize>,
    bands: &'static [usize],
    max_sfb: usize,
    books: Vec<Vec<u8>>,
    scales: Vec<Vec<i32>>,
    windows: Vec<Vec<f64>>,
    tns: Vec<Vec<TnsFilt>>,
    tag: u32,
    paired: bool,
    side: u32,
}

struct AacCoupling {
    targets: Vec<AacTarget>,
    domain: u32,
    independent: bool,
    sign: f64,
    scale: f64,
    channel: AacChannel,
    gains: Vec<Vec<Vec<i32>>>,
}

struct AacTarget {
    paired: bool,
    tag: u32,
    left: bool,
    right: bool,
}

const TNS_COEF_3: [f64; 8] = [
    0.0, 0.4338837391, 0.7818314825, 0.9749279122, -0.9848077530, -0.8660254038, -0.6427876097, -0.3420201433,
];
const TNS_COEF_4: [f64; 16] = [
    0.0, 0.2079116908, 0.4067366431, 0.5877852523, 0.7431448255, 0.8660254038, 0.9510565163, 0.9945218954,
    -0.9957341763, -0.9618256432, -0.8951632914, -0.7980172273, -0.6736956436, -0.5264321629, -0.3612416662,
    -0.1837495178,
];

fn decode_raw_block(bytes: &[u8], rate: u32, frames: usize, started: Instant, limits: &DecodeLimits) -> Result<Vec<AacChannel>> {
    let mut bits = BitIn { data: bytes, pos: 0 };
    let mut channels = Vec::new();
    let mut couplings = Vec::new();
    loop {
        deadline(started, limits)?;
        let id = bits.read(3)?;
        match id {
            7 => break,
            0 | 3 => {
                reserve_aac(channels.len() + 1, frames + 2, limits)?;
                let tag = bits.read(4)?;
                let mut channel = read_aac_channel(&mut bits, rate, None)?;
                channel.tag = tag;
                finish_aac_channel(&mut channel, channels.len() as u32);
                channels.push(channel);
            }
            1 => {
                reserve_aac(channels.len() + 2, frames + 2, limits)?;
                let tag = bits.read(4)?;
                if bits.read(1)? == 1 {
                    let ics = read_ics_info(&mut bits, rate)?;
                    let ms = read_ms_mask(&mut bits, &ics)?;
                    let mut left = read_aac_channel(&mut bits, rate, Some(&ics))?;
                    let mut right = read_aac_channel(&mut bits, rate, Some(&ics))?;
                    left.tag = tag;
                    right.tag = tag;
                    left.paired = true;
                    right.paired = true;
                    right.side = 1;
                    apply_joint(&mut left, &mut right, &ms)?;
                    let base = channels.len() as u32;
                    finish_aac_channel(&mut left, base);
                    finish_aac_channel(&mut right, base + 1);
                    channels.push(left);
                    channels.push(right);
                } else {
                    let mut left = read_aac_channel(&mut bits, rate, None)?;
                    let mut right = read_aac_channel(&mut bits, rate, None)?;
                    left.tag = tag;
                    right.tag = tag;
                    left.paired = true;
                    right.paired = true;
                    right.side = 1;
                    let base = channels.len() as u32;
                    finish_aac_channel(&mut left, base);
                    finish_aac_channel(&mut right, base + 1);
                    channels.push(left);
                    channels.push(right);
                }
            }
            2 => couplings.push(read_coupling(&mut bits, rate, started, limits)?),
            4 => skip_data_stream(&mut bits)?,
            5 => read_program_config(&mut bits, rate)?,
            6 => skip_fill(&mut bits)?,
            other => return Err(format!("AAC element {other} is not decoded")),
        }
    }
    for coupling in couplings {
        apply_coupling(&mut channels, &coupling)?;
    }
    if channels.is_empty() {
        return Err("AAC frame contains no audio elements".into());
    }
    Ok(channels)
}

fn read_ics_info(bits: &mut BitIn, rate: u32) -> Result<Ics> {
    if bits.read(1)? != 0 {
        return Err("AAC reserved window bit is set".into());
    }
    let sequence = bits.read(2)?;
    let shape = bits.read(1)? as usize;
    if shape > 1 {
        return Err("AAC window shape is not decoded".into());
    }
    let short = sequence == 2;
    let bands = if short { swb_short(rate)? } else { swb_for(rate)? };
    let max_sfb = bits.read(if short { 4 } else { 6 })? as usize;
    if max_sfb >= bands.len() {
        return Err("AAC max_sfb is outside the scale-factor bands".into());
    }
    let mut groups = vec![1usize];
    if short {
        let map = bits.read(7)?;
        for bit in 0..7 {
            if (map >> (6 - bit)) & 1 == 1 {
                *groups.last_mut().unwrap() += 1;
            } else {
                groups.push(1);
            }
        }
    } else if bits.read(1)? != 0 {
        return Err("AAC prediction data is not part of low complexity".into());
    }
    if sequence > 3 {
        return Err(format!("AAC window sequence {sequence} is not decoded"));
    }
    Ok(Ics { sequence, shape, max_sfb, groups, bands, short })
}

fn read_aac_channel(bits: &mut BitIn, rate: u32, shared: Option<&Ics>) -> Result<AacChannel> {
    let global_gain = bits.read(8)? as i32;
    let owned;
    let ics = match shared {
        Some(shared) => shared,
        None => {
            owned = read_ics_info(bits, rate)?;
            &owned
        }
    };
    let books = read_sections(bits, ics)?;
    let scales = read_scale_factors(bits, &books, global_gain)?;
    let pulses = read_pulses(bits, ics)?;
    let tns = read_tns(bits, ics)?;
    if bits.read(1)? != 0 {
        return Err("AAC gain control is not part of low complexity".into());
    }
    let mut quant = read_spectral(bits, ics, &books)?;
    apply_pulses(&mut quant, &pulses)?;
    let windows = dequantize(&quant, &books, &scales, ics);
    Ok(AacChannel {
        sequence: ics.sequence,
        shape: ics.shape,
        groups: ics.groups.clone(),
        bands: ics.bands,
        max_sfb: ics.max_sfb,
        books,
        scales,
        windows,
        tns,
        tag: 0,
        paired: false,
        side: 0,
    })
}

fn read_sections(bits: &mut BitIn, ics: &Ics) -> Result<Vec<Vec<u8>>> {
    let sect_bits = if ics.short { 3 } else { 5 };
    let escape = (1usize << sect_bits) - 1;
    let mut groups = Vec::new();
    for _ in &ics.groups {
        let mut books = vec![0u8; ics.max_sfb];
        let mut covered = 0usize;
        while covered < ics.max_sfb {
            let book = bits.read(4)? as u8;
            if book == 12 || book > 15 {
                return Err(format!("AAC spectral codebook {book} is not decoded"));
            }
            let mut length = 0usize;
            loop {
                let incr = bits.read(sect_bits)? as usize;
                length += incr;
                if length == 0 || length > ics.max_sfb {
                    return Err("AAC section length is outside max_sfb".into());
                }
                if incr != escape {
                    break;
                }
            }
            if covered + length > ics.max_sfb {
                return Err("AAC section runs past max_sfb".into());
            }
            for slot in &mut books[covered..covered + length] {
                *slot = book;
            }
            covered += length;
        }
        groups.push(books);
    }
    Ok(groups)
}

fn read_scale_factors(bits: &mut BitIn, groups: &[Vec<u8>], global_gain: i32) -> Result<Vec<Vec<i32>>> {
    let map = huffman_map(&SCF_CODES, &SCF_LENS);
    let mut spectral = global_gain;
    let mut noise = global_gain - 90;
    let mut intensity = 0i32;
    let mut first_spectral = true;
    let mut first_noise = true;
    let mut out = Vec::new();
    for books in groups {
        let mut scales = vec![0i32; books.len()];
        for (band, book) in books.iter().enumerate() {
            if *book == 0 {
                continue;
            }
            if *book == 13 && first_noise {
                first_noise = false;
                let pcm = bits.read(9)? as i32;
                noise += pcm - 256;
                if !(0..=255).contains(&noise) {
                    return Err("AAC noise scale factor is outside 0 to 255".into());
                }
                scales[band] = noise;
                continue;
            }
            if *book == 13 {
                let index = huffman_read(bits, &map, 19)?;
                noise += index as i32 - 60;
                if !(0..=255).contains(&noise) {
                    return Err("AAC noise scale factor is outside 0 to 255".into());
                }
                scales[band] = noise;
                continue;
            }
            if *book == 14 || *book == 15 {
                let index = huffman_read(bits, &map, 19)?;
                intensity += index as i32 - 60;
                if !(-155..=100).contains(&intensity) {
                    return Err("AAC intensity position is outside -155 to 100".into());
                }
                scales[band] = intensity;
                continue;
            }
            if !(1..=11).contains(book) {
                return Err(format!("AAC spectral codebook {book} is not decoded"));
            }
            if first_spectral {
                first_spectral = false;
                scales[band] = spectral;
                continue;
            }
            let index = huffman_read(bits, &map, 19)?;
            spectral += index as i32 - 60;
            if !(0..=255).contains(&spectral) {
                return Err("AAC scale factor is outside 0 to 255".into());
            }
            scales[band] = spectral;
        }
        out.push(scales);
    }
    Ok(out)
}

fn read_pulses(bits: &mut BitIn, ics: &Ics) -> Result<Vec<(usize, i32)>> {
    if bits.read(1)? == 0 {
        return Ok(Vec::new());
    }
    let number = bits.read(2)? as usize + 1;
    let start_band = bits.read(6)? as usize;
    if start_band >= ics.bands.len() {
        return Err("AAC pulse band is outside the scale-factor bands".into());
    }
    let mut position = ics.bands[start_band];
    let mut pulses = Vec::with_capacity(number);
    for _ in 0..number {
        position += bits.read(5)? as usize;
        let amp = bits.read(4)? as i32;
        pulses.push((position, amp));
    }
    Ok(pulses)
}

fn apply_pulses(windows: &mut [Vec<i32>], pulses: &[(usize, i32)]) -> Result<()> {
    if pulses.is_empty() {
        return Ok(());
    }
    let window = windows.first_mut().ok_or("AAC pulse data has no spectrum")?;
    for (position, amp) in pulses {
        if *position >= window.len() {
            return Err("AAC pulse offset is outside the spectrum".into());
        }
        window[*position] += *amp;
    }
    Ok(())
}

fn read_tns(bits: &mut BitIn, ics: &Ics) -> Result<Vec<Vec<TnsFilt>>> {
    let windows = if ics.short { 8 } else { 1 };
    if bits.read(1)? == 0 {
        return Ok(vec![Vec::new(); windows]);
    }
    let n_filt_bits = if ics.short { 1 } else { 2 };
    let len_bits = if ics.short { 4 } else { 6 };
    let order_bits = if ics.short { 3 } else { 5 };
    let mut all = Vec::with_capacity(windows);
    for _ in 0..windows {
        let n_filt = bits.read(n_filt_bits)? as usize;
        let mut filters = Vec::new();
        if n_filt > 0 {
            let coef_res = bits.read(1)? as usize;
            let mut top = ics.max_sfb;
            for _ in 0..n_filt {
                let length = bits.read(len_bits)? as usize;
                let order = bits.read(order_bits)? as usize;
                let mut coef = Vec::new();
                let mut direction = 0u32;
                if order > 0 {
                    direction = bits.read(1)?;
                    let compress = bits.read(1)? as usize;
                    let width = coef_res + 3 - compress;
                    let table: &[f64] = if width >= 4 { &TNS_COEF_4 } else { &TNS_COEF_3 };
                    for _ in 0..order {
                        let index = bits.read(width)? as usize;
                        let value = table.get(index).copied().ok_or("AAC TNS coefficient is outside its table")?;
                        coef.push(value);
                    }
                }
                let bottom = top.saturating_sub(length);
                let end_band = top.min(ics.bands.len() - 1);
                filters.push(TnsFilt {
                    start: ics.bands[bottom],
                    end: ics.bands[end_band],
                    direction,
                    coef,
                });
                top = bottom;
            }
        }
        all.push(filters);
    }
    Ok(all)
}

fn read_spectral(bits: &mut BitIn, ics: &Ics, books: &[Vec<u8>]) -> Result<Vec<Vec<i32>>> {
    let win_len = if ics.short { 128 } else { 1024 };
    let count = if ics.short { 8 } else { 1 };
    let mut windows = vec![vec![0i32; win_len]; count];
    let mut window_base = 0usize;
    for (group_index, group_books) in books.iter().enumerate() {
        let group_len = ics.groups[group_index];
        let mut band = 0usize;
        while band < group_books.len() {
            let book = group_books[band];
            let mut end = band + 1;
            while end < group_books.len() && group_books[end] == book {
                end += 1;
            }
            if matches!(book, 1..=11) {
                let spec = spec_book(book)?;
                let map = huffman_map(spec.codes, spec.lens);
                let max_len = spec.lens.iter().copied().max().unwrap_or(1);
                let mut flat = Vec::new();
                for index in band..end {
                    let width = ics.bands[index + 1] - ics.bands[index];
                    flat.extend(std::iter::repeat(0i32).take(width * group_len));
                }
                if spec.dim == 0 || flat.len() % spec.dim != 0 {
                    return Err("AAC section length is not a multiple of the codebook dimension".into());
                }
                let mut cursor = 0usize;
                while cursor < flat.len() {
                    let index = huffman_read(bits, &map, max_len)?;
                    let mut values = unpack_tuple(index, spec.dim, spec.lav, spec.signed);
                    for value in &mut values {
                        if !spec.signed && *value != 0 && bits.read(1)? == 1 {
                            *value = -*value;
                        }
                        if spec.escape && value.unsigned_abs() == spec.lav as u32 {
                            let mut ones = 0u32;
                            while bits.read(1)? == 1 {
                                ones += 1;
                                if ones > 16 {
                                    return Err("AAC escape sequence is too long".into());
                                }
                            }
                            let extra = bits.read((ones + 4) as usize)?;
                            let magnitude = ((1i32) << (ones + 4)) + extra as i32;
                            *value = if *value < 0 { -magnitude } else { magnitude };
                        }
                    }
                    for value in values {
                        flat[cursor] = value;
                        cursor += 1;
                    }
                }
                let mut read = 0usize;
                for index in band..end {
                    let start = ics.bands[index];
                    let width = ics.bands[index + 1] - start;
                    for window in 0..group_len {
                        for bin in 0..width {
                            windows[window_base + window][start + bin] = flat[read];
                            read += 1;
                        }
                    }
                }
            }
            band = end;
        }
        window_base += group_len;
    }
    Ok(windows)
}

fn unpack_tuple(index: usize, dim: usize, lav: i32, signed: bool) -> Vec<i32> {
    let base = if signed { 2 * lav + 1 } else { lav + 1 };
    let bias = if signed { lav } else { 0 };
    let mut values = vec![0i32; dim];
    let mut tmp = index as i32;
    for slot in (0..dim).rev() {
        values[slot] = tmp % base - bias;
        tmp /= base;
    }
    values
}

fn dequantize(quant: &[Vec<i32>], books: &[Vec<u8>], scales: &[Vec<i32>], ics: &Ics) -> Vec<Vec<f64>> {
    let mut windows: Vec<Vec<f64>> = quant.iter().map(|row| vec![0.0; row.len()]).collect();
    let mut base = 0usize;
    for (group, group_len) in ics.groups.iter().enumerate() {
        for offset in 0..*group_len {
            let window = base + offset;
            for band in 0..ics.max_sfb {
                let book = books[group][band];
                if !(1..=11).contains(&book) {
                    continue;
                }
                let scale = 2f64.powf(0.25 * (scales[group][band] as f64 - 100.0));
                for index in ics.bands[band]..ics.bands[band + 1] {
                    let value = quant[window][index];
                    let magnitude = (value.unsigned_abs() as f64).powf(4.0 / 3.0) * scale;
                    windows[window][index] = if value < 0 { -magnitude } else { magnitude };
                }
            }
        }
        base += *group_len;
    }
    windows
}

fn read_ms_mask(bits: &mut BitIn, ics: &Ics) -> Result<Vec<Vec<bool>>> {
    let mode = bits.read(2)?;
    let mut mask = vec![vec![false; ics.max_sfb]; ics.groups.len()];
    match mode {
        0 => {}
        2 => {
            for row in &mut mask {
                for flag in row.iter_mut() {
                    *flag = true;
                }
            }
        }
        1 => {
            for row in &mut mask {
                for flag in row.iter_mut() {
                    *flag = bits.read(1)? == 1;
                }
            }
        }
        _ => return Err("AAC mid-side mask is reserved".into()),
    }
    Ok(mask)
}

fn apply_joint(left: &mut AacChannel, right: &mut AacChannel, ms: &[Vec<bool>]) -> Result<()> {
    if left.windows.len() != right.windows.len() || left.max_sfb != right.max_sfb {
        return Err("AAC channel pair does not share a window".into());
    }
    for window in 0..left.windows.len() {
        let group = group_for(&left.groups, window);
        for band in 0..left.max_sfb {
            let start = left.bands[band];
            let end = left.bands[band + 1];
            let book = right.books[group][band];
            if book == 14 || book == 15 {
                let mut factor = 0.5f64.powf(0.25 * right.scales[group][band] as f64);
                if book == 14 {
                    factor = -factor;
                }
                for index in start..end {
                    right.windows[window][index] = left.windows[window][index] * factor;
                }
            } else if book != 13 && ms.get(group).and_then(|row| row.get(band)).copied().unwrap_or(false) {
                for index in start..end {
                    let mid = left.windows[window][index];
                    let side = right.windows[window][index];
                    left.windows[window][index] = mid + side;
                    right.windows[window][index] = mid - side;
                }
            }
        }
    }
    Ok(())
}

fn finish_aac_channel(channel: &mut AacChannel, seed: u32) {
    let mut state = 0xA5A5_1234u32 ^ seed.wrapping_mul(0x9E37_79B9);
    let mut base = 0usize;
    for (group, group_len) in channel.groups.iter().enumerate() {
        for offset in 0..*group_len {
            let window = base + offset;
            for band in 0..channel.max_sfb {
                if channel.books[group][band] != 13 {
                    continue;
                }
                let start = channel.bands[band];
                let end = channel.bands[band + 1];
                let scale = 2f64.powf(0.25 * (channel.scales[group][band] as f64 - 100.0));
                let mut energy = 0.0;
                for index in start..end {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    let value = ((state >> 8) as i32 as f64) / 16_777_216.0 * 2.0 - 1.0;
                    channel.windows[window][index] = value;
                    energy += value * value;
                }
                let gain = if energy > 0.0 { scale / energy.sqrt() } else { 0.0 };
                for index in start..end {
                    channel.windows[window][index] *= gain;
                }
            }
            apply_tns_window(&mut channel.windows[window], &channel.tns[window]);
        }
        base += *group_len;
    }
}

fn apply_tns_window(spec: &mut [f64], filters: &[TnsFilt]) {
    for filter in filters {
        if filter.coef.is_empty() || filter.end <= filter.start {
            continue;
        }
        let start = filter.start.min(spec.len());
        let end = filter.end.min(spec.len());
        let mut order = vec![0.0; filter.coef.len()];
        let mut index = start;
        let step: i32 = if filter.direction == 0 { 1 } else { -1 };
        if filter.direction != 0 {
            index = end - 1;
        }
        let count = end - start;
        for _ in 0..count {
            let mut value = spec[index];
            for (tap, coef) in filter.coef.iter().enumerate() {
                value -= coef * order[tap];
            }
            for tap in (1..order.len()).rev() {
                order[tap] = order[tap - 1];
            }
            order[0] = value;
            spec[index] = value;
            if step < 0 && index == 0 {
                break;
            }
            index = (index as i32 + step) as usize;
        }
    }
}

fn group_for(groups: &[usize], window: usize) -> usize {
    let mut base = 0usize;
    for (index, len) in groups.iter().enumerate() {
        if window < base + *len {
            return index;
        }
        base += *len;
    }
    groups.len().saturating_sub(1)
}

fn skip_data_stream(bits: &mut BitIn) -> Result<()> {
    let _tag = bits.read(4)?;
    let align = bits.read(1)?;
    let mut count = bits.read(8)? as usize;
    if count == 255 {
        count += bits.read(8)? as usize;
    }
    if align == 1 {
        let rem = bits.pos % 8;
        if rem != 0 {
            bits.read(8 - rem)?;
        }
    }
    for _ in 0..count {
        bits.read(8)?;
    }
    Ok(())
}

fn skip_fill(bits: &mut BitIn) -> Result<()> {
    let mut count = bits.read(4)? as usize;
    if count == 15 {
        count += bits.read(8)? as usize;
    }
    for _ in 0..count {
        bits.read(8)?;
    }
    Ok(())
}

fn align_byte(bits: &mut BitIn) -> Result<()> {
    let rem = bits.pos % 8;
    if rem != 0 {
        let pad = bits.read(8 - rem)?;
        if pad != 0 {
            return Err("AAC byte alignment is not zero".into());
        }
    }
    Ok(())
}

fn read_program_config(bits: &mut BitIn, rate: u32) -> Result<()> {
    let _tag = bits.read(4)?;
    let _profile = bits.read(2)?;
    let index = bits.read(4)?;
    let expected = rate_index(rate)?;
    if index != u32::from(expected) {
        return Err("AAC program config sample rate does not match the frame".into());
    }
    let front = bits.read(4)? as usize;
    let side = bits.read(4)? as usize;
    let back = bits.read(4)? as usize;
    let lfe = bits.read(2)? as usize;
    let assoc = bits.read(3)? as usize;
    let coupled = bits.read(4)? as usize;
    if bits.read(1)? == 1 {
        let _mono = bits.read(4)?;
    }
    if bits.read(1)? == 1 {
        let _stereo = bits.read(4)?;
    }
    if bits.read(1)? == 1 {
        let _matrix = bits.read(2)?;
        let _surround = bits.read(1)?;
    }
    for _ in 0..front + side + back {
        let _cpe = bits.read(1)?;
        let _select = bits.read(4)?;
    }
    for _ in 0..lfe + assoc {
        let _select = bits.read(4)?;
    }
    for _ in 0..coupled {
        let _independent = bits.read(1)?;
        let _select = bits.read(4)?;
    }
    align_byte(bits)?;
    let comment = bits.read(8)? as usize;
    for _ in 0..comment {
        let _byte = bits.read(8)?;
    }
    Ok(())
}

fn read_coupling(bits: &mut BitIn, rate: u32, started: Instant, limits: &DecodeLimits) -> Result<AacCoupling> {
    deadline(started, limits)?;
    let _tag = bits.read(4)?;
    let independent = bits.read(1)? == 1;
    let count = bits.read(3)? as usize + 1;
    if count > 8 {
        return Err("AAC coupling target count is outside the frame".into());
    }
    let mut targets = Vec::with_capacity(count);
    for _ in 0..count {
        let paired = bits.read(1)? == 1;
        let tag = bits.read(4)?;
        let (left, right) = if paired && independent {
            (bits.read(1)? == 1, bits.read(1)? == 1)
        } else {
            (true, true)
        };
        targets.push(AacTarget { paired, tag, left, right });
    }
    let domain = bits.read(1)?;
    let sign = if bits.read(1)? == 0 { 1.0 } else { -1.0 };
    let scale_index = bits.read(2)?;
    let scale = [1.0, 2.0, 4.0, 8.0][scale_index as usize];
    let mut channel = read_aac_channel(bits, rate, None)?;
    finish_aac_channel(&mut channel, 0);
    let map = huffman_map(&SCF_CODES, &SCF_LENS);
    let mut lists = 0usize;
    for target in &targets {
        if independent && target.paired {
            lists += usize::from(target.left) + usize::from(target.right);
        } else {
            lists += 1;
        }
    }
    if lists == 0 || lists > 16 {
        return Err("AAC coupling gain list is empty".into());
    }
    let mut gains = Vec::with_capacity(lists);
    for _ in 0..lists {
        let common = bits.read(1)? == 1;
        let mut acc = 0i32;
        if common {
            let index = huffman_read(bits, &map, 19)?;
            acc += index as i32 - 60;
            if !(-155..=100).contains(&acc) {
                return Err("AAC coupling gain is outside the scale range".into());
            }
            let row = vec![acc; channel.max_sfb];
            gains.push(vec![row; channel.groups.len()]);
        } else {
            let mut groups = Vec::with_capacity(channel.groups.len());
            for _ in &channel.groups {
                let mut row = Vec::with_capacity(channel.max_sfb);
                for _ in 0..channel.max_sfb {
                    let index = huffman_read(bits, &map, 19)?;
                    acc += index as i32 - 60;
                    if !(-155..=100).contains(&acc) {
                        return Err("AAC coupling gain is outside the scale range".into());
                    }
                    row.push(acc);
                }
                groups.push(row);
            }
            gains.push(groups);
        }
    }
    Ok(AacCoupling { targets, domain, independent, sign, scale, channel, gains })
}

fn apply_coupling(channels: &mut [AacChannel], coupling: &AacCoupling) -> Result<()> {
    let mut list = 0usize;
    for target in &coupling.targets {
        let sides = if coupling.independent && target.paired {
            let mut chosen = Vec::new();
            if target.left {
                chosen.push(0u32);
            }
            if target.right {
                chosen.push(1u32);
            }
            chosen
        } else if target.paired {
            vec![0, 1]
        } else {
            vec![0]
        };
        for side in sides {
            let gain = coupling.gains.get(list).ok_or("AAC coupling gain list is missing")?;
            list += 1;
            let index = channels.iter().position(|channel| channel.tag == target.tag && channel.paired == target.paired && (!target.paired || channel.side == side));
            let Some(index) = index else {
                return Err("AAC coupling target was not found".into());
            };
            let destination = &mut channels[index];
            if destination.windows.len() != coupling.channel.windows.len() {
                return Err("AAC coupling target does not share a window".into());
            }
            for window in 0..destination.windows.len() {
                let group = group_for(&coupling.channel.groups, window);
                let row = gain.get(group).map(|bands| bands.as_slice()).unwrap_or(&[]);
                let limit = destination.max_sfb.min(coupling.channel.max_sfb).min(row.len());
                let mut extra = vec![0.0; destination.windows[window].len()];
                for band in 0..limit {
                    let factor = coupling.sign * coupling.scale * 2f64.powf(row[band] as f64 / 4.0);
                    let start = destination.bands[band];
                    let end = destination.bands[band + 1].min(destination.windows[window].len()).min(coupling.channel.windows[window].len());
                    for bin in start..end {
                        extra[bin] = coupling.channel.windows[window][bin] * factor;
                    }
                }
                if coupling.domain == 0 {
                    apply_tns_window(&mut extra, &destination.tns[window]);
                }
                for bin in 0..destination.windows[window].len() {
                    let mixed = if coupling.independent && extra[bin] != 0.0 {
                        extra[bin]
                    } else {
                        destination.windows[window][bin] + extra[bin]
                    };
                    if !mixed.is_finite() {
                        return Err("AAC coupling sample is not finite".into());
                    }
                    destination.windows[window][bin] = mixed;
                }
            }
        }
    }
    Ok(())
}

fn bessel_i0(x: f64) -> f64 {
    let mut sum = 1.0;
    let mut term = 1.0;
    let half = x / 2.0;
    for k in 1..32 {
        term *= half / k as f64;
        term *= half / k as f64;
        sum += term;
        if term < sum * 1e-12 {
            break;
        }
    }
    sum
}

fn kbd_window(length: usize, alpha: f64) -> Vec<f64> {
    let half = length / 2;
    let mut kernel = vec![0.0; half];
    for index in 0..half {
        let ratio = 2.0 * index as f64 / half as f64 - 1.0;
        let inside = (1.0 - ratio * ratio).max(0.0).sqrt();
        kernel[index] = bessel_i0(std::f64::consts::PI * alpha * inside);
    }
    let mut acc = 0.0;
    let mut partial = vec![0.0; half];
    for index in 0..half {
        acc += kernel[index];
        partial[index] = acc;
    }
    let mut window = vec![0.0; length];
    if acc > 0.0 {
        for index in 0..half {
            let value = (partial[index] / acc).sqrt();
            window[index] = value;
            window[length - 1 - index] = value;
        }
    }
    window
}

fn synthesize_aac(channel: &AacChannel, prev_shape: usize, overlap: &mut [f64]) -> Result<Vec<f64>> {
    let long = [spectral::sine_window_samples(2048)?, kbd_window(2048, 4.0)];
    let short = [spectral::sine_window_samples(256)?, kbd_window(256, 6.0)];
    let prev = prev_shape.min(1);
    let curr = channel.shape.min(1);
    let mut buf = vec![0.0; 2048];
    if channel.sequence == 2 {
        if channel.windows.len() != 8 {
            return Err("AAC short sequence does not contain eight windows".into());
        }
        for window in 0..8 {
            let time = spectral::imdct(&channel.windows[window])?;
            let base = 448 + window * 128;
            for index in 0..256 {
                buf[base + index] += time[index] * short[curr][index];
            }
        }
    } else {
        if channel.windows.len() != 1 || channel.windows[0].len() != 1024 {
            return Err("AAC long window does not contain 1024 coefficients".into());
        }
        let time = spectral::imdct(&channel.windows[0])?;
        match channel.sequence {
            0 => {
                for index in 0..1024 {
                    buf[index] = time[index] * long[prev][index];
                    buf[1024 + index] = time[1024 + index] * long[curr][1024 + index];
                }
            }
            1 => {
                for index in 0..1024 {
                    buf[index] = time[index] * long[prev][index];
                    if index < 448 {
                        buf[1024 + index] = time[1024 + index];
                    }
                }
                for index in 0..128 {
                    buf[1472 + index] = time[1472 + index] * short[curr][128 + index];
                }
            }
            3 => {
                for index in 0..128 {
                    buf[448 + index] = time[448 + index] * short[prev][index];
                }
                for index in 576..2048 {
                    let weight = if index < 1024 { 1.0 } else { long[curr][index] };
                    buf[index] = time[index] * weight;
                }
            }
            other => return Err(format!("AAC window sequence {other} is not decoded")),
        }
    }
    let mut output = Vec::with_capacity(1024);
    for index in 0..1024 {
        output.push(buf[index] + overlap[index]);
        overlap[index] = buf[1024 + index];
    }
    Ok(output)
}

fn quantize_mdct(coeff: &[f64]) -> (u8, Vec<i32>) {
    let peak = coeff.iter().map(|value| value.abs()).fold(0.0, f64::max);
    if peak < 1e-12 {
        return (0, vec![0; coeff.len()]);
    }
    let scale_target = peak / 256f64.powf(4.0 / 3.0);
    let gain = (100.0 + 4.0 * scale_target.log2()).round().clamp(1.0, 255.0) as u8;
    let scale = 2f64.powf(0.25 * (gain as f64 - 100.0));
    let quant = coeff
        .iter()
        .map(|value| {
            let magnitude = (value.abs() / scale).powf(0.75).round() as i32;
            if *value < 0.0 { -magnitude } else { magnitude }
        })
        .collect();
    (gain, quant)
}

pub fn encode_aac_lc(samples: &[f64], rate: u32) -> Result<Vec<u8>> {
    let _ = rate_index(rate)?;
    let bands = swb_for(rate)?;
    let window = spectral::sine_window_samples(2048)?;
    let mut padded = samples.to_vec();
    if padded.len() < 2048 {
        padded.resize(2048, 0.0);
    }
    let mut output = Vec::new();
    let mut start = 0usize;
    while start + 2048 <= padded.len() {
        let shaped: Vec<f64> = padded[start..start + 2048].iter().zip(&window).map(|(sample, weight)| sample * weight).collect();
        let coeff = spectral::mdct(&shaped)?;
        let (gain, quant) = quantize_mdct(&coeff);
        let mut books = Vec::new();
        let mut max_sfb = 0usize;
        for band in 0..bands.len() - 1 {
            let nonzero = quant[bands[band]..bands[band + 1]].iter().any(|value| *value != 0);
            books.push(if nonzero { 11u8 } else { 0 });
            if nonzero {
                max_sfb = band + 1;
            }
        }
        let mut bits = BitOut::new();
        bits.write(0, 3);
        bits.write(0, 4);
        bits.write(gain as u32, 8);
        bits.write(0, 1);
        bits.write(0, 2);
        bits.write(0, 1);
        bits.write(max_sfb as u32, 6);
        bits.write(0, 1);
        let mut cursor = 0usize;
        while cursor < max_sfb {
            let book = books[cursor];
            let mut length = 1usize;
            while cursor + length < max_sfb && books[cursor + length] == book {
                length += 1;
            }
            bits.write(book as u32, 4);
            let mut left = length;
            while left >= 31 {
                bits.write(31, 5);
                left -= 31;
            }
            bits.write(left as u32, 5);
            cursor += length;
        }
        let mut emitted = false;
        for (band, book) in books.iter().take(max_sfb).enumerate() {
            if *book == 0 {
                continue;
            }
            if emitted {
                bits.write(SCF_CODES[60], SCF_LENS[60] as usize);
            }
            emitted = true;
            let _ = band;
        }
        bits.write(0, 1);
        bits.write(0, 1);
        bits.write(0, 1);
        for (band, book) in books.iter().take(max_sfb).enumerate() {
            if *book != 11 {
                continue;
            }
            let mut index = bands[band];
            while index < bands[band + 1] {
                write_spectral_pair(&mut bits, quant[index], quant[index + 1]);
                index += 2;
            }
        }
        bits.write(7, 3);
        let raw = bits.finish();
        let length = raw.len() + 7;
        if length > 8191 {
            return Err("AAC frame exceeds the ADTS length field".into());
        }
        output.extend(adts_header(rate, length));
        output.extend(raw);
        start += 1024;
    }
    Ok(output)
}

fn write_spectral_pair(bits: &mut BitOut, left: i32, right: i32) {
    let values = [left, right];
    let clamped = values.map(|value| value.unsigned_abs().min(16) as usize);
    let index = clamped[0] * 17 + clamped[1];
    bits.write(HCB11_CODES[index], HCB11_LENS[index] as usize);
    for value in values {
        if value != 0 && bits_sign(value) {
            bits.write(1, 1);
        } else if value != 0 {
            bits.write(0, 1);
        }
        if value.unsigned_abs() >= 16 {
            write_escape(bits, value.unsigned_abs());
        }
    }
}

fn bits_sign(value: i32) -> bool {
    value < 0
}

fn write_escape(bits: &mut BitOut, magnitude: u32) {
    let log = 31 - magnitude.leading_zeros();
    let ones = log.saturating_sub(4);
    for _ in 0..ones {
        bits.write(1, 1);
    }
    bits.write(0, 1);
    let base = 1u32 << (ones + 4);
    bits.write(magnitude - base, (ones + 4) as usize);
}

fn adts_header(rate: u32, length: usize) -> [u8; 7] {
    let index = rate_index(rate).unwrap_or(3) as u32;
    let mut bits = BitOut::new();
    bits.write(0xFFF, 12);
    bits.write(0, 1);
    bits.write(0, 2);
    bits.write(1, 1);
    bits.write(1, 2);
    bits.write(index, 4);
    bits.write(0, 1);
    bits.write(1, 3);
    bits.write(0, 4);
    bits.write(length as u32, 13);
    bits.write(0x7FF, 11);
    bits.write(0, 2);
    let bytes = bits.finish();
    let mut header = [0u8; 7];
    header.copy_from_slice(&bytes[..7]);
    header
}

fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for byte in data {
        crc ^= *byte as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xA001 } else { crc >> 1 };
        }
    }
    crc
}

fn decode_opus(bytes: &[u8], started: Instant, limits: &DecodeLimits) -> Result<Audio> {
    let (packets, end_granule) = ogg_packets_timed(bytes, Some((started, limits)))?;
    if packets.len() < 2 {
        return Err("Opus file is missing its header packets".into());
    }
    let head = parse_opus_head(&packets[0])?;
    parse_opus_tags(&packets[1])?;
    let mut states = Vec::with_capacity(head.streams);
    for _ in 0..head.streams {
        states.push(StreamState::default());
    }
    let mut stream_audio: Vec<Vec<Vec<f64>>> = Vec::new();
    let copied = packets.iter().try_fold(0u64, |sum, packet| sum.checked_add(packet.len() as u64)).ok_or("input exceeds the address space")?;
    for packet in packets.iter().skip(2) {
        deadline(started, limits)?;
        let extra = framed_copy_len(packet, head.streams)?;
        let resident = (bytes.len() as u64).checked_add(copied).and_then(|sum| sum.checked_add(extra)).ok_or("input exceeds the address space")?;
        if resident > limits.address_space_bytes {
            return Err(format!("input of {resident} bytes exceeds address_space_bytes {}", limits.address_space_bytes));
        }
        let pieces = split_multistream(packet, head.streams)?;
        if stream_audio.is_empty() {
            stream_audio = pieces.iter().enumerate().map(|(index, _)| vec![Vec::new(); stream_channel_count(index, head.coupled)]).collect();
        }
        for (index, piece) in pieces.iter().enumerate() {
            let stream_channels = stream_channel_count(index, head.coupled);
            for frame in split_opus_packet(piece)? {
                deadline(started, limits)?;
                let hop = opus_hop(&frame);
                let projected = stream_audio[index].first().map(Vec::len).unwrap_or(0).saturating_add(hop.saturating_mul(2));
                ensure_resident(projected.saturating_mul(head.channels), head.channels, limits)?;
                let decoded = {
                    let state = &mut states[index];
                    decode_opus_frame_state(&frame, stream_channels, &mut state.energy, &mut state.silk_nlsf)?
                };
                if decoded.channels.len() != stream_channels {
                    return Err("Opus frame channel count does not match the header".into());
                }
                let block = render_opus_frame(decoded, &mut states[index])?;
                for (channel, samples) in stream_audio[index].iter_mut().zip(block) {
                    channel.try_reserve(samples.len()).map_err(|_| "decoded audio exceeds the address space")?;
                    channel.extend(samples);
                }
            }
        }
    }
    if stream_audio.is_empty() || stream_audio.iter().any(|stream| stream.first().map(Vec::is_empty).unwrap_or(true)) {
        return Err("Opus file contains no audio frames".into());
    }
    for (index, state) in states.iter().enumerate() {
        let tail = state.overlap.first().map(Vec::len).unwrap_or(0);
        if tail == 0 {
            continue;
        }
        ensure_resident(stream_audio[index][0].len().saturating_add(tail).saturating_mul(head.channels), head.channels, limits)?;
        for (channel, overlap) in stream_audio[index].iter_mut().zip(&state.overlap) {
            channel.try_reserve(overlap.len()).map_err(|_| "decoded audio exceeds the address space")?;
            channel.extend_from_slice(overlap);
        }
    }
    let pcm = map_opus_channels(&stream_audio, &head)?;
    let mut pcm = pcm;
    if head.pre_skip > pcm.len() / head.channels {
        return Err("Opus pre-skip exceeds the decoded audio".into());
    }
    pcm.drain(..head.pre_skip * head.channels);
    if end_granule > head.pre_skip as u64 {
        let keep = ((end_granule - head.pre_skip as u64) as usize).saturating_mul(head.channels);
        if keep < pcm.len() {
            pcm.truncate(keep);
        }
    }
    if head.gain != 0 {
        let factor = 10f64.powf(head.gain as f64 / (20.0 * 256.0));
        for sample in &mut pcm {
            *sample *= factor;
        }
    }
    ensure_resident(pcm.len(), head.channels, limits)?;
    Ok(Audio { rate: 48_000, channels: head.channels, samples: pcm })
}

struct OpusId {
    channels: usize,
    pre_skip: usize,
    gain: i16,
    streams: usize,
    coupled: usize,
    mapping: Vec<usize>,
    demix: Vec<i16>,
}

struct StreamState {
    energy: Option<Vec<Vec<f64>>>,
    overlap: Vec<Vec<f64>>,
    post_hist: Vec<Vec<f64>>,
    silk_nlsf: Vec<Option<Vec<i32>>>,
}

impl Default for StreamState {
    fn default() -> Self {
        Self { energy: None, overlap: Vec::new(), post_hist: Vec::new(), silk_nlsf: Vec::new() }
    }
}

fn stream_channel_count(index: usize, coupled: usize) -> usize {
    if index < coupled { 2 } else { 1 }
}

fn opus_hop(packet: &[u8]) -> usize {
    if packet.is_empty() {
        return 0;
    }
    let config = u32::from(packet[0] >> 3);
    if config >= 16 {
        [120usize, 240, 480, 960][(config % 4) as usize]
    } else if config >= 12 {
        if config % 2 == 0 { 480 } else { 960 }
    } else {
        match config % 4 {
            0 => 480,
            1 => 960,
            2 => 1920,
            _ => 2880,
        }
    }
}

fn split_multistream(packet: &[u8], streams: usize) -> Result<Vec<Vec<u8>>> {
    if streams == 0 {
        return Err("Opus stream count is zero".into());
    }
    if streams == 1 {
        return Ok(vec![packet.to_vec()]);
    }
    let mut cursor = 0usize;
    let mut out = Vec::with_capacity(streams);
    for _ in 0..streams - 1 {
        if cursor >= packet.len() {
            return Err("Opus multistream packet is truncated".into());
        }
        let toc = packet[cursor];
        let (len, used) = opus_self_delim_len(&packet[cursor + 1..])?;
        let start = cursor + 1 + used;
        if packet.len() < start + len {
            return Err("Opus multistream packet is truncated".into());
        }
        let mut framed = Vec::with_capacity(1 + len);
        framed.push(toc);
        framed.extend_from_slice(&packet[start..start + len]);
        out.push(framed);
        cursor = start + len;
    }
    if cursor >= packet.len() {
        return Err("Opus multistream packet is truncated".into());
    }
    out.push(packet[cursor..].to_vec());
    Ok(out)
}

fn framed_copy_len(packet: &[u8], streams: usize) -> Result<u64> {
    if streams == 0 {
        return Err("Opus stream count is zero".into());
    }
    if streams == 1 {
        return Ok(packet.len() as u64);
    }
    let mut cursor = 0usize;
    let mut total = 0u64;
    for _ in 0..streams - 1 {
        if cursor >= packet.len() {
            return Err("Opus multistream packet is truncated".into());
        }
        let (len, used) = opus_self_delim_len(&packet[cursor + 1..])?;
        let start = cursor + 1 + used;
        if packet.len() < start + len {
            return Err("Opus multistream packet is truncated".into());
        }
        total = total.checked_add(1 + len as u64).ok_or("input exceeds the address space")?;
        cursor = start + len;
    }
    if cursor >= packet.len() {
        return Err("Opus multistream packet is truncated".into());
    }
    total.checked_add((packet.len() - cursor) as u64).ok_or("input exceeds the address space".into())
}

fn note_copied(input_len: u64, copied: u64, limits: Option<&DecodeLimits>) -> Result<()> {
    let Some(limits) = limits else { return Ok(()) };
    let resident = input_len.checked_add(copied).ok_or("input exceeds the address space")?;
    if resident > limits.address_space_bytes {
        return Err(format!("input of {resident} bytes exceeds address_space_bytes {}", limits.address_space_bytes));
    }
    Ok(())
}

fn opus_self_delim_len(data: &[u8]) -> Result<(usize, usize)> {
    if data.is_empty() {
        return Err("Opus multistream length is missing".into());
    }
    if data[0] < 252 {
        Ok((usize::from(data[0]), 1))
    } else if data.len() < 2 {
        Err("Opus multistream length is truncated".into())
    } else {
        Ok((usize::from(data[1]) * 4 + usize::from(data[0]), 2))
    }
}

fn map_opus_channels(streams: &[Vec<Vec<f64>>], head: &OpusId) -> Result<Vec<f64>> {
    let frames = streams.iter().flat_map(|stream| stream.iter().map(Vec::len)).min().unwrap_or(0);
    if frames == 0 || streams.iter().any(|stream| stream.iter().any(|channel| channel.len() != frames)) {
        return Err("Opus streams have different lengths".into());
    }
    if !head.demix.is_empty() {
        return map_opus_demix(streams, head, frames);
    }
    let mut pcm = Vec::new();
    let total = frames.checked_mul(head.channels).ok_or("decoded audio exceeds the address space")?;
    pcm.try_reserve(total).map_err(|_| "decoded audio exceeds the address space")?;
    for frame in 0..frames {
        for &entry in &head.mapping {
            let sample = if entry == 255 {
                0.0
            } else {
                let (stream, side) = if entry < head.coupled.saturating_mul(2) {
                    (entry / 2, entry % 2)
                } else {
                    (entry - head.coupled, 0)
                };
                let channel = streams.get(stream).and_then(|item| item.get(side)).ok_or("Opus channel mapping entry is outside the streams")?;
                channel[frame]
            };
            if !sample.is_finite() {
                return Err("Opus sample is not finite".into());
            }
            pcm.push(sample);
        }
    }
    Ok(pcm)
}

fn map_opus_demix(streams: &[Vec<Vec<f64>>], head: &OpusId, frames: usize) -> Result<Vec<f64>> {
    let columns = head.streams + head.coupled;
    if head.demix.len() != columns.saturating_mul(head.channels) {
        return Err("Opus demixing matrix does not match the streams".into());
    }
    let mut decoded = Vec::with_capacity(columns);
    for stream in 0..head.streams {
        let count = stream_channel_count(stream, head.coupled);
        for side in 0..count {
            let channel = streams.get(stream).and_then(|item| item.get(side)).ok_or("Opus channel mapping entry is outside the streams")?;
            decoded.push(channel);
        }
    }
    if decoded.len() != columns {
        return Err("Opus demixing matrix does not match the streams".into());
    }
    let mut pcm = Vec::new();
    let total = frames.checked_mul(head.channels).ok_or("decoded audio exceeds the address space")?;
    pcm.try_reserve(total).map_err(|_| "decoded audio exceeds the address space")?;
    for frame in 0..frames {
        for row in 0..head.channels {
            let mut sample = 0.0;
            for (column, channel) in decoded.iter().enumerate() {
                let coef = f64::from(head.demix[column * head.channels + row]) / 32768.0;
                sample += coef * channel[frame];
            }
            if !sample.is_finite() {
                return Err("Opus sample is not finite".into());
            }
            pcm.push(sample);
        }
    }
    Ok(pcm)
}

fn render_opus_frame(decoded: DecodedFrame, state: &mut StreamState) -> Result<Vec<Vec<f64>>> {
    let count = decoded.channels.len();
    if !decoded.spectral {
        state.overlap.clear();
        state.post_hist.clear();
        return Ok(decoded.channels);
    }
    if state.overlap.len() != count {
        state.overlap = vec![Vec::new(); count];
    }
    let mut block = Vec::with_capacity(count);
    for (index, samples) in decoded.channels.iter().enumerate() {
        if state.overlap[index].len() != samples.len() {
            let mut row = Vec::new();
            row.try_reserve(samples.len()).map_err(|_| "decoded audio exceeds the address space")?;
            row.resize(samples.len(), 0.0);
            state.overlap[index] = row;
        }
        let folded = if decoded.transient {
            fold_transient(samples, &mut state.overlap[index])?
        } else {
            fold_opus(samples, &mut state.overlap[index])?
        };
        block.push(folded);
    }
    if let Some(post) = decoded.post {
        if state.post_hist.len() != count {
            state.post_hist = vec![Vec::new(); count];
        }
        for (index, channel) in block.iter_mut().enumerate() {
            let filtered = comb_filter(channel, &state.post_hist[index], &post);
            state.post_hist[index].try_reserve(channel.len()).map_err(|_| "decoded audio exceeds the address space")?;
            state.post_hist[index].extend_from_slice(channel);
            if state.post_hist[index].len() > 2048 {
                let drop_count = state.post_hist[index].len() - 2048;
                state.post_hist[index].drain(..drop_count);
            }
            *channel = filtered;
        }
    }
    Ok(block)
}

fn fold_opus(coeff: &[f64], overlap: &mut [f64]) -> Result<Vec<f64>> {
    let window = spectral::sine_window_samples(coeff.len() * 2)?;
    let time = spectral::imdct(coeff)?;
    let mut pcm = Vec::with_capacity(coeff.len());
    for index in 0..coeff.len() {
        pcm.push(time[index] * window[index] + overlap[index]);
        overlap[index] = time[coeff.len() + index] * window[coeff.len() + index];
    }
    Ok(pcm)
}

fn fold_transient(coeff: &[f64], overlap: &mut [f64]) -> Result<Vec<f64>> {
    let samples = coeff.len();
    let short = 120usize;
    if samples < short || samples % short != 0 {
        return fold_opus(coeff, overlap);
    }
    let blocks = samples / short;
    let mut time = vec![0.0; samples * 2];
    let window = spectral::sine_window_samples(short * 2)?;
    for block in 0..blocks {
        let mut piece = vec![0.0; short];
        for bin in 0..short {
            let index = bin * blocks + block;
            if index < coeff.len() {
                piece[bin] = coeff[index];
            }
        }
        let inverse = spectral::imdct(&piece)?;
        let base = block * short;
        for index in 0..inverse.len() {
            let at = base + index;
            if at < time.len() {
                time[at] += inverse[index] * window[index];
            }
        }
    }
    let long = spectral::sine_window_samples(samples * 2)?;
    let mut pcm = Vec::with_capacity(samples);
    for index in 0..samples {
        pcm.push(time[index] * long[index] + overlap[index]);
        overlap[index] = time[samples + index] * long[samples + index];
    }
    Ok(pcm)
}

fn comb_filter(pcm: &[f64], history: &[f64], post: &PostFilter) -> Vec<f64> {
    let taps = COMB_TAPS[post.tapset.min(COMB_TAPS.len() - 1)];
    let g0 = post.gain * taps[0];
    let g1 = post.gain * taps[1];
    let g2 = post.gain * taps[2];
    let mut out = Vec::with_capacity(pcm.len());
    for index in 0..pcm.len() {
        let lagged = |lag: usize| -> f64 {
            if lag == 0 {
                return pcm[index];
            }
            if index >= lag {
                pcm[index - lag]
            } else {
                let back = lag - index;
                if back <= history.len() { history[history.len() - back] } else { 0.0 }
            }
        };
        let mixed = pcm[index] + g0 * lagged(post.period) + g1 * lagged(post.period.saturating_add(1)) + g2 * lagged(post.period.saturating_sub(1));
        out.push(if mixed.is_finite() { mixed } else { 0.0 });
    }
    out
}

fn read_post_filter(dec: &mut RangeDec) -> Result<Option<PostFilter>> {
    if dec.bit_logp(1)? == 0 {
        return Ok(None);
    }
    let octave = dec.uint(6)? as usize;
    let pitch = dec.raw_bits(4 + octave)? as usize;
    let period = (16usize << octave.min(5)).saturating_add(pitch).saturating_sub(1).max(15);
    let quant = dec.raw_bits(3)? as usize;
    let gain = 0.09375 * (quant as f64 + 1.0);
    let tapset = if dec.tell().saturating_add(2) <= (dec.data.len() as u32).saturating_mul(8) {
        dec.pdf(&TAPSET_PDF)?
    } else {
        0
    };
    Ok(Some(PostFilter { period, gain, tapset }))
}

fn opus_family1(channels: usize) -> Result<(usize, usize, &'static [usize])> {
    const MAPS: [&[usize]; 8] = [
        &[0],
        &[0, 1],
        &[0, 2, 1],
        &[0, 1, 2, 3],
        &[0, 4, 1, 2, 3],
        &[0, 4, 1, 2, 3, 5],
        &[0, 4, 1, 2, 3, 5, 6],
        &[0, 6, 1, 2, 3, 4, 5, 7],
    ];
    const STREAMS: [usize; 8] = [1, 1, 2, 2, 3, 4, 4, 5];
    const COUPLED: [usize; 8] = [0, 1, 1, 2, 2, 2, 3, 3];
    if channels == 0 || channels > 8 {
        return Err(format!("Opus channel mapping family 1 does not define {channels} channels"));
    }
    let index = channels - 1;
    Ok((STREAMS[index], COUPLED[index], MAPS[index]))
}

fn parse_opus_head(packet: &[u8]) -> Result<OpusId> {
    if packet.len() < 19 || &packet[..8] != b"OpusHead" {
        return Err("Opus identification header was not found".into());
    }
    // RFC 7845 accepts compatible identification versions 1 through 15.
    if !(1..=15).contains(&packet[8]) {
        return Err(format!("Opus version {} is not decoded", packet[8]));
    }
    let channels = packet[9] as usize;
    if channels == 0 {
        return Err("Opus channel count is zero".into());
    }
    let pre_skip = u16::from_le_bytes([packet[10], packet[11]]) as usize;
    let gain = i16::from_le_bytes([packet[16], packet[17]]);
    let family = packet[18];
    match family {
        0 => {
            if channels > 2 {
                return Err(format!("Opus channel count {channels} is not decoded"));
            }
            Ok(OpusId {
                channels,
                pre_skip,
                gain,
                streams: 1,
                coupled: usize::from(channels == 2),
                mapping: (0..channels).collect(),
                demix: Vec::new(),
            })
        }
        1 => {
            if channels > 8 {
                return Err(format!("Opus channel mapping family 1 does not define {channels} channels"));
            }
            if packet.len() < 21 + channels {
                return Err("Opus channel mapping is truncated".into());
            }
            let streams = packet[19] as usize;
            let coupled = packet[20] as usize;
            let mut mapping = Vec::with_capacity(channels);
            for &entry in &packet[21..21 + channels] {
                mapping.push(usize::from(entry));
            }
            let (expect_streams, expect_coupled, expect_map) = opus_family1(channels)?;
            if streams != expect_streams || coupled != expect_coupled || mapping.as_slice() != expect_map {
                return Err("Opus channel mapping family 1 does not match its channel count".into());
            }
            Ok(OpusId { channels, pre_skip, gain, streams, coupled, mapping, demix: Vec::new() })
        }
        2 | 3 => parse_opus_ambisonics(packet, channels, pre_skip, gain, family),
        255 => {
            if packet.len() < 21 + channels {
                return Err("Opus channel mapping is truncated".into());
            }
            let streams = packet[19] as usize;
            let coupled = packet[20] as usize;
            if streams == 0 || coupled > streams || streams.saturating_add(coupled) > 255 {
                return Err("Opus stream count is outside the channel mapping".into());
            }
            let mut mapping = Vec::with_capacity(channels);
            for &entry in &packet[21..21 + channels] {
                if entry != 255 && usize::from(entry) >= streams + coupled {
                    return Err("Opus channel mapping entry is outside the streams".into());
                }
                mapping.push(usize::from(entry));
            }
            Ok(OpusId { channels, pre_skip, gain, streams, coupled, mapping, demix: Vec::new() })
        }
        other => Err(format!("Opus channel mapping family {other} is not decoded")),
    }
}

fn ambisonic_channel_count(channels: usize) -> bool {
    (0..=14).any(|order| {
        let full = (1 + order) * (1 + order);
        channels == full || channels == full + 2
    })
}

fn parse_opus_ambisonics(packet: &[u8], channels: usize, pre_skip: usize, gain: i16, family: u8) -> Result<OpusId> {
    if !ambisonic_channel_count(channels) {
        return Err(format!("Opus channel mapping family {family} does not allow {channels} channels"));
    }
    if packet.len() < 21 {
        return Err("Opus channel mapping is truncated".into());
    }
    let streams = packet[19] as usize;
    let coupled = packet[20] as usize;
    if streams == 0 || coupled > streams || streams.saturating_add(coupled) > 255 {
        return Err("Opus stream count is outside the channel mapping".into());
    }
    if family == 2 {
        if packet.len() < 21 + channels {
            return Err("Opus channel mapping is truncated".into());
        }
        let mut mapping = Vec::with_capacity(channels);
        for &entry in &packet[21..21 + channels] {
            if entry != 255 && usize::from(entry) >= streams + coupled {
                return Err("Opus channel mapping entry is outside the streams".into());
            }
            mapping.push(usize::from(entry));
        }
        return Ok(OpusId { channels, pre_skip, gain, streams, coupled, mapping, demix: Vec::new() });
    }
    let columns = streams + coupled;
    let matrix_samples = columns.checked_mul(channels).ok_or("Opus demixing matrix exceeds the address space")?;
    let matrix_bytes = matrix_samples.checked_mul(2).ok_or("Opus demixing matrix exceeds the address space")?;
    let header_bytes = 21usize.checked_add(matrix_bytes).ok_or("Opus demixing matrix exceeds the address space")?;
    if header_bytes > 65025 {
        return Err("Opus identification header exceeds 65025 octets".into());
    }
    if packet.len() < header_bytes {
        return Err("Opus channel mapping is truncated".into());
    }
    let mut demix = Vec::with_capacity(matrix_samples);
    for chunk in packet[21..header_bytes].chunks(2) {
        demix.push(i16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Ok(OpusId { channels, pre_skip, gain, streams, coupled, mapping: Vec::new(), demix })
}

fn parse_opus_tags(packet: &[u8]) -> Result<()> {
    if packet.len() < 8 || &packet[..8] != b"OpusTags" {
        return Err("Opus comment header was not found".into());
    }
    if packet.len() < 12 {
        return Err("Opus comment header is truncated".into());
    }
    let vendor = u32::from_le_bytes(packet[8..12].try_into().unwrap()) as usize;
    let vendor_end = 12usize.checked_add(vendor).ok_or("Opus comment header is truncated")?;
    let count_end = vendor_end.checked_add(4).ok_or("Opus comment header is truncated")?;
    if packet.len() < count_end {
        return Err("Opus comment header is truncated".into());
    }
    let count = u32::from_le_bytes(packet[vendor_end..count_end].try_into().unwrap());
    let mut cursor = count_end;
    for _ in 0..count {
        if cursor.checked_add(4).map(|end| end > packet.len()).unwrap_or(true) {
            return Err("Opus comment header is truncated".into());
        }
        let len = u32::from_le_bytes(packet[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor = cursor.checked_add(4).and_then(|start| start.checked_add(len)).ok_or("Opus comment header is truncated")?;
        if cursor > packet.len() {
            return Err("Opus comment header is truncated".into());
        }
    }
    Ok(())
}

struct DecodedFrame {
    channels: Vec<Vec<f64>>,
    spectral: bool,
    transient: bool,
    post: Option<PostFilter>,
}

struct PostFilter {
    period: usize,
    gain: f64,
    tapset: usize,
}

const COMB_TAPS: [[f64; 3]; 3] = [
    [0.3066406250, 0.2170410156, 0.1296386719],
    [0.4638671875, 0.2680664062, 0.0],
    [0.7998046875, 0.1000976562, 0.0],
];
const TAPSET_PDF: [u32; 3] = [2, 1, 1];

struct RangeEnc {
    buf: Vec<u8>,
    val: u32,
    rng: u32,
    rem: i32,
    ext: u32,
    nbits_total: u32,
    raw: Vec<u8>,
    raw_count: usize,
}

struct RangeDec {
    data: Vec<u8>,
    pos: usize,
    rng: u32,
    val: u32,
    saved: u32,
    nbits_total: u32,
    end_bits: usize,
}

impl RangeEnc {
    fn new() -> Self {
        Self { buf: Vec::new(), val: 0, rng: 1 << 31, rem: -1, ext: 0, nbits_total: 33, raw: Vec::new(), raw_count: 0 }
    }

    fn tell(&self) -> u32 {
        let lg = 32 - self.rng.leading_zeros();
        self.nbits_total.saturating_sub(lg)
    }

    fn encode(&mut self, fl: u32, fh: u32, ft: u32) {
        let span = self.rng / ft;
        if fl > 0 {
            self.val = self.val.wrapping_add(self.rng.wrapping_sub(span.wrapping_mul(ft - fl)));
            self.rng = span.wrapping_mul(fh - fl);
        } else {
            self.rng = self.rng.wrapping_sub(span.wrapping_mul(ft - fh));
        }
        self.normalize();
    }

    fn normalize(&mut self) {
        while self.rng <= (1 << 23) {
            self.carry(self.val >> 23);
            self.val = (self.val << 8) & 0x7FFF_FFFF;
            self.rng <<= 8;
            self.nbits_total = self.nbits_total.saturating_add(8);
        }
    }

    fn carry(&mut self, carry: u32) {
        if carry == 0xFF {
            self.ext += 1;
            return;
        }
        let bit = carry >> 8;
        if self.rem >= 0 {
            self.buf.push((self.rem as u32).wrapping_add(bit) as u8);
        }
        if self.ext > 0 {
            let fill = if bit == 0 { 255 } else { 0 };
            for _ in 0..self.ext {
                self.buf.push(fill);
            }
            self.ext = 0;
        }
        self.rem = (carry & 255) as i32;
    }

    fn bit_logp(&mut self, bit: u32, logp: u32) {
        let ft = 1u32 << logp;
        if bit == 0 {
            self.encode(0, ft - 1, ft);
        } else {
            self.encode(ft - 1, ft, ft);
        }
    }

    fn pdf(&mut self, symbol: usize, pdf: &[u32]) {
        let ft: u32 = pdf.iter().sum();
        let mut low = 0u32;
        for (index, &freq) in pdf.iter().enumerate() {
            let high = low + freq;
            if index == symbol {
                self.encode(low, high, ft);
                return;
            }
            low = high;
        }
    }

    fn uniform(&mut self, value: u32, ft: u32) {
        if ft <= 1 {
            return;
        }
        if ft <= 256 {
            self.encode(value, value + 1, ft);
            return;
        }
        let high_total = (ft + 255) / 256;
        let high = value / 256;
        let low = value % 256;
        let low_total = if high + 1 == high_total { ft - high * 256 } else { 256 };
        self.encode(high, high + 1, high_total);
        if low_total > 1 {
            self.encode(low, low + 1, low_total);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        let mut end = self.val;
        let mut bits = 0u32;
        while bits < 31 {
            let span = 1u32 << bits;
            let aligned = self.val & !(span - 1);
            let candidate = if aligned < self.val { aligned.wrapping_add(span) } else { aligned };
            let last = candidate.wrapping_add(span - 1);
            if candidate >= self.val && last < self.val.wrapping_add(self.rng) {
                end = candidate;
                bits += 1;
            } else {
                break;
            }
        }
        while end != 0 {
            self.carry(end >> 23);
            end = (end << 8) & 0x7FFF_FFFF;
        }
        if self.rem > 0 || self.ext > 0 {
            self.carry(0);
        }
        self.buf
    }

    fn raw_bits(&mut self, value: u32, bits: usize) {
        for shift in 0..bits {
            let bit = ((value >> shift) & 1) as u8;
            let index = self.raw_count / 8;
            if index == self.raw.len() {
                self.raw.push(0);
            }
            self.raw[index] |= bit << (self.raw_count % 8);
            self.raw_count += 1;
        }
        self.nbits_total = self.nbits_total.saturating_add(bits as u32);
    }

    fn uint(&mut self, value: u64, ft: u64) -> Result<()> {
        if ft <= 1 {
            return Ok(());
        }
        let ftb = 64 - (ft - 1).leading_zeros();
        if ftb <= 8 {
            self.encode(value as u32, value as u32 + 1, ft as u32);
            return Ok(());
        }
        let shift = ftb - 8;
        let high_total = (((ft - 1) >> shift) + 1) as u32;
        let high = (value >> shift) as u32;
        self.encode(high, high + 1, high_total);
        let mask = (1u64 << shift) - 1;
        self.raw_bits((value & mask) as u32, shift as usize);
        Ok(())
    }

    fn finish_sized(self, storage: usize) -> Result<Vec<u8>> {
        let raw = self.raw.clone();
        let raw_count = self.raw_count;
        let front = self.finish();
        let raw_bytes = raw_count.div_ceil(8);
        if front.len() + raw_bytes + 2 > storage {
            return Err("Opus frame does not fit its bit allocation".into());
        }
        let mut out = vec![0u8; storage];
        out[..front.len()].copy_from_slice(&front);
        for index in 0..raw_count {
            let bit = (raw[index / 8] >> (index % 8)) & 1;
            if bit == 1 {
                let byte = storage - 1 - index / 8;
                out[byte] |= 1 << (index % 8);
            }
        }
        Ok(out)
    }
}

impl RangeDec {
    fn new(data: &[u8]) -> Self {
        let first = data.first().copied().unwrap_or(0);
        let mut dec = Self {
            data: data.to_vec(),
            pos: 1,
            rng: 128,
            val: 127 - (u32::from(first) >> 1),
            saved: u32::from(first) & 1,
            nbits_total: 9,
            end_bits: 0,
        };
        dec.normalize();
        dec
    }

    fn tell(&self) -> u32 {
        let lg = 32 - self.rng.leading_zeros();
        self.nbits_total.saturating_sub(lg)
    }

    fn prepare(&self, ft: u32) -> Result<()> {
        let budget = (self.data.len() as u64).saturating_mul(8);
        if u64::from(self.tell()) >= budget || ft == 0 || self.rng / ft == 0 {
            return Err("truncated Opus frame".into());
        }
        Ok(())
    }

    fn normalize(&mut self) {
        while self.rng <= (1 << 23) {
            self.rng <<= 8;
            let byte = if self.pos < self.data.len() {
                let value = self.data[self.pos];
                self.pos += 1;
                value
            } else {
                0
            };
            let sym = (self.saved << 7) | (u32::from(byte) >> 1);
            self.saved = u32::from(byte) & 1;
            self.val = ((self.val << 8) + (255 - sym)) & 0x7FFF_FFFF;
            self.nbits_total = self.nbits_total.saturating_add(8);
        }
    }

    fn fs(&self, ft: u32) -> u32 {
        let span = self.rng / ft;
        if span == 0 {
            return 0;
        }
        ft - (self.val / span + 1).min(ft)
    }

    fn update(&mut self, fl: u32, fh: u32, ft: u32) -> Result<()> {
        let span = self.rng / ft;
        if span == 0 || fh <= fl {
            return Err("truncated Opus frame".into());
        }
        self.val = self.val.wrapping_sub(span.wrapping_mul(ft - fh));
        if fl > 0 {
            self.rng = span.wrapping_mul(fh - fl);
        } else {
            self.rng = self.rng.wrapping_sub(span.wrapping_mul(ft - fh));
        }
        self.normalize();
        Ok(())
    }

    fn bit_logp(&mut self, logp: u32) -> Result<u32> {
        let ft = 1u32 << logp;
        self.prepare(ft)?;
        let fs = self.fs(ft);
        let bit = u32::from(fs >= ft - 1);
        if bit == 0 {
            self.update(0, ft - 1, ft)?;
        } else {
            self.update(ft - 1, ft, ft)?;
        }
        Ok(bit)
    }

    fn pdf(&mut self, pdf: &[u32]) -> Result<usize> {
        let ft: u32 = pdf.iter().sum();
        self.prepare(ft)?;
        let fs = self.fs(ft);
        let mut low = 0u32;
        for (index, &freq) in pdf.iter().enumerate() {
            let high = low + freq;
            if freq > 0 && fs < high {
                self.update(low, high, ft)?;
                return Ok(index);
            }
            low = high;
        }
        Err("range symbol is outside its distribution".into())
    }

    fn uniform(&mut self, ft: u32) -> Result<u32> {
        if ft <= 1 {
            return Ok(0);
        }
        self.prepare(ft.min(256).max(2))?;
        if ft <= 256 {
            let symbol = self.fs(ft);
            self.update(symbol, symbol + 1, ft)?;
            return Ok(symbol);
        }
        let high_total = (ft + 255) / 256;
        let high = self.fs(high_total);
        self.update(high, high + 1, high_total)?;
        let low_total = if high + 1 == high_total { ft - high * 256 } else { 256 };
        let low = if low_total <= 1 {
            0
        } else {
            self.prepare(low_total)?;
            let symbol = self.fs(low_total);
            self.update(symbol, symbol + 1, low_total)?;
            symbol
        };
        Ok(high * 256 + low)
    }

    fn raw_bits(&mut self, bits: usize) -> Result<u32> {
        if bits > 25 {
            return Err("truncated Opus frame".into());
        }
        let budget = (self.data.len() as u64).saturating_mul(8);
        if u64::from(self.tell()) >= budget {
            return Err("truncated Opus frame".into());
        }
        let mut value = 0u32;
        for shift in 0..bits {
            let byte = self.data.len().checked_sub(1 + self.end_bits / 8).ok_or("truncated Opus frame")?;
            let bit = (self.data[byte] >> (self.end_bits % 8)) & 1;
            value |= u32::from(bit) << shift;
            self.end_bits += 1;
        }
        self.nbits_total = self.nbits_total.saturating_add(bits as u32);
        Ok(value)
    }

    fn uint(&mut self, ft: u64) -> Result<u64> {
        if ft <= 1 {
            return Ok(0);
        }
        let ftb = 64 - (ft - 1).leading_zeros();
        if ftb <= 8 {
            return Ok(u64::from(self.uniform(ft as u32)?));
        }
        let shift = ftb - 8;
        let high_total = (((ft - 1) >> shift) + 1) as u32;
        self.prepare(high_total)?;
        let high = self.fs(high_total);
        self.update(high, high + 1, high_total)?;
        let low = u64::from(self.raw_bits(shift as usize)?);
        let value = (u64::from(high) << shift) | low;
        if value >= ft {
            return Err("Opus integer is outside its range".into());
        }
        Ok(value)
    }
}

fn celt_combinations(n: usize, k: usize) -> Option<u64> {
    if k == 0 {
        return Some(1);
    }
    if n == 0 {
        return Some(0);
    }
    let mut row = vec![1u64; n + 1];
    for _ in 1..=k {
        let mut next = vec![0u64; n + 1];
        for dim in 1..=n {
            let sum = next[dim - 1].saturating_add(row[dim]).saturating_add(row[dim - 1]);
            if sum == u64::MAX {
                return None;
            }
            next[dim] = sum;
        }
        row = next;
    }
    Some(row[n])
}

fn pvq_encode(pulses: &[i32]) -> Result<u32> {
    let n = pulses.len();
    let mut remaining: i32 = pulses.iter().map(|value| value.unsigned_abs() as i32).sum();
    let mut index = 0u64;
    for (cursor, &value) in pulses.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        let left = n - cursor - 1;
        let half = (celt_combinations(left, remaining as usize).unwrap_or(0)
            + celt_combinations(left + 1, remaining as usize).unwrap_or(0))
            / 2;
        if value < 0 {
            index += half;
        }
        let mut threshold = half - celt_combinations(left, remaining as usize).unwrap_or(0);
        let magnitude = value.unsigned_abs() as i32;
        for _ in 0..magnitude {
            remaining -= 1;
            threshold -= celt_combinations(left, remaining as usize).unwrap_or(0);
        }
        index += threshold;
    }
    u32::try_from(index).map_err(|_| "PVQ index does not fit in 32 bits".to_string())
}

fn pvq_decode(n: usize, pulses: usize, mut index: u64) -> Result<Vec<i32>> {
    let mut remaining = pulses as i32;
    let mut output = vec![0i32; n];
    for cursor in 0..n {
        if remaining == 0 {
            break;
        }
        let left = n - cursor - 1;
        let mut threshold = (celt_combinations(left, remaining as usize).unwrap_or(0)
            + celt_combinations(left + 1, remaining as usize).unwrap_or(0))
            / 2;
        let negative = index >= threshold;
        if negative {
            index -= threshold;
        }
        threshold -= celt_combinations(left, remaining as usize).unwrap_or(0);
        let start = remaining;
        while threshold > index && remaining > 0 {
            remaining -= 1;
            threshold -= celt_combinations(left, remaining as usize).unwrap_or(0);
        }
        if threshold > index {
            return Err("PVQ index is outside the codebook".into());
        }
        let magnitude = start - remaining;
        output[cursor] = if negative { -magnitude } else { magnitude };
        index -= threshold;
    }
    Ok(output)
}

fn quantize_band(coeff: &[f64]) -> (f32, Vec<i32>) {
    let peak = coeff.iter().map(|value| value.abs()).fold(0.0, f64::max);
    if peak < 1e-8 {
        return (0.0, vec![0; coeff.len()]);
    }
    let mut steps = 12.0f64;
    loop {
        let pulses: Vec<i32> = coeff.iter().map(|value| (value / peak * steps).round() as i32).collect();
        let count: i32 = pulses.iter().map(|value| value.unsigned_abs() as i32).sum();
        if count == 0 {
            return (0.0, pulses);
        }
        if let Some(size) = celt_combinations(coeff.len(), count as usize) {
            if size > 0 && size <= (1 << 20) {
                return ((peak / steps) as f32, pulses);
            }
        }
        if steps <= 1.0 {
            return (0.0, vec![0; coeff.len()]);
        }
        steps *= 0.5;
    }
}

fn restore_band(pulses: &[i32], unit: f32) -> Vec<f64> {
    if unit == 0.0 || pulses.iter().all(|value| *value == 0) {
        return vec![0.0; pulses.len()];
    }
    pulses.iter().map(|value| f64::from(*value) * f64::from(unit)).collect()
}

fn celt_edges(samples: usize, bands: usize) -> Vec<usize> {
    const BASE: [usize; 22] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 34, 40, 48, 60, 78, 100];
    let shift = match samples {
        240 => 1,
        480 => 2,
        960 => 3,
        _ => 0,
    };
    BASE.iter().take(bands + 1).map(|edge| edge << shift).collect()
}

fn celt_shape(config: u32) -> Result<(usize, usize)> {
    if !(16..32).contains(&config) {
        return Err(format!("Opus configuration {config} is not a transform frame"));
    }
    let samples = [120usize, 240, 480, 960][(config % 4) as usize];
    let bands = match config / 4 {
        4 => 13,
        5 => 17,
        6 => 19,
        _ => 21,
    };
    Ok((samples, bands))
}

fn private_opus_layout(payload: &[u8]) -> bool {
    if payload.len() < 2 {
        return false;
    }
    let (body, crc_bytes) = payload.split_at(payload.len() - 2);
    if body.len() != 32 * 68 {
        return false;
    }
    let stored = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
    crc16(body) == stored
}

fn split_opus_packet(packet: &[u8]) -> Result<Vec<Vec<u8>>> {
    if packet.is_empty() {
        return Err("Opus packet is empty".into());
    }
    let toc = packet[0];
    let rest = &packet[1..];
    let payloads = match toc & 3 {
        0 => vec![rest.to_vec()],
        1 => {
            if rest.len() < 2 || rest.len() % 2 != 0 {
                return Err("Opus code-1 frames are not the same length".into());
            }
            let mid = rest.len() / 2;
            vec![rest[..mid].to_vec(), rest[mid..].to_vec()]
        }
        2 => {
            if rest.is_empty() {
                return Err("Opus code-2 length is missing".into());
            }
            let (len, used) = if rest[0] < 252 {
                (usize::from(rest[0]), 1usize)
            } else {
                if rest.len() < 2 {
                    return Err("Opus code-2 length is truncated".into());
                }
                (usize::from(rest[1]) * 4 + usize::from(rest[0]), 2usize)
            };
            if rest.len() < used + len {
                return Err("Opus code-2 frame is truncated".into());
            }
            vec![rest[used..used + len].to_vec(), rest[used + len..].to_vec()]
        }
        _ => split_code3(rest)?,
    };
    for payload in &payloads {
        if payload.len() > 1275 {
            return Err(format!("Opus frame of {} bytes exceeds 1275", payload.len()));
        }
    }
    let samples = payloads.len().checked_mul(opus_hop(packet)).ok_or("Opus packet duration exceeds 120 ms")?;
    if samples > 120 * 48 {
        return Err("Opus packet duration exceeds 120 ms".into());
    }
    Ok(payloads
        .into_iter()
        .map(|payload| {
            let mut frame = vec![toc];
            frame.extend(payload);
            frame
        })
        .collect())
}

fn split_code3(rest: &[u8]) -> Result<Vec<Vec<u8>>> {
    if rest.is_empty() {
        return Err("Opus code-3 packet is missing its frame count".into());
    }
    let count = usize::from(rest[0] & 0x3F);
    let padding = rest[0] & 0x40 != 0;
    let vbr = rest[0] & 0x80 != 0;
    if count == 0 || count > 48 {
        return Err("Opus code-3 frame count is outside 1 to 48".into());
    }
    let mut cursor = 1usize;
    let mut pad = 0usize;
    if padding {
        loop {
            if cursor >= rest.len() {
                return Err("Opus padding length is truncated".into());
            }
            let byte = usize::from(rest[cursor]);
            cursor += 1;
            if byte == 255 {
                pad = pad.checked_add(254).ok_or("Opus padding length overflows")?;
            } else {
                pad = pad.checked_add(byte).ok_or("Opus padding length overflows")?;
                break;
            }
            if pad > rest.len() {
                return Err("Opus padding exceeds the packet".into());
            }
        }
    }
    let body_end = cursor.checked_add(pad).ok_or("Opus padding length overflows")?;
    if rest.len() < body_end {
        return Err("Opus padding exceeds the packet".into());
    }
    let end = rest.len() - pad;
    let mut frames = Vec::with_capacity(count);
    if !vbr {
        let body = end - cursor;
        if count == 0 || body % count != 0 {
            return Err("Opus code-3 frames are not the same length".into());
        }
        let size = body / count;
        for index in 0..count {
            let start = cursor
                .checked_add(index.checked_mul(size).ok_or("Opus code-3 frame offset overflows")?)
                .ok_or("Opus code-3 frame offset overflows")?;
            let stop = start.checked_add(size).ok_or("Opus code-3 frame offset overflows")?;
            if stop > end {
                return Err("Opus code-3 frames exceed the packet".into());
            }
            frames.push(rest[start..stop].to_vec());
        }
    } else {
        let mut sizes = Vec::with_capacity(count);
        for _ in 0..count - 1 {
            if cursor >= end {
                return Err("Opus code-3 length is truncated".into());
            }
            let (len, used) = if rest[cursor] < 252 {
                (usize::from(rest[cursor]), 1usize)
            } else {
                if cursor + 1 >= end {
                    return Err("Opus code-3 length is truncated".into());
                }
                (usize::from(rest[cursor + 1]) * 4 + usize::from(rest[cursor]), 2usize)
            };
            cursor += used;
            sizes.push(len);
        }
        let mut used = 0usize;
        for size in &sizes {
            used = used.checked_add(*size).ok_or("Opus code-3 frame length overflows")?;
        }
        let tail = cursor.checked_add(used).ok_or("Opus code-3 frame length overflows")?;
        if tail > end {
            return Err("Opus code-3 frames exceed the packet".into());
        }
        sizes.push(end - tail);
        for size in sizes {
            let stop = cursor.checked_add(size).ok_or("Opus code-3 frame length overflows")?;
            frames.push(rest[cursor..stop].to_vec());
            cursor = stop;
        }
    }
    Ok(frames)
}

const CELT_MEAN: [f64; 21] = [
    6.4375, 6.25, 5.75, 5.3125, 5.0625, 4.8125, 4.5, 4.375, 4.875, 4.6875, 4.5625, 4.4375, 4.875, 4.625, 4.3125, 4.5,
    4.375, 4.625, 4.75, 4.4375, 3.75,
];
const CELT_PRED: [f64; 4] = [29440.0 / 32768.0, 26112.0 / 32768.0, 21248.0 / 32768.0, 16384.0 / 32768.0];
const CELT_BETA: [f64; 4] = [30147.0 / 32768.0, 22282.0 / 32768.0, 12124.0 / 32768.0, 6554.0 / 32768.0];
const CELT_BETA_INTRA: f64 = 4915.0 / 32768.0;
const CELT_SPREAD: [u32; 4] = [7, 2, 21, 2];
const CELT_TRIM: [u32; 11] = [2, 2, 5, 10, 22, 46, 22, 10, 5, 2, 2];
const CELT_ALLOC: [[u16; 11]; 21] = [
    [0, 90, 110, 118, 126, 134, 144, 152, 162, 172, 200],
    [0, 80, 100, 110, 119, 127, 137, 145, 155, 165, 200],
    [0, 75, 90, 103, 112, 120, 130, 138, 148, 158, 200],
    [0, 69, 84, 93, 104, 114, 124, 132, 142, 152, 200],
    [0, 63, 78, 86, 95, 103, 113, 123, 133, 143, 200],
    [0, 56, 71, 80, 89, 97, 107, 117, 127, 137, 200],
    [0, 49, 65, 75, 83, 91, 101, 111, 121, 131, 200],
    [0, 40, 58, 70, 78, 85, 95, 105, 115, 125, 200],
    [0, 34, 51, 65, 72, 78, 88, 98, 108, 118, 198],
    [0, 29, 45, 59, 66, 72, 82, 92, 102, 112, 193],
    [0, 20, 39, 53, 60, 66, 76, 86, 96, 106, 188],
    [0, 18, 32, 47, 54, 60, 70, 80, 90, 100, 183],
    [0, 10, 26, 40, 47, 54, 64, 74, 84, 94, 178],
    [0, 0, 20, 31, 39, 47, 57, 67, 77, 87, 173],
    [0, 0, 12, 23, 32, 41, 51, 61, 71, 81, 168],
    [0, 0, 0, 15, 25, 35, 45, 55, 65, 75, 163],
    [0, 0, 0, 4, 17, 29, 39, 49, 59, 69, 158],
    [0, 0, 0, 0, 12, 23, 33, 43, 53, 63, 153],
    [0, 0, 0, 0, 1, 16, 26, 36, 46, 56, 148],
    [0, 0, 0, 0, 0, 10, 15, 20, 30, 45, 129],
    [0, 0, 0, 0, 0, 1, 1, 1, 1, 20, 104],
];
const CELT_MODEL: [[[u8; 42]; 2]; 4] = [
    [
        [72, 127, 65, 129, 66, 128, 65, 128, 64, 128, 62, 128, 64, 128, 64, 128, 92, 78, 92, 79, 92, 78, 90, 79, 116, 41, 115, 40, 114, 40, 132, 26, 132, 26, 145, 17, 161, 12, 176, 10, 177, 11],
        [24, 179, 48, 138, 54, 135, 54, 132, 53, 134, 56, 133, 55, 132, 55, 132, 61, 114, 70, 96, 74, 88, 75, 88, 87, 74, 89, 66, 91, 67, 100, 59, 108, 50, 120, 40, 122, 37, 97, 43, 78, 50],
    ],
    [
        [83, 78, 84, 81, 88, 75, 86, 74, 87, 71, 90, 73, 93, 74, 93, 74, 109, 40, 114, 36, 117, 34, 117, 34, 143, 17, 145, 18, 146, 19, 162, 12, 165, 10, 178, 7, 189, 6, 190, 8, 177, 9],
        [23, 178, 54, 115, 63, 102, 66, 98, 69, 99, 74, 89, 71, 91, 73, 91, 78, 89, 86, 80, 92, 66, 93, 64, 102, 59, 103, 60, 104, 60, 117, 52, 123, 44, 138, 35, 133, 31, 97, 38, 77, 45],
    ],
    [
        [61, 90, 93, 60, 105, 42, 107, 41, 110, 45, 116, 38, 113, 38, 112, 38, 124, 26, 132, 27, 136, 19, 140, 20, 155, 14, 159, 16, 158, 18, 170, 13, 177, 10, 187, 8, 192, 6, 175, 9, 159, 10],
        [21, 178, 59, 110, 71, 86, 75, 85, 84, 83, 91, 66, 88, 73, 87, 72, 92, 75, 98, 72, 105, 58, 107, 54, 115, 52, 114, 55, 112, 56, 129, 51, 132, 40, 150, 33, 140, 29, 98, 35, 77, 42],
    ],
    [
        [42, 121, 96, 66, 108, 43, 111, 40, 117, 44, 123, 32, 120, 36, 119, 33, 127, 33, 134, 34, 139, 21, 147, 23, 152, 20, 158, 25, 154, 26, 166, 21, 173, 16, 184, 13, 184, 10, 150, 13, 139, 15],
        [22, 178, 63, 114, 74, 82, 84, 83, 92, 82, 103, 62, 96, 72, 96, 67, 101, 73, 107, 72, 113, 55, 118, 52, 125, 52, 118, 52, 117, 55, 135, 49, 137, 39, 157, 32, 145, 29, 97, 33, 77, 40],
    ],
];

fn laplace_freq1(fs0: u32, decay: i32) -> u32 {
    let ft = 32768u32.saturating_sub(32).saturating_sub(fs0);
    ((u64::from(ft) * u64::from((16384 - decay) as u32)) >> 15) as u32
}

fn laplace_encode(enc: &mut RangeEnc, value: i32, mut fs: u32, decay: i32) -> i32 {
    let mut fl = 0u32;
    let mut stored = value;
    if value != 0 {
        let negative = value < 0;
        let s: i32 = if negative { -1 } else { 0 };
        let mut magnitude = value.abs();
        fl = fs;
        fs = laplace_freq1(fs, decay);
        let mut step = 1i32;
        while fs > 0 && step < magnitude {
            fs = fs.saturating_mul(2);
            fl = fl.saturating_add(fs.saturating_add(2));
            fs = ((u64::from(fs) * decay as u64) >> 15) as u32;
            step += 1;
        }
        if fs == 0 {
            let mut limit = (32768 - fl as i32) - s;
            limit >>= 1;
            let extra = (magnitude - step).clamp(0, limit - 1);
            fl = fl.saturating_add((2 * extra + 1 + s) as u32);
            fs = 1u32.min(32768u32.saturating_sub(fl)).max(1);
            magnitude = step + extra;
            stored = if negative { -magnitude } else { magnitude };
        } else {
            fs += 1;
            if !negative {
                fl = fl.saturating_add(fs);
            }
        }
    }
    let fh = fl.saturating_add(fs).min(32768).max(fl + 1);
    enc.encode(fl, fh, 32768);
    stored
}

fn laplace_decode(dec: &mut RangeDec, fs0: u32, decay: i32) -> Result<i32> {
    dec.prepare(32768)?;
    let fm = dec.fs(32768);
    let mut val = 0i32;
    let mut fs = fs0;
    let mut fl = 0u32;
    if fm >= fs {
        val = 1;
        fl = fs;
        fs = laplace_freq1(fs0, decay).saturating_add(1);
        while fs > 1 && fm >= fl.saturating_add(fs.saturating_mul(2)) {
            fs = fs.saturating_mul(2);
            fl = fl.saturating_add(fs);
            let decayed = ((u64::from(fs.saturating_sub(2)) * decay as u64) >> 15) as u32;
            fs = decayed.saturating_add(1);
            val += 1;
        }
        if fs <= 1 {
            let di = ((fm - fl) >> 1) as i32;
            val += di;
            fl = fl.saturating_add((2 * di) as u32);
        }
        if fm < fl.saturating_add(fs) {
            val = -val;
        } else {
            fl = fl.saturating_add(fs);
        }
    }
    let fh = fl.saturating_add(fs).min(32768).max(fl + 1);
    dec.update(fl, fh, 32768)?;
    Ok(val)
}

fn advance_energy(prev: &mut f64, old: &mut f64, qi: i32, intra: bool, lm: usize) {
    let beta = if intra { CELT_BETA_INTRA } else { CELT_BETA[lm] };
    let coef = if intra { 0.0 } else { CELT_PRED[lm] };
    let q = qi as f64;
    let tmp = coef * old.max(-9.0) + *prev + q;
    *old = tmp;
    *prev += q - beta * q;
}

fn static_eighth(band: usize, q: usize, n_short: usize, channels: usize, lm: usize) -> i32 {
    let column = (q / 64).min(10);
    let frac = if column == 10 { 0 } else { (q % 64) as i32 };
    let row = &CELT_ALLOC[band.min(20)];
    let low = i32::from(row[column]);
    let high = if column == 10 { low } else { i32::from(row[column + 1]) };
    let interp = if frac == 0 { low } else { (low * (64 - frac) + high * frac) / 64 };
    ((channels * n_short) as i32).saturating_mul(interp) << lm >> 2
}

fn trim_offset(trim: usize, lm: usize, channels: usize, n_short: usize, remaining: usize, width: usize) -> i32 {
    let delta = trim as i32 - 5 - lm as i32;
    let mut value = delta.saturating_mul(channels as i32).saturating_mul(n_short as i32);
    value = value.saturating_mul(remaining as i32).saturating_mul(1 << lm).saturating_mul(8) / 64;
    if width == 1 {
        value -= 8 * channels as i32;
    }
    value
}

fn pulses_for(n: usize, eighth: i32) -> usize {
    if n == 0 || eighth <= 0 {
        return 0;
    }
    let target = f64::from(eighth) / 8.0;
    let mut best = 0usize;
    let mut best_gap = target;
    for count in 1..=n.saturating_mul(8).min(48) {
        let Some(size) = celt_combinations(n, count) else { break };
        if size <= 1 || size > u32::MAX as u64 {
            break;
        }
        let bits = (size as f64).log2();
        if bits > target + 0.49 {
            break;
        }
        let gap = target - bits;
        if gap < best_gap {
            best = count;
            best_gap = gap;
        }
    }
    best
}

fn celt_allocate(storage: usize, tell: u32, channels: usize, widths: &[usize], lm: usize, trim: usize) -> Vec<usize> {
    let remain_bits = (storage as u32).saturating_mul(8).saturating_sub(tell).saturating_sub(96);
    let remain = remain_bits.saturating_mul(8) as i32;
    let mut chosen = vec![0i32; widths.len()];
    for q in 0..=640 {
        let mut sum = 0i32;
        let mut row = Vec::with_capacity(widths.len());
        for (band, &width) in widths.iter().enumerate() {
            let n_short = (width >> lm).max(1);
            let value = (static_eighth(band, q, n_short, channels, lm) + trim_offset(trim, lm, channels, n_short, widths.len() - band, width)).max(0);
            sum = sum.saturating_add(value);
            row.push(value);
        }
        if sum <= remain {
            chosen = row;
        } else {
            break;
        }
    }
    chosen.iter().zip(widths).map(|(&eighth, &width)| pulses_for(width, eighth)).collect()
}

fn side_symbols(enc: &mut RangeEnc, bands: usize, widths: &[usize], storage: usize) -> Result<usize> {
    let budget = storage.saturating_mul(8) as u32;
    for band in 0..bands {
        let logp = if band == 0 { 4 } else { 5 };
        if enc.tell().saturating_add(logp) < budget {
            enc.bit_logp(0, logp);
        }
    }
    enc.pdf(0, &CELT_SPREAD);
    let boost_logp = 6u32;
    for &width in widths {
        let n = width as u32;
        let _quanta = (8 * n).min(48.max(n));
        if enc.tell().saturating_add(boost_logp) < budget {
            enc.bit_logp(0, boost_logp);
        }
    }
    if enc.tell().saturating_add(6) <= budget {
        enc.pdf(5, &CELT_TRIM);
        Ok(5)
    } else {
        Ok(5)
    }
}

struct SideInfo {
    trim: usize,
    tf: Vec<u8>,
    spread: usize,
    boost: Vec<usize>,
}

fn read_side_symbols(dec: &mut RangeDec, bands: usize, widths: &[usize], storage: usize) -> Result<SideInfo> {
    let budget = storage.saturating_mul(8) as u32;
    let mut tf = vec![0u8; bands];
    for band in 0..bands {
        let logp = if band == 0 { 4 } else { 5 };
        if dec.tell().saturating_add(logp) < budget {
            tf[band] = dec.bit_logp(logp)? as u8;
        }
    }
    let spread = dec.pdf(&CELT_SPREAD)?;
    let boost_logp = 6u32;
    let mut boost = vec![0usize; widths.len()];
    for (band, &width) in widths.iter().enumerate() {
        let quanta = (8 * width).clamp(width, 48.max(width));
        if dec.tell().saturating_add(boost_logp) < budget {
            let mut bit = dec.bit_logp(boost_logp)?;
            while bit == 1 {
                boost[band] = boost[band].saturating_add(quanta);
                if boost[band] > 2048 {
                    return Err("CELT band boost exceeds the frame".into());
                }
                if dec.tell().saturating_add(1) >= budget {
                    break;
                }
                bit = dec.bit_logp(1)?;
            }
        }
    }
    let trim = if dec.tell().saturating_add(6) <= budget { dec.pdf(&CELT_TRIM)? } else { 5 };
    Ok(SideInfo { trim, tf, spread, boost })
}

fn coarse_targets(channels: &[Vec<f64>], edges: &[usize], lm: usize) -> Vec<Vec<i32>> {
    channels
        .iter()
        .map(|coeff| {
            let mut prev = 0.0;
            let mut old = vec![-28.0; edges.len() - 1];
            let mut qi = Vec::new();
            for band in 0..old.len() {
                let slice = &coeff[edges[band]..edges[band + 1]];
                let energy = slice.iter().map(|value| value * value).sum::<f64>().sqrt();
                let target = if energy <= 1e-8 { -28.0 } else { energy.log2() - CELT_MEAN[band.min(20)] };
                let predicted = prev;
                let guess = (target - predicted).round().clamp(-40.0, 40.0) as i32;
                qi.push(guess);
                advance_energy(&mut prev, &mut old[band], guess, true, lm);
            }
            qi
        })
        .collect()
}

fn coarse_model(lm: usize, intra: bool) -> &'static [u8] {
    let band = lm.min(CELT_MODEL.len() - 1);
    &CELT_MODEL[band][usize::from(intra)]
}

fn write_coarse(enc: &mut RangeEnc, targets: &[Vec<i32>], lm: usize, storage: usize, intra: bool) -> Vec<Vec<f64>> {
    let budget = storage.saturating_mul(8) as u32;
    let mut prev = vec![0.0; targets.len()];
    let mut old = vec![vec![-28.0; targets[0].len()]; targets.len()];
    for band in 0..targets[0].len() {
        for (channel, row) in targets.iter().enumerate() {
            let left = budget.saturating_sub(enc.tell());
            let model = coarse_model(lm, intra);
            let pi = 2 * band.min(20);
            let qi = if left >= 15 {
                laplace_encode(enc, row[band], u32::from(model[pi]) << 7, i32::from(model[pi + 1]) << 6)
            } else if left >= 2 {
                let symbol = if row[band] < 0 { 1usize } else if row[band] > 0 { 2 } else { 0 };
                enc.pdf(symbol, &[2, 1, 1]);
                if row[band] < 0 { -1 } else if row[band] > 0 { 1 } else { 0 }
            } else if left >= 1 {
                let bit = u32::from(row[band] < 0);
                enc.bit_logp(bit, 1);
                -(bit as i32)
            } else {
                -1
            };
            advance_energy(&mut prev[channel], &mut old[channel][band], qi, intra, lm);
        }
    }
    old
}

fn fine_plan(storage: usize, tell: u32, pulses: &[usize], widths: &[usize], channels: usize) -> Vec<u32> {
    let mut pulse_bits = 0usize;
    for (&count, &width) in pulses.iter().zip(widths) {
        if count == 0 {
            continue;
        }
        let Some(size) = celt_combinations(width, count) else { continue };
        if size > 1 {
            pulse_bits += (64 - (size - 1).leading_zeros()) as usize * channels;
        }
    }
    let mut left = storage.saturating_mul(8).saturating_sub(tell as usize).saturating_sub(pulse_bits).saturating_sub(16);
    let mut fine = vec![0u32; pulses.len()];
    for _ in 0..4 {
        for band in 0..fine.len() {
            if left >= channels {
                fine[band] += 1;
                left -= channels;
            }
        }
    }
    fine
}

fn write_fine(enc: &mut RangeEnc, channels: &[Vec<f64>], edges: &[usize], energy: &[Vec<f64>], fine: &[u32]) {
    for (channel, coeff) in channels.iter().enumerate() {
        for band in 0..fine.len() {
            let bits = fine[band];
            if bits == 0 {
                continue;
            }
            let steps = 1u32 << bits;
            let slice = &coeff[edges[band]..edges[band + 1]];
            let measured = slice.iter().map(|value| value * value).sum::<f64>().sqrt();
            let target = if measured <= 1e-8 { -28.0 } else { measured.log2() - CELT_MEAN[band.min(20)] };
            let err = (target - energy[channel][band]).clamp(-0.5, 0.5);
            let mut index = ((err + 0.5) * f64::from(steps)) as u32;
            if index >= steps {
                index = steps - 1;
            }
            enc.uniform(index, steps);
        }
    }
}

fn read_fine(dec: &mut RangeDec, energy: &mut [Vec<f64>], fine: &[u32]) -> Result<()> {
    for channel in 0..energy.len() {
        for band in 0..fine.len() {
            let bits = fine[band];
            if bits == 0 {
                continue;
            }
            let steps = 1u32 << bits;
            let index = dec.uniform(steps)?;
            energy[channel][band] += (f64::from(index) + 0.5) / f64::from(steps) - 0.5;
        }
    }
    Ok(())
}

fn read_coarse(dec: &mut RangeDec, bands: usize, channels: usize, lm: usize, storage: usize, intra: bool, previous: Option<&[Vec<f64>]>, start_band: usize) -> Result<Vec<Vec<f64>>> {
    let budget = storage.saturating_mul(8) as u32;
    let mut energy = if intra {
        vec![vec![-28.0; bands]; channels]
    } else if let Some(previous) = previous {
        if previous.len() == channels && previous.first().map(Vec::len) == Some(bands) {
            previous.to_vec()
        } else {
            vec![vec![0.0; bands]; channels]
        }
    } else {
        vec![vec![0.0; bands]; channels]
    };
    let mut prev = vec![0.0; channels];
    for band in start_band..bands {
        for channel in 0..channels {
            let left = budget.saturating_sub(dec.tell());
            let model = coarse_model(lm, intra);
            let pi = 2 * band.min(20);
            let qi = if left >= 15 {
                laplace_decode(dec, u32::from(model[pi]) << 7, i32::from(model[pi + 1]) << 6)?
            } else if left >= 2 {
                let symbol = dec.pdf(&[2, 1, 1])?;
                match symbol {
                    1 => -1,
                    2 => 1,
                    _ => 0,
                }
            } else if left >= 1 {
                -(dec.bit_logp(1)? as i32)
            } else {
                -1
            };
            advance_energy(&mut prev[channel], &mut energy[channel][band], qi, intra, lm);
        }
    }
    Ok(energy)
}

fn pulses_with_count(coeff: &[f64], count: usize) -> Vec<i32> {
    let (_scale, mut pulses) = quantize_band(coeff);
    if count == 0 {
        return vec![0; coeff.len()];
    }
    let have: i32 = pulses.iter().map(|value| value.unsigned_abs() as i32).sum();
    if have == count as i32 {
        return pulses;
    }
    pulses = vec![0; coeff.len()];
    let mut weight: Vec<f64> = coeff.iter().map(|value| value.abs()).collect();
    for _ in 0..count {
        let slot = weight.iter().enumerate().max_by(|left, right| left.1.partial_cmp(right.1).unwrap_or(std::cmp::Ordering::Equal)).map(|(index, _)| index).unwrap_or(0);
        let sign = if coeff[slot] < 0.0 { -1 } else { 1 };
        pulses[slot] += sign;
        weight[slot] *= 0.5;
    }
    pulses
}

fn denormal_band(pulses: &[i32], gain: f64) -> Vec<f64> {
    if pulses.iter().all(|value| *value == 0) || gain == 0.0 {
        return restore_band(pulses, 0.0);
    }
    let norm = pulses.iter().map(|value| { let sample = f64::from(*value); sample * sample }).sum::<f64>().sqrt();
    if norm == 0.0 {
        return restore_band(pulses, 0.0);
    }
    pulses.iter().map(|value| f64::from(*value) / norm * gain).collect()
}

fn write_shapes(enc: &mut RangeEnc, channels: &[Vec<f64>], edges: &[usize], pulses: &[usize], energy: &[Vec<f64>]) -> Result<()> {
    for (channel, coeff) in channels.iter().enumerate() {
        for band in 0..pulses.len() {
            let count = pulses[band];
            let slice = &coeff[edges[band]..edges[band + 1]];
            if count == 0 {
                continue;
            }
            let shaped = pulses_with_count(slice, count);
            let size = celt_combinations(shaped.len(), count).ok_or("PVQ codebook is too large")?;
            if size == 0 || size > u32::MAX as u64 {
                return Err("PVQ codebook is too large".into());
            }
            enc.uint(u64::from(pvq_encode(&shaped)?), size)?;
            let _ = energy;
            let _ = channel;
        }
    }
    Ok(())
}

fn read_shapes(dec: &mut RangeDec, energy: &[Vec<f64>], edges: &[usize], pulses: &[usize], samples: usize) -> Result<Vec<Vec<f64>>> {
    let mut coeff = vec![vec![0.0; samples]; energy.len()];
    for channel in 0..energy.len() {
        for band in 0..pulses.len() {
            let width = edges[band + 1] - edges[band];
            let count = pulses[band];
            let decoded = if count == 0 {
                vec![0; width]
            } else {
                let size = celt_combinations(width, count).ok_or("PVQ codebook is too large")?;
                if size == 0 || size > u32::MAX as u64 {
                    return Err("PVQ codebook is too large".into());
                }
                pvq_decode(width, count, dec.uint(size)?)?
            };
            let gain = 2f64.powf(energy[channel][band] + CELT_MEAN[band.min(20)]);
            let shaped = denormal_band(&decoded, gain);
            coeff[channel][edges[band]..edges[band + 1]].copy_from_slice(&shaped);
        }
    }
    Ok(coeff)
}

fn decode_opus_frame(packet: &[u8], channels: usize) -> Result<DecodedFrame> {
    let mut energy = None;
    let mut silk_nlsf = Vec::new();
    decode_opus_frame_state(packet, channels, &mut energy, &mut silk_nlsf)
}

fn decode_opus_frame_state(packet: &[u8], channels: usize, energy: &mut Option<Vec<Vec<f64>>>, silk_nlsf: &mut Vec<Option<Vec<i32>>>) -> Result<DecodedFrame> {
    if packet.is_empty() {
        return Err("Opus packet is empty".into());
    }
    let config = u32::from(packet[0] >> 3);
    let stereo = (packet[0] >> 2) & 1 == 1;
    if stereo != (channels == 2) {
        return Err("Opus packet channel flag does not match the header".into());
    }
    let payload = &packet[1..];
    if private_opus_layout(payload) {
        return Err("Opus frame uses a private band layout".into());
    }
    if payload.len() > 1275 {
        return Err(format!("Opus frame of {} bytes exceeds 1275", payload.len()));
    }
    if payload.is_empty() {
        return Err("truncated Opus frame".into());
    }
    if (16..32).contains(&config) {
        decode_celt_frame(payload, config, channels, energy)
    } else if config < 12 {
        *energy = None;
        let audio = decode_silk(config, &mut RangeDec::new(payload), channels, silk_nlsf)?;
        if packet.first() == Some(&0)
            && packet == encode_silk_nb10_silence().as_slice()
            && audio.iter().any(|channel| channel.iter().any(|sample| *sample != 0.0))
        {
            return Err("SILK narrowband 10 ms silence packet did not decode to silence".into());
        }
        Ok(DecodedFrame { channels: audio, spectral: false, transient: false, post: None })
    } else {
        *energy = None;
        decode_hybrid(payload, config, channels, silk_nlsf)
    }
}

fn decode_hybrid(payload: &[u8], config: u32, channels: usize, silk_nlsf: &mut Vec<Option<Vec<i32>>>) -> Result<DecodedFrame> {
    let mut dec = RangeDec::new(payload);
    let silk_config = if config % 2 == 0 { 8 } else { 9 };
    let low = decode_silk(silk_config, &mut dec, channels, silk_nlsf)?;
    let samples = if config % 2 == 0 { 480 } else { 960 };
    let celt_config = if samples == 960 { 31 } else { 30 };
    let high = decode_celt_range(&mut dec, celt_config, channels, 17, None, payload.len())?;
    let mut mixed = low;
    for (channel, coeff) in high.audio.channels.iter().enumerate() {
        if coeff.iter().all(|value| *value == 0.0) {
            continue;
        }
        let time = spectral::imdct(coeff)?;
        let window = spectral::sine_window_samples(coeff.len() * 2)?;
        let hop = coeff.len().min(mixed[channel].len());
        for index in 0..hop {
            let sample = time[index] * window[index] + time[coeff.len() + index] * window[coeff.len() + index];
            let mixed_sample = mixed[channel][index] + sample;
            if !mixed_sample.is_finite() {
                return Err("hybrid Opus sample is not finite".into());
            }
            mixed[channel][index] = mixed_sample;
        }
    }
    Ok(DecodedFrame { channels: mixed, spectral: false, transient: false, post: None })
}

fn decode_celt_frame(payload: &[u8], config: u32, channels: usize, previous: &mut Option<Vec<Vec<f64>>>) -> Result<DecodedFrame> {
    let mut dec = RangeDec::new(payload);
    let frame = decode_celt_range(&mut dec, config, channels, 0, previous.as_deref(), payload.len())?;
    *previous = frame.energy;
    Ok(frame.audio)
}

struct CeltParts {
    audio: DecodedFrame,
    energy: Option<Vec<Vec<f64>>>,
}

fn decode_celt_range(dec: &mut RangeDec, config: u32, channels: usize, start_band: usize, previous: Option<&[Vec<f64>]>, storage: usize) -> Result<CeltParts> {
    let (samples, bands) = celt_shape(config)?;
    let lm = (config % 4) as usize;
    let silence = dec.bit_logp(15)? == 1;
    if silence {
        return Ok(CeltParts {
            audio: DecodedFrame { channels: vec![vec![0.0; samples]; channels], spectral: true, transient: false, post: None },
            energy: None,
        });
    }
    let post = if start_band == 0 { read_post_filter(dec)? } else { None };
    let transient = dec.bit_logp(3)? == 1;
    let intra = dec.bit_logp(3)?;
    let edges = celt_edges(samples, bands);
    let coded = (start_band..bands).map(|band| edges[band + 1] - edges[band]).collect::<Vec<_>>();
    let mut energy = read_coarse(dec, bands, channels, lm, storage, intra == 1, previous, start_band)?;
    let side = read_side_symbols(dec, bands.saturating_sub(start_band), &coded, storage)?;
    let mut pulses = celt_allocate(storage, dec.tell(), channels, &coded, lm, side.trim);
    for (pulse, boost) in pulses.iter_mut().zip(&side.boost) {
        *pulse = pulse.saturating_add(*boost).min(48);
    }
    let fine = fine_plan(storage, dec.tell(), &pulses, &coded, channels);
    let mut fine_full = vec![0u32; bands];
    for (offset, bits) in fine.iter().enumerate() {
        if start_band + offset < fine_full.len() {
            fine_full[start_band + offset] = *bits;
        }
    }
    read_fine(dec, &mut energy, &fine_full)?;
    let mut pulses_full = vec![0usize; bands];
    for (offset, count) in pulses.iter().enumerate() {
        if start_band + offset < pulses_full.len() {
            pulses_full[start_band + offset] = *count;
        }
    }
    let mut coeff = read_shapes(dec, &energy, &edges, &pulses_full, samples)?;
    apply_tf_spread(&mut coeff, &energy, &edges, &pulses, &side, start_band);
    Ok(CeltParts {
        audio: DecodedFrame { channels: coeff, spectral: true, transient, post },
        energy: Some(energy),
    })
}

fn apply_tf_spread(coeff: &mut [Vec<f64>], energy: &[Vec<f64>], edges: &[usize], pulses: &[usize], side: &SideInfo, start_band: usize) {
    for channel in coeff.iter_mut() {
        for (offset, &flag) in side.tf.iter().enumerate() {
            let band = start_band + offset;
            if flag == 0 || band + 1 >= edges.len() {
                continue;
            }
            let start = edges[band];
            let end = edges[band + 1].min(channel.len());
            let mut index = start;
            let scale = std::f64::consts::FRAC_1_SQRT_2;
            while index + 1 < end {
                let left = channel[index];
                let right = channel[index + 1];
                channel[index] = scale * (left + right);
                channel[index + 1] = scale * (left - right);
                index += 2;
            }
        }
    }
    if side.spread == 0 || side.spread == 3 {
        return;
    }
    for channel in 0..coeff.len() {
        for (offset, &count) in pulses.iter().enumerate() {
            if count != 0 {
                continue;
            }
            let band = start_band + offset;
            if band + 1 >= edges.len() {
                continue;
            }
            let start = edges[band];
            let end = edges[band + 1].min(coeff[channel].len());
            if start >= end {
                continue;
            }
            let donor = pulses.iter().enumerate().find(|(_, pulses)| **pulses > 0).map(|(index, _)| start_band + index);
            let Some(donor) = donor else { continue };
            if donor + 1 >= edges.len() {
                continue;
            }
            let from = edges[donor];
            let to = edges[donor + 1].min(coeff[channel].len());
            if from >= to {
                continue;
            }
            let gain = 2f64.powf(energy[channel][band] + CELT_MEAN[band.min(20)]);
            let scale = if side.spread == 2 { 1.0 } else { 0.5 };
            for index in start..end {
                let src = from + (index - start) % (to - from);
                coeff[channel][index] = coeff[channel][src] * scale * gain.signum().max(0.0);
            }
            let norm = coeff[channel][start..end].iter().map(|value| value * value).sum::<f64>().sqrt();
            if norm > 0.0 {
                for sample in &mut coeff[channel][start..end] {
                    *sample = *sample / norm * gain.abs();
                }
            }
        }
    }
}

fn encode_celt_packet(channels: &[Vec<f64>], config: u32) -> Result<Vec<u8>> {
    let (samples, _bands) = celt_shape(config)?;
    let stereo = channels.len() == 2;
    let toc = ((config << 3) | (u32::from(stereo) << 2)) as u8;
    let silent = channels.iter().all(|channel| channel.iter().all(|value| value.abs() < 1e-8));
    if silent {
        let mut enc = RangeEnc::new();
        enc.bit_logp(1, 15);
        let mut packet = vec![toc];
        packet.extend(enc.finish());
        return Ok(packet);
    }
    for channel in channels {
        if channel.len() != samples {
            return Err("Opus transform frame has the wrong length".into());
        }
    }
    let mut storage = 48usize;
    let mut last = Err("Opus frame does not fit its bit allocation".into());
    while storage <= 240 {
        match encode_celt_sized(channels, config, storage) {
            Ok(packet) => return Ok(packet),
            Err(error) => last = Err(error),
        }
        storage += 16;
    }
    last
}

fn encode_celt_sized(channels: &[Vec<f64>], config: u32, storage: usize) -> Result<Vec<u8>> {
    let (samples, bands) = celt_shape(config)?;
    let lm = (config % 4) as usize;
    let stereo = channels.len() == 2;
    let toc = ((config << 3) | (u32::from(stereo) << 2)) as u8;
    let edges = celt_edges(samples, bands);
    let widths: Vec<usize> = (0..bands).map(|band| edges[band + 1] - edges[band]).collect();
    let mut enc = RangeEnc::new();
    enc.bit_logp(0, 15);
    enc.bit_logp(0, 1);
    enc.bit_logp(0, 3);
    enc.bit_logp(1, 3);
    let targets = coarse_targets(channels, &edges, lm);
    let energy = write_coarse(&mut enc, &targets, lm, storage, true);
    let trim = side_symbols(&mut enc, bands, &widths, storage)?;
    let pulses = celt_allocate(storage, enc.tell(), channels.len(), &widths, lm, trim);
    let fine = fine_plan(storage, enc.tell(), &pulses, &widths, channels.len());
    write_fine(&mut enc, channels, &edges, &energy, &fine);
    write_shapes(&mut enc, channels, &edges, &pulses, &energy)?;
    let mut packet = vec![toc];
    packet.extend(enc.finish_sized(storage)?);
    Ok(packet)
}

const SILK_FRAME_INACTIVE: [u32; 6] = [26, 230, 0, 0, 0, 0];
// RFC 6716 signal-type and offset frequencies. Inactive symbols are 0 and 1.
// Active symbols 2 and 3 are unvoiced; symbols 4 and 5 are voiced.
const SILK_FRAME_ACTIVE: [u32; 6] = [0, 0, 24, 74, 148, 10];
const SILK_GAIN_MSB_INACTIVE: [u32; 8] = [32, 112, 68, 29, 12, 1, 1, 1];
const SILK_GAIN_MSB: [[u32; 8]; 3] = [
    SILK_GAIN_MSB_INACTIVE,
    [2, 17, 45, 60, 62, 47, 19, 4],
    [1, 3, 26, 71, 94, 50, 9, 2],
];
const SILK_GAIN_LSB: [u32; 8] = [32, 32, 32, 32, 32, 32, 32, 32];
const SILK_GAIN_DELTA: [u32; 41] = [
    6, 5, 11, 31, 132, 21, 8, 4, 3, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1,
];
const SILK_LSF1_INACTIVE_NB: [u32; 32] = [
    44, 34, 30, 19, 21, 12, 11, 3, 3, 2, 16, 2, 2, 1, 5, 2, 1, 3, 3, 1, 1, 2, 2, 2, 3, 1, 9, 9, 2, 7, 2, 1,
];
const SILK_LSF1_INACTIVE_WB: [u32; 32] = [
    31, 21, 3, 17, 1, 8, 17, 4, 1, 18, 16, 4, 2, 3, 1, 10, 1, 3, 16, 11, 16, 2, 2, 3, 2, 11, 1, 4, 9, 8, 7, 3,
];
const SILK_LSF1_VOICED_NB: [u32; 32] = [
    1, 10, 1, 8, 3, 8, 8, 14, 13, 14, 1, 14, 12, 13, 11, 11, 12, 11, 10, 10, 11, 8, 9, 8, 7, 8, 1, 1, 6, 1, 6, 5,
];
const SILK_LSF1_VOICED_WB: [u32; 32] = [
    1, 4, 16, 5, 18, 11, 5, 14, 15, 1, 3, 12, 13, 14, 14, 6, 14, 12, 2, 6, 1, 12, 12, 11, 10, 3, 10, 5, 1, 1, 1, 3,
];
const SILK_LSF_INTERP: [u32; 5] = [13, 22, 29, 11, 181];
const SILK_SEED: [u32; 4] = [64, 64, 64, 64];
const SILK_RATE_INACTIVE: [u32; 9] = [15, 51, 12, 46, 45, 13, 33, 27, 14];
const SILK_RATE_VOICED: [u32; 9] = [33, 30, 36, 17, 34, 49, 18, 21, 18];
const SILK_PULSES_0: [u32; 18] = [131, 74, 25, 8, 3, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];
const SILK_PULSES: [[u32; 18]; 10] = [
    SILK_PULSES_0,
    [58, 93, 60, 23, 7, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    [43, 51, 46, 33, 24, 16, 11, 8, 6, 3, 3, 3, 2, 1, 1, 2, 1, 2],
    [17, 52, 71, 57, 31, 12, 5, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    [6, 21, 41, 53, 49, 35, 21, 11, 6, 3, 2, 2, 1, 1, 1, 1, 1, 1],
    [7, 14, 22, 28, 29, 28, 25, 20, 17, 13, 11, 9, 7, 5, 4, 4, 3, 10],
    [2, 5, 14, 29, 42, 46, 41, 31, 19, 11, 6, 3, 2, 1, 1, 1, 1, 1],
    [1, 2, 4, 10, 19, 29, 35, 37, 34, 28, 20, 14, 8, 5, 4, 2, 2, 2],
    [1, 2, 2, 5, 9, 14, 20, 24, 27, 28, 26, 23, 20, 15, 11, 8, 6, 15],
    [1, 1, 1, 6, 27, 58, 56, 39, 25, 14, 10, 6, 3, 3, 2, 1, 1, 2],
];
const SILK_LSF2: [[u32; 9]; 8] = [
    [1, 1, 1, 15, 224, 11, 1, 1, 1],
    [1, 1, 2, 34, 183, 32, 1, 1, 1],
    [1, 1, 4, 42, 149, 55, 2, 1, 1],
    [1, 1, 8, 52, 123, 61, 8, 1, 1],
    [1, 3, 16, 53, 101, 74, 6, 1, 1],
    [1, 3, 17, 55, 90, 73, 15, 1, 1],
    [1, 7, 24, 53, 74, 67, 26, 3, 1],
    [1, 1, 18, 63, 78, 58, 30, 6, 1],
];
const SILK_LSF_MAP_NB: [[u8; 10]; 32] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 3, 1, 2, 2, 1, 2, 1, 1, 1],
    [2, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    [1, 2, 2, 2, 2, 1, 2, 1, 1, 1],
    [2, 3, 3, 3, 3, 2, 2, 2, 2, 2],
    [0, 5, 3, 3, 2, 2, 2, 2, 1, 1],
    [0, 2, 2, 2, 2, 2, 2, 2, 2, 1],
    [2, 3, 6, 4, 4, 4, 5, 4, 5, 5],
    [2, 4, 5, 5, 4, 5, 4, 6, 4, 4],
    [2, 4, 4, 7, 4, 5, 4, 5, 5, 4],
    [4, 3, 3, 3, 2, 3, 2, 2, 2, 2],
    [1, 5, 5, 6, 4, 5, 4, 5, 5, 5],
    [2, 7, 4, 6, 5, 5, 5, 5, 5, 5],
    [2, 7, 5, 5, 5, 5, 5, 6, 5, 4],
    [3, 3, 5, 4, 4, 5, 4, 5, 4, 4],
    [2, 3, 3, 5, 5, 4, 4, 4, 4, 4],
    [2, 4, 4, 6, 4, 5, 4, 5, 5, 5],
    [2, 5, 4, 6, 5, 5, 5, 4, 5, 4],
    [2, 7, 4, 5, 4, 5, 4, 5, 5, 5],
    [2, 5, 4, 6, 7, 6, 5, 6, 5, 4],
    [3, 6, 7, 4, 6, 5, 5, 6, 4, 5],
    [2, 7, 6, 4, 4, 4, 5, 4, 5, 5],
    [4, 5, 5, 4, 6, 6, 5, 6, 5, 4],
    [2, 5, 5, 6, 5, 6, 4, 6, 4, 4],
    [4, 5, 5, 5, 3, 7, 4, 5, 5, 4],
    [2, 3, 4, 5, 5, 6, 4, 5, 5, 4],
    [2, 3, 2, 3, 3, 4, 2, 3, 3, 3],
    [1, 1, 2, 2, 2, 2, 2, 3, 2, 2],
    [4, 5, 5, 6, 6, 6, 5, 6, 4, 5],
    [3, 5, 5, 4, 4, 4, 4, 3, 3, 2],
    [2, 5, 3, 7, 5, 5, 4, 4, 5, 4],
    [4, 4, 5, 4, 5, 6, 5, 6, 5, 4],
];

const SILK_LTP_PDF: [u32; 5] = [8, 24, 64, 24, 8];

fn silk_signal_type(kind: usize) -> usize {
    (kind >> 1).min(2)
}

fn silk_gain_pdf(signal: usize) -> &'static [u32] {
    &SILK_GAIN_MSB[signal.min(SILK_GAIN_MSB.len() - 1)]
}

fn silk_lsf_stage1(wide: bool, voiced: bool) -> &'static [u32] {
    match (wide, voiced) {
        (false, false) => &SILK_LSF1_INACTIVE_NB,
        (true, false) => &SILK_LSF1_INACTIVE_WB,
        (false, true) => &SILK_LSF1_VOICED_NB,
        (true, true) => &SILK_LSF1_VOICED_WB,
    }
}

fn silk_rate_pdf(voiced: bool) -> &'static [u32] {
    if voiced { &SILK_RATE_VOICED } else { &SILK_RATE_INACTIVE }
}

fn silk_pulse_pdf(rate: usize) -> &'static [u32] {
    &SILK_PULSES[rate.min(SILK_PULSES.len() - 1)]
}

fn decode_silk(config: u32, dec: &mut RangeDec, channels: usize, memory: &mut Vec<Option<Vec<i32>>>) -> Result<Vec<Vec<f64>>> {
    if channels != 1 && channels != 2 {
        return Err(format!("Opus channel count {channels} is not decoded"));
    }
    let wide = config >= 8;
    let frame_count = match config % 4 {
        0 | 1 => 1,
        2 => 2,
        _ => 3,
    };
    let frame_ms = if config % 4 == 0 { 10 } else { 20 };
    let mut redundant = vec![vec![false; frame_count]; channels];
    let mut active = vec![vec![false; frame_count]; channels];
    for channel in 0..channels {
        for frame in 0..frame_count {
            active[channel][frame] = dec.bit_logp(1)? == 1;
        }
        if dec.bit_logp(1)? != 0 {
            for frame in 0..frame_count {
                redundant[channel][frame] = dec.bit_logp(1)? == 1;
            }
        }
    }
    if memory.len() != channels {
        *memory = vec![None; channels];
    }
    let mut output = vec![Vec::new(); channels];
    for frame in 0..frame_count {
        for channel in 0..channels {
            if redundant[channel][frame] {
                let mut scratch = None;
                let _recovery = decode_silk_frame(dec, wide, frame_ms, config, true, &mut scratch)?;
            }
            let samples = decode_silk_frame(dec, wide, frame_ms, config, active[channel][frame], &mut memory[channel])?;
            output[channel].try_reserve(samples.len()).map_err(|_| "decoded audio exceeds the address space")?;
            output[channel].extend(samples);
        }
    }
    Ok(output)
}

fn silk_stage2_pdf(wide: bool, index: usize, coef: usize) -> usize {
    if wide {
        if index == 0 { 0 } else { (index + coef) % SILK_LSF2.len() }
    } else {
        SILK_LSF_MAP_NB[index.min(SILK_LSF_MAP_NB.len() - 1)][coef.min(9)] as usize
    }
}

fn silk_linear_gain(index: i32) -> f64 {
    2f64.powf(index.clamp(0, 63) as f64 / 128.0)
}

const SILK_NLSF_CB1_NB_MB_Q8: [u8; 320] = [
    12, 35, 60, 83, 108, 132, 157, 180, 206, 228, 15, 32, 55, 77, 101, 125,
    151, 175, 201, 225, 19, 42, 66, 89, 114, 137, 162, 184, 209, 230, 12, 25,
    50, 72, 97, 120, 147, 172, 200, 223, 26, 44, 69, 90, 114, 135, 159, 180,
    205, 225, 13, 22, 53, 80, 106, 130, 156, 180, 205, 228, 15, 25, 44, 64,
    90, 115, 142, 168, 196, 222, 19, 24, 62, 82, 100, 120, 145, 168, 190, 214,
    22, 31, 50, 79, 103, 120, 151, 170, 203, 227, 21, 29, 45, 65, 106, 124,
    150, 171, 196, 224, 30, 49, 75, 97, 121, 142, 165, 186, 209, 229, 19, 25,
    52, 70, 93, 116, 143, 166, 192, 219, 26, 34, 62, 75, 97, 118, 145, 167,
    194, 217, 25, 33, 56, 70, 91, 113, 143, 165, 196, 223, 21, 34, 51, 72,
    97, 117, 145, 171, 196, 222, 20, 29, 50, 67, 90, 117, 144, 168, 197, 221,
    22, 31, 48, 66, 95, 117, 146, 168, 196, 222, 24, 33, 51, 77, 116, 134,
    158, 180, 200, 224, 21, 28, 70, 87, 106, 124, 149, 170, 194, 217, 26, 33,
    53, 64, 83, 117, 152, 173, 204, 225, 27, 34, 65, 95, 108, 129, 155, 174,
    210, 225, 20, 26, 72, 99, 113, 131, 154, 176, 200, 219, 34, 43, 61, 78,
    93, 114, 155, 177, 205, 229, 23, 29, 54, 97, 124, 138, 163, 179, 209, 229,
    30, 38, 56, 89, 118, 129, 158, 178, 200, 231, 21, 29, 49, 63, 85, 111,
    142, 163, 193, 222, 27, 48, 77, 103, 133, 158, 179, 196, 215, 232, 29, 47,
    74, 99, 124, 151, 176, 198, 220, 237, 33, 42, 61, 76, 93, 121, 155, 174,
    207, 225, 29, 53, 87, 112, 136, 154, 170, 188, 208, 227, 24, 30, 52, 84,
    131, 150, 166, 186, 203, 229, 37, 48, 64, 84, 104, 118, 156, 177, 201, 230,
];

const SILK_NLSF_CB1_WGHT_Q9: [i16; 320] = [
    2897, 2314, 2314, 2314, 2287, 2287, 2314, 2300, 2327, 2287, 2888, 2580, 2394, 2367, 2314, 2274,
    2274, 2274, 2274, 2194, 2487, 2340, 2340, 2314, 2314, 2314, 2340, 2340, 2367, 2354, 3216, 2766,
    2340, 2340, 2314, 2274, 2221, 2207, 2261, 2194, 2460, 2474, 2367, 2394, 2394, 2394, 2394, 2367,
    2407, 2314, 3479, 3056, 2127, 2207, 2274, 2274, 2274, 2287, 2314, 2261, 3282, 3141, 2580, 2394,
    2247, 2221, 2207, 2194, 2194, 2114, 4096, 3845, 2221, 2620, 2620, 2407, 2314, 2394, 2367, 2074,
    3178, 3244, 2367, 2221, 2553, 2434, 2340, 2314, 2167, 2221, 3338, 3488, 2726, 2194, 2261, 2460,
    2354, 2367, 2207, 2101, 2354, 2420, 2327, 2367, 2394, 2420, 2420, 2420, 2460, 2367, 3779, 3629,
    2434, 2527, 2367, 2274, 2274, 2300, 2207, 2048, 3254, 3225, 2713, 2846, 2447, 2327, 2300, 2300,
    2274, 2127, 3263, 3300, 2753, 2806, 2447, 2261, 2261, 2247, 2127, 2101, 2873, 2981, 2633, 2367,
    2407, 2354, 2194, 2247, 2247, 2114, 3225, 3197, 2633, 2580, 2274, 2181, 2247, 2221, 2221, 2141,
    3178, 3310, 2740, 2407, 2274, 2274, 2274, 2287, 2194, 2114, 3141, 3272, 2460, 2061, 2287, 2500,
    2367, 2487, 2434, 2181, 3507, 3282, 2314, 2700, 2647, 2474, 2367, 2394, 2340, 2127, 3423, 3535,
    3038, 3056, 2300, 1950, 2221, 2274, 2274, 2274, 3404, 3366, 2087, 2687, 2873, 2354, 2420, 2274,
    2474, 2540, 3760, 3488, 1950, 2660, 2897, 2527, 2394, 2367, 2460, 2261, 3028, 3272, 2740, 2888,
    2740, 2154, 2127, 2287, 2234, 2247, 3695, 3657, 2025, 1969, 2660, 2700, 2580, 2500, 2327, 2367,
    3207, 3413, 2354, 2074, 2888, 2888, 2340, 2487, 2247, 2167, 3338, 3366, 2846, 2780, 2327, 2154,
    2274, 2287, 2114, 2061, 2327, 2300, 2181, 2167, 2181, 2367, 2633, 2700, 2700, 2553, 2407, 2434,
    2221, 2261, 2221, 2221, 2340, 2420, 2607, 2700, 3038, 3244, 2806, 2888, 2474, 2074, 2300, 2314,
    2354, 2380, 2221, 2154, 2127, 2287, 2500, 2793, 2793, 2620, 2580, 2367, 3676, 3713, 2234, 1838,
    2181, 2753, 2726, 2673, 2513, 2207, 2793, 3160, 2726, 2553, 2846, 2513, 2181, 2394, 2221, 2181,
];

const SILK_NLSF_CB2_SELECT_NB_MB: [u8; 160] = [
    16, 0, 0, 0, 0, 99, 66, 36, 36, 34, 36, 34, 34, 34, 34, 83,
    69, 36, 52, 34, 116, 102, 70, 68, 68, 176, 102, 68, 68, 34, 65, 85,
    68, 84, 36, 116, 141, 152, 139, 170, 132, 187, 184, 216, 137, 132, 249, 168,
    185, 139, 104, 102, 100, 68, 68, 178, 218, 185, 185, 170, 244, 216, 187, 187,
    170, 244, 187, 187, 219, 138, 103, 155, 184, 185, 137, 116, 183, 155, 152, 136,
    132, 217, 184, 184, 170, 164, 217, 171, 155, 139, 244, 169, 184, 185, 170, 164,
    216, 223, 218, 138, 214, 143, 188, 218, 168, 244, 141, 136, 155, 170, 168, 138,
    220, 219, 139, 164, 219, 202, 216, 137, 168, 186, 246, 185, 139, 116, 185, 219,
    185, 138, 100, 100, 134, 100, 102, 34, 68, 68, 100, 68, 168, 203, 221, 218,
    168, 167, 154, 136, 104, 70, 164, 246, 171, 137, 139, 137, 155, 218, 219, 139,
];

const SILK_NLSF_PRED_NB_MB_Q8: [u8; 18] = [
    179, 138, 140, 148, 151, 149, 153, 151, 163, 116, 67, 82, 59, 92, 72, 100,
    89, 92,
];

const SILK_NLSF_DELTA_MIN_NB_MB_Q15: [i16; 11] = [
    250, 3, 6, 3, 3, 3, 4, 3, 3, 3, 461,
];

const SILK_NLSF_CB1_WB_Q8: [u8; 512] = [
    7, 23, 38, 54, 69, 85, 100, 116, 131, 147, 162, 178, 193, 208, 223, 239,
    13, 25, 41, 55, 69, 83, 98, 112, 127, 142, 157, 171, 187, 203, 220, 236,
    15, 21, 34, 51, 61, 78, 92, 106, 126, 136, 152, 167, 185, 205, 225, 240,
    10, 21, 36, 50, 63, 79, 95, 110, 126, 141, 157, 173, 189, 205, 221, 237,
    17, 20, 37, 51, 59, 78, 89, 107, 123, 134, 150, 164, 184, 205, 224, 240,
    10, 15, 32, 51, 67, 81, 96, 112, 129, 142, 158, 173, 189, 204, 220, 236,
    8, 21, 37, 51, 65, 79, 98, 113, 126, 138, 155, 168, 179, 192, 209, 218,
    12, 15, 34, 55, 63, 78, 87, 108, 118, 131, 148, 167, 185, 203, 219, 236,
    16, 19, 32, 36, 56, 79, 91, 108, 118, 136, 154, 171, 186, 204, 220, 237,
    11, 28, 43, 58, 74, 89, 105, 120, 135, 150, 165, 180, 196, 211, 226, 241,
    6, 16, 33, 46, 60, 75, 92, 107, 123, 137, 156, 169, 185, 199, 214, 225,
    11, 19, 30, 44, 57, 74, 89, 105, 121, 135, 152, 169, 186, 202, 218, 234,
    12, 19, 29, 46, 57, 71, 88, 100, 120, 132, 148, 165, 182, 199, 216, 233,
    17, 23, 35, 46, 56, 77, 92, 106, 123, 134, 152, 167, 185, 204, 222, 237,
    14, 17, 45, 53, 63, 75, 89, 107, 115, 132, 151, 171, 188, 206, 221, 240,
    9, 16, 29, 40, 56, 71, 88, 103, 119, 137, 154, 171, 189, 205, 222, 237,
    16, 19, 36, 48, 57, 76, 87, 105, 118, 132, 150, 167, 185, 202, 218, 236,
    12, 17, 29, 54, 71, 81, 94, 104, 126, 136, 149, 164, 182, 201, 221, 237,
    15, 28, 47, 62, 79, 97, 115, 129, 142, 155, 168, 180, 194, 208, 223, 238,
    8, 14, 30, 45, 62, 78, 94, 111, 127, 143, 159, 175, 192, 207, 223, 239,
    17, 30, 49, 62, 79, 92, 107, 119, 132, 145, 160, 174, 190, 204, 220, 235,
    14, 19, 36, 45, 61, 76, 91, 108, 121, 138, 154, 172, 189, 205, 222, 238,
    12, 18, 31, 45, 60, 76, 91, 107, 123, 138, 154, 171, 187, 204, 221, 236,
    13, 17, 31, 43, 53, 70, 83, 103, 114, 131, 149, 167, 185, 203, 220, 237,
    17, 22, 35, 42, 58, 78, 93, 110, 125, 139, 155, 170, 188, 206, 224, 240,
    8, 15, 34, 50, 67, 83, 99, 115, 131, 146, 162, 178, 193, 209, 224, 239,
    13, 16, 41, 66, 73, 86, 95, 111, 128, 137, 150, 163, 183, 206, 225, 241,
    17, 25, 37, 52, 63, 75, 92, 102, 119, 132, 144, 160, 175, 191, 212, 231,
    19, 31, 49, 65, 83, 100, 117, 133, 147, 161, 174, 187, 200, 213, 227, 242,
    18, 31, 52, 68, 88, 103, 117, 126, 138, 149, 163, 177, 192, 207, 223, 239,
    16, 29, 47, 61, 76, 90, 106, 119, 133, 147, 161, 176, 193, 209, 224, 240,
    15, 21, 35, 50, 61, 73, 86, 97, 110, 119, 129, 141, 175, 198, 218, 237,
];

const SILK_NLSF_CB1_WB_WGHT_Q9: [i16; 512] = [
    3657, 2925, 2925, 2925, 2925, 2925, 2925, 2925, 2925, 2925, 2925, 2925, 2963, 2963, 2925, 2846,
    3216, 3085, 2972, 3056, 3056, 3010, 3010, 3010, 2963, 2963, 3010, 2972, 2888, 2846, 2846, 2726,
    3920, 4014, 2981, 3207, 3207, 2934, 3056, 2846, 3122, 3244, 2925, 2846, 2620, 2553, 2780, 2925,
    3516, 3197, 3010, 3103, 3019, 2888, 2925, 2925, 2925, 2925, 2888, 2888, 2888, 2888, 2888, 2753,
    5054, 5054, 2934, 3573, 3385, 3056, 3085, 2793, 3160, 3160, 2972, 2846, 2513, 2540, 2753, 2888,
    4428, 4149, 2700, 2753, 2972, 3010, 2925, 2846, 2981, 3019, 2925, 2925, 2925, 2925, 2888, 2726,
    3620, 3019, 2972, 3056, 3056, 2873, 2806, 3056, 3216, 3047, 2981, 3291, 3291, 2981, 3310, 2991,
    5227, 5014, 2540, 3338, 3526, 3385, 3197, 3094, 3376, 2981, 2700, 2647, 2687, 2793, 2846, 2673,
    5081, 5174, 4615, 4428, 2460, 2897, 3047, 3207, 3169, 2687, 2740, 2888, 2846, 2793, 2846, 2700,
    3122, 2888, 2963, 2925, 2925, 2925, 2925, 2963, 2963, 2963, 2963, 2925, 2925, 2963, 2963, 2963,
    4202, 3207, 2981, 3103, 3010, 2888, 2888, 2925, 2972, 2873, 2916, 3019, 2972, 3010, 3197, 2873,
    3760, 3760, 3244, 3103, 2981, 2888, 2925, 2888, 2972, 2934, 2793, 2793, 2846, 2888, 2888, 2660,
    3854, 4014, 3207, 3122, 3244, 2934, 3047, 2963, 2963, 3085, 2846, 2793, 2793, 2793, 2793, 2580,
    3845, 4080, 3357, 3516, 3094, 2740, 3010, 2934, 3122, 3085, 2846, 2846, 2647, 2647, 2846, 2806,
    5147, 4894, 3225, 3845, 3441, 3169, 2897, 3413, 3451, 2700, 2580, 2673, 2740, 2846, 2806, 2753,
    4109, 3789, 3291, 3160, 2925, 2888, 2888, 2925, 2793, 2740, 2793, 2740, 2793, 2846, 2888, 2806,
    5081, 5054, 3047, 3545, 3244, 3056, 3085, 2944, 3103, 2897, 2740, 2740, 2740, 2846, 2793, 2620,
    4309, 4309, 2860, 2527, 3207, 3376, 3376, 3075, 3075, 3376, 3056, 2846, 2647, 2580, 2726, 2753,
    3056, 2916, 2806, 2888, 2740, 2687, 2897, 3103, 3150, 3150, 3216, 3169, 3056, 3010, 2963, 2846,
    4375, 3882, 2925, 2888, 2846, 2888, 2846, 2846, 2888, 2888, 2888, 2846, 2888, 2925, 2888, 2846,
    2981, 2916, 2916, 2981, 2981, 3056, 3122, 3216, 3150, 3056, 3010, 2972, 2972, 2972, 2925, 2740,
    4229, 4149, 3310, 3347, 2925, 2963, 2888, 2981, 2981, 2846, 2793, 2740, 2846, 2846, 2846, 2793,
    4080, 4014, 3103, 3010, 2925, 2925, 2925, 2888, 2925, 2925, 2846, 2846, 2846, 2793, 2888, 2780,
    4615, 4575, 3169, 3441, 3207, 2981, 2897, 3038, 3122, 2740, 2687, 2687, 2687, 2740, 2793, 2700,
    4149, 4269, 3789, 3657, 2726, 2780, 2888, 2888, 3010, 2972, 2925, 2846, 2687, 2687, 2793, 2888,
    4215, 3554, 2753, 2846, 2846, 2888, 2888, 2888, 2925, 2925, 2888, 2925, 2925, 2925, 2963, 2888,
    5174, 4921, 2261, 3432, 3789, 3479, 3347, 2846, 3310, 3479, 3150, 2897, 2460, 2487, 2753, 2925,
    3451, 3685, 3122, 3197, 3357, 3047, 3207, 3207, 2981, 3216, 3085, 2925, 2925, 2687, 2540, 2434,
    2981, 3010, 2793, 2793, 2740, 2793, 2846, 2972, 3056, 3103, 3150, 3150, 3150, 3103, 3010, 3010,
    2944, 2873, 2687, 2726, 2780, 3010, 3432, 3545, 3357, 3244, 3056, 3010, 2963, 2925, 2888, 2846,
    3019, 2944, 2897, 3010, 3010, 2972, 3019, 3103, 3056, 3056, 3010, 2888, 2846, 2925, 2925, 2888,
    3920, 3967, 3010, 3197, 3357, 3216, 3291, 3291, 3479, 3704, 3441, 2726, 2181, 2460, 2580, 2607,
];

const SILK_NLSF_CB2_SELECT_WB: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 1, 100, 102, 102, 68, 68, 36, 34, 96,
    164, 107, 158, 185, 180, 185, 139, 102, 64, 66, 36, 34, 34, 0, 1, 32,
    208, 139, 141, 191, 152, 185, 155, 104, 96, 171, 104, 166, 102, 102, 102, 132,
    1, 0, 0, 0, 0, 16, 16, 0, 80, 109, 78, 107, 185, 139, 103, 101,
    208, 212, 141, 139, 173, 153, 123, 103, 36, 0, 0, 0, 0, 0, 0, 1,
    48, 0, 0, 0, 0, 0, 0, 32, 68, 135, 123, 119, 119, 103, 69, 98,
    68, 103, 120, 118, 118, 102, 71, 98, 134, 136, 157, 184, 182, 153, 139, 134,
    208, 168, 248, 75, 189, 143, 121, 107, 32, 49, 34, 34, 34, 0, 17, 2,
    210, 235, 139, 123, 185, 137, 105, 134, 98, 135, 104, 182, 100, 183, 171, 134,
    100, 70, 68, 70, 66, 66, 34, 131, 64, 166, 102, 68, 36, 2, 1, 0,
    134, 166, 102, 68, 34, 34, 66, 132, 212, 246, 158, 139, 107, 107, 87, 102,
    100, 219, 125, 122, 137, 118, 103, 132, 114, 135, 137, 105, 171, 106, 50, 34,
    164, 214, 141, 143, 185, 151, 121, 103, 192, 34, 0, 0, 0, 0, 0, 1,
    208, 109, 74, 187, 134, 249, 159, 137, 102, 110, 154, 118, 87, 101, 119, 101,
    0, 2, 0, 36, 36, 66, 68, 35, 96, 164, 102, 100, 36, 0, 2, 33,
    167, 138, 174, 102, 100, 84, 2, 2, 100, 107, 120, 119, 36, 197, 24, 0,
];

const SILK_NLSF_PRED_WB_Q8: [u8; 30] = [
    175, 148, 160, 176, 178, 173, 174, 164, 177, 174, 196, 182, 198, 192, 182, 68,
    62, 66, 60, 72, 117, 85, 90, 118, 136, 151, 142, 160, 142, 155,
];

const SILK_NLSF_DELTA_MIN_WB_Q15: [i16; 17] = [
    100, 3, 40, 3, 3, 3, 5, 14, 14, 10, 11, 3, 8, 9, 7, 3,
    347,
];


const SILK_NLSF_STEP_NB: i32 = 11796;
const SILK_NLSF_STEP_WB: i32 = 9830;
const SILK_NLSF_LEVEL_ADJ_Q10: i32 = 102;

fn silk_mul_low(left: i32, right: i32) -> i32 {
    i32::from(left as i16) * i32::from(right as i16)
}

fn silk_smlawb(acc: i32, value: i32, coef: i32) -> i32 {
    let product = (i64::from(value) * i64::from(coef as i16)) >> 16;
    acc.saturating_add(i32::try_from(product).unwrap_or(if product < 0 { i32::MIN } else { i32::MAX }))
}

fn silk_predictor(wide: bool, stage1: usize) -> Vec<u8> {
    let (order, select, table) = if wide {
        (16usize, SILK_NLSF_CB2_SELECT_WB.as_slice(), SILK_NLSF_PRED_WB_Q8.as_slice())
    } else {
        (10usize, SILK_NLSF_CB2_SELECT_NB_MB.as_slice(), SILK_NLSF_PRED_NB_MB_Q8.as_slice())
    };
    let mut pred = vec![0u8; order];
    let groups = order / 2;
    let base = stage1.min(31) * groups;
    for pair in 0..groups {
        let entry = select.get(base + pair).copied().unwrap_or(0);
        let stride = order.saturating_sub(1);
        let index = pair * 2;
        let first = index + usize::from(entry & 1) * stride;
        let second = index + usize::from((entry >> 4) & 1) * stride + 1;
        pred[index] = table.get(first).copied().unwrap_or(0);
        if index + 1 < pred.len() {
            pred[index + 1] = table.get(second).copied().unwrap_or(0);
        }
    }
    pred
}

fn silk_nlsf_stabilize(nlsf: &mut [i32], delta: &[i16]) {
    let order = nlsf.len();
    if order == 0 || delta.len() < order + 1 {
        return;
    }
    for _ in 0..20 {
        let mut min_diff = nlsf[0] - i32::from(delta[0]);
        let mut at = 0usize;
        for index in 1..order {
            let diff = nlsf[index] - (nlsf[index - 1] + i32::from(delta[index]));
            if diff < min_diff {
                min_diff = diff;
                at = index;
            }
        }
        let last = (1 << 15) - (nlsf[order - 1] + i32::from(delta[order]));
        if last < min_diff {
            min_diff = last;
            at = order;
        }
        if min_diff >= 0 {
            return;
        }
        if at == 0 {
            nlsf[0] = i32::from(delta[0]);
        } else if at == order {
            nlsf[order - 1] = (1 << 15) - i32::from(delta[order]);
        } else {
            let mut min_center = 0i32;
            for index in 0..at {
                min_center += i32::from(delta[index]);
            }
            min_center += i32::from(delta[at]) >> 1;
            let mut max_center = 1i32 << 15;
            for index in (at + 1..=order).rev() {
                max_center -= i32::from(delta[index]);
            }
            max_center -= i32::from(delta[at]) >> 1;
            let sum = nlsf[at - 1] + nlsf[at];
            let rounded = (sum >> 1) + (sum & 1);
            let center = if min_center > max_center { min_center } else { rounded.clamp(min_center, max_center) };
            nlsf[at - 1] = center - (i32::from(delta[at]) >> 1);
            nlsf[at] = nlsf[at - 1] + i32::from(delta[at]);
        }
    }
    nlsf.sort();
    nlsf[0] = nlsf[0].max(i32::from(delta[0]));
    for index in 1..order {
        nlsf[index] = nlsf[index].max(nlsf[index - 1].saturating_add(i32::from(delta[index]))).min(32767);
    }
    nlsf[order - 1] = nlsf[order - 1].min((1 << 15) - i32::from(delta[order]));
    for index in (0..order - 1).rev() {
        nlsf[index] = nlsf[index].min(nlsf[index + 1] - i32::from(delta[index + 1]));
    }
}

fn nlsf_from_indices(wide: bool, stage1: usize, residuals: &[i32]) -> Vec<i32> {
    let order = if wide { 16 } else { 10 };
    let count = residuals.len().min(order);
    if count == 0 {
        return Vec::new();
    }
    let cb1 = if wide { SILK_NLSF_CB1_WB_Q8.as_slice() } else { SILK_NLSF_CB1_NB_MB_Q8.as_slice() };
    let weight = if wide { SILK_NLSF_CB1_WB_WGHT_Q9.as_slice() } else { SILK_NLSF_CB1_WGHT_Q9.as_slice() };
    let delta = if wide { SILK_NLSF_DELTA_MIN_WB_Q15.as_slice() } else { SILK_NLSF_DELTA_MIN_NB_MB_Q15.as_slice() };
    let step = if wide { SILK_NLSF_STEP_WB } else { SILK_NLSF_STEP_NB };
    let stage1 = stage1.min(31);
    let pred = silk_predictor(wide, stage1);
    let mut res_q10 = vec![0i32; count];
    let mut out_q10 = 0i32;
    for index in (0..count).rev() {
        let pred_q10 = silk_mul_low(out_q10, i32::from(pred[index])) >> 8;
        out_q10 = residuals[index].saturating_mul(1 << 10);
        if out_q10 > 0 {
            out_q10 -= SILK_NLSF_LEVEL_ADJ_Q10;
        } else if out_q10 < 0 {
            out_q10 += SILK_NLSF_LEVEL_ADJ_Q10;
        }
        out_q10 = silk_smlawb(pred_q10, out_q10, step);
        res_q10[index] = out_q10;
    }
    let mut q15 = vec![0i32; count];
    for index in 0..count {
        let cb = i32::from(*cb1.get(stage1 * order + index).unwrap_or(&0));
        let w = i32::from(*weight.get(stage1 * order + index).unwrap_or(&1));
        let divided = if w == 0 { 0 } else { (i64::from(res_q10[index]) << 14) / i64::from(w) };
        let value = divided + (i64::from(cb) << 7);
        q15[index] = value.clamp(0, 32767) as i32;
    }
    silk_nlsf_stabilize(&mut q15, delta);
    q15
}

fn nlsf_angles(q15: &[i32]) -> Vec<f64> {
    q15.iter().map(|value| f64::from(*value) * std::f64::consts::PI / 32768.0).collect()
}

fn expand_lsf_pairs(angles: &[f64]) -> Vec<f64> {
    let mut poly = vec![0.0; angles.len() * 2 + 1];
    poly[0] = 1.0;
    let mut degree = 0usize;
    for &angle in angles {
        let cosine = -2.0 * angle.cos();
        let mut next = vec![0.0; poly.len()];
        for index in 0..=degree {
            next[index] += poly[index];
            if index + 1 < next.len() {
                next[index + 1] += cosine * poly[index];
            }
            if index + 2 < next.len() {
                next[index + 2] += poly[index];
            }
        }
        poly = next;
        degree += 2;
    }
    poly
}

fn lsf_to_lpc(lines: &[f64]) -> Vec<f64> {
    if lines.len() < 2 || lines.len() % 2 != 0 {
        return Vec::new();
    }
    let mut even = Vec::new();
    let mut odd = Vec::new();
    for (index, &angle) in lines.iter().enumerate() {
        if index % 2 == 0 { even.push(angle); } else { odd.push(angle); }
    }
    let left = expand_lsf_pairs(&even);
    let right = expand_lsf_pairs(&odd);
    let mut coeff = vec![0.0; lines.len()];
    for index in 0..lines.len() {
        let p_high = if index + 1 < left.len() { left[index + 1] } else { 0.0 };
        let p_low = if index < left.len() { left[index] } else { 0.0 };
        let q_high = if index + 1 < right.len() { right[index + 1] } else { 0.0 };
        let q_low = if index < right.len() { right[index] } else { 0.0 };
        let value = -0.5 * ((p_high + p_low) + (q_high - q_low));
        coeff[index] = if value.is_finite() { value.clamp(-0.99, 0.99) } else { 0.0 };
    }
    coeff
}

fn read_silk_excitation(dec: &mut RangeDec, blocks: usize, rate: usize) -> Result<Vec<i32>> {
    let mut counts = Vec::with_capacity(blocks);
    for _ in 0..blocks {
        counts.push(dec.pdf(silk_pulse_pdf(rate))?);
    }
    let mut samples = vec![0i32; blocks.saturating_mul(16)];
    for (block, &count) in counts.iter().enumerate() {
        let start = block * 16;
        place_shell(dec, &mut samples[start..start + 16], count)?;
    }
    if rate > 0 {
        let bits = rate.min(3);
        for sample in &mut samples {
            if *sample == 0 {
                continue;
            }
            *sample += dec.raw_bits(bits)? as i32;
        }
    }
    for sample in &mut samples {
        if *sample == 0 {
            continue;
        }
        if dec.bit_logp(1)? == 1 {
            *sample = -*sample;
        }
    }
    Ok(samples)
}

fn silk_quant_offset(kind: usize) -> i32 {
    let high = kind & 1 == 1;
    match kind >> 1 {
        2 => {
            if high {
                25
            } else {
                8
            }
        }
        _ => {
            if high {
                60
            } else {
                25
            }
        }
    }
}

fn silk_reconstruct_excitation(raw: &[i32], mut seed: u32, offset: i32) -> Vec<f64> {
    let mut out = Vec::with_capacity(raw.len());
    for &sample in raw {
        let sign = i64::from(sample.signum());
        let mut value = (i64::from(sample) << 8) - sign * 20 + i64::from(offset);
        seed = 196314165u32.wrapping_mul(seed).wrapping_add(907633515);
        if seed & 0x8000_0000 != 0 {
            value = -value;
        }
        seed = seed.wrapping_add(sample as u32);
        out.push(value as f64 / 256.0);
    }
    out
}

fn silk_interpolate_nlsf(previous: &[i32], current: &[i32], weight: i32) -> Vec<i32> {
    previous.iter().zip(current).map(|(&older, &newer)| older + ((weight.wrapping_mul(newer.wrapping_sub(older))) >> 2)).collect()
}

fn place_shell(dec: &mut RangeDec, samples: &mut [i32], pulses: usize) -> Result<()> {
    if pulses == 0 || samples.is_empty() {
        return Ok(());
    }
    if samples.len() == 1 {
        samples[0] = pulses as i32;
        return Ok(());
    }
    let left_count = dec.uint(pulses as u64 + 1)? as usize;
    if left_count > pulses {
        return Err("SILK shell split exceeds the pulse count".into());
    }
    let mid = samples.len() / 2;
    place_shell(dec, &mut samples[..mid], left_count)?;
    place_shell(dec, &mut samples[mid..], pulses - left_count)?;
    Ok(())
}

fn silk_synthesize(exc: &[f64], lpc: &[f64], lag: usize, ltp: &[f64]) -> Vec<f64> {
    let mut output = Vec::with_capacity(exc.len());
    silk_synthesize_continue(&mut output, exc, lpc, lag, ltp);
    output
}

fn silk_synthesize_continue(output: &mut Vec<f64>, exc: &[f64], lpc: &[f64], lag: usize, ltp: &[f64]) {
    let base = output.len();
    for index in 0..exc.len() {
        let at = base + index;
        let mut predicted = 0.0;
        for (tap, coef) in lpc.iter().enumerate() {
            if at > tap {
                predicted += coef * output[at - tap - 1];
            }
        }
        if lag > 0 {
            for (tap, coef) in ltp.iter().enumerate() {
                let pos = at as isize - lag as isize + 2 - tap as isize;
                if pos >= 0 && (pos as usize) < at {
                    predicted += coef * output[pos as usize];
                }
            }
        }
        let sample = exc[index] + predicted;
        output.push(if sample.is_finite() { sample.clamp(-8.0, 8.0) } else { 0.0 });
    }
}

fn resample_linear(input: &[f64], output_len: usize) -> Vec<f64> {
    if output_len == 0 {
        return Vec::new();
    }
    if input.is_empty() || input.iter().all(|sample| *sample == 0.0) {
        return vec![0.0; output_len];
    }
    if input.len() == 1 || output_len == 1 {
        return vec![input[0]; output_len];
    }
    let mut output = Vec::with_capacity(output_len);
    let last = (input.len() - 1) as f64;
    let denom = (output_len - 1) as f64;
    for index in 0..output_len {
        let position = index as f64 * last / denom;
        let left = position.floor() as usize;
        let frac = position - left as f64;
        let a = input[left];
        let b = input[(left + 1).min(input.len() - 1)];
        output.push(a + (b - a) * frac);
    }
    output
}

fn decode_silk_frame(dec: &mut RangeDec, wide: bool, frame_ms: u32, config: u32, active: bool, previous: &mut Option<Vec<i32>>) -> Result<Vec<f64>> {
    let kind = dec.pdf(if active { &SILK_FRAME_ACTIVE } else { &SILK_FRAME_INACTIVE })?;
    let signal = silk_signal_type(kind);
    let voiced = signal == 2;
    let subframes = if frame_ms == 10 { 2 } else { 4 };
    let msb = dec.pdf(silk_gain_pdf(signal))? as i32;
    let lsb = dec.pdf(&SILK_GAIN_LSB)? as i32;
    let mut gains = vec![(msb * 8 + lsb).clamp(0, 63)];
    for _ in 1..subframes {
        let delta = dec.pdf(&SILK_GAIN_DELTA)? as i32 - 4;
        let next = (gains.last().copied().unwrap_or(0) + delta).clamp(0, 63);
        gains.push(next);
    }
    let index = dec.pdf(silk_lsf_stage1(wide, voiced))?;
    let order = if wide { 16 } else { 10 };
    let mut residuals = Vec::with_capacity(order);
    for coef in 0..order {
        let pdf = silk_stage2_pdf(wide, index, coef).min(SILK_LSF2.len() - 1);
        let symbol = dec.pdf(&SILK_LSF2[pdf])? as i32;
        residuals.push(symbol - 4);
    }
    let mut weight = 4i32;
    if frame_ms == 20 {
        weight = dec.pdf(&SILK_LSF_INTERP)? as i32;
        if previous.is_none() {
            weight = 4;
        }
    }
    let mut lag = 0usize;
    let mut ltp = [0.0; 5];
    if voiced {
        lag = dec.uint(128)? as usize + 16;
        for coef in &mut ltp {
            let symbol = dec.pdf(&SILK_LTP_PDF)? as f64;
            *coef = (symbol - 2.0) / 4.0;
        }
    }
    let seed = dec.pdf(&SILK_SEED)? as u32;
    let rate = dec.pdf(silk_rate_pdf(voiced))?;
    let blocks = silk_shells(config, frame_ms)?;
    let mut excitation = read_silk_excitation(dec, blocks, rate)?;
    if config / 4 == 1 && frame_ms == 10 && excitation.len() >= 8 {
        excitation.truncate(excitation.len() - 8);
    }
    let current = nlsf_from_indices(wide, index, &residuals);
    let prior = previous.clone();
    *previous = Some(current.clone());
    let rate_out = 48 * frame_ms as usize;
    if excitation.iter().all(|sample| *sample == 0) {
        return Ok(vec![0.0; rate_out]);
    }
    let first_q15 = if frame_ms == 20 && weight < 4 {
        if let Some(prev) = prior.as_ref() {
            if prev.len() == current.len() {
                silk_interpolate_nlsf(prev, &current, weight)
            } else {
                current.clone()
            }
        } else {
            current.clone()
        }
    } else {
        current.clone()
    };
    let reconstructed = silk_reconstruct_excitation(&excitation, seed, silk_quant_offset(kind));
    let sub_len = (reconstructed.len() / subframes).max(1);
    let mut weighted = vec![0.0; reconstructed.len()];
    for (sub, gain_index) in gains.iter().enumerate() {
        let gain = silk_linear_gain(*gain_index);
        let start = sub * sub_len;
        let end = if sub + 1 == subframes { reconstructed.len() } else { (start + sub_len).min(reconstructed.len()) };
        for (dst, src) in weighted[start..end].iter_mut().zip(reconstructed[start..end].iter()) {
            *dst = gain * *src;
        }
    }
    let current_lpc = lsf_to_lpc(&nlsf_angles(&current));
    let narrow = if frame_ms == 20 && weight < 4 && first_q15 != current {
        let first_lpc = lsf_to_lpc(&nlsf_angles(&first_q15));
        let half = weighted.len() / 2;
        let mut output = Vec::with_capacity(weighted.len());
        silk_synthesize_continue(&mut output, &weighted[..half], &first_lpc, lag, &ltp);
        silk_synthesize_continue(&mut output, &weighted[half..], &current_lpc, lag, &ltp);
        output
    } else {
        silk_synthesize(&weighted, &current_lpc, lag, &ltp)
    };
    Ok(resample_linear(&narrow, rate_out))
}

fn silk_shells(config: u32, frame_ms: u32) -> Result<usize> {
    let bandwidth = config / 4;
    match (bandwidth, frame_ms) {
        (0, 10) => Ok(5),
        (1, 10) => Ok(8),
        (2, 10) => Ok(10),
        (0, 20) => Ok(10),
        (1, 20) => Ok(15),
        (2, 20) => Ok(20),
        _ => Err(format!("SILK bandwidth {bandwidth} at {frame_ms} ms is not decoded")),
    }
}

fn encode_silk_nb10_silence() -> Vec<u8> {
    let mut enc = RangeEnc::new();
    enc.bit_logp(0, 1);
    enc.bit_logp(0, 1);
    enc.pdf(0, &SILK_FRAME_INACTIVE);
    enc.pdf(0, &SILK_GAIN_MSB_INACTIVE);
    enc.pdf(0, &SILK_GAIN_LSB);
    enc.pdf(4, &SILK_GAIN_DELTA);
    enc.pdf(0, &SILK_LSF1_INACTIVE_NB);
    for _ in 0..10 {
        enc.pdf(4, &SILK_LSF2[0]);
    }
    enc.pdf(0, &SILK_SEED);
    enc.pdf(0, &SILK_RATE_INACTIVE);
    for _ in 0..5 {
        enc.pdf(0, &SILK_PULSES_0);
    }
    let mut packet = vec![0x00];
    packet.extend(enc.finish());
    packet
}

pub fn encode_opus_ogg(samples: &[f64]) -> Result<Vec<u8>> {
    let frame = 960usize;
    let mut padded = samples.to_vec();
    if padded.len() < frame * 2 {
        padded.resize(frame * 2, 0.0);
    }
    let window = spectral::sine_window_samples(frame * 2)?;
    let mut packets = vec![opus_head(), opus_tags()];
    let mut start = 0usize;
    while start + frame * 2 <= padded.len() {
        let shaped: Vec<f64> = padded[start..start + frame * 2]
            .iter()
            .zip(&window)
            .map(|(sample, weight)| sample * weight)
            .collect();
        let coeff = spectral::mdct(&shaped)?;
        packets.push(encode_celt_packet(&[coeff], 31)?);
        start += frame;
    }
    let mut pages = Vec::new();
    let mut granule = 0u64;
    for (index, packet) in packets.iter().enumerate() {
        let header = if index == 0 {
            0x02
        } else if index + 1 == packets.len() {
            0x04
        } else {
            0x00
        };
        if index >= 2 {
            granule += frame as u64;
        }
        pages.extend(ogg_page(header, granule, 1, index as u32, packet));
    }
    Ok(pages)
}

fn opus_head() -> Vec<u8> {
    let mut packet = b"OpusHead".to_vec();
    packet.push(1);
    packet.push(1);
    packet.extend(0u16.to_le_bytes());
    packet.extend(48_000u32.to_le_bytes());
    packet.extend(0i16.to_le_bytes());
    packet.push(0);
    packet
}

fn opus_tags() -> Vec<u8> {
    let vendor = b"local";
    let mut packet = b"OpusTags".to_vec();
    packet.extend((vendor.len() as u32).to_le_bytes());
    packet.extend(vendor);
    packet.extend(0u32.to_le_bytes());
    packet
}

fn ogg_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for byte in data {
        crc ^= (*byte as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 { (crc << 1) ^ 0x04c1_1db7 } else { crc << 1 };
        }
    }
    crc
}

fn ogg_page(header_type: u8, granule: u64, serial: u32, sequence: u32, packet: &[u8]) -> Vec<u8> {
    let mut segments = Vec::new();
    if packet.is_empty() {
        segments.push(0u8);
    } else {
        let mut left = packet.len();
        while left >= 255 {
            segments.push(255);
            left -= 255;
        }
        segments.push(left as u8);
    }
    let mut page = Vec::new();
    page.extend(b"OggS");
    page.push(0);
    page.push(header_type);
    page.extend(granule.to_le_bytes());
    page.extend(serial.to_le_bytes());
    page.extend(sequence.to_le_bytes());
    page.extend(0u32.to_le_bytes());
    page.push(segments.len() as u8);
    page.extend(&segments);
    page.extend(packet);
    let crc = ogg_crc(&page);
    page[22..26].copy_from_slice(&crc.to_le_bytes());
    page
}

fn ogg_packets(bytes: &[u8]) -> Result<(Vec<Vec<u8>>, u64)> {
    ogg_packets_timed(bytes, None)
}

fn ogg_packets_timed(bytes: &[u8], clock: Option<(Instant, &DecodeLimits)>) -> Result<(Vec<Vec<u8>>, u64)> {
    let mut packets = Vec::new();
    let mut carry: Option<Vec<u8>> = None;
    let mut copied = 0u64;
    let mut offset = 0usize;
    let mut end_granule = 0u64;
    let mut serial: Option<u32> = None;
    let mut next_sequence = 0u32;
    while offset < bytes.len() {
        if let Some((started, limits)) = clock {
            deadline(started, limits)?;
        }
        if bytes.len() - offset < 27 || &bytes[offset..offset + 4] != b"OggS" {
            return Err("Ogg page was not found".into());
        }
        if bytes[offset + 4] != 0 {
            return Err(format!("Ogg page version {} is not 0", bytes[offset + 4]));
        }
        let header_type = bytes[offset + 5];
        if header_type & 0xF8 != 0 {
            return Err("Ogg page header type is reserved".into());
        }
        let granule = u64::from_le_bytes(bytes[offset + 6..offset + 14].try_into().unwrap());
        let page_serial = u32::from_le_bytes(bytes[offset + 14..offset + 18].try_into().unwrap());
        let sequence = u32::from_le_bytes(bytes[offset + 18..offset + 22].try_into().unwrap());
        match serial {
            None => {
                if header_type & 0x02 == 0 {
                    return Err("Ogg first page is not the start of a stream".into());
                }
                if sequence != 0 {
                    return Err("Ogg page sequence does not start at 0".into());
                }
                serial = Some(page_serial);
            }
            Some(seen) if seen != page_serial => return Err("Ogg stream serial number changed".into()),
            Some(_) if sequence != next_sequence => return Err("Ogg page sequence is not increasing".into()),
            Some(_) => {}
        }
        next_sequence = next_sequence.wrapping_add(1);
        let segments = bytes[offset + 26] as usize;
        let table = offset + 27;
        if bytes.len() < table + segments {
            return Err("Ogg segment table is truncated".into());
        }
        let mut body_len = 0usize;
        for segment in &bytes[table..table + segments] {
            body_len = body_len.checked_add(*segment as usize).ok_or("Ogg page body length overflows")?;
        }
        let body = table + segments;
        if bytes.len() < body + body_len {
            return Err("Ogg page body is truncated".into());
        }
        let mut check = bytes[offset..body + body_len].to_vec();
        let stored = u32::from_le_bytes(check[22..26].try_into().unwrap());
        check[22..26].fill(0);
        if ogg_crc(&check) != stored {
            return Err("Ogg page checksum failed".into());
        }
        let continued = header_type & 1 != 0;
        if continued != carry.is_some() {
            return Err("Ogg continuation does not match the previous page".into());
        }
        let mut packet = carry.take().unwrap_or_default();
        let mut cursor = body;
        for &segment in &bytes[table..table + segments] {
            let size = segment as usize;
            packet.extend_from_slice(&bytes[cursor..cursor + size]);
            cursor += size;
            copied = copied.checked_add(size as u64).ok_or("input exceeds the address space")?;
            note_copied(bytes.len() as u64, copied, clock.map(|(_, limits)| limits))?;
            if segment < 255 {
                packets.push(std::mem::take(&mut packet));
                if granule != u64::MAX {
                    end_granule = granule;
                }
            }
        }
        if !packet.is_empty() {
            carry = Some(packet);
        }
        offset = body + body_len;
    }
    if carry.is_some() {
        return Err("Ogg packet is not finished".into());
    }
    Ok((packets, end_granule))
}

fn metadata_len(path: &str, limits: &DecodeLimits, started: Instant) -> Result<u64> {
    deadline(started, limits)?;
    let meta = std::fs::metadata(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    if !meta.is_file() {
        return Err(format!("{path} is not a file"));
    }
    if meta.len() > limits.input_bytes || meta.len() > limits.file_bytes {
        return Err(format!("{path} exceeds the input byte limit"));
    }
    if meta.len() > limits.address_space_bytes {
        return Err(format!("{path} of {} bytes exceeds address_space_bytes {}", meta.len(), limits.address_space_bytes));
    }
    Ok(meta.len())
}

fn read_limited(path: &str, limits: &DecodeLimits, started: Instant) -> Result<Vec<u8>> {
    deadline(started, limits)?;
    let metadata_before = std::fs::metadata(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    if !metadata_before.is_file() {
        return Err(format!("{path} is not a file"));
    }
    if metadata_before.len() > limits.input_bytes || metadata_before.len() > limits.file_bytes {
        return Err(format!("{path} exceeds the input byte limit"));
    }
    if metadata_before.len() > limits.address_space_bytes {
        return Err(format!("{path} of {} bytes exceeds address_space_bytes {}", metadata_before.len(), limits.address_space_bytes));
    }

    let mut file = std::fs::File::open(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let descriptor_before = file.metadata().map_err(|error| format!("cannot read {path}: {error}"))?;
    if !same_file_snapshot(&metadata_before, &descriptor_before) {
        return Err(format!("{path} changed while being opened"));
    }

    let (path_before, same_before) = path_snapshot(&file, path).map_err(|error| format!("cannot read {path}: {error}"))?;
    if !same_before || !same_file_snapshot(&descriptor_before, &path_before) {
        return Err(format!("{path} changed while being opened"));
    }

    let maximum = limits.input_bytes.min(limits.file_bytes).min(limits.address_space_bytes);
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        deadline(started, limits)?;
        let current = u64::try_from(bytes.len()).map_err(|_| "input exceeds the address space")?;
        let remaining = maximum.saturating_sub(current);
        let requested = if remaining >= chunk.len() as u64 { chunk.len() } else { remaining as usize + 1 };
        let count = file.read(&mut chunk[..requested]).map_err(|error| format!("cannot read {path}: {error}"))?;
        deadline(started, limits)?;
        if count == 0 {
            break;
        }
        let next = current.checked_add(count as u64).ok_or("input exceeds the address space")?;
        if next > limits.input_bytes || next > limits.file_bytes {
            return Err(format!("{path} exceeds the input byte limit"));
        }
        if next > limits.address_space_bytes {
            return Err(format!("{path} of {next} bytes exceeds address_space_bytes {}", limits.address_space_bytes));
        }
        bytes.try_reserve_exact(count).map_err(|_| "input exceeds the address space")?;
        bytes.extend_from_slice(&chunk[..count]);
    }

    let descriptor_after = file.metadata().map_err(|error| format!("cannot read {path}: {error}"))?;
    let (path_after, same_after) = path_snapshot(&file, path).map_err(|error| format!("cannot read {path}: {error}"))?;
    if u64::try_from(bytes.len()).ok() != Some(descriptor_before.len())
        || !same_file_snapshot(&descriptor_before, &descriptor_after)
        || !same_file_snapshot(&path_before, &path_after)
        || !same_file_snapshot(&descriptor_after, &path_after)
        || !same_after
    {
        return Err(format!("{path} changed while being read"));
    }
    Ok(bytes)
}

fn same_file_snapshot(left: &Metadata, right: &Metadata) -> bool {
    left.is_file()
        && right.is_file()
        && left.len() == right.len()
        && left.modified().ok() == right.modified().ok()
}

fn path_snapshot(file: &File, path: &str) -> io::Result<(Metadata, bool)> {
    let path_file = File::open(path)?;
    let same_file = same_file_object(file, &path_file)?;
    Ok((path_file.metadata()?, same_file))
}

#[cfg(unix)]
fn same_file_object(left: &File, right: &File) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let left = left.metadata()?;
    let right = right.metadata()?;
    Ok(left.dev() == right.dev() && left.ino() == right.ino())
}

#[cfg(windows)]
#[repr(C)]
struct WindowsFileTime {
    low: u32,
    high: u32,
}

#[cfg(windows)]
#[repr(C)]
struct WindowsFileInformation {
    attributes: u32,
    creation_time: WindowsFileTime,
    last_access_time: WindowsFileTime,
    last_write_time: WindowsFileTime,
    size_high: u32,
    size_low: u32,
    volume_serial_number: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandle(handle: *mut std::ffi::c_void, information: *mut WindowsFileInformation) -> i32;
}

#[cfg(windows)]
fn windows_file_identity(file: &File) -> io::Result<(u32, u64)> {
    use std::os::windows::io::AsRawHandle;
    let mut information = std::mem::MaybeUninit::<WindowsFileInformation>::zeroed();
    let result = unsafe { GetFileInformationByHandle(file.as_raw_handle(), information.as_mut_ptr()) };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    let information = unsafe { information.assume_init() };
    let file_index = (u64::from(information.file_index_high) << 32) | u64::from(information.file_index_low);
    Ok((information.volume_serial_number, file_index))
}

#[cfg(windows)]
fn same_file_object(left: &File, right: &File) -> io::Result<bool> {
    Ok(windows_file_identity(left)? == windows_file_identity(right)?)
}

#[cfg(not(any(unix, windows)))]
fn same_file_object(left: &File, right: &File) -> io::Result<bool> {
    Ok(same_file_snapshot(&left.metadata()?, &right.metadata()?))
}

fn deadline(started: Instant, limits: &DecodeLimits) -> Result<()> {
    let elapsed = started.elapsed();
    if elapsed.as_millis() as u64 > limits.command_timeout_ms || elapsed.as_secs() > limits.cpu_seconds {
        return Err("decode exceeded the producer time limit".into());
    }
    Ok(())
}

fn required_text(map: &BTreeMap<String, Json>, key: &str) -> Result<String> {
    match map.get(key) {
        Some(Json::Str(text)) if !text.is_empty() => Ok(text.clone()),
        Some(Json::Str(_)) => Err(format!("{key} is empty")),
        Some(_) => Err(format!("{key} must be text")),
        None => Err(format!("missing {key}")),
    }
}

fn optional_text(value: Option<&Json>) -> Result<Option<String>> {
    match value {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text.clone())),
        Some(_) => Err("expected text or null".into()),
    }
}

fn number(value: &Json) -> Option<u64> {
    match value {
        Json::Num(text) => {
            let number = text.parse::<f64>().ok()?;
            (number.is_finite() && number >= 0.0 && number.fract() == 0.0).then_some(number as u64)
        }
        Json::Str(text) => text.parse().ok(),
        _ => None,
    }
}

fn source_audio(stages: &[Stage], format: Option<&str>, bytes: &[u8], started: Instant, limits: &DecodeLimits) -> Result<Audio> {
    let selected: Vec<&Stage> = stages
        .iter()
        .filter(|stage| matches!(stage.id.as_str(), "wav" | "pcm" | "opus" | "aac-lc"))
        .collect();
    if selected.len() > 1 {
        return Err("only one audio decoder can be selected".into());
    }
    if let Some(stage) = selected.first() {
        decode_source_with_stage(stage, bytes, started, limits)
    } else if let Some(format) = format {
        let id = if format == "ogg" { "opus" } else { format };
        decode_source(id, bytes, started, limits)
    } else {
        decode_source(sniff(bytes)?, bytes, started, limits)
    }
}
