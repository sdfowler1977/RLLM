//! search_instructions: the instruction search of the 7.0.0→7.1.0
//! npm-delta, ported from
//! src/domain/native/nativeInstructionSearch.ts.
//!
//! One loaded image is disassembled section by section with the tree's own
//! x86 decoder and searched by mnemonic text, operand text, or decoded
//! immediate value. Literal mode compares the whole provider mnemonic (or
//! finds the operand text inside one operand); regex mode searches both
//! with the bounded pattern engine below. Scalar matching reads only
//! immediate operands, signed or unsigned within 64 bits, with an optional
//! mask. The result carries the searched scope, the examined budget, the
//! truncation and continuation facts, and at most 1000 matches.
//!
//! Procedure selection resolves a procedure address to the section that
//! contains it: this build has no symbol provider, so a procedure body is
//! the containing section's instruction span.

use super::{
    flag, hex_addr, n_u64, null, obj, opt_bool, opt_i64, opt_text, parse_address, require_text,
    s, strings,
};
use crate::Json;
use crate::Json::Arr;
use crate::x86_decode::{self, OperandKind};

/// The upstream match cap and budget setting name, ported verbatim.
const MAX_INSTRUCTION_SEARCH_MATCHES: usize = 1000;
const BUDGET_SETTING: &str = "ghidra.instruction_search_max_instructions";
const DEFAULT_MAX_INSTRUCTIONS: i64 = 100_000;

pub fn run(args: &Json) -> super::Out {
    let path = require_text(args, "path")?;
    let mnemonic = opt_text(args, "mnemonic")?;
    let operand = opt_text(args, "operand")?;
    let mode = opt_text(args, "mode")?.unwrap_or_else(|| "literal".to_string());
    if mode != "literal" && mode != "regex" {
        return Err(format!("mode must be literal or regex, found {mode}"));
    }
    let case_sensitive = opt_bool(args, "case_sensitive", true)?;
    let scalar = opt_text(args, "scalar")?;
    let scalar_mask = opt_text(args, "scalar_mask")?;
    let procedure = opt_text(args, "procedure")?;
    let start = opt_text(args, "start")?;
    let end = opt_text(args, "end")?;
    let cursor = opt_text(args, "cursor")?;
    let max_instructions = opt_i64(args, "max_instructions", DEFAULT_MAX_INSTRUCTIONS, 1, 10_000_000)?;

    // The upstream validation refinements, in upstream order.
    if mnemonic.is_none() && operand.is_none() && scalar.is_none() {
        return Err("Supply at least one of mnemonic, operand, or scalar".into());
    }
    let scalar_value = match &scalar {
        Some(text) => Some(parse_scalar(text)?),
        None => None,
    };
    let mask_value = match &scalar_mask {
        Some(text) => {
            if scalar.is_none() {
                return Err("scalar_mask requires scalar".into());
            }
            Some(parse_mask(text)?)
        }
        None => None,
    };
    if procedure.is_some() && (start.is_some() || end.is_some()) {
        return Err("Select either procedure or start/end bounds, not both".into());
    }
    let start_address = match &start {
        Some(text) => Some(parse_address(text)?),
        None => None,
    };
    let end_address = match &end {
        Some(text) => Some(parse_address(text)?),
        None => None,
    };
    if start_address.is_some() != end_address.is_some() {
        return Err("start and end must be supplied together".into());
    }
    if let (Some(low), Some(high)) = (start_address, end_address) {
        if low > high {
            return Err("start is above end; the range is empty".into());
        }
    }
    let cursor_address = match &cursor {
        Some(text) => Some(parse_address(text)?),
        None => None,
    };

    let image = x86_decode::load_executable(&path)?;
    let machine = image.machine;

    // Scope selection: program covers every loaded section; a range or a
    // procedure address narrows to the sections overlapping it.
    let (scope, ranges): (&'static str, Vec<(u64, u64)>) = if let Some(text) = &procedure {
        let address = parse_address(text)?;
        let containing = image.sections.iter().find(|section| {
            address >= section.address
                && address < section.address.saturating_add(section.bytes.len() as u64)
        });
        let Some(section) = containing else {
            return Err(format!(
                "the procedure address {address:#x} is outside every loaded section"
            ));
        };
        let span = section.bytes.len() as u64;
        (
            "procedure",
            vec![(section.address, section.address + span.saturating_sub(1))],
        )
    } else if let (Some(low), Some(high)) = (start_address, end_address) {
        let mut ranges = Vec::new();
        for section in &image.sections {
            let section_low = section.address;
            let section_high = section.address + section.bytes.len() as u64;
            let overlap_low = low.max(section_low);
            let overlap_high = (high + 1).min(section_high);
            if overlap_low < overlap_high {
                ranges.push((overlap_low, overlap_high - 1));
            }
        }
        ("range", ranges)
    } else {
        let ranges: Vec<(u64, u64)> = image
            .sections
            .iter()
            .map(|section| {
                (
                    section.address,
                    section.address + section.bytes.len() as u64 - 1,
                )
            })
            .collect();
        ("program", ranges)
    };

    let filter = SearchFilter {
        mnemonic,
        operand,
        scalar: scalar_value,
        mask: mask_value,
        case_sensitive,
        regex: mode == "regex",
    };

    let budget = max_instructions as usize;
    let mut examined: usize = 0;
    let mut matches: Vec<Json> = Vec::new();
    let mut first: Option<u64> = None;
    let mut last: Option<u64> = None;
    let mut undecoded: u64 = 0;
    let mut stopped_on_budget = false;

    'outer: for section in &image.sections {
        let bytes = &section.bytes;
        let mut offset = 0usize;
        while offset < bytes.len() {
            if examined >= budget {
                stopped_on_budget = true;
                break 'outer;
            }
            let address = section.address + offset as u64;
            let in_scope = ranges
                .iter()
                .any(|(low, high)| address >= *low && address <= *high)
                && cursor_address.map_or(true, |floor| address >= floor);
            if !in_scope {
                offset += 1;
                continue;
            }
            let decoded = match x86_decode::decode(&bytes[offset..], machine, address) {
                Ok(decoded) => decoded,
                Err(_) => {
                    offset += 1;
                    undecoded += 1;
                    continue;
                }
            };
            examined += 1;
            if first.is_none() {
                first = Some(address);
            }
            last = Some(address);
            let raw = &bytes[offset..offset + decoded.length.max(1)];
            if let Some(matched) = evaluate(&filter, address, &decoded, raw) {
                if matches.len() < MAX_INSTRUCTION_SEARCH_MATCHES {
                    matches.push(matched);
                }
            }
            offset += decoded.length.max(1);
        }
    }

    let truncated = stopped_on_budget;
    let complete = !truncated;
    let next_cursor = if truncated {
        last.map(|value| value.saturating_add(1))
    } else {
        None
    };

    let mut limitations: Vec<String> = vec![
        "procedure selection resolves to the containing section: this build carries no symbol provider".to_string(),
    ];
    if undecoded > 0 {
        limitations.push(format!(
            "{undecoded} bytes were not disassembled into instructions and were never searched"
        ));
    }
    if matches.len() == MAX_INSTRUCTION_SEARCH_MATCHES {
        limitations.push(format!(
            "the match list is capped at {MAX_INSTRUCTION_SEARCH_MATCHES}; raise max_instructions or narrow the scope"
        ));
    }

    let ranges_json: Vec<Json> = ranges
        .iter()
        .map(|(low, high)| {
            obj(vec![
                ("start", s(&hex_addr(*low))),
                ("end", s(&hex_addr(*high))),
            ])
        })
        .collect();
    let result = obj(vec![
        (
            "matches",
            Arr(matches),
        ),
        (
            "searched",
            obj(vec![
                ("scope", s(scope)),
                ("ranges", Arr(ranges_json)),
                ("skipped", Arr(Vec::new())),
                ("instructions", n_u64(examined as u64)),
                (
                    "first",
                    first.map(|value| s(&hex_addr(value))).unwrap_or_else(null),
                ),
                (
                    "last",
                    last.map(|value| s(&hex_addr(value))).unwrap_or_else(null),
                ),
            ]),
        ),
        (
            "budget",
            obj(vec![
                ("setting", s(BUDGET_SETTING)),
                ("max_instructions", n_u64(budget as u64)),
            ]),
        ),
        ("truncated", flag(truncated)),
        ("complete", flag(complete)),
        (
            "next_cursor",
            next_cursor.map(|value| s(&hex_addr(value))).unwrap_or_else(null),
        ),
        (
            "limitations",
            strings(&limitations),
        ),
    ]);
    Ok(result)
}

/// One decoded immediate reading: the unsigned value and its bit width.
struct ImmReading {
    value: u64,
    bit_width: u32,
}

struct SearchFilter {
    mnemonic: Option<String>,
    operand: Option<String>,
    scalar: Option<i128>,
    mask: Option<u64>,
    case_sensitive: bool,
    regex: bool,
}

fn parse_scalar(text: &str) -> crate::Result<i128> {
    let trimmed = text.trim();
    let (negative, magnitude) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else {
        (false, trimmed)
    };
    if magnitude.is_empty() {
        return Err(format!("{text} is not a scalar"));
    }
    let value: i128 = if let Some(hex_part) =
        magnitude.strip_prefix("0x").or_else(|| magnitude.strip_prefix("0X"))
    {
        if hex_part.is_empty() || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("{text} is not a scalar"));
        }
        i128::from_str_radix(hex_part, 16).map_err(|_| format!("{text} is not a scalar"))?
    } else {
        if !magnitude.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("{text} is not a scalar"));
        }
        magnitude.parse::<i128>().map_err(|_| format!("{text} is not a scalar"))?
    };
    let signed = if negative { -value } else { value };
    if signed < i128::from(i64::MIN) || signed > i128::from(u64::MAX) {
        return Err(format!("{text} is outside signed or unsigned 64 bits"));
    }
    Ok(signed)
}

fn parse_mask(text: &str) -> crate::Result<u64> {
    let trimmed = text.trim();
    let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    else {
        return Err(format!("{text} is not a 0x hexadecimal mask"));
    };
    if hex_part.is_empty() || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{text} is not a 0x hexadecimal mask"));
    }
    let value =
        u64::from_str_radix(hex_part, 16).map_err(|_| format!("{text} is outside 64 bits"))?;
    if value == 0 {
        return Err(format!("{text} is a zero mask"));
    }
    Ok(value)
}

fn fold_char(value: char, case_sensitive: bool) -> char {
    if case_sensitive {
        value
    } else {
        value.to_lowercase().next().unwrap_or(value)
    }
}

fn literal_find(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack.contains(needle)
    } else {
        let folded_hay: String = haystack.chars().map(|c| fold_char(c, false)).collect();
        let folded_needle: String = needle.chars().map(|c| fold_char(c, false)).collect();
        folded_hay.contains(&folded_needle)
    }
}

fn literal_eq(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack == needle
    } else {
        let folded_hay: String = haystack.chars().map(|c| fold_char(c, false)).collect();
        let folded_needle: String = needle.chars().map(|c| fold_char(c, false)).collect();
        folded_hay == folded_needle
    }
}

fn regex_search(pattern: &str, haystack: &str, case_sensitive: bool) -> bool {
    let compiled = match compile(pattern) {
        Ok(compiled) => compiled,
        Err(_) => return false,
    };
    let chars: Vec<char> = haystack.chars().collect();
    regex_matches(&compiled, &chars, case_sensitive).is_some()
}

/// Evaluate one decoded instruction against every supplied filter. A match
/// requires every filter to hold (the upstream conjunction).
fn evaluate(
    filter: &SearchFilter,
    address: u64,
    decoded: &x86_decode::Insn,
    raw: &[u8],
) -> Option<Json> {
    let mut matched_operand: Option<usize> = None;
    let mut matched_scalar: Option<Json> = None;

    if let Some(needle) = &filter.mnemonic {
        let holds = if filter.regex {
            regex_search(needle, &decoded.mnemonic, filter.case_sensitive)
        } else {
            literal_eq(&decoded.mnemonic, needle, filter.case_sensitive)
        };
        if !holds {
            return None;
        }
    }
    if let Some(needle) = &filter.operand {
        let mut found = None;
        for operand in &decoded.operands {
            let holds = if filter.regex {
                regex_search(needle, &operand.raw, filter.case_sensitive)
            } else {
                literal_find(&operand.raw, needle, filter.case_sensitive)
            };
            if holds {
                found = Some(operand.index);
                break;
            }
        }
        let Some(found) = found else {
            return None;
        };
        matched_operand = Some(found);
    }
    if let Some(scalar) = filter.scalar {
        let mut found = None;
        for operand in &decoded.operands {
            if operand.kind != OperandKind::Immediate {
                continue;
            }
            let Some(reading) = immediate_reading(operand) else {
                continue;
            };
            if scalar_hits(scalar, filter.mask, &reading) {
                found = Some((operand.index, reading));
                break;
            }
        }
        let Some((index, reading)) = found else {
            return None;
        };
        matched_operand = Some(index);
        matched_scalar = Some(obj(vec![
            ("unsigned", s(&format!("0x{:x}", reading.value))),
            ("signed", s(&sign_extend(&reading))),
            ("bit_width", n_u64(u64::from(reading.bit_width))),
        ]));
    }

    Some(obj(vec![
        ("address", s(&hex_addr(address))),
        ("procedure", null()),
        ("mnemonic", s(&decoded.mnemonic)),
        (
            "operands",
            strings(
                &decoded
                    .operands
                    .iter()
                    .map(|operand| operand.raw.clone())
                    .collect::<Vec<_>>(),
            ),
        ),
        ("bytes", s(&crate::plist::hex(raw))),
        (
            "matched_operand",
            matched_operand.map(|index| n_u64(index as u64)).unwrap_or_else(null),
        ),
        ("matched_scalar", matched_scalar.unwrap_or_else(null)),
    ]))
}

fn immediate_reading(operand: &x86_decode::Operand) -> Option<ImmReading> {
    let component = operand
        .components
        .iter()
        .find(|component| component.kind == "immediate")?;
    let text = component.value.as_deref()?;
    let hex_part = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let value = u64::from_str_radix(hex_part, 16).ok()?;
    let bit_width = component.bit_width.unwrap_or(64).clamp(1, 64);
    Some(ImmReading { value, bit_width })
}

fn sign_extend(reading: &ImmReading) -> String {
    let shift = 64 - reading.bit_width;
    let signed = ((reading.value << shift) as i64) >> shift;
    signed.to_string()
}

fn scalar_hits(scalar: i128, mask: Option<u64>, reading: &ImmReading) -> bool {
    let shift = 64 - reading.bit_width;
    let signed = ((reading.value << shift) as i64) >> shift;
    let left: i128 = signed.into();
    if let Some(mask) = mask {
        let mask = mask as i128;
        (left & mask) == (scalar & mask)
    } else if scalar < 0 {
        left == scalar
    } else {
        // An unsigned reading matches the operand's own value.
        reading.value as i128 == scalar
    }
}

// ----------------------------------------------------------------------
// The bounded regex engine: literals, dot, character classes with ranges
// and negation, the \d \w \s families and their negations, anchors,
// groups, alternation, and the greedy quantifiers * + ? with counted
// bounds {n} {n,} {n,m}. Case-insensitive search folds one character at a
// time, the upstream simple-case-folding rule.
// ----------------------------------------------------------------------

#[derive(Clone)]
enum Pat {
    Empty,
    Char(char),
    Dot,
    Class { items: Vec<ClassItem>, neg: bool },
    Concat(Vec<Pat>),
    Alt(Vec<Pat>),
    Repeat { pat: Box<Pat>, min: usize, max: Option<usize> },
    StartLine,
    EndLine,
}

#[derive(Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
}

struct Compiled {
    root: Pat,
}

fn compile(pattern: &str) -> Result<Compiled, String> {
    let chars: Vec<char> = pattern.chars().collect();
    let (root, end) = parse_alt(&chars, 0)?;
    if end != chars.len() {
        return Err(format!("trailing regex text at {end}"));
    }
    Ok(Compiled { root })
}

fn parse_alt(chars: &[char], at: usize) -> Result<(Pat, usize), String> {
    let (first, mut cursor) = parse_concat(chars, at)?;
    let mut branches = vec![first];
    loop {
        if chars.get(cursor) == Some(&'|') {
            let (branch, next) = parse_concat(chars, cursor + 1)?;
            branches.push(branch);
            cursor = next;
        } else {
            break;
        }
    }
    if branches.len() == 1 {
        return Ok((branches.pop().unwrap(), cursor));
    }
    Ok((Pat::Alt(branches), cursor))
}

fn parse_concat(chars: &[char], at: usize) -> Result<(Pat, usize), String> {
    let mut items: Vec<Pat> = Vec::new();
    let mut cursor = at;
    loop {
        if cursor >= chars.len() {
            break;
        }
        match chars[cursor] {
            '|' | ')' => break,
            _ => {}
        }
        let (atom, next) = parse_atom(chars, cursor)?;
        let (atom, next) = apply_quantifier(chars, next, atom)?;
        items.push(atom);
        cursor = next;
    }
    if items.is_empty() {
        return Ok((Pat::Empty, cursor));
    }
    if items.len() == 1 {
        return Ok((items.pop().unwrap(), cursor));
    }
    Ok((Pat::Concat(items), cursor))
}

fn apply_quantifier(chars: &[char], at: usize, atom: Pat) -> Result<(Pat, usize), String> {
    let Some(&ch) = chars.get(at) else {
        return Ok((atom, at));
    };
    let (min, max, next) = match ch {
        '*' => (0usize, None, at + 1),
        '+' => (1usize, None, at + 1),
        '?' => (0usize, Some(1usize), at + 1),
        '{' => {
            let mut scan = at + 1;
            let mut low = String::new();
            while chars.get(scan).is_some_and(|c| c.is_ascii_digit()) {
                low.push(chars[scan]);
                scan += 1;
            }
            if chars.get(scan) == Some(&',') {
                scan += 1;
                let mut high = String::new();
                while chars.get(scan).is_some_and(|c| c.is_ascii_digit()) {
                    high.push(chars[scan]);
                    scan += 1;
                }
                if chars.get(scan) != Some(&'}') {
                    return Ok((atom, at));
                }
                let min = low
                    .parse::<usize>()
                    .map_err(|_| "counted repetition overflow".to_string())?;
                let max = if high.is_empty() {
                    None
                } else {
                    Some(
                        high.parse::<usize>()
                            .map_err(|_| "counted repetition overflow".to_string())?,
                    )
                };
                (min, max, scan + 1)
            } else if chars.get(scan) == Some(&'}') && !low.is_empty() {
                let min = low
                    .parse::<usize>()
                    .map_err(|_| "counted repetition overflow".to_string())?;
                (min, Some(min), scan + 1)
            } else {
                return Ok((atom, at));
            }
        }
        _ => return Ok((atom, at)),
    };
    // One trailing lazy marker is accepted and treated as greedy.
    let next = if chars.get(next) == Some(&'?') {
        next + 1
    } else {
        next
    };
    Ok((
        Pat::Repeat {
            pat: Box::new(atom),
            min,
            max,
        },
        next,
    ))
}

fn parse_atom(chars: &[char], at: usize) -> Result<(Pat, usize), String> {
    let Some(&ch) = chars.get(at) else {
        return Ok((Pat::Empty, at));
    };
    match ch {
        '(' => {
            let mut cursor = at + 1;
            // A non-capturing marker is accepted and ignored.
            if chars.get(cursor) == Some(&'?') {
                cursor += 1;
                if chars.get(cursor) == Some(&':') {
                    cursor += 1;
                }
            }
            let (inner, next) = parse_alt(chars, cursor)?;
            if chars.get(next) != Some(&')') {
                return Err("unbalanced group".into());
            }
            Ok((inner, next + 1))
        }
        ')' => Ok((Pat::Empty, at)),
        '[' => parse_class(chars, at),
        '.' => Ok((Pat::Dot, at + 1)),
        '^' => Ok((Pat::StartLine, at + 1)),
        '$' => Ok((Pat::EndLine, at + 1)),
        '\\' => {
            let Some(&escaped) = chars.get(at + 1) else {
                return Err("trailing backslash".into());
            };
            let pat = match escaped {
                'd' => Pat::Class {
                    items: vec![ClassItem::Digit(false)],
                    neg: false,
                },
                'D' => Pat::Class {
                    items: vec![ClassItem::Digit(true)],
                    neg: false,
                },
                'w' => Pat::Class {
                    items: vec![ClassItem::Word(false)],
                    neg: false,
                },
                'W' => Pat::Class {
                    items: vec![ClassItem::Word(true)],
                    neg: false,
                },
                's' => Pat::Class {
                    items: vec![ClassItem::Space(false)],
                    neg: false,
                },
                'S' => Pat::Class {
                    items: vec![ClassItem::Space(true)],
                    neg: false,
                },
                other => Pat::Char(other),
            };
            Ok((pat, at + 2))
        }
        '*' | '+' | '?' => Err(format!("dangling quantifier {ch}")),
        _ => Ok((Pat::Char(ch), at + 1)),
    }
}

fn parse_class(chars: &[char], at: usize) -> Result<(Pat, usize), String> {
    let mut cursor = at + 1;
    let neg = chars.get(cursor) == Some(&'^');
    if neg {
        cursor += 1;
    }
    let mut items: Vec<ClassItem> = Vec::new();
    let mut first = true;
    loop {
        let Some(&ch) = chars.get(cursor) else {
            return Err("unbalanced character class".into());
        };
        if ch == ']' && !first {
            return Ok((Pat::Class { items, neg }, cursor + 1));
        }
        first = false;
        let (item, next) = if ch == '\\' {
            let Some(&escaped) = chars.get(cursor + 1) else {
                return Err("trailing backslash in class".into());
            };
            let item = match escaped {
                'd' => ClassItem::Digit(false),
                'D' => ClassItem::Digit(true),
                'w' => ClassItem::Word(false),
                'W' => ClassItem::Word(true),
                's' => ClassItem::Space(false),
                'S' => ClassItem::Space(true),
                other => ClassItem::Single(other),
            };
            (item, cursor + 2)
        } else {
            (ClassItem::Single(ch), cursor + 1)
        };
        // A range: a dash followed by another character closes a-b.
        if chars.get(next) == Some(&'-') && chars.get(next + 1).is_some_and(|c| *c != ']') {
            let end = chars[next + 1];
            let ClassItem::Single(low) = item else {
                return Err("class range start must be a literal".into());
            };
            items.push(ClassItem::Range(low, end));
            cursor = next + 2;
        } else {
            items.push(item);
            cursor = next;
        }
    }
}

fn class_hits(items: &[ClassItem], neg: bool, ch: char) -> bool {
    let mut hit = false;
    for item in items {
        let within = match item {
            ClassItem::Single(value) => *value == ch,
            ClassItem::Range(low, high) => *low <= ch && ch <= *high,
            ClassItem::Digit(negated) => ch.is_ascii_digit() != *negated,
            ClassItem::Word(negated) => (ch.is_alphanumeric() || ch == '_') != *negated,
            ClassItem::Space(negated) => ch.is_whitespace() != *negated,
        };
        if within {
            hit = true;
            break;
        }
    }
    hit != neg
}

/// Match one pattern node from `from`, continuing with `k` at the node's
/// end position. The continuation is what makes repeats composable.
fn m(
    pat: &Pat,
    chars: &[char],
    from: usize,
    case_sensitive: bool,
    k: &dyn Fn(usize, &[char], bool) -> Option<usize>,
) -> Option<usize> {
    match pat {
        Pat::Empty => k(from, chars, case_sensitive),
        Pat::Char(value) => {
            let target = chars.get(from)?;
            if fold_char(*target, case_sensitive) == fold_char(*value, case_sensitive) {
                k(from + 1, chars, case_sensitive)
            } else {
                None
            }
        }
        Pat::Dot => {
            if from < chars.len() && chars[from] != '\n' {
                k(from + 1, chars, case_sensitive)
            } else {
                None
            }
        }
        Pat::Class { items, neg } => {
            let ch = *chars.get(from)?;
            let folded = fold_char(ch, false);
            if class_hits(items, *neg, ch) || (!case_sensitive && class_hits(items, *neg, folded)) {
                k(from + 1, chars, case_sensitive)
            } else {
                None
            }
        }
        Pat::StartLine => {
            if from == 0 {
                k(from, chars, case_sensitive)
            } else {
                None
            }
        }
        Pat::EndLine => {
            if from == chars.len() || (from + 1 == chars.len() && chars[from] == '\n') {
                k(from, chars, case_sensitive)
            } else {
                None
            }
        }
        Pat::Concat(items) => m_concat(items, 0, chars, from, case_sensitive, k),
        Pat::Alt(branches) => branches
            .iter()
            .find_map(|branch| m(branch, chars, from, case_sensitive, k)),
        Pat::Repeat { pat: inner, min, max } => {
            m_rep(inner, *min, *max, chars, from, case_sensitive, 0, k)
        }
    }
}

fn m_concat(
    items: &[Pat],
    at: usize,
    chars: &[char],
    from: usize,
    case_sensitive: bool,
    k: &dyn Fn(usize, &[char], bool) -> Option<usize>,
) -> Option<usize> {
    if at == items.len() {
        return k(from, chars, case_sensitive);
    }
    let tail_at = at + 1;
    m(&items[at], chars, from, case_sensitive, &|end, rest, cs| {
        m_concat(items, tail_at, rest, end, cs, k)
    })
}

fn m_rep(
    inner: &Pat,
    min: usize,
    max: Option<usize>,
    chars: &[char],
    from: usize,
    case_sensitive: bool,
    count: usize,
    k: &dyn Fn(usize, &[char], bool) -> Option<usize>,
) -> Option<usize> {
    let below_max = max.map_or(true, |limit| count < limit);
    if below_max {
        if let Some(end) = m(inner, chars, from, case_sensitive, &|pos, rest, cs| {
            m_rep(inner, min, max, rest, pos, cs, count + 1, k)
        }) {
            // A zero-width copy would loop forever; stop adding copies.
            if end > from {
                return Some(end);
            }
        }
    }
    if count >= min {
        return k(from, chars, case_sensitive);
    }
    None
}

/// Search: the first start position whose pattern matches.
fn regex_matches(compiled: &Compiled, chars: &[char], case_sensitive: bool) -> Option<usize> {
    let mut start = 0;
    while start <= chars.len() {
        if m(&compiled.root, chars, start, case_sensitive, &|end, _rest, _cs| {
            Some(end)
        })
        .is_some()
        {
            return Some(start);
        }
        start += 1;
    }
    None
}

#[cfg(test)]
pub(crate) fn build_test_elf64_x86_64(code: &[u8]) -> Vec<u8> {
    let text_off = 0x1000usize;
    let text_vaddr = 0x401000u64;
    let shstr = b"\0.text\0.shstrtab\0";
    let shstr_off = text_off + ((code.len() + 15) & !15);
    let sh_off = (shstr_off + shstr.len() + 7) & !7;
    let total = sh_off + 3 * 64;
    let mut out = vec![0u8; total];

    // ELF64 header
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // 64-bit
    out[5] = 1; // little-endian
    out[6] = 1; // version
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&text_vaddr.to_le_bytes()); // e_entry
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes()); // e_shoff
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    out[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
    out[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

    // Program header PT_LOAD
    let ph = 64usize;
    out[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    out[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    out[ph + 8..ph + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
    out[ph + 16..ph + 24].copy_from_slice(&text_vaddr.to_le_bytes());
    out[ph + 24..ph + 32].copy_from_slice(&text_vaddr.to_le_bytes());
    out[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    out[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    out[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // Code and .shstrtab
    out[text_off..text_off + code.len()].copy_from_slice(code);
    out[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);

    // Section 1: .text
    let s1 = sh_off + 64;
    out[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // name ".text"
    out[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    out[s1 + 8..s1 + 16].copy_from_slice(&6u64.to_le_bytes()); // SHF_ALLOC|SHF_EXECINSTR
    out[s1 + 16..s1 + 24].copy_from_slice(&text_vaddr.to_le_bytes());
    out[s1 + 24..s1 + 32].copy_from_slice(&(text_off as u64).to_le_bytes());
    out[s1 + 32..s1 + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());

    // Section 2: .shstrtab
    let s2 = sh_off + 128;
    out[s2..s2 + 4].copy_from_slice(&7u32.to_le_bytes()); // name ".shstrtab"
    out[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    out[s2 + 24..s2 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
    out[s2 + 32..s2 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_instructions_finds_mnemonic_and_scalar_in_elf64_fixture() {
        let dir = crate::root_hygiene::test_fixture_root("c81-search-insns");
        let elf_path = dir.join("probe.elf");
        // mov eax, 0x5a827999; cpuid; ret
        let code = [0xb8, 0x99, 0x79, 0x82, 0x5a, 0x0f, 0xa2, 0xc3];
        std::fs::write(&elf_path, build_test_elf64_x86_64(&code)).expect("write elf");

        let by_scalar = super::super::call(
            "search_instructions",
            &obj(vec![
                ("path", s(elf_path.to_str().unwrap())),
                ("scalar", s("0x5a827999")),
            ]),
        )
        .expect("scalar search");
        let matches = by_scalar.get("matches").unwrap().array().unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].get("address").unwrap().text().unwrap(), "0x401000");

        let by_mnem = super::super::call(
            "search_instructions",
            &obj(vec![
                ("path", s(elf_path.to_str().unwrap())),
                ("mnemonic", s("cpuid")),
            ]),
        )
        .expect("mnemonic search");
        let m2 = by_mnem.get("matches").unwrap().array().unwrap();
        assert_eq!(m2.len(), 1);
        assert_eq!(m2[0].get("address").unwrap().text().unwrap(), "0x401005");
    }
}