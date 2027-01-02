//! FSE decoding and the sequence section of a compressed block.
//!
//! RFC 8878 codes the sequences of a block with three finite state entropy
//! tables: one for literal lengths, one for match lengths and one for offsets.
//! Each table is either predefined, carried by the block as an RLE symbol,
//! carried by the block as a table description, or reused from the previous
//! block.

use super::bits::ReverseBits;
use super::frame::FrameState;

/// A finite state entropy table. `log` is the accuracy log of the table and
/// `entries` holds one transition per state.
#[derive(Clone)]
pub(super) struct Fse {
    pub(super) log: u8,
    entries: Vec<FseEntry>,
}

impl Fse {
    /// The transition a state carries.
    pub(super) fn entry(&self, state: usize) -> Result<&FseEntry, String> {
        self.entries.get(state).ok_or_else(|| "invalid Zstandard FSE state".to_string())
    }
}

/// One state of a finite state entropy table: the symbol it produces, the
/// number of bits the next state adds, and the base the next state is built on.
#[derive(Clone)]
pub(super) struct FseEntry {
    pub(super) symbol: u8,
    pub(super) bits: u8,
    pub(super) base: usize,
}

/// The predefined literal length distribution of RFC 8878.
fn ll_distribution() -> Vec<i16> {
    vec![4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1]
}

/// The predefined match length distribution of RFC 8878.
fn ml_distribution() -> Vec<i16> {
    vec![1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1]
}

/// The predefined offset distribution of RFC 8878.
fn of_distribution() -> Vec<i16> {
    vec![1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1]
}

/// The base value and extra bit count of a literal length code.
fn literal_length(code: usize) -> Result<(usize, u8), String> {
    if code <= 15 {
        return Ok((code, 0));
    }
    let (base, bits) = match code {
        16 => (16, 1),
        17 => (18, 1),
        18 => (20, 1),
        19 => (22, 1),
        20 => (24, 2),
        21 => (28, 2),
        22 => (32, 3),
        23 => (40, 3),
        24 => (48, 4),
        25 => (64, 6),
        26 => (128, 7),
        27 => (256, 8),
        28 => (512, 9),
        29 => (1024, 10),
        30 => (2048, 11),
        31 => (4096, 12),
        32 => (8192, 13),
        33 => (16384, 14),
        34 => (32768, 15),
        35 => (65536, 16),
        _ => return Err("Zstandard literal length code is out of range".into()),
    };
    Ok((base, bits))
}

/// The base value and extra bit count of a match length code.
fn match_length(code: usize) -> Result<(usize, u8), String> {
    if code <= 31 {
        return Ok((code + 3, 0));
    }
    let (base, bits) = match code {
        32 => (35, 1),
        33 => (37, 1),
        34 => (39, 1),
        35 => (41, 1),
        36 => (43, 2),
        37 => (47, 2),
        38 => (51, 3),
        39 => (59, 3),
        40 => (67, 4),
        41 => (83, 4),
        42 => (99, 5),
        43 => (131, 7),
        44 => (259, 8),
        45 => (515, 9),
        46 => (1027, 10),
        47 => (2051, 11),
        48 => (4099, 12),
        49 => (8195, 13),
        50 => (16387, 14),
        51 => (32771, 15),
        52 => (65539, 16),
        _ => return Err("Zstandard match length code is out of range".into()),
    };
    Ok((base, bits))
}

/// Read the table description of a finite state entropy table.
///
/// The description is a forward bitstream that carries the accuracy log and
/// then the normalized probability of every symbol, with runs of unused
/// symbols encoded in two-bit groups.
pub(super) fn read_fse_table(data: &[u8], max_symbol: usize, max_log: u8) -> Result<(Fse, usize), String> {
    let mut bits = super::bits::ForwardBits::new(data);
    let log = (bits.read(4)? + 5) as u8;
    if log < 5 || log > max_log {
        return Err("Zstandard FSE accuracy log is out of range".into());
    }
    let size = 1usize << log;
    let mut normalized = Vec::new();
    let mut probability_total = 0usize;
    while probability_total < size {
        if normalized.len() > max_symbol {
            return Err("Zstandard FSE table has too many symbols".into());
        }
        let max_remaining = size - probability_total + 1;
        let field_bits = (usize::BITS - max_remaining.leading_zeros()) as u8;
        if field_bits == 0 || field_bits > log + 1 {
            return Err("invalid Zstandard FSE probability width".into());
        }
        let unchecked = bits.read(field_bits)?;
        let low_threshold = ((1usize << field_bits) - 1)
            .checked_sub(max_remaining)
            .ok_or("invalid Zstandard FSE probability range")?;
        let mask = (1usize << (field_bits - 1)) - 1;
        let small = unchecked & mask;
        let value = if small < low_threshold {
            // The short form spends one bit less than the long form.
            bits.rewind(1)?;
            small
        } else if unchecked > mask {
            unchecked.checked_sub(low_threshold).ok_or("invalid Zstandard FSE probability")?
        } else {
            unchecked
        };
        let probability = value as isize - 1;
        let amount = probability.unsigned_abs();
        if probability < -1 || amount > size - probability_total {
            return Err("invalid Zstandard FSE probability total".into());
        }
        normalized.push(probability as i16);
        probability_total += amount;
        if probability == 0 {
            loop {
                let run = bits.read(2)?;
                for _ in 0..run {
                    if normalized.len() > max_symbol {
                        return Err("Zstandard FSE zero run exceeds the symbol range".into());
                    }
                    normalized.push(0);
                }
                if run != 3 {
                    break;
                }
            }
        }
    }
    if normalized.is_empty() || normalized.len() > max_symbol + 1 {
        return Err("invalid Zstandard FSE table description".into());
    }
    let used = bits.byte_len();
    Ok((build_fse(&normalized, log)?, used))
}

/// Build the decoding table of a finite state entropy table from the
/// normalized probability of every symbol.
fn build_fse(normalized: &[i16], log: u8) -> Result<Fse, String> {
    if log == 0 {
        if normalized.len() != 1 || normalized[0] < 0 {
            return Err("invalid single-symbol Zstandard FSE table".into());
        }
        return Ok(Fse {
            log,
            entries: vec![FseEntry { symbol: normalized[0] as u8, bits: 0, base: 0 }],
        });
    }
    if !(5..=9).contains(&log) || normalized.is_empty() {
        return Err("invalid Zstandard FSE table dimensions".into());
    }
    let size = 1usize << log;
    let mut total = 0usize;
    let mut cells = vec![usize::MAX; size];
    let mut high = size - 1;
    for (symbol, &count) in normalized.iter().enumerate() {
        if count < -1 {
            return Err("invalid Zstandard normalized probability".into());
        }
        let amount = if count == -1 { 1 } else { count as usize };
        total = total.checked_add(amount).ok_or("Zstandard FSE probability sum overflows")?;
        if count == -1 {
            if high == usize::MAX {
                return Err("invalid Zstandard FSE low-probability states".into());
            }
            cells[high] = symbol;
            high = if high == 0 { usize::MAX } else { high - 1 };
        }
    }
    if total != size {
        return Err("Zstandard FSE probabilities do not fill the table".into());
    }
    // Spread the symbols over the state space with the step of the format.
    let step = (size >> 1) + (size >> 3) + 3;
    let mask = size - 1;
    let mut position = 0usize;
    for (symbol, &count) in normalized.iter().enumerate() {
        if count <= 0 {
            continue;
        }
        for _ in 0..count as usize {
            while high != usize::MAX && position > high {
                position = (position + step) & mask;
            }
            if cells[position] != usize::MAX {
                return Err("Zstandard FSE symbol spread collided".into());
            }
            cells[position] = symbol;
            position = (position + step) & mask;
        }
    }
    if cells.iter().any(|&entry| entry == usize::MAX) {
        return Err("Zstandard FSE table has unassigned states".into());
    }
    // The states of one symbol are handed out in the order the spread
    // produced them, which fixes the baseline and the width of each state.
    let mut next = normalized
        .iter()
        .map(|&count| if count == -1 { 1 } else { count.max(0) as usize })
        .collect::<Vec<_>>();
    let mut entries = Vec::with_capacity(size);
    for symbol in cells {
        let next_state = *next.get(symbol).ok_or("invalid Zstandard FSE symbol")?;
        if next_state == 0 {
            return Err("invalid Zstandard FSE state count".into());
        }
        next[symbol] = next_state + 1;
        let high_bit = (usize::BITS - 1 - next_state.leading_zeros()) as u8;
        let bits = log.checked_sub(high_bit).ok_or("invalid Zstandard FSE state width")?;
        let base = next_state
            .checked_shl(bits as u32)
            .and_then(|value| value.checked_sub(size))
            .ok_or("invalid Zstandard FSE transition")?;
        entries.push(FseEntry { symbol: symbol as u8, bits, base });
    }
    Ok(Fse { log, entries })
}

/// Choose the table a sequence field uses: predefined, a single repeated
/// symbol, a description carried by the block, or the previous block's table.
fn sequence_table(
    data: &[u8], at: &mut usize, mode: u8, predefined: &[i16], max_symbol: usize,
    max_log: u8, previous: Option<&Fse>,
) -> Result<Fse, String> {
    match mode {
        0 => build_fse(predefined, if max_symbol == 31 { 5 } else { 6 }),
        1 => {
            let symbol = *data.get(*at).ok_or("Zstandard RLE sequence symbol is truncated")?;
            *at = at.checked_add(1).ok_or("Zstandard RLE sequence symbol extent overflows")?;
            let symbol = symbol as usize;
            if symbol > max_symbol {
                return Err("Zstandard RLE sequence symbol is out of range".into());
            }
            Ok(Fse {
                log: 0,
                entries: vec![FseEntry { symbol: symbol as u8, bits: 0, base: 0 }],
            })
        }
        2 => {
            let (table, used) = read_fse_table(&data[*at..], max_symbol, max_log)?;
            *at = at.checked_add(used).ok_or("Zstandard FSE table extent overflows")?;
            Ok(table)
        }
        3 => previous.cloned().ok_or_else(|| "Zstandard repeat mode has no prior sequence table".into()),
        _ => Err("invalid Zstandard sequence mode".into()),
    }
}

/// Decode the sequences of a compressed block.
///
/// Each sequence is a literal length, an offset and a match length. The
/// offsets are the raw offset values of the format: the repeat codes that
/// select one of the three previous offsets are resolved by the caller,
/// which owns the repeat history of the frame.
pub(super) fn decode_sequences(data: &[u8], state: &mut FrameState) -> Result<Vec<(usize, usize, usize)>, String> {
    let first = *data.first().ok_or("Zstandard sequence header is truncated")?;
    let mut at = 1usize;
    let count = if first == 0 {
        if data.len() != 1 {
            return Err("Zstandard empty sequence section has trailing bytes".into());
        }
        return Ok(Vec::new());
    } else if first < 128 {
        first as usize
    } else if first < 255 {
        // The count takes two bytes: the low byte of the count follows the
        // first byte, and the compression modes follow the count.
        let low = *data.get(at).ok_or("Zstandard sequence header is truncated")? as usize;
        at += 1;
        (((first as usize) - 128) << 8) + low
    } else {
        let low = *data.get(at).ok_or("Zstandard sequence header is truncated")? as usize;
        let high = *data.get(at + 1).ok_or("Zstandard sequence header is truncated")? as usize;
        at += 2;
        low + (high << 8) + 0x7f00
    };
    let modes = *data.get(at).ok_or("Zstandard sequence header is truncated")?;
    at += 1;
    if modes & 3 != 0 {
        return Err("Zstandard sequence modes use reserved bits".into());
    }
    let ll_predefined = ll_distribution();
    let of_predefined = of_distribution();
    let ml_predefined = ml_distribution();
    let ll = sequence_table(data, &mut at, modes >> 6, &ll_predefined, 35, 9, state.ll.as_ref())?;
    let of = sequence_table(data, &mut at, (modes >> 4) & 3, &of_predefined, 31, 8, state.of.as_ref())?;
    let ml = sequence_table(data, &mut at, (modes >> 2) & 3, &ml_predefined, 52, 9, state.ml.as_ref())?;
    state.ll = Some(ll.clone());
    state.of = Some(of.clone());
    state.ml = Some(ml.clone());
    let mut bits = ReverseBits::new(&data[at..])?;
    let mut ll_state = bits.read(ll.log)?;
    let mut of_state = bits.read(of.log)?;
    let mut ml_state = bits.read(ml.log)?;
    let mut result = Vec::with_capacity(count);
    for index in 0..count {
        let ll_entry = ll.entry(ll_state)?;
        let of_entry = of.entry(of_state)?;
        let ml_entry = ml.entry(ml_state)?;
        let offset_code = of_entry.symbol as u32;
        if offset_code > 31 {
            return Err("Zstandard offset code exceeds the supported range".into());
        }
        let offset = (1usize << offset_code)
            .checked_add(bits.read(offset_code as u8)?)
            .ok_or("Zstandard offset value overflows")?;
        let (match_base, match_bits) = match_length(ml_entry.symbol as usize)?;
        let match_length = match_base.checked_add(bits.read(match_bits)?).ok_or("Zstandard match length overflows")?;
        let (literal_base, literal_bits) = literal_length(ll_entry.symbol as usize)?;
        let literal_length = literal_base
            .checked_add(bits.read(literal_bits)?)
            .ok_or("Zstandard literal length overflows")?;
        result.push((literal_length, offset, match_length));
        if index + 1 < count {
            ll_state = advance(&ll, ll_state, &mut bits)?;
            ml_state = advance(&ml, ml_state, &mut bits)?;
            of_state = advance(&of, of_state, &mut bits)?;
        }
    }
    if bits.remaining() != 0 {
        return Err("Zstandard sequence bitstream has unused bits".into());
    }
    Ok(result)
}

/// Move a state to the next one, reading the bits the transition adds.
fn advance(table: &Fse, state: usize, bits: &mut ReverseBits) -> Result<usize, String> {
    let entry = table.entry(state)?;
    entry.base
        .checked_add(bits.read(entry.bits)?)
        .ok_or_else(|| "Zstandard FSE state overflows".into())
}
