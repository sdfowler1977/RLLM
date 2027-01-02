//! Frame headers, the block loop and the per-frame state of RFC 8878.
//!
//! A frame begins with a magic number and a frame header that describes the
//! window it may reach back into, the size of its content and the dictionary
//! it uses. The frame then carries blocks, and it may end with a checksum of
//! the content it produced.

use super::blocks::{append_limited, decode_compressed};
use super::checksum::xxh64;
use super::literals::Huffman;
use super::sequences::Fse;

/// The magic number that opens a Zstandard frame.
const FRAME_MAGIC: u32 = 0xfd2f_b528;
/// The magic number prefix of a skippable frame.
const SKIPPABLE_MAGIC: u32 = 0x184d_2a50;
/// The magic number that opens a dictionary of the standard format.
const DICTIONARY_MAGIC: u32 = 0xec30_a437;
/// The largest block a frame may carry.
const BLOCK_MAXIMUM: u64 = 128 * 1024;

/// The ceilings and the inputs one decode runs under.
pub(super) struct Options<'a> {
    /// The largest window a frame may declare.
    pub(super) window_limit: usize,
    /// The largest number of bytes the whole decode may produce.
    pub(super) output_limit: usize,
    /// The largest number of frames the input may carry.
    pub(super) frame_limit: usize,
    /// The dictionary a frame that declares one may use.
    pub(super) dictionary: Option<&'a [u8]>,
    /// A hook the caller may run to cancel a long decode.
    pub(super) tick: Option<&'a mut dyn FnMut() -> Result<(), String>>,
}

/// What to do with bytes that follow the last complete frame.
pub(crate) enum Tail {
    /// They are an error.
    Exact,
    /// They end the decode.
    Lenient,
}

/// The bytes a decode produced and the input it consumed.
pub(crate) struct Decoded {
    pub(crate) bytes: Vec<u8>,
    pub(crate) consumed: usize,
}

/// The state a frame carries from one block to the next: the Huffman tree and
/// the three sequence tables of the previous block, and the three previous
/// offsets a match may repeat.
#[derive(Clone)]
pub(super) struct FrameState {
    pub(super) huffman: Option<Huffman>,
    pub(super) ll: Option<Fse>,
    pub(super) of: Option<Fse>,
    pub(super) ml: Option<Fse>,
    pub(super) repeats: [usize; 3],
}

impl FrameState {
    fn new() -> Self {
        Self { huffman: None, ll: None, of: None, ml: None, repeats: [1, 4, 8] }
    }
}

/// A dictionary a frame may use.
struct Dictionary<'a> {
    id: Option<u32>,
    content: &'a [u8],
    state: FrameState,
}

/// Read a dictionary.
///
/// A dictionary of the standard format carries a magic number, its own
/// identifier, the tables the first frame of a sequence may reuse, the three
/// previous offsets and the content the matches may reach. Any other content
/// is raw dictionary content.
fn parse_dictionary(dictionary: &[u8]) -> Result<Dictionary<'_>, String> {
    if dictionary.len() >= 4
        && u32::from_le_bytes(
            dictionary[..4].try_into().map_err(|_| "Zstandard dictionary magic is truncated")?,
        ) == DICTIONARY_MAGIC
    {
        if dictionary.len() < 8 {
            return Err("standard Zstandard dictionary header is truncated".into());
        }
        let id = u32::from_le_bytes(
            dictionary[4..8].try_into().map_err(|_| "Zstandard dictionary ID is truncated")?,
        );
        let mut at = 8usize;
        let (huffman, used) = super::literals::read_huffman_tree(&dictionary[at..])?;
        at = at.checked_add(used).ok_or("Zstandard dictionary table extent overflows")?;
        let (of, used) = super::sequences::read_fse_table(&dictionary[at..], 31, 8)?;
        at = at.checked_add(used).ok_or("Zstandard dictionary table extent overflows")?;
        let (ml, used) = super::sequences::read_fse_table(&dictionary[at..], 52, 9)?;
        at = at.checked_add(used).ok_or("Zstandard dictionary table extent overflows")?;
        let (ll, used) = super::sequences::read_fse_table(&dictionary[at..], 35, 9)?;
        at = at.checked_add(used).ok_or("Zstandard dictionary table extent overflows")?;
        let repeats_end = at.checked_add(12).ok_or("Zstandard dictionary repeat-offset extent overflows")?;
        let repeats_bytes = dictionary.get(at..repeats_end).ok_or("Zstandard dictionary repeat offsets are truncated")?;
        let mut repeats = [0usize; 3];
        for (index, chunk) in repeats_bytes.chunks_exact(4).enumerate() {
            repeats[index] = u32::from_le_bytes(
                chunk.try_into().map_err(|_| "Zstandard dictionary repeat offset is truncated")?,
            ) as usize;
        }
        let content = dictionary.get(repeats_end..).ok_or("Zstandard dictionary content is truncated")?;
        if repeats.iter().any(|offset| *offset == 0 || *offset > content.len()) {
            return Err("Zstandard dictionary repeat offset is outside its content".into());
        }
        let mut state = FrameState::new();
        state.huffman = Some(huffman);
        state.of = Some(of);
        state.ml = Some(ml);
        state.ll = Some(ll);
        state.repeats = repeats;
        Ok(Dictionary { id: Some(id), content, state })
    } else {
        if dictionary.len() < 8 {
            return Err("raw Zstandard dictionary content must contain at least 8 bytes".into());
        }
        Ok(Dictionary { id: None, content: dictionary, state: FrameState::new() })
    }
}

/// Decode the frames of `data`.
///
/// A skippable frame carries no content and is stepped over. Every other
/// frame is decoded, and a frame that declares a content checksum has that
/// checksum verified against the bytes it produced.
pub(super) fn decode_frames(data: &[u8], options: &mut Options<'_>, tail: Tail) -> Result<Decoded, String> {
    let dictionary = options.dictionary.map(parse_dictionary).transpose()?;
    let mut output: Vec<u8> = Vec::new();
    let mut at = 0usize;
    let mut frames = 0usize;
    let mut tick = options.tick.take();
    while at < data.len() {
        if let Some(hook) = tick.as_mut() {
            (**hook)()?;
        }
        if data.len() - at < 4 {
            if matches!(tail, Tail::Lenient) && frames > 0 {
                break;
            }
            return Err("Zstandard frame header is truncated".into());
        }
        let magic = u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
        if magic & 0xffff_fff0 == SKIPPABLE_MAGIC {
            at += 4;
            let size = read_u32(data, &mut at)? as usize;
            skip(data, &mut at, size)?;
            frames += 1;
            if frames > options.frame_limit {
                return Err("Zstandard frame count exceeds its processing limit".into());
            }
            continue;
        }
        if magic != FRAME_MAGIC {
            if matches!(tail, Tail::Lenient) && frames > 0 {
                break;
            }
            return Err("invalid Zstandard frame magic number".into());
        }
        at += 4;
        let descriptor = read_byte(data, &mut at)?;
        if descriptor & 8 != 0 {
            return Err("Zstandard frame uses a reserved header bit".into());
        }
        let single = descriptor & 0x20 != 0;
        let checksum = descriptor & 4 != 0;
        let dict_flag = (descriptor & 3) as usize;
        let size_flag = (descriptor >> 6) as usize;
        let window = if single {
            0
        } else {
            let value = read_byte(data, &mut at)? as u64;
            let base = 1u64
                .checked_shl((10 + (value >> 3)) as u32)
                .ok_or("Zstandard window size overflows")?;
            base.checked_add(
                (base >> 3).checked_mul(value & 7).ok_or("Zstandard window size overflows")?,
            )
            .ok_or("Zstandard window size overflows")?
        };
        let dict_bytes = [0usize, 1, 2, 4][dict_flag];
        let frame_dictionary_id = if dict_bytes > 0 { read_le(data, &mut at, dict_bytes)? as u32 } else { 0 };
        if frame_dictionary_id != 0 {
            let supplied = dictionary
                .as_ref()
                .ok_or("Zstandard frame requires a dictionary, but none was provided")?;
            if supplied.id != Some(frame_dictionary_id) {
                return Err(format!(
                    "Zstandard frame requires dictionary ID {frame_dictionary_id}, but the supplied dictionary does not match"
                ));
            }
        }
        let size_bytes = match (size_flag, single) {
            (0, true) => 1,
            (0, false) => 0,
            (1, _) => 2,
            (2, _) => 4,
            _ => 8,
        };
        let content_size = if size_bytes == 0 {
            None
        } else {
            let raw = read_le(data, &mut at, size_bytes)?;
            Some(if size_bytes == 2 { raw + 256 } else { raw })
        };
        // A frame that carries its content in one segment declares no window:
        // RFC 8878 sets the window of such a frame to its content size, which
        // the output budget bounds below. The window a frame declares is the
        // one the decoder's window allowance governs.
        if !single && window > options.window_limit as u64 {
            return Err(format!(
                "Zstandard frame window of {window} bytes exceeds the {}-byte decoder limit",
                options.window_limit
            ));
        }
        let frame_window = if single { content_size.unwrap_or(0) } else { window };
        let frame_limit = options.output_limit.saturating_sub(output.len());
        if let Some(size) = content_size {
            if size > frame_limit as u64 {
                return Err(format!(
                    "Zstandard frame content size {size} exceeds the remaining {frame_limit} bytes"
                ));
            }
        }
        let block_max = frame_window.min(BLOCK_MAXIMUM).max(1) as usize;
        let mut state = dictionary
            .as_ref()
            .map(|value| value.state.clone())
            .unwrap_or_else(FrameState::new);
        let dict_content = dictionary.as_ref().map_or(&[][..], |value| value.content);
        let mut frame_output: Vec<u8> = Vec::new();
        let mut last = false;
        while !last {
            if let Some(hook) = tick.as_mut() {
                (**hook)()?;
            }
            let header = read_le(data, &mut at, 3)? as u32;
            last = header & 1 != 0;
            let kind = (header >> 1) & 3;
            let size = (header >> 3) as usize;
            if size > block_max {
                return Err(format!("Zstandard block size {size} exceeds the frame limit {block_max}"));
            }
            let before = frame_output.len();
            match kind {
                0 => {
                    let bytes = take(data, &mut at, size)?;
                    append_limited(&mut frame_output, bytes, frame_limit)?;
                }
                1 => {
                    let byte = read_byte(data, &mut at)?;
                    let end = frame_output.len().checked_add(size).ok_or("Zstandard output size overflows")?;
                    if end > frame_limit {
                        return Err(format!("Zstandard frame decoded to more than {frame_limit} bytes"));
                    }
                    frame_output.resize(end, byte);
                }
                2 => {
                    let bytes = take(data, &mut at, size)?;
                    decode_compressed(
                        bytes,
                        &mut state,
                        &mut frame_output,
                        dict_content,
                        frame_window,
                        block_max,
                        frame_limit,
                        &mut tick,
                    )?;
                }
                _ => return Err("Zstandard block uses a reserved type".into()),
            }
            if frame_output.len() - before > block_max {
                return Err("Zstandard block expands beyond the frame block limit".into());
            }
        }
        let frame_size = frame_output.len();
        if let Some(size) = content_size {
            if frame_size as u64 != size {
                return Err(format!("Zstandard frame decoded to {frame_size} bytes, expected {size}"));
            }
        }
        if checksum {
            let stored = read_u32(data, &mut at)?;
            if stored != xxh64(&frame_output) as u32 {
                return Err("Zstandard content checksum mismatch".into());
            }
        }
        append_limited(&mut output, &frame_output, options.output_limit)?;
        frames += 1;
        if frames > options.frame_limit {
            return Err("Zstandard frame count exceeds its processing limit".into());
        }
    }
    Ok(Decoded { bytes: output, consumed: at })
}

/// Take `count` bytes from `data` at `at`.
fn take<'a>(data: &'a [u8], at: &mut usize, count: usize) -> Result<&'a [u8], String> {
    let end = (*at).checked_add(count).ok_or("Zstandard input extent overflows")?;
    let result = data.get(*at..end).ok_or("Zstandard input is truncated")?;
    *at = end;
    Ok(result)
}

/// Step over `count` bytes at `at`.
fn skip(data: &[u8], at: &mut usize, count: usize) -> Result<(), String> {
    take(data, at, count).map(|_| ())
}

/// Read one byte at `at`.
fn read_byte(data: &[u8], at: &mut usize) -> Result<u8, String> {
    Ok(take(data, at, 1)?[0])
}

/// Read four little-endian bytes at `at`.
fn read_u32(data: &[u8], at: &mut usize) -> Result<u32, String> {
    let bytes = take(data, at, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read `count` little-endian bytes at `at` as one number.
fn read_le(data: &[u8], at: &mut usize, count: usize) -> Result<u64, String> {
    let bytes = take(data, at, count)?;
    let mut value = 0u64;
    for (index, byte) in bytes.iter().enumerate() {
        value |= (*byte as u64) << (index * 8);
    }
    Ok(value)
}
