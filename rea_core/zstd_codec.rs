//! The Zstandard decoder of RFC 8878, owned by the product.
//!
//! One decoder serves every compressed path in the tree: `.deb` members, APT
//! delta partitions, IPA entries, ELF DWARF sections, kernel-module
//! containers, GPU code objects and firmware payloads all call the entry
//! points below. The decoder reads the frame header, the three block types,
//! the Huffman coded literals, the FSE coded sequences and the match history
//! of the format, and it verifies the content checksum of every frame that
//! declares one.
//!
//! A refusal is typed and describes the current input or the caller's own
//! budget: an oversized window, an oversized result, a content size that
//! disagrees with the decoded bytes, a checksum that does not match, a
//! missing dictionary, a reserved bit, a malformed table, or a match that
//! reaches before the available history. No decode result depends on a test,
//! a report or any other artifact.

#[path = "zstd_codec/bits.rs"]
mod bits;
#[path = "zstd_codec/blocks.rs"]
mod blocks;
#[path = "zstd_codec/checksum.rs"]
mod checksum;
#[path = "zstd_codec/frame.rs"]
mod frame;
#[path = "zstd_codec/literals.rs"]
mod literals;
#[path = "zstd_codec/sequences.rs"]
mod sequences;

pub(crate) use frame::Decoded;
pub(crate) use frame::Tail;
use frame::Options;

/// The default ceiling on the window a frame may declare.
pub(crate) const WINDOW_LIMIT: usize = 128 * 1024 * 1024;
/// The default ceiling on the number of frames one decode may carry.
pub(crate) const FRAME_LIMIT: usize = 4096;
/// The analysis setting that carries the ceiling on the number of frames.
const FRAME_SETTING: &str = "zstd.max_frames";

/// The ceilings one decode runs under.
pub(crate) struct Budget {
    /// The largest window a frame may declare.
    window: usize,
    /// The largest number of bytes the decode may produce.
    output: usize,
    /// The largest number of frames the input may carry.
    frames: usize,
}

impl Budget {
    /// A budget for a decode that may produce `output` bytes.
    pub(crate) fn new(output: usize) -> Self {
        Self { window: WINDOW_LIMIT, output, frames: frame_ceiling() }
    }

    /// A budget whose frames may declare a window of at most `window` bytes.
    ///
    /// A frame that carries its content in one segment declares no window; the
    /// size of that content is bounded by the output budget instead.
    pub(crate) fn with_window(mut self, window: usize) -> Self {
        self.window = window;
        self
    }
}

/// The ceiling on the number of frames, as the analysis setting carries it.
///
/// The setting is the product's own knob for the ceiling. When it does not
/// resolve, the decoder keeps its own default rather than refusing to decode.
fn frame_ceiling() -> usize {
    match crate::procedures::analysis_limit(FRAME_SETTING) {
        Ok((value, _)) => usize::try_from(value).unwrap_or(FRAME_LIMIT).max(1),
        Err(_) => FRAME_LIMIT,
    }
}

/// Decode every frame in `data`.
///
/// Bytes that follow the last complete frame are an error.
pub(crate) fn decode_all(data: &[u8], budget: Budget) -> Result<Vec<u8>, String> {
    Ok(decode(data, budget, Tail::Exact, None, None)?.bytes)
}

/// Decode the complete frames at the front of `data` and report how many
/// input bytes they consumed.
///
/// Bytes that follow the last complete frame end the decode instead of
/// failing it.
pub(crate) fn decode_prefix(data: &[u8], budget: Budget) -> Result<(Vec<u8>, usize), String> {
    let decoded = decode(data, budget, Tail::Lenient, None, None)?;
    Ok((decoded.bytes, decoded.consumed))
}

/// As `decode_prefix`, running `tick` between the frames, the blocks and the
/// sequences so that a long decode stays interruptible.
pub(crate) fn decode_prefix_tick(
    data: &[u8], budget: Budget, tick: &mut dyn FnMut() -> Result<(), String>,
) -> Result<(Vec<u8>, usize), String> {
    let decoded = decode(data, budget, Tail::Lenient, None, Some(tick))?;
    Ok((decoded.bytes, decoded.consumed))
}

/// Decode every frame in `data` and require the result to be exactly
/// `expected` bytes long.
pub(crate) fn decode_exact(data: &[u8], expected: usize, budget: Budget) -> Result<Vec<u8>, String> {
    let decoded = decode(data, budget, Tail::Exact, None, None)?;
    require_exact(decoded.bytes, expected)
}

/// As `decode_exact`, running `tick` between the frames, the blocks and the
/// sequences so that a long decode stays interruptible.
pub(crate) fn decode_exact_tick(
    data: &[u8], expected: usize, budget: Budget, tick: &mut dyn FnMut() -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let decoded = decode(data, budget, Tail::Exact, None, Some(tick))?;
    require_exact(decoded.bytes, expected)
}

/// Decode every frame in `data` with a dictionary and require the result to
/// be exactly `expected` bytes long.
pub(crate) fn decode_exact_with_dictionary(
    data: &[u8], expected: usize, budget: Budget, dictionary: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let decoded = decode(data, budget, Tail::Exact, dictionary, None)?;
    require_exact(decoded.bytes, expected)
}

/// Decode every frame in `data` under `budget`.
///
/// `tail` decides what bytes after the last complete frame mean, `dictionary`
/// is the content a frame that declares one may use, and `tick` runs between
/// the frames, the blocks and the sequences.
pub(crate) fn decode<'a>(
    data: &[u8], budget: Budget, tail: Tail, dictionary: Option<&'a [u8]>,
    tick: Option<&'a mut dyn FnMut() -> Result<(), String>>,
) -> Result<Decoded, String> {
    let mut options = Options {
        window_limit: budget.window,
        output_limit: budget.output,
        frame_limit: budget.frames,
        dictionary,
        tick,
    };
    frame::decode_frames(data, &mut options, tail)
}

/// Require the decoded bytes to be exactly `expected` bytes long.
fn require_exact(bytes: Vec<u8>, expected: usize) -> Result<Vec<u8>, String> {
    if bytes.len() != expected {
        return Err(format!(
            "Zstandard frame decoded to {} bytes, expected {expected}",
            bytes.len()
        ));
    }
    Ok(bytes)
}
