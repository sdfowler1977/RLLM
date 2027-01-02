//! The blocks of a Zstandard frame and the history they build.
//!
//! A frame carries a sequence of blocks. A raw block holds its content
//! verbatim, a run-length block repeats one byte, and a compressed block
//! holds Huffman coded literals followed by FSE coded sequences. Executing
//! the sequences copies matches out of the history the frame has produced so
//! far, which is what makes a Zstandard frame a stream of back references.

use super::frame::FrameState;
use super::literals::decode_literals;
use super::sequences::decode_sequences;

/// A cancellation hook the caller may run between sequences.
pub(super) type Tick<'a> = Option<&'a mut dyn FnMut() -> Result<(), String>>;

/// Decode one compressed block and append its content to `output`.
///
/// `dictionary` is the content a dictionary frame may reach back into,
/// `window` is the frame's window size, `block_max` is the largest block the
/// frame may carry, and `limit` is the number of bytes `output` may still
/// grow by.
pub(super) fn decode_compressed(
    block: &[u8], state: &mut FrameState, output: &mut Vec<u8>, dictionary: &[u8],
    window: u64, block_max: usize, limit: usize, tick: &mut Tick<'_>,
) -> Result<(), String> {
    let (literals, used, tree) = decode_literals(block, state.huffman.as_ref())?;
    if let Some(tree) = tree {
        state.huffman = Some(tree);
    }
    let sequences = decode_sequences(&block[used..], state)?;
    let block_start = output.len();
    let mut literal_at = 0usize;
    let mut repeats = state.repeats;
    for &(literal_length, offset_value, match_length) in &sequences {
        if let Some(hook) = tick.as_mut() {
            (**hook)()?;
        }
        let end = literal_at.checked_add(literal_length).ok_or("Zstandard literal extent overflows")?;
        if end > literals.len() {
            return Err("Zstandard sequence exceeds its literals".into());
        }
        append_limited(output, &literals[literal_at..end], limit)?;
        literal_at = end;
        // An offset above three is a literal offset. The codes one to three
        // select one of the three previous offsets of the frame.
        let (offset, repeat_slot) = if offset_value > 3 {
            (offset_value - 3, None)
        } else if literal_length == 0 {
            match offset_value {
                1 => (repeats[1], Some(1)),
                2 => (repeats[2], Some(2)),
                3 => (repeats[0].checked_sub(1).ok_or("invalid Zstandard repeat offset")?, None),
                _ => return Err("invalid Zstandard repeat offset code".into()),
            }
        } else {
            let slot = offset_value - 1;
            (repeats[slot], Some(slot))
        };
        if offset == 0 || offset > output.len().saturating_add(dictionary.len()) {
            return Err("Zstandard match refers before the available dictionary history".into());
        }
        if offset <= output.len() {
            if offset as u64 > window {
                return Err("Zstandard match offset exceeds the available window".into());
            }
        } else if output.len() as u64 > window {
            return Err("Zstandard dictionary history is no longer available beyond the frame window".into());
        }
        let end = output.len().checked_add(match_length).ok_or("Zstandard output size overflows")?;
        if end > limit {
            return Err(format!("Zstandard frame decoded to more than {limit} bytes"));
        }
        // The match may reach into the dictionary, so the copy reads from the
        // dictionary while the output is still shorter than the offset.
        for _ in 0..match_length {
            let byte = if offset <= output.len() {
                output[output.len() - offset]
            } else {
                let back = offset - output.len();
                let source = dictionary.len().checked_sub(back).ok_or("invalid Zstandard dictionary match source")?;
                *dictionary.get(source).ok_or("invalid Zstandard dictionary match source")?
            };
            output.push(byte);
        }
        if output.len() - block_start > block_max {
            return Err("Zstandard block expands beyond the frame block limit".into());
        }
        // A repeat code rotates the offsets it used to the front of the list.
        if let Some(slot) = repeat_slot {
            let selected = repeats[slot];
            for index in (1..=slot).rev() {
                repeats[index] = repeats[index - 1];
            }
            repeats[0] = selected;
        } else {
            repeats = [offset, repeats[0], repeats[1]];
        }
    }
    state.repeats = repeats;
    append_limited(output, &literals[literal_at..], limit)?;
    if output.len() - block_start > block_max {
        return Err("Zstandard block expands beyond the frame block limit".into());
    }
    Ok(())
}

/// Append `bytes` to `output` without letting it grow past `limit`.
pub(super) fn append_limited(output: &mut Vec<u8>, bytes: &[u8], limit: usize) -> Result<(), String> {
    let end = output.len().checked_add(bytes.len()).ok_or("Zstandard output size overflows")?;
    if end > limit {
        return Err(format!("Zstandard frame decoded to more than {limit} bytes"));
    }
    output.extend_from_slice(bytes);
    Ok(())
}
