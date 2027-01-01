//! The literals section of a compressed block, and the Huffman coding it uses.
//!
//! RFC 8878 puts the literals of a block ahead of the sequences. Four literal
//! block types exist: raw literals are copied, run-length literals repeat one
//! byte, compressed literals are Huffman coded with a tree that travels with
//! the block, and treeless literals reuse the tree of the previous block.

use super::bits::ReverseBits;
use super::sequences::{read_fse_table, Fse};

/// A Huffman decoding table. `max_bits` is the depth of the longest code and
/// `table` holds one entry per code prefix: the symbol it decodes and the
/// number of bits the code occupies.
#[derive(Clone)]
pub(super) struct Huffman {
    pub(super) max_bits: u8,
    table: Vec<(u8, u8)>,
}

/// Decode the literals of a compressed block.
///
/// Returns the literals, the number of bytes of the block the literals
/// section occupies, and the Huffman tree the block carries. A treeless block
/// carries no tree and returns the tree of the previous block unchanged.
pub(super) fn decode_literals(
    block: &[u8], previous: Option<&Huffman>,
) -> Result<(Vec<u8>, usize, Option<Huffman>), String> {
    let first = *block.first().ok_or("Zstandard literals header is truncated")?;
    let kind = first & 3;
    if kind <= 1 {
        let format = (first >> 2) & 3;
        let (header, regenerated) = match format {
            0 | 2 => (1usize, (first >> 3) as usize),
            1 => {
                if block.len() < 2 {
                    return Err("Zstandard literals header is truncated".into());
                }
                (2, (first as usize >> 4) | ((block[1] as usize) << 4))
            }
            _ => {
                if block.len() < 3 {
                    return Err("Zstandard literals header is truncated".into());
                }
                (3, (first as usize >> 4) | ((block[1] as usize) << 4) | ((block[2] as usize) << 12))
            }
        };
        if kind == 0 {
            let end = header.checked_add(regenerated).ok_or("Zstandard literal extent overflows")?;
            if end > block.len() {
                return Err("Zstandard raw literals are truncated".into());
            }
            return Ok((block[header..end].to_vec(), end, None));
        }
        let value = *block.get(header).ok_or("Zstandard RLE literals are truncated")?;
        return Ok((vec![value; regenerated], header + 1, None));
    }
    let format = (first >> 2) & 3;
    let header = match format {
        0 | 1 => 3usize,
        2 => 4,
        _ => 5,
    };
    if block.len() < header {
        return Err("Zstandard compressed literals header is truncated".into());
    }
    let mut packed = 0u64;
    for (index, byte) in block[..header].iter().enumerate() {
        packed |= (*byte as u64) << (index * 8);
    }
    let width = if format <= 1 { 10 } else if format == 2 { 14 } else { 18 };
    let regenerated = ((packed >> 4) & ((1u64 << width) - 1)) as usize;
    let compressed = ((packed >> (4 + width)) & ((1u64 << width) - 1)) as usize;
    let end = header.checked_add(compressed).ok_or("Zstandard compressed literals extent overflows")?;
    if end > block.len() {
        return Err("Zstandard compressed literals are truncated".into());
    }
    let mut at = header;
    let tree = if kind == 2 {
        let (tree, size) = read_huffman_tree(&block[at..end])?;
        at = at.checked_add(size).ok_or("Zstandard Huffman tree extent overflows")?;
        Some(tree)
    } else {
        Some(previous.cloned().ok_or("Zstandard treeless literals have no prior Huffman tree")?)
    };
    let tree_ref = tree.as_ref().ok_or("Zstandard Huffman tree is missing")?;
    let streams = &block[at..end];
    let mut literals = Vec::with_capacity(regenerated);
    if format != 0 {
        // Four interleaved streams. The first three sizes travel in a jump
        // table; the fourth stream fills the rest of the section.
        if streams.len() < 6 {
            return Err("Zstandard Huffman jump table is truncated".into());
        }
        let sizes = [
            u16::from_le_bytes([streams[0], streams[1]]) as usize,
            u16::from_le_bytes([streams[2], streams[3]]) as usize,
            u16::from_le_bytes([streams[4], streams[5]]) as usize,
        ];
        let used = 6usize
            .checked_add(sizes[0])
            .and_then(|count| count.checked_add(sizes[1]))
            .and_then(|count| count.checked_add(sizes[2]))
            .ok_or("Zstandard Huffman stream extent overflows")?;
        if used > streams.len() {
            return Err("Zstandard Huffman jump table exceeds its literal section".into());
        }
        let sizes = [sizes[0], sizes[1], sizes[2], streams.len() - used];
        let each = regenerated.div_ceil(4);
        let mut cursor = 6usize;
        for (index, size) in sizes.into_iter().enumerate() {
            let count = if index < 3 { each } else { regenerated.saturating_sub(each * 3) };
            let stop = cursor.checked_add(size).ok_or("Zstandard Huffman stream extent overflows")?;
            if stop > streams.len() {
                return Err("Zstandard Huffman stream is truncated".into());
            }
            decode_huffman_stream(tree_ref, &streams[cursor..stop], count, &mut literals)?;
            cursor = stop;
        }
        if cursor != streams.len() {
            return Err("Zstandard Huffman streams do not consume their section".into());
        }
    } else {
        decode_huffman_stream(tree_ref, streams, regenerated, &mut literals)?;
    }
    if literals.len() != regenerated {
        return Err("Zstandard literals decoded to an unexpected size".into());
    }
    Ok((literals, end, tree))
}

/// Read the Huffman tree that describes the literals of a block.
///
/// A tree may travel as one weight per symbol, four bits each, or as an FSE
/// coded weight stream. Returns the tree and the number of bytes it occupies.
pub(super) fn read_huffman_tree(data: &[u8]) -> Result<(Huffman, usize), String> {
    let header = *data.first().ok_or("Zstandard Huffman tree header is truncated")?;
    let (weights, used) = if header >= 128 {
        let count = (header - 127) as usize;
        let bytes = count.div_ceil(2);
        let end = 1usize.checked_add(bytes).ok_or("Zstandard Huffman tree extent overflows")?;
        if end > data.len() {
            return Err("Zstandard Huffman weights are truncated".into());
        }
        let mut weights = Vec::with_capacity(count);
        for index in 0..count {
            let byte = data[1 + index / 2];
            weights.push(if index & 1 == 0 { byte >> 4 } else { byte & 15 });
        }
        (weights, end)
    } else {
        let compressed = header as usize;
        if compressed == 0 {
            return Err("Zstandard Huffman weight stream is empty".into());
        }
        let end = 1usize.checked_add(compressed).ok_or("Zstandard Huffman tree extent overflows")?;
        if end > data.len() {
            return Err("Zstandard Huffman weight stream is truncated".into());
        }
        let (table, description) = read_fse_table(&data[1..end], 255, 6)?;
        (decode_fse_weights(&table, &data[1 + description..end])?, end)
    };
    Ok((build_huffman(&weights)?, used))
}

/// Decode the FSE coded weights of a Huffman tree.
fn decode_fse_weights(table: &Fse, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut bits = ReverseBits::new(data)?;
    let mut one = bits.read(table.log)?;
    let mut two = bits.read(table.log)?;
    let mut weights = Vec::new();
    loop {
        let entry = table.entry(one)?;
        weights.push(entry.symbol);
        one = entry.base.checked_add(bits.read_padded(entry.bits)?).ok_or("Zstandard Huffman weight state overflows")?;
        if bits.remaining() < 0 {
            weights.push(table.entry(two)?.symbol);
            break;
        }
        let entry = table.entry(two)?;
        weights.push(entry.symbol);
        two = entry.base.checked_add(bits.read_padded(entry.bits)?).ok_or("Zstandard Huffman weight state overflows")?;
        if bits.remaining() < 0 {
            weights.push(table.entry(one)?.symbol);
            break;
        }
        if weights.len() > 255 {
            return Err("Zstandard Huffman tree has too many weights".into());
        }
    }
    if weights.len() > 255 {
        return Err("Zstandard Huffman tree has too many weights".into());
    }
    Ok(weights)
}

/// Build the decoding table of a Huffman tree from the weight of each symbol.
///
/// The weights must fill a power-of-two table exactly; the weight of the
/// symbol the description leaves out is the one that closes the table.
fn build_huffman(weights: &[u8]) -> Result<Huffman, String> {
    if weights.is_empty() || weights.len() > 255 {
        return Err("invalid Zstandard Huffman weight count".into());
    }
    let mut sum = 0usize;
    for &weight in weights {
        if weight > 11 {
            return Err("Zstandard Huffman weight exceeds the supported depth".into());
        }
        if weight > 0 {
            sum = sum.checked_add(1usize << (weight - 1)).ok_or("Zstandard Huffman weight sum overflows")?;
        }
    }
    if sum == 0 {
        return Err("Zstandard Huffman tree has no symbols".into());
    }
    let max_bits = (usize::BITS - sum.leading_zeros()) as u8;
    let table_size = 1usize.checked_shl(max_bits as u32).ok_or("Zstandard Huffman tree size overflows")?;
    let missing = table_size - sum;
    if missing == 0 || !missing.is_power_of_two() {
        return Err(format!(
            "Zstandard Huffman tree is incomplete (weight sum {sum}, residual {missing})"
        ));
    }
    let final_weight = (usize::BITS - missing.leading_zeros()) as u8;
    if max_bits == 0 || max_bits > 11 || final_weight > max_bits {
        return Err("invalid Zstandard Huffman tree depth".into());
    }
    let mut all = weights.to_vec();
    all.push(final_weight);
    let mut counts = vec![0usize; max_bits as usize + 1];
    for &weight in &all {
        if weight > 0 {
            let length = (max_bits + 1 - weight) as usize;
            *counts.get_mut(length).ok_or("invalid Zstandard Huffman code length")? += 1;
        }
    }
    // Codes are laid out by increasing weight, which is decreasing code
    // length, so the shortest codes occupy the tail of the table.
    let mut offsets = vec![0usize; max_bits as usize + 1];
    for length in (1..=max_bits as usize).rev() {
        offsets[length - 1] = offsets[length]
            .checked_add(
                counts[length]
                    .checked_mul(1usize << (max_bits as usize - length))
                    .ok_or("Zstandard Huffman table size overflows")?,
            )
            .ok_or("Zstandard Huffman table size overflows")?;
    }
    if offsets[0] != table_size {
        return Err("Zstandard Huffman table is incomplete".into());
    }
    let mut table = vec![(0u8, 0u8); table_size];
    for (symbol, &weight) in all.iter().enumerate() {
        if weight == 0 {
            continue;
        }
        let length = (max_bits + 1 - weight) as usize;
        let span = 1usize << (max_bits as usize - length);
        let start = offsets[length];
        let stop = start.checked_add(span).ok_or("Zstandard Huffman table extent overflows")?;
        if stop > table.len() {
            return Err("Zstandard Huffman table entry exceeds its table".into());
        }
        table[start..stop].fill((symbol as u8, length as u8));
        offsets[length] = stop;
    }
    if table.iter().any(|entry| entry.1 == 0) {
        return Err("Zstandard Huffman table has unassigned entries".into());
    }
    Ok(Huffman { max_bits, table })
}

/// Decode `count` symbols from one Huffman stream.
fn decode_huffman_stream(tree: &Huffman, data: &[u8], count: usize, output: &mut Vec<u8>) -> Result<(), String> {
    if count == 0 {
        if !data.is_empty() {
            return Err("unexpected data in an empty Zstandard Huffman stream".into());
        }
        return Ok(());
    }
    let mut bits = ReverseBits::new(data)?;
    let mask = tree.table.len() - 1;
    let mut state = bits.read_padded(tree.max_bits)?;
    for _ in 0..count {
        let (symbol, length) = *tree.table.get(state).ok_or("invalid Zstandard Huffman state")?;
        output.push(symbol);
        let next = bits.read_padded(length)?;
        state = ((state << length) & mask) | next;
    }
    if bits.remaining() != -(tree.max_bits as isize) {
        return Err(format!("Zstandard Huffman stream bit count mismatch ({})", bits.remaining()));
    }
    Ok(())
}
