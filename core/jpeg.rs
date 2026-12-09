//! A baseline JPEG decoder written for the product. The Linux window decodes
//! the bundled light wallpaper, which is a baseline JPEG, with no imaging
//! component outside the crate. It reads the frame header, the quantization
//! tables, the Huffman tables and one scan, decodes each component block with
//! the standard inverse zigzag and dequantization, runs a float inverse DCT,
//! upsamples chroma with the box filter, and writes 0xAARRGGBB pixels.
//! Progressive files, arithmetic coding and restart markers are refused with
//! an honest error; the window keeps its plain surface and says why.
use super::raster::Picture;

/// One decoded 8x8 block of samples after the inverse DCT, already centred so
/// that zero is the neutral grey.
type Block = [[f32; 8]; 8];

struct Table {
    counts: [u16; 17],
    /// The first code value of each length, in canonical order.
    first: [i32; 17],
    /// Where the symbols of each length start in the symbol list.
    offset: [i32; 17],
    symbols: Vec<u16>,
}

#[derive(Clone)]
struct Component {
    h: usize,
    v: usize,
    width: usize,
    height: usize,
    /// Decoded and upsampled pixels, one byte per sample.
    pixels: Vec<u8>,
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// Build a Huffman table from the standard stream layout: the DHT payload is
/// 16 counts followed by that many symbol bytes in canonical order.
fn table_from(payload: &[u8]) -> Result<Table, String> {
    if payload.len() < 17 {
        return Err("The JPEG Huffman table is short".into());
    }
    let mut counts = [0u16; 17];
    for length in 1..=16 {
        counts[length] = payload[length] as u16;
    }
    let total: usize = counts.iter().map(|value| *value as usize).sum();
    if payload.len() < 17 + total {
        return Err("The JPEG Huffman symbols are short".into());
    }
    // Canonical codes: the first code of each length follows the codes of the
    // shorter lengths, shifted left one bit; symbols are listed in the same
    // order, so a code of length L maps to one symbol index.
    let mut first = [0i32; 17];
    let mut offset = [0i32; 17];
    let mut next = 0i32;
    for length in 1..=16 {
        first[length] = next;
        offset[length] = offset[length - 1] + counts[length - 1] as i32;
        next = (next + counts[length] as i32) << 1;
    }
    Ok(Table { counts, first, offset, symbols: payload[17..17 + total].iter().map(|byte| *byte as u16).collect() })
}

struct BitReader<'a> {
    b: &'a [u8],
    at: usize,
    bit: u32,
}

impl<'a> BitReader<'a> {
    fn bit(&mut self) -> Result<i32, String> {
        if self.at >= self.b.len() {
            return Err("The JPEG scan ran past its bytes".into());
        }
        let value = ((self.b[self.at] >> (7 - self.bit)) & 1) as i32;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.at += 1;
        }
        Ok(value)
    }
    fn bits(&mut self, count: u32) -> Result<i32, String> {
        let mut value = 0;
        for _ in 0..count {
            value = (value << 1) | self.bit()?;
        }
        Ok(value)
    }
}

fn extend(value: i32, count: u32) -> i32 {
    // A magnitude of count bits is negative only when its top bit is clear.
    if count == 0 || value >= (1 << (count - 1)) {
        value
    } else {
        value - (1 << count) + 1
    }
}

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// Read one Huffman code one bit at a time and return its symbol. A code of
/// length L in the range [first[L], first[L]+counts[L]) maps to the symbol at
/// offset[L] plus its position inside that range.
fn decode_symbol(table: &Table, read: &mut BitReader) -> Result<u16, String> {
    let mut code = 0i32;
    for length in 1..=16 {
        code = (code << 1) | read.bit()?;
        let count = table.counts[length] as i32;
        if code >= table.first[length] && code < table.first[length] + count {
            let at = (table.offset[length] + code - table.first[length]) as usize;
            return table.symbols.get(at).copied().ok_or_else(|| "The JPEG Huffman symbol is missing".to_string());
        }
    }
    Err("The JPEG scan ran past a Huffman code".into())
}

/// The matrix of the direct 8x8 inverse DCT, built once. A wallpaper is
/// decoded a single time, so building the table on first use is free.
fn dct() -> &'static [[f32; 64]; 64] {
    static TABLE: std::sync::OnceLock<[[f32; 64]; 64]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut c = [[0f32; 64]; 64];
        // Row `a` is the output pixel y*8+x; column `b` is the coefficient
        // v*8+u, with u the horizontal frequency and v the vertical one.
        for row in 0..64 {
            let y = row / 8;
            let x = row % 8;
            for column in 0..64 {
                let v = column / 8;
                let u = column % 8;
                let wu = if u == 0 { std::f32::consts::FRAC_1_SQRT_2 } else { 1.0 };
                let wv = if v == 0 { std::f32::consts::FRAC_1_SQRT_2 } else { 1.0 };
                let cu = (std::f32::consts::PI * u as f32 * (2.0 * x as f32 + 1.0) / 16.0).cos();
                let cv = (std::f32::consts::PI * v as f32 * (2.0 * y as f32 + 1.0) / 16.0).cos();
                c[row][column] = 0.25 * wu * wv * cu * cv;
            }
        }
        c
    })
}

fn idct(block: &Block) -> Block {
    let table = dct();
    let mut out = [[0f32; 8]; 8];
    for y in 0..8 {
        for x in 0..8 {
            let at = y * 8 + x;
            let mut sum = 128.0;
            for coefficient in 0..64 {
                sum += block[coefficient / 8][coefficient % 8] * table[at][coefficient];
            }
            out[y][x] = sum.clamp(0.0, 255.0);
        }
    }
    out
}

struct Frame {
    width: usize,
    height: usize,
    components: Vec<Component>,
}

impl Frame {
    fn new(specs: &[(usize, usize, usize)], width: usize, height: usize) -> Frame {
        let components = specs
            .iter()
            .map(|(h, v, _)| {
                let across = (width + h * 8 - 1) / (h * 8);
                let down = (height + v * 8 - 1) / (v * 8);
                Component { h: *h, v: *v, width: across, height: down, pixels: vec![128; across * 8 * down * 8] }
            })
            .collect();
        Frame { width, height, components }
    }

    fn component(&mut self, index: usize) -> Result<&mut Component, String> {
        self.components.get_mut(index).ok_or_else(|| "The JPEG scan names a component that is not in the frame".to_string())
    }
}

/// Decode a baseline JPEG. `bytes` is the whole file.
pub fn decode(bytes: &[u8]) -> Result<Picture, String> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err("The JPEG does not start with a frame marker".into());
    }
    let mut at = 2usize;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut specs: Vec<(usize, usize, usize)> = Vec::new();
    let mut ids: Vec<u8> = Vec::new();
    let mut quant: Vec<Option<[u16; 64]>> = (0..4).map(|_| None).collect();
    let mut dc: Vec<Option<Table>> = (0..4).map(|_| None).collect();
    let mut ac: Vec<Option<Table>> = (0..4).map(|_| None).collect();
    let mut scan: Vec<(usize, usize, usize)> = Vec::new();
    while at + 4 <= bytes.len() {
        if bytes[at] != 0xFF {
            at += 1;
            continue;
        }
        let marker = bytes[at + 1];
        at += 2;
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if marker == 0xD8 || marker == 0xD9 {
            continue;
        }
        let length = be16(bytes, at) as usize;
        if length < 2 {
            return Err("The JPEG segment length is too small".into());
        }
        let end = (at + length).min(bytes.len());
        let body = &bytes[at + 2..end];
        match marker {
            0xC0 | 0xC1 => {
                if body.len() < 6 {
                    return Err("The JPEG frame header is short".into());
                }
                height = be16(body, 1) as usize;
                width = be16(body, 3) as usize;
                let count = body[5] as usize;
                if width == 0 || height == 0 || width > 16384 || height > 16384 || count == 0 || count > 4 {
                    return Err("The JPEG frame is out of bounds".into());
                }
                specs.clear();
                ids.clear();
                for index in 0..count {
                    let base = 6 + index * 3;
                    if base + 3 > body.len() {
                        return Err("The JPEG component list is short".into());
                    }
                    ids.push(body[base]);
                    specs.push((((body[base + 1] >> 4) as usize).max(1), ((body[base + 1] & 15) as usize).max(1), body[base + 2] as usize));
                }
            }
            0xC2 => return Err("The progressive JPEG is not decoded".into()),
            0xC4 => {
                let mut cursor = 0usize;
                while cursor + 17 <= body.len() {
                    // Bits 7-4 are the table class (0 DC, 1 AC), bits 3-0 the index.
                    let kind = (body[cursor] >> 4) as usize;
                    let index = (body[cursor] & 15) as usize;
                    let total: usize = body[cursor + 1..cursor + 17].iter().map(|byte| *byte as usize).sum();
                    let table = table_from(&body[cursor..(cursor + 17 + total).min(body.len())])?;
                    if kind == 0 {
                        dc[index] = Some(table);
                    } else {
                        ac[index] = Some(table);
                    }
                    cursor += 17 + total;
                }
            }
            0xDB => {
                let mut cursor = 0usize;
                while cursor < body.len() {
                    // Bits 7-4 are the precision (0 eight-bit, 1 sixteen-bit),
                    // bits 3-0 the table index.
                    let precision = (body[cursor] >> 4) as u32;
                    let index = (body[cursor] & 15) as usize;
                    let step = if precision == 0 { 1 } else { 2 };
                    let size = 1 + 64 * step;
                    if cursor + size > body.len() {
                        return Err("The JPEG quantization table is short".into());
                    }
                    let mut table = [0u16; 64];
                    for position in 0..64 {
                        let zig = if precision == 0 { ZIGZAG[position] } else { position };
                        table[zig] = if step == 1 { body[cursor + 1 + position] as u16 } else { be16(body, cursor + 1 + position * 2) };
                    }
                    quant[index] = Some(table);
                    cursor += size;
                }
            }
            0xDA => {
                let count = body.first().copied().unwrap_or(0) as usize;
                if body.len() < 1 + count * 2 + 3 {
                    return Err("The JPEG scan header is short".into());
                }
                for index in 0..count {
                    let cs = ids.iter().position(|id| *id == body[1 + index * 2]).ok_or_else(|| "The JPEG scan names a component that is not in the frame".to_string())?;
                    let table = body[2 + index * 2];
                    scan.push((cs, (table >> 4) as usize, (table & 15) as usize));
                }
                // The entropy-coded data runs from after the scan header to
                // the next marker: a 0xFF byte that is not a stuffed 0xFF00.
                let start = at + 2 + 1 + count * 2 + 3;
                let mut stop = start;
                while stop + 1 < bytes.len() {
                    if bytes[stop] == 0xFF {
                        if bytes[stop + 1] == 0x00 {
                            stop += 2;
                            continue;
                        }
                        break;
                    }
                    stop += 1;
                }
                if stop + 1 < bytes.len() && (0xD0..=0xD7).contains(&bytes[stop + 1]) {
                    return Err("The JPEG scan has restart markers, which are not decoded".into());
                }
                return finish(bytes, start, stop, width, height, &specs, &mut quant, &dc, &ac, &scan);
            }
            _ => {}
        }
        at = end;
    }
    Err("The JPEG scan was not found".into())
}

fn finish(
    bytes: &[u8],
    scan_start: usize,
    scan_end: usize,
    width: usize,
    height: usize,
    specs: &[(usize, usize, usize)],
    quant: &mut Vec<Option<[u16; 64]>>,
    dc: &Vec<Option<Table>>,
    ac: &Vec<Option<Table>>,
    scan: &[(usize, usize, usize)],
) -> Result<Picture, String> {
    let mut frame = Frame::new(specs, width, height);
    // The entropy-coded segment stuffs a zero after every 0xFF byte; the
    // decoder reads a clean stream, so the stuffed pairs are removed here.
    let mut stream = Vec::with_capacity(scan_end - scan_start);
    let mut at = scan_start;
    while at < scan_end {
        stream.push(bytes[at]);
        at += if bytes[at] == 0xFF && at + 1 < scan_end && bytes[at + 1] == 0x00 { 2 } else { 1 };
    }
    let mut read = BitReader { b: &stream, at: 0, bit: 0 };
    // A baseline scan interleaves the components: every minimum coded unit
    // carries one block per component, so the walk advances MCU by MCU and
    // each component keeps its own Huffman tables and DC predictor.
    let luma = specs[0];
    let mcus_across = (width + luma.0 * 8 - 1) / (luma.0 * 8);
    let mcus_down = (height + luma.1 * 8 - 1) / (luma.1 * 8);
    for index in 0..specs.len() {
        let component = frame.component(index)?;
        component.width = mcus_across * specs[index].0;
        component.height = mcus_down * specs[index].1;
        component.pixels = vec![128; component.width * 8 * component.height * 8];
    }
    let mut predictors: Vec<[i32; 64]> = (0..scan.len()).map(|_| [0i32; 64]).collect();
    for my in 0..mcus_down {
        for mx in 0..mcus_across {
            for (slot, &(index, dc_index, ac_index)) in scan.iter().enumerate() {
                let dc_table = dc[dc_index].as_ref().ok_or_else(|| "The JPEG scan has no DC table".to_string())?;
                let ac_table = ac[ac_index].as_ref().ok_or_else(|| "The JPEG scan has no AC table".to_string())?;
                let quant = quant[specs[index].2].as_ref().ok_or_else(|| "The JPEG component has no quantization table".to_string())?;
                let (h, v) = (specs[index].0, specs[index].1);
                let across = mcus_across * h;
                let base_row = my * v;
                let base_column = mx * h;
                let predictor = &mut predictors[slot];
                let component = frame.component(index)?;
                for by in 0..v {
                    for bx in 0..h {
                        // The DC symbol is the bit size of the difference; the
                        // size bits follow and are sign-extended into the
                        // running predictor.
                        let size = decode_symbol(dc_table, &mut read)? as u32;
                        let value = if size == 0 { 0 } else { extend(read.bits(size)?, size) };
                        predictor[0] += value;
                        let mut block = [[0f32; 8]; 8];
                        block[0][0] = predictor[0] as f32 * quant[0] as f32;
                        // The AC run counts coefficients in zigzag order, so the
                        // walk below moves through the zigzag sequence, not the
                        // block rows.
                        let mut at = 1usize;
                        while at < 64 {
                            if read.at >= read.b.len() {
                                break;
                            }
                            let symbol = decode_symbol(ac_table, &mut read)?;
                            let run = (symbol >> 4) as usize;
                            let size = (symbol & 15) as u32;
                            if size == 0 {
                                // A run of fifteen zeros is a zero block marker;
                                // the end of fourteen or fewer zeros ends the
                                // block.
                                if run == 15 {
                                    at += 16;
                                    continue;
                                }
                                break;
                            }
                            at += run;
                            if at > 63 {
                                return Err("The JPEG scan ran past a block".into());
                            }
                            predictor[at] = extend(read.bits(size)?, size);
                            let zig = ZIGZAG[at];
                            block[zig / 8][zig % 8] = predictor[at] as f32 * quant[zig] as f32;
                        }
                        let decoded = idct(&block);
                        let base = (base_row + by) * 8 * across * 8 + (base_column + bx) * 8;
                        for y in 0..8 {
                            for x in 0..8 {
                                let spot = base + y * across * 8 + x;
                                if spot < component.pixels.len() {
                                    component.pixels[spot] = (decoded[y][x] - 128.0).clamp(-128.0, 127.0) as i32 as u8;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    upsample(&mut frame, width, height)
}

/// Combine the three planes into 0xAARRGGBB pixels with the JPEG YCbCr to RGB
/// conversion. Each component plane is stored with its own sampling grid, so
/// every luma pixel takes the nearest chroma sample, repeated to fill the
/// luma grid by the ratio the frame header declared.
fn upsample(frame: &mut Frame, width: usize, height: usize) -> Result<Picture, String> {
    if frame.components.len() != 3 {
        return Err("The JPEG has no colour components".into());
    }
    let luma = frame.components[0].clone();
    let chroma = [frame.components[1].clone(), frame.components[2].clone()];
    let mut pixels = vec![0xFF00_0000u32; width * height];
    for y in 0..height {
        for x in 0..width {
            let mut samples = [0i32; 2];
            for (slot, component) in chroma.iter().enumerate() {
                let cx = x * component.h / luma.h.max(1);
                let cy = y * component.v / luma.v.max(1);
                // The planes store sample minus 128 wrapped into a byte, so
                // the signed difference is the byte read back as a signed one.
                samples[slot] = component.pixels.get(cy * component.width * 8 + cx).copied().unwrap_or(128) as i8 as i32;
            }
            let yy = luma.pixels.get(y * luma.width * 8 + x).copied().unwrap_or(128) as i8 as i32 + 128;
            let (cb, cr) = (samples[0], samples[1]);
            let r = (yy + ((359 * cr + 256) >> 8)).clamp(0, 255);
            let g = (yy + (((-88 * cb - 183 * cr) + 256) >> 8)).clamp(0, 255);
            let b = (yy + ((454 * cb + 256) >> 8)).clamp(0, 255);
            pixels[y * width + x] = 0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
        }
    }
    Ok(Picture { width, height, pixels })
}