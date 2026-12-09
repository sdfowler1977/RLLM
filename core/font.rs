//! Product-owned text rendering for the Linux window.
//!
//! The Windows window asks GDI to measure and draw every label. Linux has no
//! GDI, so this file does the same job from the system's TrueType files: it
//! parses a face, flattens its quadratic outlines, fills them with the raster's
//! anti-aliased polygon pass, and reproduces the DrawTextW layout rules the
//! arrange scene already assumes — word wrap, single-line ellipsis, centring,
//! vertical centring, character spacing and the per-face line height.
//!
//! Nothing here owns a window or a display; it draws into the same `Canvas`
//! the arranged scene paints into, so the window stays the only surface.
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use super::raster::Canvas;

/// Which family a face stands in for. The core names families the way the
/// Windows window maps them: a round humanist sans, a serif, or the plain UI
/// sans. See `window::face`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Round,
    Serif,
    Sans,
}

impl Role {
    /// The family mapping the Windows window uses, kept identical here.
    pub fn of(name: &str) -> Role {
        if name.contains("round") {
            Role::Round
        } else if name.contains("serif") && !name.contains("sans") {
            Role::Serif
        } else {
            Role::Sans
        }
    }
}

// ------------------------------------------------------------------ parsing

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0 }
    }
    fn u16(&mut self) -> u32 {
        let value = u16::from_be_bytes([self.b[self.i], self.b[self.i + 1]]) as u32;
        self.i += 2;
        value
    }
    fn i16(&mut self) -> i32 {
        self.u16() as u16 as i16 as i32
    }
    fn u32(&mut self) -> u32 {
        let value = u32::from_be_bytes([self.b[self.i], self.b[self.i + 1], self.b[self.i + 2], self.b[self.i + 3]]);
        self.i += 4;
        value
    }
    fn i32(&mut self) -> i32 {
        self.u32() as i32
    }
    fn tag(&mut self) -> [u8; 4] {
        let tag = [self.b[self.i], self.b[self.i + 1], self.b[self.i + 2], self.b[self.i + 3]];
        self.i += 4;
        tag
    }
}

/// One parsed TrueType face. The file is kept whole so glyph data can be read
/// on demand; only the tables the renderer needs are resolved at load.
pub struct Face {
    data: Vec<u8>,
    src: String,
    tables: BTreeMap<[u8; 4], (u32, u32)>,
    upem: u32,
    index_to_loc_format: i32,
    num_glyphs: u32,
    num_hmetrics: u32,
    win_ascent: u32,
    win_descent: u32,
    hmtx: u32,
    loca: u32,
    glyf: u32,
    cmaps: Vec<(u32, u32, u32)>,
}

fn be16(b: &[u8], at: usize) -> u32 {
    u16::from_be_bytes([b[at], b[at + 1]]) as u32
}
fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl Face {
    pub fn load(path: &Path) -> Result<Face, String> {
        let data = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut face = Self::parse(data)?;
        face.src = path.to_string_lossy().into_owned();
        Ok(face)
    }

    fn parse(mut data: Vec<u8>) -> Result<Face, String> {
        if data.len() < 12 {
            return Err("The font file is too short".into());
        }
        let mut reader = Reader::new(&data);
        let version = reader.u32();
        if version == 0x74_74_63_66 {
            // A collection: follow the first font inside it.
            let _ = reader.u32();
            let count = reader.u32();
            if count == 0 {
                return Err("The font collection is empty".into());
            }
            let at = reader.u32() as usize;
            let mut inner = Reader::new(&data[at..]);
            let _ = inner.u32();
            let tables_count = inner.u16();
            let _ = inner.u16();
            let _ = inner.u16();
            let _ = inner.u16();
            let mut tables = BTreeMap::new();
            for _ in 0..tables_count {
                let tag = inner.tag();
                let _checksum = inner.u32();
                let offset = inner.u32();
                let length = inner.u32();
                tables.insert(tag, (offset, length));
            }
            return Self::assemble(data, tables);
        }
        if version != 0x0001_0000 && version != 0x74_72_75_65 && version != 0x4f_54_54_4f {
            return Err("The font file is not a TrueType face".into());
        }
        let count = reader.u16();
        // searchRange, entrySelector and rangeShift sit between the table
        // count and the table directory.
        let _ = reader.u16();
        let _ = reader.u16();
        let _ = reader.u16();
        let mut tables = BTreeMap::new();
        for _ in 0..count {
            let tag = reader.tag();
            let _checksum = reader.u32();
            let offset = reader.u32();
            let length = reader.u32();
            tables.insert(tag, (offset, length));
        }
        Self::assemble(data, tables)
    }

    fn assemble(data: Vec<u8>, tables: BTreeMap<[u8; 4], (u32, u32)>) -> Result<Face, String> {
        for tag in [b"head", b"hhea", b"maxp", b"cmap", b"hmtx", b"loca", b"glyf"] {
            if !tables.contains_key(tag) {
                return Err("The font file is missing a required table".into());
            }
        }
        let head = tables[b"head"].0 as usize;
        let upem = be16(&data, head + 18).max(1);
        let index_to_loc_format = (be16(&data, head + 50) as u16 as i16) as i32;
        let hhea = tables[b"hhea"].0 as usize;
        let num_hmetrics = be16(&data, hhea + 34).max(1);
        let num_glyphs = be16(&data, tables[b"maxp"].0 as usize + 4).max(1);
        let (win_ascent, win_descent) = match tables.get(b"OS/2") {
            Some(&(offset, length)) if length >= 78 => (be16(&data, offset as usize + 74), be16(&data, offset as usize + 76)),
            _ => {
                let a = be16(&data, hhea + 4) as u32;
                let d = (be16(&data, hhea + 6) as u16 as i16).unsigned_abs() as u32;
                (a, d)
            }
        };
        let cmap = tables[b"cmap"].0 as usize;
        let mut cmaps = Vec::new();
        let mut reader = Reader::new(&data[cmap..]);
        let _ = reader.u16();
        let subtables = reader.u16();
        for _ in 0..subtables {
            let platform = reader.u16();
            let encoding = reader.u16();
            let offset = reader.u32();
            // Encoding-record offsets are relative to the cmap table itself.
            cmaps.push((platform, encoding, cmap as u32 + offset));
        }
        let hmtx = tables[b"hmtx"].0;
        let loca = tables[b"loca"].0;
        let glyf = tables[b"glyf"].0;
        Ok(Face {
            data,
            src: String::new(),
            tables,
            upem,
            index_to_loc_format,
            num_glyphs,
            num_hmetrics,
            win_ascent,
            win_descent,
            hmtx,
            loca,
            glyf,
            cmaps,
        })
    }

    fn table(&self, tag: &[u8; 4]) -> Option<&[u8]> {
        let (offset, length) = *self.tables.get(tag)?;
        let start = offset as usize;
        let end = (start + length as usize).min(self.data.len());
        Some(&self.data[start..end])
    }

    /// The glyph id a character maps to, or 0 when the face has none.
    pub fn glyph(&self, c: char) -> u32 {
        let order = [(3u32, 10u32), (0, 6), (0, 4), (3, 1), (0, 3), (0, 2), (1, 0)];
        for (platform, encoding) in order {
            for &(p, e, offset) in &self.cmaps {
                if p != platform || e != encoding {
                    continue;
                }
                let table = &self.data[offset as usize..];
                if table.len() < 10 {
                    continue;
                }
                let format = be16(table, 0);
                let found = match format {
                    4 => self.cmap4(table, c),
                    12 => self.cmap12(table, c),
                    _ => None,
                };
                if found.is_some() {
                    return found.unwrap_or(0);
                }
            }
        }
        0
    }

    fn cmap4(&self, table: &[u8], c: char) -> Option<u32> {
        let code = c as u32;
        if code > 0xFFFF {
            return None;
        }
        let segments = (be16(table, 6) / 2) as usize;
        // endCode[], reservedPad, startCode[], idDelta[], idRangeOffset[].
        let base = 14usize;
        let start_at = base + (segments + 1) * 2;
        let delta_at = start_at + segments * 2;
        let range_at = start_at + segments * 4;
        let mut segment = usize::MAX;
        for index in 0..segments {
            if code <= be16(table, base + index * 2) {
                segment = index;
                break;
            }
        }
        if segment == usize::MAX {
            return None;
        }
        let start = be16(table, start_at + segment * 2);
        if code < start {
            return None;
        }
        let range = be16(table, range_at + segment * 2);
        let seg_delta = be16(table, delta_at + segment * 2) as u16 as i16;
        if range == 0 {
            Some((code as i32 + seg_delta as i32) as u32 & 0xFFFF)
        } else {
            // The spec measures the offset from the idRangeOffset entry of
            // this segment, not from the head of the array.
            let at =
                range_at + segment * 2 + range as usize + (code - start) as usize * 2;
            if at + 2 > table.len() {
                return None;
            }
            let glyph = be16(table, at);
            if glyph == 0 {
                return None;
            }
            Some((glyph as i32 + seg_delta as i32) as u32 & 0xFFFF)
        }
    }

    fn cmap12(&self, table: &[u8], c: char) -> Option<u32> {
        let code = c as u32;
        if table.len() < 16 {
            return None;
        }
        let groups = be32(table, 12) as usize;
        for index in 0..groups {
            let at = 16 + index * 12;
            if at + 12 > table.len() {
                return None;
            }
            let start = be32(table, at);
            let end = be32(table, at + 4);
            if code >= start && code <= end {
                let glyph = be32(table, at + 8);
                return Some(glyph + (code - start));
            }
        }
        None
    }

    /// The advance width of a glyph in font units.
    fn advance(&self, glyph: u32) -> u32 {
        let Some(table) = self.table(b"hmtx") else { return 0 };
        let at = (glyph.min(self.num_hmetrics.saturating_sub(1)) * 4) as usize;
        if at + 2 > table.len() {
            return 0;
        }
        be16(table, at)
    }

    fn glyph_offset(&self, glyph: u32) -> usize {
        let Some(table) = self.table(b"loca") else { return 0 };
        let at = (glyph as usize) * (if self.index_to_loc_format == 0 { 2 } else { 4 });
        if at + 4 > table.len() {
            return 0;
        }
        if self.index_to_loc_format == 0 {
            be16(table, at) as usize * 2
        } else {
            be32(table, at) as usize
        }
    }

    /// The line height in pixels for a face drawn at `size`, the way GDI's
    /// text metrics report it: window ascent plus descent, never under the em.
    pub fn line(&self, size: i32) -> i32 {
        let tall = ((self.win_ascent + self.win_descent) as i64 * size as i64 + self.upem as i64 / 2) / self.upem as i64;
        (tall.max(size as i64)) as i32
    }

    /// The ascent in pixels: where the baseline sits under the top of a line.
    pub fn ascent(&self, size: i32) -> i32 {
        (((self.win_ascent as i64 * size as i64) + self.upem as i64 / 2) / self.upem as i64) as i32
    }

    /// The outlines of one glyph as closed polygons in pixel space: `x` and
    /// `y` are the pen and the baseline, `size` the em in pixels.
    pub fn outlines(&self, glyph: u32, x: f32, y: f32, size: i32) -> Vec<Vec<(f32, f32)>> {
        let scale = size as f32 / self.upem as f32;
        let mut contours = Vec::new();
        self.collect(glyph, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0, &mut contours);
        contours
            .into_iter()
            .map(|contour| contour.into_iter().map(|(px, py, _)| (x + px * scale, y - py * scale)).collect())
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn collect(
        &self,
        glyph: u32,
        dx: f32,
        dy: f32,
        a: f32,
        b: f32,
        c: f32,
        d: f32,
        depth: u32,
        into: &mut Vec<Vec<(f32, f32, bool)>>,
    ) {
        if depth > 16 || glyph as usize >= self.num_glyphs as usize {
            return;
        }
        let table = match self.table(b"glyf") {
            Some(table) => table,
            None => return,
        };
        let at = self.glyph_offset(glyph);
        if at >= table.len() {
            return;
        }
        // An empty glyph shares its loca entry with the next glyph, so the
        // bytes at `at` belong to that next glyph; reading them would draw
        // it in this glyph's place, which is how a space came out as "!".
        let next = if (glyph + 1) < self.num_glyphs {
            self.glyph_offset(glyph + 1)
        } else {
            table.len()
        };
        if at >= next {
            return;
        }
        let contours = &table[at..];
        let count = i16::from_be_bytes([contours[0], contours[1]]) as i32;
        if count < 0 {
            self.composite(contours, dx, dy, a, b, c, d, depth, into);
            return;
        }
        let count = count as usize;
        let mut ends = Vec::with_capacity(count);
        let mut at = 10usize;
        for _ in 0..count {
            if at + 2 > contours.len() {
                return;
            }
            ends.push(be16(contours, at) as usize);
            at += 2;
        }
        if at + 2 > contours.len() {
            return;
        }
        let instructions = be16(contours, at) as usize;
        at += 2 + instructions;
        let total = ends.last().copied().unwrap_or(0) + 1;
        if total == 0 {
            return;
        }
        let mut flags = Vec::with_capacity(total);
        while flags.len() < total && at < contours.len() {
            let flag = contours[at] as u32;
            at += 1;
            flags.push(flag);
            if flag & 0x08 != 0 && at < contours.len() {
                // The repeat count is how many *additional* times the flag
                // applies, so the flag ends up on the stack repeat+1 times.
                let repeat = contours[at] as u32;
                at += 1;
                for _ in 0..repeat {
                    flags.push(flag);
                }
            }
        }
        if flags.len() < total {
            return;
        }
        // TrueType stores coordinate deltas as two separate blocks: every
        // x-delta for all points first, then every y-delta for all points.
        // Decoding them interleaved (x,y per point) drifts out of the glyph
        // after the first few points.
        let mut xs = Vec::with_capacity(total);
        let mut x = 0i32;
        let mut cursor = at;
        for flag in &flags {
            // One-byte deltas carry their sign in the positive bit; a clear
            // short bit with a set positive bit means "same as previous",
            // which is a zero delta with no bytes at all.
            if flag & 0x02 != 0 {
                let delta = contours.get(cursor).copied().unwrap_or(0) as i16 as i32;
                cursor += 1;
                x += if flag & 0x10 != 0 { delta } else { -delta };
            } else if flag & 0x10 == 0 {
                let delta = i16::from_be_bytes([
                    contours.get(cursor).copied().unwrap_or(0),
                    contours.get(cursor + 1).copied().unwrap_or(0),
                ]) as i32;
                cursor += 2;
                x += delta;
            }
            xs.push(x);
        }
        let mut ys = Vec::with_capacity(total);
        let mut y = 0i32;
        for flag in &flags {
            if flag & 0x04 != 0 {
                let delta = contours.get(cursor).copied().unwrap_or(0) as i16 as i32;
                cursor += 1;
                y += if flag & 0x20 != 0 { delta } else { -delta };
            } else if flag & 0x20 == 0 {
                let delta = i16::from_be_bytes([
                    contours.get(cursor).copied().unwrap_or(0),
                    contours.get(cursor + 1).copied().unwrap_or(0),
                ]) as i32;
                cursor += 2;
                y += delta;
            }
            ys.push(y);
        }
        let mut points = Vec::with_capacity(total);
        for (i, flag) in flags.iter().enumerate() {
            let on = flag & 0x01 != 0;
            let px = a * xs[i] as f32 + c * ys[i] as f32 + dx;
            let py = b * xs[i] as f32 + d * ys[i] as f32 + dy;
            points.push((px, py, on));
        }
        let mut start = 0usize;
        for end in ends {
            let stop = end.min(points.len().saturating_sub(1));
            if start <= stop {
                into.push(flatten(&points[start..=stop]));
            }
            start = end + 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn composite(
        &self,
        contours: &[u8],
        dx: f32,
        dy: f32,
        a: f32,
        b: f32,
        c: f32,
        d: f32,
        depth: u32,
        into: &mut Vec<Vec<(f32, f32, bool)>>,
    ) {
        let mut reader = Reader::new(contours);
        let _count = reader.i16();
        let mut at = 10usize;
        loop {
            if at + 4 > contours.len() {
                return;
            }
            let flags = be16(contours, at) as u32;
            let glyph = be16(contours, at + 2);
            at += 4;
            let (ox, oy) = if flags & 0x0001 != 0 {
                if at + 4 > contours.len() {
                    return;
                }
                let x = be16(contours, at) as u16 as i16 as f32;
                let y = be16(contours, at + 2) as u16 as i16 as f32;
                at += 4;
                (x, y)
            } else if at + 2 <= contours.len() {
                let x = contours[at] as i8 as f32;
                let y = contours[at + 1] as i8 as f32;
                at += 2;
                (x, y)
            } else {
                return;
            };
            let (ma, mb, mc, md) = if flags & 0x0008 != 0 {
                if at + 2 > contours.len() {
                    return;
                }
                let scale = be16(contours, at) as u16 as i16 as f32 / 16384.0;
                at += 2;
                (scale, 0.0, 0.0, scale)
            } else if flags & 0x0040 != 0 {
                if at + 4 > contours.len() {
                    return;
                }
                let sx = be16(contours, at) as u16 as i16 as f32 / 16384.0;
                let sy = be16(contours, at + 2) as u16 as i16 as f32 / 16384.0;
                at += 4;
                (sx, 0.0, 0.0, sy)
            } else if flags & 0x0080 != 0 {
                if at + 8 > contours.len() {
                    return;
                }
                let xx = be16(contours, at) as u16 as i16 as f32 / 16384.0;
                let yx = be16(contours, at + 2) as u16 as i16 as f32 / 16384.0;
                let xy = be16(contours, at + 4) as u16 as i16 as f32 / 16384.0;
                let yy = be16(contours, at + 6) as u16 as i16 as f32 / 16384.0;
                at += 8;
                (xx, yx, xy, yy)
            } else {
                (1.0, 0.0, 0.0, 1.0)
            };
            if flags & 0x0100 != 0 && at + 2 <= contours.len() {
                let length = be16(contours, at) as usize;
                at += 2 + length;
            }
            let na = a * ma + c * mb;
            let nb = b * ma + d * mb;
            let nc = a * mc + c * md;
            let nd = b * mc + d * md;
            self.collect(glyph, dx + ox * a + oy * c, dy + ox * b + oy * d, na, nb, nc, nd, depth + 1, into);
            if flags & 0x0200 == 0 {
                return;
            }
        }
    }

    /// The advance width of one character in pixels, the way GDI counts it.
    pub fn char_advance(&self, c: char, size: i32) -> i32 {
        let glyph = self.glyph(c);
        let advance = self.advance(glyph) as i64 * size as i64;
        (((advance + self.upem as i64 / 2) / self.upem as i64).max(0)) as i32
    }

    pub fn has(&self, c: char) -> bool {
        self.glyph(c) != 0 || c == ' '
    }
}

/// Turn one TrueType contour into a polyline: on-curve points stay, quadratic
/// segments are sampled finely enough that the anti-aliased fill sees smooth
/// edges. Implicit on-curve points between consecutive off-curve points are
/// inserted the way the format defines them, and the contour is closed back
/// onto its first point.
fn flatten(points: &[(f32, f32, bool)]) -> Vec<(f32, f32, bool)> {
    let count = points.len();
    let mut out: Vec<(f32, f32, bool)> = Vec::with_capacity(count * 4);
    if count < 2 {
        return out;
    }
    // Rotate so the walk starts on an on-curve point; a contour with no
    // on-curve point starts at the implicit midpoint of its last and first.
    let mut rotated: Vec<(f32, f32, bool)> = Vec::with_capacity(count + 1);
    match points.iter().position(|point| point.2) {
        Some(index) => {
            rotated.extend_from_slice(&points[index..]);
            rotated.extend_from_slice(&points[..index]);
        }
        None => {
            rotated.push((
                (points[count - 1].0 + points[0].0) * 0.5,
                (points[count - 1].1 + points[0].1) * 0.5,
                true,
            ));
            rotated.extend_from_slice(points);
        }
    }
    // Insert an implicit on-curve point between every pair of consecutive
    // off-curve points, then repeat the first point so the closing segment is
    // a plain line the walk below emits like any other.
    let length = rotated.len();
    let mut fixed: Vec<(f32, f32, bool)> = Vec::with_capacity(length * 2);
    for index in 0..length {
        let point = rotated[index];
        let next = rotated[(index + 1) % length];
        fixed.push(point);
        if !point.2 && !next.2 {
            fixed.push(((point.0 + next.0) * 0.5, (point.1 + next.1) * 0.5, true));
        }
    }
    fixed.push(fixed[0]);
    let total = fixed.len();
    out.push(fixed[0]);
    let mut current = fixed[0];
    let mut index = 1;
    while index < total {
        let point = fixed[index];
        if point.2 {
            out.push(point);
            current = point;
            index += 1;
            continue;
        }
        // The insertion pass guarantees the point after an off-curve control
        // is on-curve, so every segment here is one quadratic.
        if index + 1 >= total {
            break;
        }
        let end = fixed[index + 1];
        let steps = sample_steps((current.0, current.1), (end.0, end.1));
        quadratic((current.0, current.1), (point.0, point.1), (end.0, end.1), steps, &mut out);
        current = end;
        index += 2;
    }
    out
}

fn sample_steps(from: (f32, f32), to: (f32, f32)) -> usize {
    let dx = to.0 - from.0;
    let dy = to.1 - from.1;
    let distance = (dx * dx + dy * dy).sqrt();
    ((distance / 0.75).ceil() as usize).clamp(2, 16)
}

fn quadratic(from: (f32, f32), control: (f32, f32), to: (f32, f32), steps: usize, out: &mut Vec<(f32, f32, bool)>) {
    for step in 1..=steps {
        let t = step as f32 / steps as f32;
        let rest = 1.0 - t;
        let x = rest * rest * from.0 + 2.0 * rest * t * control.0 + t * t * to.0;
        let y = rest * rest * from.1 + 2.0 * rest * t * control.1 + t * t * to.1;
        out.push((x, y, step == steps));
    }
}

// ------------------------------------------------------------------ families

/// The faces one role and weight resolves to, primary first. The first face
/// that holds a character draws it, so a missing glyph falls through to a
/// family that has one instead of showing a hole.
pub struct Family {
    faces: Vec<Face>,
}

static FAMILIES: OnceLock<BTreeMap<(Role, i32), Family>> = OnceLock::new();

fn font_index() -> &'static BTreeMap<String, String> {
    static INDEX: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut index = BTreeMap::new();
        for directory in [
            "/usr/share/fonts",
            "/usr/local/share/fonts",
            "/opt/fonts",
        ] {
            walk_fonts(Path::new(directory), &mut index, 6);
        }
        if let Ok(home) = std::env::var("HOME") {
            walk_fonts(&Path::new(&home).join(".local/share/fonts"), &mut index, 4);
            walk_fonts(&Path::new(&home).join(".fonts"), &mut index, 4);
        }
        index
    })
}

fn walk_fonts(directory: &Path, index: &mut BTreeMap<String, String>, depth: u32) {
    let Ok(entries) = std::fs::read_dir(directory) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && depth > 0 {
            walk_fonts(&path, index, depth - 1);
            continue;
        }
        let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_lowercase();
        if !name.ends_with(".ttf") && !name.ends_with(".otf") {
            continue;
        }
        index.entry(name).or_insert(path.to_string_lossy().into_owned());
    }
}

fn resolve(names: &[&str]) -> Vec<Face> {
    let index = font_index();
    let mut faces = Vec::new();
    for name in names {
        if let Some(path) = index.get(*name) {
            if let Ok(face) = Face::load(Path::new(path)) {
                faces.push(face);
            }
        }
    }
    faces
}

/// Build a family from explicit file names (test and diagnosis).
pub fn family_from(names: &[&str]) -> Family {
    Family { faces: resolve(names) }
}

static EMPTY_FAMILY: Family = Family { faces: Vec::new() };

/// The faces for a role and weight, in the order the window should try them.
/// Weights above 500 resolve to the bold cut, the way the Windows font mapper
/// picks the nearest available face.
pub fn family(role: Role, weight: i32) -> &'static Family {
    let weight = if weight >= 600 { 700 } else { 400 };
    let map = FAMILIES.get_or_init(|| {
        let mut map = BTreeMap::new();
        for (role, weight) in [
            (Role::Round, 400),
            (Role::Round, 700),
            (Role::Serif, 400),
            (Role::Serif, 700),
            (Role::Sans, 400),
            (Role::Sans, 700),
        ] {
            let names: &[&str] = match (role, weight) {
                (Role::Round, 400) => &["ubuntu-r.ttf", "notosans-regular.ttf", "dejavusans.ttf", "liberationsans-regular.ttf"],
                (Role::Round, 700) => &["ubuntu-b.ttf", "notosans-bold.ttf", "dejavusans-bold.ttf", "liberationsans-bold.ttf"],
                (Role::Serif, 400) => &["notoserif-regular.ttf", "dejavuserif.ttf", "liberationserif-regular.ttf"],
                (Role::Serif, 700) => &["notoserif-bold.ttf", "dejavuserif-bold.ttf", "liberationserif-bold.ttf"],
                (Role::Sans, 400) => &["notosans-regular.ttf", "dejavusans.ttf", "liberationsans-regular.ttf", "ubuntu-r.ttf"],
                (Role::Sans, 700) => &["notosans-bold.ttf", "dejavusans-bold.ttf", "liberationsans-bold.ttf", "ubuntu-b.ttf"],
                _ => &[],
            };
            map.insert((role, weight), Family { faces: resolve(names) });
        }
        map
    });
    map.get(&(role, weight)).unwrap_or(&EMPTY_FAMILY)
}

impl Family {
    pub fn empty(&self) -> bool {
        self.faces.is_empty()
    }

    pub fn count(&self) -> usize {
        self.faces.len()
    }

    /// The glyph id a character maps to in the primary face.
    pub fn glyph(&self, c: char) -> u32 {
        self.pick(c).glyph(c)
    }

    /// The outlines of one character, drawn with the pen at `x` and the
    /// baseline at `y`.
    pub fn outlines(&self, c: char, x: f32, y: f32, size: i32) -> Vec<Vec<(f32, f32)>> {
        let face = self.pick(c);
        face.outlines(face.glyph(c), x, y, size)
    }

    /// Per-face diagnosis: glyph id, raw advance and scaled advance.
    pub fn probe(&self, c: char, size: i32) -> Vec<String> {
        self.faces
            .iter()
            .map(|face| {
                let gid = face.glyph(c);
                format!("gid={gid} raw={} px={}", face.advance(gid), face.char_advance(c, size))
            })
            .collect()
    }

    /// Structural diagnosis of each face: units, counts and table offsets.
    pub fn metrics(&self) -> Vec<String> {
        self.faces
            .iter()
            .map(|face| {
                format!(
                    "src={} upem={} locFmt={} numHMetrics={} numGlyphs={} hmtx={} loca={} glyf={} cmaps={}",
                    face.src,
                    face.upem,
                    face.index_to_loc_format,
                    face.num_hmetrics,
                    face.num_glyphs,
                    face.hmtx,
                    face.loca,
                    face.glyf,
                    face.cmaps.len()
                )
            })
            .collect()
    }

    /// Raw diagnosis of one character in the primary face: glyph id, the loca
    /// offset, the first glyf bytes and the decoded point count.
    pub fn debug(&self, c: char) -> String {
        let face = self.pick(c);
        let gid = face.glyph(c);
        let off = face.glyph_offset(gid);
        let glyf = face.table(b"glyf").unwrap_or(&[]);
        let head: Vec<u8> = glyf.iter().skip(off).take(16).copied().collect();
        // Recompute the flag offset exactly as collect does, then dump it.
        let contours = &glyf[off.min(glyf.len())..];
        let count = i16::from_be_bytes([contours[0], *(contours.get(1).unwrap_or(&0))]) as i32;
        let mut flag_dump = String::new();
        if count > 0 {
            let mut at = 10usize;
            let mut ends = Vec::new();
            for _ in 0..count as usize {
                ends.push(be16(contours, at) as usize);
                at += 2;
            }
            let instructions = be16(contours, at) as usize;
            at += 2 + instructions;
            let total = ends.last().copied().unwrap_or(0) + 1;
            let region: Vec<u8> = glyf.iter().skip(off + at).take(48).copied().collect();
            flag_dump = format!(
                "ends={ends:?} instr={instructions} total={total} flagsAt={at} bytes=[{}]",
                region.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
            );
        }
        let mut contours = Vec::new();
        face.collect(gid, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 0, &mut contours);
        let points: Vec<(f32, f32, bool)> = contours.into_iter().flatten().collect();
        let first: Vec<String> = points
            .iter()
            .take(10)
            .map(|(x, y, on)| format!("({x:.0},{y:.0},{})", if *on { 1 } else { 0 }))
            .collect();
        format!(
            "gid={gid} off={off} glyf[0:16]={head:02x?} npts={} {flag_dump} first=[{}]",
            points.len(),
            first.join(" ")
        )
    }

    fn pick(&self, c: char) -> &Face {
        for face in &self.faces {
            if face.has(c) {
                return face;
            }
        }
        self.faces.first().expect("a family always keeps one face")
    }

    /// The line height in pixels for text drawn at `size`.
    pub fn line(&self, size: i32) -> i32 {
        self.faces.first().map(|face| face.line(size)).unwrap_or(size.max(1))
    }

    pub fn ascent(&self, size: i32) -> i32 {
        self.faces.first().map(|face| face.ascent(size)).unwrap_or(size)
    }

    /// The width of one line of text, measured the way the window draws it:
    /// every character at its real advance, plus the character spacing.
    pub fn width(&self, text: &str, size: i32, extra: i32) -> i32 {
        let mut total = 0;
        for c in text.chars() {
            total += self.pick(c).char_advance(c, size) + extra;
        }
        total
    }

    /// Wrap text to a width the way DrawTextW with DT_WORDBREAK and
    /// DT_EDITCONTROL does: break at spaces, break words longer than the line,
    /// and treat every newline as a break of its own.
    pub fn wrap(&self, text: &str, width: i32, size: i32, extra: i32) -> Vec<String> {
        let mut lines = Vec::new();
        for paragraph in text.split('\n') {
            let mut current = String::new();
            for word in paragraph.split(' ') {
                if word.is_empty() {
                    continue;
                }
                let candidate = if current.is_empty() { word.to_string() } else { format!("{current} {word}") };
                if self.width(&candidate, size, extra) <= width {
                    current = candidate;
                    continue;
                }
                if current.is_empty() {
                    // A word longer than the line breaks character by character.
                    let mut held = String::new();
                    for c in word.chars() {
                        if self.width(&(held.clone() + &c.to_string()), size, extra) > width && !held.is_empty() {
                            lines.push(held.clone());
                            held.clear();
                        }
                        held.push(c);
                    }
                    current = held;
                } else {
                    lines.push(current.clone());
                    current = word.to_string();
                    if self.width(&current, size, extra) > width {
                        let mut held = String::new();
                        for c in current.chars() {
                            if self.width(&(held.clone() + &c.to_string()), size, extra) > width && !held.is_empty() {
                                lines.push(held.clone());
                                held.clear();
                            }
                            held.push(c);
                        }
                        current = held;
                    }
                }
            }
            lines.push(current);
        }
        lines
    }

    /// Shorten one line to a width, ending it with an ellipsis the way
    /// DT_END_ELLIPSIS does.
    pub fn truncate(&self, text: &str, width: i32, size: i32, extra: i32) -> String {
        if self.width(text, size, extra) <= width {
            return text.to_string();
        }
        let mut held = String::new();
        let ellipsis = '…';
        for c in text.chars() {
            let candidate = held.clone() + &c.to_string();
            if self.width(&(candidate.clone() + &ellipsis.to_string()), size, extra) > width {
                break;
            }
            held = candidate;
        }
        held + &ellipsis.to_string()
    }

    /// Draw one arranged text item: the area, the face size, the colour and
    /// the arrange mode bits, exactly the way the Windows window hands them to
    /// DrawTextW. `extra` is the character spacing the mode asks for.
    pub fn draw(
        &self,
        canvas: &mut Canvas,
        text: &str,
        area: [i32; 4],
        size: i32,
        color: u32,
        mode: u8,
        extra: i32,
    ) {
        if text.is_empty() || self.faces.is_empty() {
            return;
        }
        const CENTER: u8 = 1;
        const WRAP: u8 = 2;
        const RIGHT: u8 = 4;
        let align = if mode & CENTER != 0 {
            1
        } else if mode & RIGHT != 0 {
            2
        } else {
            0
        };
        let line = self.line(size);
        let ascent = self.ascent(size);
        if mode & WRAP != 0 {
            for (index, line_text) in self.wrap(text, area[2], size, extra).iter().enumerate() {
                let baseline = area[1] + index as i32 * line + ascent;
                self.line_at(canvas, line_text, area, size, color, extra, align, baseline);
            }
            return;
        }
        // A single line is vertically centred and ellipsis-truncated, the way
        // the Windows window asks DrawTextW with DT_SINGLELINE | DT_VCENTER |
        // DT_END_ELLIPSIS.
        let line_text = self.truncate(text, area[2], size, extra);
        let top = area[1] + (area[3] - line) / 2;
        self.line_at(canvas, &line_text, area, size, color, extra, align, top + ascent);
    }

    #[allow(clippy::too_many_arguments)]
    fn line_at(
        &self,
        canvas: &mut Canvas,
        text: &str,
        area: [i32; 4],
        size: i32,
        color: u32,
        extra: i32,
        align: i32,
        baseline: i32,
    ) {
        let width = self.width(text, size, extra);
        let mut pen = area[0] + match align {
            1 => (area[2] - width) / 2,
            2 => area[2] - width,
            _ => 0,
        };
        for c in text.chars() {
            let face = self.pick(c);
            let advance = face.char_advance(c, size);
            let outlines = face.outlines(face.glyph(c), pen as f32, baseline as f32, size);
            if !outlines.is_empty() {
                canvas.polygon(&outlines, color | 0xFF00_0000);
            }
            pen += advance + extra;
        }
    }

    /// Draw a mark: TextOutW anchored on the baseline, centred or right
    /// aligned against `x`, the way the Windows window paints marks.
    pub fn draw_mark(&self, canvas: &mut Canvas, text: &str, x: f32, y: f32, size: i32, color: u32, align: u8) {
        if text.is_empty() || self.faces.is_empty() {
            return;
        }
        const CENTER: u8 = 1;
        const RIGHT: u8 = 4;
        let width = self.width(text, size, 0) as f32;
        let mut pen = x - match align & (CENTER | RIGHT) {
            CENTER => width / 2.0,
            RIGHT => width,
            _ => 0.0,
        };
        for c in text.chars() {
            let face = self.pick(c);
            let advance = face.char_advance(c, size);
            let outlines = face.outlines(face.glyph(c), pen, y, size);
            if !outlines.is_empty() {
                canvas.polygon(&outlines, color | 0xFF00_0000);
            }
            pen += advance as f32;
        }
    }
}