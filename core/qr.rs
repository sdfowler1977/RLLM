//! Pure-Rust QR Code (ISO/IEC 18004 Model 2) encoder and decoder.
//!
//! Used for pairing linked devices without external libraries or platform
//! scanners: the host encodes `rllm://pair?...` into a module grid rendered
//! natively on Linux, Windows, and Android; the Android controller passes raw
//! grayscale camera frames to `decode_luma` in Rust.

/// A square QR symbol (`size x size` modules, `true` = dark).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Matrix {
    pub size: usize,
    pub dark: Vec<bool>,
}

impl Matrix {
    fn new(size: usize) -> Self {
        Self { size, dark: vec![false; size * size] }
    }

    pub(crate) fn get(&self, x: usize, y: usize) -> bool {
        self.dark[y * self.size + x]
    }

    fn set(&mut self, x: usize, y: usize, v: bool) {
        self.dark[y * self.size + x] = v;
    }

    /// Compact row-per-line `'1'`/`'0'` representation for native UI `qr` fields.
    pub(crate) fn to_grid_string(&self) -> String {
        let mut out = String::with_capacity(self.size * (self.size + 1));
        for y in 0..self.size {
            if y > 0 {
                out.push('\n');
            }
            for x in 0..self.size {
                out.push(if self.get(x, y) { '1' } else { '0' });
            }
        }
        out
    }

    /// Renders a grayscale luma buffer with `scale` pixels per module and a
    /// `quiet` module white border (used for tests and raster export).
    #[cfg(test)]
    pub(crate) fn to_luma(&self, scale: usize, quiet: usize) -> (usize, usize, Vec<u8>) {
        let total = (self.size + quiet * 2) * scale;
        let mut buf = vec![245u8; total * total];
        for y in 0..self.size {
            for x in 0..self.size {
                if self.get(x, y) {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = (x + quiet) * scale + dx;
                            let py = (y + quiet) * scale + dy;
                            buf[py * total + px] = 15;
                        }
                    }
                }
            }
        }
        (total, total, buf)
    }
}

// ------------------------------------------------------------- GF(256) & RS

const PRIM: u16 = 0x11d;

fn gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    for i in 0..255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= PRIM;
        }
    }
    for i in 255..512 {
        exp[i] = exp[i - 255];
    }
    (exp, log)
}

fn gf_mul(a: u8, b: u8, exp: &[u8; 512], log: &[u8; 256]) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        exp[log[a as usize] as usize + log[b as usize] as usize]
    }
}

fn gf_inv(a: u8, exp: &[u8; 512], log: &[u8; 256]) -> u8 {
    exp[255 - log[a as usize] as usize]
}

fn rs_generator(degree: usize, exp: &[u8; 512], log: &[u8; 256]) -> Vec<u8> {
    let mut poly = vec![1u8];
    for i in 0..degree {
        let root = exp[i];
        let mut next = vec![0u8; poly.len() + 1];
        for (j, &c) in poly.iter().enumerate() {
            next[j] ^= c;
            next[j + 1] ^= gf_mul(c, root, exp, log);
        }
        poly = next;
    }
    poly
}

fn rs_encode(data: &[u8], ec_len: usize, exp: &[u8; 512], log: &[u8; 256]) -> Vec<u8> {
    let gen = rs_generator(ec_len, exp, log);
    let mut rem = vec![0u8; ec_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.copy_within(1.., 0);
        rem[ec_len - 1] = 0;
        if factor != 0 {
            for j in 0..ec_len {
                rem[j] ^= gf_mul(gen[j + 1], factor, exp, log);
            }
        }
    }
    rem
}

/// Corrects up to `ec_len / 2` byte errors in-place using Berlekamp-Massey,
/// Chien search, and Forney's algorithm.
fn rs_correct(codeword: &mut [u8], ec_len: usize) -> Result<(), String> {
    let (exp, log) = gf_tables();
    let mut syndromes = vec![0u8; ec_len];
    let mut has_error = false;
    for (i, syn) in syndromes.iter_mut().enumerate() {
        let mut val = 0u8;
        let x = exp[i];
        for &c in codeword.iter() {
            val = gf_mul(val, x, &exp, &log) ^ c;
        }
        *syn = val;
        if val != 0 {
            has_error = true;
        }
    }
    if !has_error {
        return Ok(());
    }
    // Berlekamp-Massey
    let mut sigma = vec![1u8];
    let mut prev = vec![1u8];
    let mut l = 0usize;
    let mut m = 1usize;
    let mut b_disc = 1u8;
    for n in 0..ec_len {
        let mut disc = syndromes[n];
        for i in 1..sigma.len() {
            disc ^= gf_mul(sigma[i], syndromes[n - i], &exp, &log);
        }
        if disc == 0 {
            m += 1;
        } else {
            let coef = gf_mul(disc, gf_inv(b_disc, &exp, &log), &exp, &log);
            let old = sigma.clone();
            if sigma.len() < prev.len() + m {
                sigma.resize(prev.len() + m, 0);
            }
            for (i, &p) in prev.iter().enumerate() {
                sigma[i + m] ^= gf_mul(coef, p, &exp, &log);
            }
            if 2 * l <= n {
                l = n + 1 - l;
                prev = old;
                b_disc = disc;
                m = 1;
            } else {
                m += 1;
            }
        }
    }
    while sigma.len() > 1 && *sigma.last().unwrap() == 0 {
        sigma.pop();
    }
    let errs = sigma.len() - 1;
    if errs != l || errs > ec_len / 2 {
        return Err("Too many QR errors to correct".into());
    }
    // Chien search for error positions
    let n = codeword.len();
    let mut positions = Vec::with_capacity(errs);
    for i in 0..n {
        // Test x_inv = alpha^(-(n-1-i)) = alpha^(255 - (n-1-i))
        let power = n - 1 - i;
        let x_inv = exp[(255 - (power % 255)) % 255];
        let mut eval = 0u8;
        let mut xp = 1u8;
        for &c in &sigma {
            eval ^= gf_mul(c, xp, &exp, &log);
            xp = gf_mul(xp, x_inv, &exp, &log);
        }
        if eval == 0 {
            positions.push((i, power));
        }
    }
    if positions.len() != errs {
        return Err("QR error locator failed".into());
    }
    // Omega = (S * sigma) mod x^ec_len
    let mut omega = vec![0u8; ec_len];
    for i in 0..ec_len {
        let mut v = 0u8;
        for j in 0..sigma.len().min(i + 1) {
            v ^= gf_mul(sigma[j], syndromes[i - j], &exp, &log);
        }
        omega[i] = v;
    }
    // Forney error magnitudes (for b = 0, e_k = X_k * Omega(X_k^-1) / sigma'(X_k^-1))
    for (idx, power) in positions {
        let x = exp[power % 255];
        let x_inv = exp[(255 - (power % 255)) % 255];
        let mut num = 0u8;
        let mut xp = 1u8;
        for &c in &omega {
            num ^= gf_mul(c, xp, &exp, &log);
            xp = gf_mul(xp, x_inv, &exp, &log);
        }
        // Formal derivative of sigma in GF(2^m): odd-index terms
        let mut den = 0u8;
        let x_inv2 = gf_mul(x_inv, x_inv, &exp, &log);
        let mut xp2 = 1u8;
        let mut k = 1usize;
        while k < sigma.len() {
            den ^= gf_mul(sigma[k], xp2, &exp, &log);
            xp2 = gf_mul(xp2, x_inv2, &exp, &log);
            k += 2;
        }
        if den == 0 {
            return Err("QR error magnitude failed".into());
        }
        let mag = gf_mul(x, gf_mul(num, gf_inv(den, &exp, &log), &exp, &log), &exp, &log);
        codeword[idx] ^= mag;
    }
    // Verify syndromes are now zero
    for i in 0..ec_len {
        let mut val = 0u8;
        let x = exp[i];
        for &c in codeword.iter() {
            val = gf_mul(val, x, &exp, &log) ^ c;
        }
        if val != 0 {
            return Err("QR correction verification failed".into());
        }
    }
    Ok(())
}

// --------------------------------------------------- Version / ECC tables

/// Version parameters for Versions 1..=10, ECC Level M (ISO/IEC 18004 Table 9).
/// `(total_codewords, ec_per_block, blocks_g1, data_g1, blocks_g2, data_g2)`
struct VersionSpec {
    total: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
}

const VERSIONS_M: [VersionSpec; 10] = [
    VersionSpec { total: 26,  ec_per_block: 10, g1_blocks: 1, g1_data: 16, g2_blocks: 0, g2_data: 0 }, // V1
    VersionSpec { total: 44,  ec_per_block: 16, g1_blocks: 1, g1_data: 28, g2_blocks: 0, g2_data: 0 }, // V2
    VersionSpec { total: 70,  ec_per_block: 26, g1_blocks: 1, g1_data: 44, g2_blocks: 0, g2_data: 0 }, // V3
    VersionSpec { total: 100, ec_per_block: 18, g1_blocks: 2, g1_data: 32, g2_blocks: 0, g2_data: 0 }, // V4
    VersionSpec { total: 134, ec_per_block: 24, g1_blocks: 2, g1_data: 43, g2_blocks: 0, g2_data: 0 }, // V5
    VersionSpec { total: 172, ec_per_block: 16, g1_blocks: 4, g1_data: 27, g2_blocks: 0, g2_data: 0 }, // V6
    VersionSpec { total: 196, ec_per_block: 18, g1_blocks: 4, g1_data: 31, g2_blocks: 0, g2_data: 0 }, // V7
    VersionSpec { total: 242, ec_per_block: 22, g1_blocks: 2, g1_data: 38, g2_blocks: 2, g2_data: 39 }, // V8
    VersionSpec { total: 292, ec_per_block: 22, g1_blocks: 3, g1_data: 36, g2_blocks: 2, g2_data: 37 }, // V9
    VersionSpec { total: 346, ec_per_block: 26, g1_blocks: 4, g1_data: 43, g2_blocks: 1, g2_data: 44 }, // V10
];

/// ECC Level L / Q / H tables for decoding symbols generated by external tools too (V1..=10).
fn version_spec(version: usize, ec_level: u8) -> Option<VersionSpec> {
    if !(1..=10).contains(&version) {
        return None;
    }
    let idx = version - 1;
    // ec_level format indicator bits: 01 = L (1), 00 = M (0), 11 = Q (3), 10 = H (2)
    let spec = match ec_level {
        0 => &VERSIONS_M[idx],
        1 => &[
            VersionSpec { total: 26,  ec_per_block: 7,  g1_blocks: 1, g1_data: 19, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 44,  ec_per_block: 10, g1_blocks: 1, g1_data: 34, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 70,  ec_per_block: 15, g1_blocks: 1, g1_data: 55, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 100, ec_per_block: 20, g1_blocks: 1, g1_data: 80, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 134, ec_per_block: 26, g1_blocks: 1, g1_data: 108, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 172, ec_per_block: 18, g1_blocks: 2, g1_data: 68, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 196, ec_per_block: 20, g1_blocks: 2, g1_data: 78, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 242, ec_per_block: 24, g1_blocks: 2, g1_data: 97, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 292, ec_per_block: 30, g1_blocks: 2, g1_data: 116, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 346, ec_per_block: 18, g1_blocks: 2, g1_data: 68, g2_blocks: 2, g2_data: 69 },
        ][idx],
        3 => &[
            VersionSpec { total: 26,  ec_per_block: 13, g1_blocks: 1, g1_data: 13, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 44,  ec_per_block: 22, g1_blocks: 1, g1_data: 22, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 70,  ec_per_block: 18, g1_blocks: 2, g1_data: 17, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 100, ec_per_block: 26, g1_blocks: 2, g1_data: 24, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 134, ec_per_block: 18, g1_blocks: 2, g1_data: 15, g2_blocks: 2, g2_data: 16 },
            VersionSpec { total: 172, ec_per_block: 24, g1_blocks: 4, g1_data: 19, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 196, ec_per_block: 18, g1_blocks: 2, g1_data: 14, g2_blocks: 4, g2_data: 15 },
            VersionSpec { total: 242, ec_per_block: 22, g1_blocks: 4, g1_data: 18, g2_blocks: 2, g2_data: 19 },
            VersionSpec { total: 292, ec_per_block: 20, g1_blocks: 4, g1_data: 16, g2_blocks: 4, g2_data: 17 },
            VersionSpec { total: 346, ec_per_block: 24, g1_blocks: 6, g1_data: 19, g2_blocks: 2, g2_data: 20 },
        ][idx],
        2 => &[
            VersionSpec { total: 26,  ec_per_block: 17, g1_blocks: 1, g1_data: 9,  g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 44,  ec_per_block: 28, g1_blocks: 1, g1_data: 16, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 70,  ec_per_block: 22, g1_blocks: 2, g1_data: 13, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 100, ec_per_block: 16, g1_blocks: 4, g1_data: 9,  g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 134, ec_per_block: 22, g1_blocks: 2, g1_data: 11, g2_blocks: 2, g2_data: 12 },
            VersionSpec { total: 172, ec_per_block: 28, g1_blocks: 4, g1_data: 15, g2_blocks: 0, g2_data: 0 },
            VersionSpec { total: 196, ec_per_block: 26, g1_blocks: 4, g1_data: 13, g2_blocks: 1, g2_data: 14 },
            VersionSpec { total: 242, ec_per_block: 26, g1_blocks: 4, g1_data: 14, g2_blocks: 2, g2_data: 15 },
            VersionSpec { total: 292, ec_per_block: 24, g1_blocks: 4, g1_data: 12, g2_blocks: 4, g2_data: 13 },
            VersionSpec { total: 346, ec_per_block: 28, g1_blocks: 6, g1_data: 15, g2_blocks: 2, g2_data: 16 },
        ][idx],
        _ => return None,
    };
    Some(VersionSpec { ..*spec })
}

fn alignment_centers(version: usize) -> &'static [usize] {
    match version {
        1 => &[],
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        7 => &[6, 22, 38],
        8 => &[6, 24, 42],
        9 => &[6, 26, 46],
        10 => &[6, 28, 50],
        _ => &[],
    }
}

fn format_bits(ec_level: u8, mask: u8) -> u16 {
    let data = ((ec_level as u16) << 3) | (mask as u16);
    let mut rem = data << 10;
    for bit in (10..=14).rev() {
        if rem & (1 << bit) != 0 {
            rem ^= 0x537 << (bit - 10);
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn version_bits(version: usize) -> u32 {
    let data = version as u32;
    let mut rem = data << 12;
    for bit in (12..=17).rev() {
        if rem & (1 << bit) != 0 {
            rem ^= 0x1f25 << (bit - 12);
        }
    }
    (data << 12) | rem
}

fn mask_bit(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => (y / 2 + x / 3) % 2 == 0,
        5 => (x * y) % 2 + (x * y) % 3 == 0,
        6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
        _ => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
    }
}

fn function_mask(version: usize) -> (Matrix, Vec<bool>) {
    let size = version * 4 + 17;
    let mut mat = Matrix::new(size);
    let mut func = vec![false; size * size];
    let mut set_f = |x: usize, y: usize, v: bool| {
        mat.set(x, y, v);
        func[y * size + x] = true;
    };
    // Finder patterns + separators
    for &(ox, oy) in &[(0usize, 0usize), (size - 7, 0), (0, size - 7)] {
        for dy in -1isize..=7 {
            for dx in -1isize..=7 {
                let x = ox as isize + dx;
                let y = oy as isize + dy;
                if x < 0 || y < 0 || x >= size as isize || y >= size as isize {
                    continue;
                }
                let in_box = dx >= 0 && dx < 7 && dy >= 0 && dy < 7;
                let dark = in_box
                    && (dx == 0
                        || dx == 6
                        || dy == 0
                        || dy == 6
                        || ((2..=4).contains(&dx) && (2..=4).contains(&dy)));
                set_f(x as usize, y as usize, dark);
            }
        }
    }
    // Timing patterns
    for i in 8..(size - 8) {
        set_f(i, 6, i % 2 == 0);
        set_f(6, i, i % 2 == 0);
    }
    // Alignment patterns
    let centers = alignment_centers(version);
    for &cy in centers {
        for &cx in centers {
            let near_finder = (cx <= 8 && cy <= 8)
                || (cx >= size - 9 && cy <= 8)
                || (cx <= 8 && cy >= size - 9);
            if near_finder {
                continue;
            }
            for dy in -2isize..=2 {
                for dx in -2isize..=2 {
                    let dist = dx.abs().max(dy.abs());
                    set_f((cx as isize + dx) as usize, (cy as isize + dy) as usize, dist != 1);
                }
            }
        }
    }
    // Reserve format info + dark module
    for i in 0..=8 {
        if i != 6 {
            set_f(i, 8, false);
            set_f(8, i, false);
        }
    }
    for i in 0..8 {
        set_f(size - 1 - i, 8, false);
    }
    for i in 0..7 {
        set_f(8, size - 1 - i, false);
    }
    set_f(8, size - 8, true);
    // Version info for V7+
    if version >= 7 {
        let bits = version_bits(version);
        for i in 0..18 {
            let dark = (bits >> i) & 1 != 0;
            let a = i / 3;
            let b = size - 11 + (i % 3);
            set_f(a, b, dark);
            set_f(b, a, dark);
        }
    }
    (mat, func)
}

fn write_format(mat: &mut Matrix, ec_level: u8, mask: u8) {
    let size = mat.size;
    let bits = format_bits(ec_level, mask);
    let coords_a = [
        (0, 8), (1, 8), (2, 8), (3, 8), (4, 8), (5, 8), (7, 8), (8, 8),
        (8, 7), (8, 5), (8, 4), (8, 3), (8, 2), (8, 1), (8, 0),
    ];
    let coords_b = [
        (8, size - 1), (8, size - 2), (8, size - 3), (8, size - 4), (8, size - 5), (8, size - 6), (8, size - 7),
        (size - 8, 8), (size - 7, 8), (size - 6, 8), (size - 5, 8), (size - 4, 8), (size - 3, 8), (size - 2, 8), (size - 1, 8),
    ];
    for i in 0..15 {
        let dark = (bits >> (14 - i)) & 1 != 0;
        mat.set(coords_a[i].0, coords_a[i].1, dark);
        mat.set(coords_b[i].0, coords_b[i].1, dark);
    }
}

fn penalty(mat: &Matrix) -> usize {
    let n = mat.size;
    let mut score = 0usize;
    // Rule 1: runs of 5+ same-color modules
    for horiz in [true, false] {
        for a in 0..n {
            let mut run = 1usize;
            for b in 1..n {
                let cur = if horiz { mat.get(b, a) } else { mat.get(a, b) };
                let prev = if horiz { mat.get(b - 1, a) } else { mat.get(a, b - 1) };
                if cur == prev {
                    run += 1;
                    if run == 5 {
                        score += 3;
                    } else if run > 5 {
                        score += 1;
                    }
                } else {
                    run = 1;
                }
            }
        }
    }
    // Rule 2: 2x2 blocks
    for y in 0..(n - 1) {
        for x in 0..(n - 1) {
            let c = mat.get(x, y);
            if c == mat.get(x + 1, y) && c == mat.get(x, y + 1) && c == mat.get(x + 1, y + 1) {
                score += 3;
            }
        }
    }
    // Rule 3: finder-like patterns 1:1:3:1:1 with 4 light modules on either side
    const P1: [bool; 11] = [true, false, true, true, true, false, true, false, false, false, false];
    const P2: [bool; 11] = [false, false, false, false, true, false, true, true, true, false, true];
    for horiz in [true, false] {
        for a in 0..n {
            for b in 0..=n.saturating_sub(11) {
                let mut m1 = true;
                let mut m2 = true;
                for k in 0..11 {
                    let v = if horiz { mat.get(b + k, a) } else { mat.get(a, b + k) };
                    if v != P1[k] { m1 = false; }
                    if v != P2[k] { m2 = false; }
                }
                if m1 || m2 {
                    score += 40;
                }
            }
        }
    }
    // Rule 4: balance of dark modules
    let dark = mat.dark.iter().filter(|&&d| d).count();
    let total = n * n;
    let pct = (dark * 100) / total;
    let diff = pct.abs_diff(50) / 5;
    score + diff * 10
}

// ----------------------------------------------------------------- Encoder

/// Encodes `payload` (UTF-8 bytes, up to 213 bytes) as a QR Code Model 2
/// symbol at Error Correction Level M.
pub(crate) fn encode(payload: &str) -> Result<Matrix, String> {
    let bytes = payload.as_bytes();
    let mut chosen = None;
    for v in 1..=10usize {
        let spec = &VERSIONS_M[v - 1];
        let data_cap = spec.g1_blocks * spec.g1_data + spec.g2_blocks * spec.g2_data;
        let len_bits = if v < 10 { 8 } else { 16 };
        let needed_bits = 4 + len_bits + bytes.len() * 8;
        if needed_bits <= data_cap * 8 {
            chosen = Some((v, data_cap));
            break;
        }
    }
    let (version, data_cap) = chosen.ok_or("QR payload exceeds Version 10-M capacity (213 bytes)")?;
    let spec = &VERSIONS_M[version - 1];

    // Bit stream: Byte mode (0100) + length + payload + terminator + pad bytes
    let mut bits: Vec<bool> = Vec::with_capacity(data_cap * 8);
    let push_bits = |bits: &mut Vec<bool>, val: usize, count: usize| {
        for i in (0..count).rev() {
            bits.push((val >> i) & 1 != 0);
        }
    };
    push_bits(&mut bits, 0b0100, 4);
    push_bits(&mut bits, bytes.len(), if version < 10 { 8 } else { 16 });
    for &b in bytes {
        push_bits(&mut bits, b as usize, 8);
    }
    let term = (data_cap * 8 - bits.len()).min(4);
    for _ in 0..term {
        bits.push(false);
    }
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    let mut data = Vec::with_capacity(data_cap);
    for chunk in bits.chunks_exact(8) {
        let mut byte = 0u8;
        for &b in chunk {
            byte = (byte << 1) | u8::from(b);
        }
        data.push(byte);
    }
    let pads = [0xec, 0x11];
    let mut pad_i = 0;
    while data.len() < data_cap {
        data.push(pads[pad_i % 2]);
        pad_i += 1;
    }

    // Split into blocks, compute RS ECC, interleave
    let (exp, log) = gf_tables();
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut ecs: Vec<Vec<u8>> = Vec::new();
    let mut off = 0usize;
    for _ in 0..spec.g1_blocks {
        let slice = &data[off..off + spec.g1_data];
        ecs.push(rs_encode(slice, spec.ec_per_block, &exp, &log));
        blocks.push(slice.to_vec());
        off += spec.g1_data;
    }
    for _ in 0..spec.g2_blocks {
        let slice = &data[off..off + spec.g2_data];
        ecs.push(rs_encode(slice, spec.ec_per_block, &exp, &log));
        blocks.push(slice.to_vec());
        off += spec.g2_data;
    }
    let max_data = spec.g1_data.max(spec.g2_data);
    let mut codewords = Vec::with_capacity(spec.total);
    for i in 0..max_data {
        for blk in &blocks {
            if i < blk.len() {
                codewords.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ecs {
            codewords.push(ec[i]);
        }
    }

    // Place data bits in upward/downward two-column zigzag
    let (base, func) = function_mask(version);
    let size = base.size;
    let mut unmasked = base.clone();
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut x = size as isize - 1;
    while x > 0 {
        if x == 6 {
            x -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in [0isize, -1isize] {
                let col = (x + dx) as usize;
                if func[y * size + col] {
                    continue;
                }
                let bit = if bit_idx < codewords.len() * 8 {
                    (codewords[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1 != 0
                } else {
                    false
                };
                unmasked.set(col, y, bit);
                bit_idx += 1;
            }
        }
        upward = !upward;
        x -= 2;
    }

    // Choose lowest-penalty mask (0..8)
    let mut best = None::<(usize, Matrix)>;
    for mask in 0..8u8 {
        let mut candidate = unmasked.clone();
        for y in 0..size {
            for x in 0..size {
                if !func[y * size + x] && mask_bit(mask, x, y) {
                    let cur = candidate.get(x, y);
                    candidate.set(x, y, !cur);
                }
            }
        }
        write_format(&mut candidate, 0, mask);
        let p = penalty(&candidate);
        if best.as_ref().is_none_or(|(bp, _)| p < *bp) {
            best = Some((p, candidate));
        }
    }
    Ok(best.unwrap().1)
}

// ----------------------------------------------------------------- Decoder

fn read_format_info(mat: &Matrix) -> Option<(u8, u8)> {
    let size = mat.size;
    let coords_a = [
        (0, 8), (1, 8), (2, 8), (3, 8), (4, 8), (5, 8), (7, 8), (8, 8),
        (8, 7), (8, 5), (8, 4), (8, 3), (8, 2), (8, 1), (8, 0),
    ];
    let coords_b = [
        (8, size - 1), (8, size - 2), (8, size - 3), (8, size - 4), (8, size - 5), (8, size - 6), (8, size - 7),
        (size - 8, 8), (size - 7, 8), (size - 6, 8), (size - 5, 8), (size - 4, 8), (size - 3, 8), (size - 2, 8), (size - 1, 8),
    ];
    let mut raw_a = 0u16;
    let mut raw_b = 0u16;
    for i in 0..15 {
        raw_a = (raw_a << 1) | u16::from(mat.get(coords_a[i].0, coords_a[i].1));
        raw_b = (raw_b << 1) | u16::from(mat.get(coords_b[i].0, coords_b[i].1));
    }
    let mut best: Option<(u32, u8, u8)> = None;
    for ec in 0..4u8 {
        for mask in 0..8u8 {
            let expected = format_bits(ec, mask);
            let d = (raw_a ^ expected).count_ones().min((raw_b ^ expected).count_ones());
            if d <= 3 && best.is_none_or(|(bd, _, _)| d < bd) {
                best = Some((d, ec, mask));
            }
        }
    }
    best.map(|(_, ec, mask)| (ec, mask))
}

fn rotate90(mat: &Matrix) -> Matrix {
    let n = mat.size;
    let mut out = Matrix::new(n);
    for y in 0..n {
        for x in 0..n {
            out.set(n - 1 - y, x, mat.get(x, y));
        }
    }
    out
}

/// Decodes a sampled QR module matrix (any 90° orientation) into UTF-8 text.
pub(crate) fn decode_matrix(mat: &Matrix) -> Result<String, String> {
    if mat.size < 21 || (mat.size - 17) % 4 != 0 {
        return Err("Invalid QR module dimension".into());
    }
    let version = (mat.size - 17) / 4;
    if !(1..=10).contains(&version) {
        return Err("Unsupported QR version".into());
    }
    let mut cur = mat.clone();
    let mut last_err = "Could not read QR format".to_string();
    for _ in 0..4 {
        if let Ok(text) = decode_oriented(&cur, version) {
            return Ok(text);
        } else if let Err(e) = decode_oriented(&cur, version) {
            last_err = e;
        }
        cur = rotate90(&cur);
    }
    Err(last_err)
}

fn decode_oriented(mat: &Matrix, version: usize) -> Result<String, String> {
    let (ec_level, mask) = read_format_info(mat).ok_or("Invalid QR format info")?;
    let spec = version_spec(version, ec_level).ok_or("Unsupported QR version")?;
    let (_, func) = function_mask(version);
    let size = mat.size;

    // Extract raw codewords in zigzag order
    let mut raw = vec![0u8; spec.total];
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut x = size as isize - 1;
    while x > 0 {
        if x == 6 {
            x -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in [0isize, -1isize] {
                let col = (x + dx) as usize;
                if func[y * size + col] {
                    continue;
                }
                if bit_idx < raw.len() * 8 {
                    let bit = mat.get(col, y) ^ mask_bit(mask, col, y);
                    if bit {
                        raw[bit_idx / 8] |= 1 << (7 - (bit_idx % 8));
                    }
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        x -= 2;
    }

    // De-interleave blocks and run Reed-Solomon correction
    let total_blocks = spec.g1_blocks + spec.g2_blocks;
    let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);
    for _ in 0..spec.g1_blocks {
        blocks.push(Vec::with_capacity(spec.g1_data + spec.ec_per_block));
    }
    for _ in 0..spec.g2_blocks {
        blocks.push(Vec::with_capacity(spec.g2_data + spec.ec_per_block));
    }
    let mut off = 0usize;
    let max_data = spec.g1_data.max(spec.g2_data);
    for i in 0..max_data {
        for (bi, blk) in blocks.iter_mut().enumerate() {
            let cap = if bi < spec.g1_blocks { spec.g1_data } else { spec.g2_data };
            if i < cap {
                blk.push(raw[off]);
                off += 1;
            }
        }
    }
    for _ in 0..spec.ec_per_block {
        for blk in &mut blocks {
            blk.push(raw[off]);
            off += 1;
        }
    }
    let mut data_bytes = Vec::new();
    for (bi, blk) in blocks.iter_mut().enumerate() {
        rs_correct(blk, spec.ec_per_block)?;
        let cap = if bi < spec.g1_blocks { spec.g1_data } else { spec.g2_data };
        data_bytes.extend_from_slice(&blk[..cap]);
    }

    // Parse bit segments (Byte / Alphanumeric / Numeric)
    let mut bit_pos = 0usize;
    let read_bits = |pos: &mut usize, count: usize| -> Result<usize, String> {
        if *pos + count > data_bytes.len() * 8 {
            return Err("Truncated QR data".into());
        }
        let mut val = 0usize;
        for _ in 0..count {
            let bit = (data_bytes[*pos / 8] >> (7 - (*pos % 8))) & 1;
            val = (val << 1) | bit as usize;
            *pos += 1;
        }
        Ok(val)
    };
    let mut out = Vec::new();
    while bit_pos + 4 <= data_bytes.len() * 8 {
        let mode = read_bits(&mut bit_pos, 4)?;
        match mode {
            0b0000 => break,
            0b0100 => {
                // Byte mode
                let len = read_bits(&mut bit_pos, if version < 10 { 8 } else { 16 })?;
                for _ in 0..len {
                    out.push(read_bits(&mut bit_pos, 8)? as u8);
                }
            }
            0b0010 => {
                // Alphanumeric mode
                const ALNUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
                let len = read_bits(&mut bit_pos, if version < 10 { 9 } else { 11 })?;
                let mut left = len;
                while left >= 2 {
                    let v = read_bits(&mut bit_pos, 11)?;
                    if v / 45 >= ALNUM.len() || v % 45 >= ALNUM.len() {
                        return Err("Invalid QR alphanumeric symbol".into());
                    }
                    out.push(ALNUM[v / 45]);
                    out.push(ALNUM[v % 45]);
                    left -= 2;
                }
                if left == 1 {
                    let v = read_bits(&mut bit_pos, 6)?;
                    if v >= ALNUM.len() {
                        return Err("Invalid QR alphanumeric symbol".into());
                    }
                    out.push(ALNUM[v]);
                }
            }
            0b0001 => {
                // Numeric mode
                let len = read_bits(&mut bit_pos, if version < 10 { 10 } else { 12 })?;
                let mut left = len;
                while left >= 3 {
                    let v = read_bits(&mut bit_pos, 10)?;
                    out.extend_from_slice(format!("{v:03}").as_bytes());
                    left -= 3;
                }
                if left == 2 {
                    let v = read_bits(&mut bit_pos, 7)?;
                    out.extend_from_slice(format!("{v:02}").as_bytes());
                } else if left == 1 {
                    let v = read_bits(&mut bit_pos, 4)?;
                    out.extend_from_slice(format!("{v:01}").as_bytes());
                }
            }
            _ => return Err("Unsupported QR encoding mode".into()),
        }
    }
    String::from_utf8(out).map_err(|_| "QR payload is not valid UTF-8".into())
}

// --------------------------------------------------- Grayscale QR locator

#[derive(Clone, Copy)]
struct Finder {
    x: f64,
    y: f64,
    module: f64,
    count: usize,
}

fn ratio_ok(runs: &[usize; 5]) -> Option<f64> {
    let total: usize = runs.iter().sum();
    if total < 7 {
        return None;
    }
    let m = total as f64 / 7.0;
    let tol = m * 0.6;
    if (runs[0] as f64 - m).abs() <= tol
        && (runs[1] as f64 - m).abs() <= tol
        && (runs[2] as f64 - 3.0 * m).abs() <= 3.0 * tol
        && (runs[3] as f64 - m).abs() <= tol
        && (runs[4] as f64 - m).abs() <= tol
    {
        Some(m)
    } else {
        None
    }
}

fn cross_check_vertical(bin: &[bool], w: usize, h: usize, cx: usize, cy: usize, est: f64) -> Option<(f64, f64)> {
    if !bin[cy * w + cx] {
        return None;
    }
    let mut top = cy;
    while top > 0 && bin[(top - 1) * w + cx] { top -= 1; }
    let mut bot = cy;
    while bot + 1 < h && bin[(bot + 1) * w + cx] { bot += 1; }
    let r2 = bot - top + 1;

    let mut y = top;
    let mut r1 = 0;
    while y > 0 && !bin[(y - 1) * w + cx] { y -= 1; r1 += 1; }
    let mut r0 = 0;
    while y > 0 && bin[(y - 1) * w + cx] { y -= 1; r0 += 1; }

    let mut y2 = bot;
    let mut r3 = 0;
    while y2 + 1 < h && !bin[(y2 + 1) * w + cx] { y2 += 1; r3 += 1; }
    let mut r4 = 0;
    while y2 + 1 < h && bin[(y2 + 1) * w + cx] { y2 += 1; r4 += 1; }

    let m = ratio_ok(&[r0, r1, r2, r3, r4])?;
    if (m - est).abs() > est * 0.5 {
        return None;
    }
    let center_y = (top + bot) as f64 * 0.5 + 0.5;
    Some((center_y, (m + est) * 0.5))
}

fn binarize(luma: &[u8], w: usize, h: usize) -> Vec<bool> {
    // Integral image for fast local adaptive thresholding.
    let sat_len = w.checked_add(1).and_then(|w1| h.checked_add(1).and_then(|h1| w1.checked_mul(h1))).unwrap_or(0);
    let mut sat = vec![0u64; sat_len];
    for y in 0..h {
        let mut row_sum = 0u64;
        for x in 0..w {
            row_sum += u64::from(luma[y * w + x]);
            sat[(y + 1) * (w + 1) + (x + 1)] = sat[y * (w + 1) + (x + 1)] + row_sum;
        }
    }
    let rad = (w.min(h) / 16).clamp(8, 32);
    let mut bin = vec![false; w * h];
    for y in 0..h {
        let y0 = y.saturating_sub(rad);
        let y1 = (y + rad + 1).min(h);
        for x in 0..w {
            let x0 = x.saturating_sub(rad);
            let x1 = (x + rad + 1).min(w);
            let sum = sat[y1 * (w + 1) + x1] + sat[y0 * (w + 1) + x0]
                - sat[y0 * (w + 1) + x1]
                - sat[y1 * (w + 1) + x0];
            let area = ((x1 - x0) * (y1 - y0)) as u64;
            let mean = sum / area.max(1);
            bin[y * w + x] = u64::from(luma[y * w + x]) + 8 < mean;
        }
    }
    bin
}

/// Locates and decodes a QR code in an 8-bit grayscale frame (`luma.len() == w * h`).
pub(crate) fn decode_luma(w: usize, h: usize, luma: &[u8]) -> Result<String, String> {
    let pixels = match w.checked_mul(h) {
        Some(n) if w >= 21 && h >= 21 && w.checked_add(1).and_then(|w1| h.checked_add(1).and_then(|h1| w1.checked_mul(h1))).is_some() => n,
        _ => return Err("Camera frame dimensions are invalid".into()),
    };
    if luma.len() < pixels {
        return Err("Camera frame is too small for a QR code".into());
    }
    let bin = binarize(luma, w, h);
    let step = (h / 200).max(1);
    let mut clusters: Vec<Finder> = Vec::new();
    let mut y = 0usize;
    while y < h {
        let mut runs = [0usize; 5];
        let mut state = 0usize;
        for x in 0..w {
            let dark = bin[y * w + x];
            let expect_dark = state % 2 == 0;
            if dark == expect_dark {
                runs[state] += 1;
            } else if state < 4 {
                state += 1;
                runs[state] = 1;
            } else {
                if let Some(m) = ratio_ok(&runs) {
                    let cx = x - runs[4] - runs[3] - runs[2] / 2;
                    if let Some((cy, mm)) = cross_check_vertical(&bin, w, h, cx, y, m) {
                        let fx = cx as f64 + 0.5;
                        if let Some(c) = clusters.iter_mut().find(|c| {
                            (c.x - fx).abs() <= mm * 3.0 && (c.y - cy).abs() <= mm * 3.0
                        }) {
                            let n = c.count as f64;
                            c.x = (c.x * n + fx) / (n + 1.0);
                            c.y = (c.y * n + cy) / (n + 1.0);
                            c.module = (c.module * n + mm) / (n + 1.0);
                            c.count += 1;
                        } else {
                            clusters.push(Finder { x: fx, y: cy, module: mm, count: 1 });
                        }
                    }
                }
                runs = [runs[2], runs[3], runs[4], 1, 0];
                state = 3;
            }
        }
        y += step;
    }
    if clusters.len() < 3 {
        return Err("No QR code found in frame".into());
    }
    clusters.sort_by(|a, b| b.count.cmp(&a.count));
    let top = &clusters[..clusters.len().min(6)];
    let mut best_tri = None::<(f64, Finder, Finder, Finder)>;
    for i in 0..top.len() {
        for j in (i + 1)..top.len() {
            for k in (j + 1)..top.len() {
                let pts = [top[i], top[j], top[k]];
                let d01 = (pts[0].x - pts[1].x).hypot(pts[0].y - pts[1].y);
                let d12 = (pts[1].x - pts[2].x).hypot(pts[1].y - pts[2].y);
                let d20 = (pts[2].x - pts[0].x).hypot(pts[2].y - pts[0].y);
                let (tl, a, b, s1, s2, hyp) = if d12 >= d01 && d12 >= d20 {
                    (pts[0], pts[1], pts[2], d01, d20, d12)
                } else if d20 >= d01 && d20 >= d12 {
                    (pts[1], pts[0], pts[2], d01, d12, d20)
                } else {
                    (pts[2], pts[0], pts[1], d20, d12, d01)
                };
                if s1 < 10.0 || s2 < 10.0 {
                    continue;
                }
                let ratio = (s1 / s2 - 1.0).abs();
                let right = (hyp / (s1 * s1 + s2 * s2).sqrt() - 1.0).abs();
                if ratio < 0.25 && right < 0.2 {
                    // Cross product tells which of (a, b) is top-right vs bottom-left
                    let cross = (a.x - tl.x) * (b.y - tl.y) - (a.y - tl.y) * (b.x - tl.x);
                    let (tr, bl) = if cross > 0.0 { (a, b) } else { (b, a) };
                    let err = ratio + right;
                    if best_tri.as_ref().is_none_or(|(be, _, _, _)| err < *be) {
                        best_tri = Some((err, tl, tr, bl));
                    }
                }
            }
        }
    }
    let (_, tl, tr, bl) = best_tri.ok_or("Could not align QR finder patterns")?;
    let m = (tl.module + tr.module + bl.module) / 3.0;
    let d1 = (tr.x - tl.x).hypot(tr.y - tl.y);
    let d2 = (bl.x - tl.x).hypot(bl.y - tl.y);
    let approx_size = ((d1 + d2) * 0.5 / m + 7.0).round() as isize;
    let est_ver = ((approx_size - 17 + 2) / 4).clamp(1, 10) as usize;
    let mut candidates = vec![est_ver];
    if est_ver > 1 { candidates.push(est_ver - 1); }
    if est_ver < 10 { candidates.push(est_ver + 1); }

    let mut last_err = "Could not decode QR symbol".to_string();
    for ver in candidates {
        let size = ver * 4 + 17;
        let span = (size - 7) as f64;
        // Affine basis from finder centers at (3.5, 3.5), (size-3.5, 3.5), (3.5, size-3.5)
        let ux = (tr.x - tl.x) / span;
        let uy = (tr.y - tl.y) / span;
        let vx = (bl.x - tl.x) / span;
        let vy = (bl.y - tl.y) / span;
        let mut mat = Matrix::new(size);
        for my in 0..size {
            for mx in 0..size {
                let fx = tl.x + (mx as f64 - 3.0) * ux + (my as f64 - 3.0) * vx;
                let fy = tl.y + (mx as f64 - 3.0) * uy + (my as f64 - 3.0) * vy;
                let ix = fx.round() as isize;
                let iy = fy.round() as isize;
                if ix >= 0 && iy >= 0 && (ix as usize) < w && (iy as usize) < h {
                    mat.set(mx, my, bin[iy as usize * w + ix as usize]);
                }
            }
        }
        match decode_matrix(&mat) {
            Ok(text) => return Ok(text),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod qr_tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_pairing_links_across_versions_and_rotations() {
        let samples = [
            "rllm://pair?host=100.64.0.2&key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "rllm://pair?host=192.168.1.42&key=0123456789abcdef0123456789abcdef0123456789a=&name=Studio%20Linux%20Workstation",
            "hello",
        ];
        for payload in samples {
            let mat = encode(payload).unwrap();
            assert_eq!(decode_matrix(&mat).unwrap(), payload);
            // Rotated 90° and 180° still decode cleanly.
            let r90 = rotate90(&mat);
            assert_eq!(decode_matrix(&r90).unwrap(), payload);
            let r180 = rotate90(&r90);
            assert_eq!(decode_matrix(&r180).unwrap(), payload);
            // Rendered to a grayscale camera frame, located and decoded end-to-end.
            let (w, h, mut luma) = mat.to_luma(6, 4);
            assert_eq!(decode_luma(w, h, &luma).unwrap(), payload);
            // Survives simulated camera noise / scratches via Reed-Solomon ECC.
            for p in luma.iter_mut().step_by(37) {
                *p = p.saturating_add(15);
            }
            assert_eq!(decode_luma(w, h, &luma).unwrap(), payload);
        }
    }

    #[test]
    fn rs_corrects_multiple_corrupted_bytes() {
        let (exp, log) = gf_tables();
        let data = b"RLLM remote pairing test payload";
        let ec = rs_encode(data, 18, &exp, &log);
        let mut cw = data.to_vec();
        cw.extend_from_slice(&ec);
        let original = cw.clone();
        // Corrupt 8 bytes (within t = 18/2 = 9).
        for i in [0, 3, 7, 12, 19, 25, 34, 45] {
            cw[i] ^= 0x5a;
        }
        rs_correct(&mut cw, 18).unwrap();
        assert_eq!(cw, original);
    }
}
