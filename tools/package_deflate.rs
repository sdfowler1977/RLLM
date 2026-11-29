//! Raw DEFLATE exactly as zlib 1.3.1 produces it at level 9.
//!
//! Python's `zipfile` writes a member with
//! `zlib.compressobj(9, zlib.DEFLATED, -15)`: one raw (headerless) stream,
//! window 32 KiB, memLevel 8, default strategy, finished in one call. The
//! bytes are zlib's own. This module follows that path: the same hash chains,
//! the same lazy matcher, the same 16,383-symbol blocks, and the same Huffman
//! block choice. A member compressed here is the member the retired publisher
//! wrote.

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const MIN_LOOKAHEAD: u32 = (MAX_MATCH + MIN_MATCH + 1) as u32;
const WIN_INIT: usize = MAX_MATCH;
const TOO_FAR: u32 = 4096;
const MAX_BITS: usize = 15;
const MAX_BL_BITS: usize = 7;
const LENGTH_CODES: usize = 29;
const LITERALS: usize = 256;
const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1;
const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;
const DIST_CODE_LEN: usize = 512;

const GOOD_MATCH: u32 = 32;
const MAX_LAZY_MATCH: u32 = 258;
const NICE_MATCH: i32 = 258;
const MAX_CHAIN_LENGTH: u32 = 4096;

const EXTRA_LBITS: [u8; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_DBITS: [u8; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const EXTRA_BLBITS: [u8; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[derive(Clone, Copy)]
struct Ct {
    freq: u16,
    code: u16,
    dad: u16,
    len: u16,
}

impl Ct {
    const fn zero() -> Self {
        Self { freq: 0, code: 0, dad: 0, len: 0 }
    }
}

struct Static {
    lit_len: [u16; L_CODES + 2],
    lit_code: [u16; L_CODES + 2],
    dist_code: [u16; D_CODES],
    length_code: [u8; MAX_MATCH - MIN_MATCH + 1],
    dist_of: [u8; DIST_CODE_LEN],
    base_length: [i32; LENGTH_CODES],
    base_dist: [i32; D_CODES],
}

fn bi_reverse(mut code: u32, mut len: i32) -> u32 {
    let mut res = 0u32;
    loop {
        res |= code & 1;
        code >>= 1;
        res <<= 1;
        len -= 1;
        if len <= 0 {
            break;
        }
    }
    res >> 1
}

fn build_static() -> Static {
    let mut tables = Static {
        lit_len: [0; L_CODES + 2],
        lit_code: [0; L_CODES + 2],
        dist_code: [0; D_CODES],
        length_code: [0; MAX_MATCH - MIN_MATCH + 1],
        dist_of: [0; DIST_CODE_LEN],
        base_length: [0; LENGTH_CODES],
        base_dist: [0; D_CODES],
    };
    let mut length = 0usize;
    for code in 0..LENGTH_CODES - 1 {
        tables.base_length[code] = length as i32;
        let count = 1usize << EXTRA_LBITS[code];
        for _ in 0..count {
            tables.length_code[length] = code as u8;
            length += 1;
        }
    }
    // Match length 258 is code 285 with no extra bits, not code 284 plus bits.
    tables.length_code[length - 1] = (LENGTH_CODES - 1) as u8;

    let mut dist = 0usize;
    for code in 0..16 {
        tables.base_dist[code] = dist as i32;
        let count = 1usize << EXTRA_DBITS[code];
        for _ in 0..count {
            tables.dist_of[dist] = code as u8;
            dist += 1;
        }
    }
    dist >>= 7;
    for code in 16..D_CODES {
        tables.base_dist[code] = (dist << 7) as i32;
        let count = 1usize << (EXTRA_DBITS[code] - 7);
        for _ in 0..count {
            tables.dist_of[256 + dist] = code as u8;
            dist += 1;
        }
    }

    let mut bl_count = [0u16; MAX_BITS + 1];
    let mut n = 0usize;
    while n <= 143 {
        tables.lit_len[n] = 8;
        bl_count[8] += 1;
        n += 1;
    }
    while n <= 255 {
        tables.lit_len[n] = 9;
        bl_count[9] += 1;
        n += 1;
    }
    while n <= 279 {
        tables.lit_len[n] = 7;
        bl_count[7] += 1;
        n += 1;
    }
    while n <= 287 {
        tables.lit_len[n] = 8;
        bl_count[8] += 1;
        n += 1;
    }
    let mut next_code = [0u16; MAX_BITS + 1];
    let mut code_acc = 0u32;
    for bits in 1..=MAX_BITS {
        code_acc = (code_acc + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = code_acc as u16;
    }
    for symbol in 0..=L_CODES + 1 {
        let len = tables.lit_len[symbol];
        if len == 0 {
            continue;
        }
        let assigned = next_code[len as usize];
        tables.lit_code[symbol] = bi_reverse(assigned as u32, len as i32) as u16;
        next_code[len as usize] = assigned.wrapping_add(1);
    }
    for symbol in 0..D_CODES {
        tables.dist_code[symbol] = bi_reverse(symbol as u32, 5) as u16;
    }
    tables
}

fn d_code(tables: &Static, dist: u32) -> usize {
    if dist < 256 {
        tables.dist_of[dist as usize] as usize
    } else {
        tables.dist_of[256 + ((dist >> 7) as usize)] as usize
    }
}

fn smaller(tree: &[Ct], depth: &[u8], n: usize, m: usize) -> bool {
    tree[n].freq < tree[m].freq || (tree[n].freq == tree[m].freq && depth[n] <= depth[m])
}

fn pq_down(heap: &mut [i32], depth: &[u8], tree: &[Ct], heap_len: usize, mut k: usize) {
    let v = heap[k];
    let mut j = k << 1;
    while j <= heap_len {
        if j < heap_len && smaller(tree, depth, heap[j + 1] as usize, heap[j] as usize) {
            j += 1;
        }
        if smaller(tree, depth, v as usize, heap[j] as usize) {
            break;
        }
        heap[k] = heap[j];
        k = j;
        j <<= 1;
    }
    heap[k] = v;
    let _ = heap_len;
}

fn gen_codes(tree: &mut [Ct], max_code: i32, bl_count: &[u16]) {
    let mut next_code = [0u16; MAX_BITS + 1];
    let mut code = 0u32;
    for bits in 1..=MAX_BITS {
        code = (code + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = code as u16;
    }
    for n in 0..=max_code {
        let len = tree[n as usize].len;
        if len == 0 {
            continue;
        }
        let assigned = next_code[len as usize];
        tree[n as usize].code = bi_reverse(assigned as u32, len as i32) as u16;
        next_code[len as usize] = assigned.wrapping_add(1);
    }
}

fn gen_bitlen(
    tree: &mut [Ct],
    heap: &[i32],
    heap_max: usize,
    max_code: i32,
    max_length: usize,
    extra: &[u8],
    base: usize,
    static_lens: Option<&[u16]>,
    bl_count: &mut [u16],
    opt_len: &mut u32,
    static_len: &mut u32,
) {
    for slot in bl_count.iter_mut() {
        *slot = 0;
    }
    tree[heap[heap_max] as usize].len = 0;
    let mut overflow = 0i32;
    for h in (heap_max + 1)..HEAP_SIZE {
        let n = heap[h] as usize;
        let mut bits = tree[tree[n].dad as usize].len as usize + 1;
        if bits > max_length {
            bits = max_length;
            overflow += 1;
        }
        tree[n].len = bits as u16;
        if n as i32 > max_code {
            continue;
        }
        bl_count[bits] = bl_count[bits].wrapping_add(1);
        let mut xbits = 0u32;
        if n >= base {
            xbits = extra[n - base] as u32;
        }
        let freq = tree[n].freq as u32;
        *opt_len = opt_len.wrapping_add(freq.wrapping_mul(bits as u32 + xbits));
        if let Some(lens) = static_lens {
            *static_len = static_len.wrapping_add(freq.wrapping_mul(lens[n] as u32 + xbits));
        }
    }
    if overflow == 0 {
        return;
    }
    while overflow > 0 {
        let mut bits = max_length - 1;
        while bl_count[bits] == 0 {
            bits -= 1;
        }
        bl_count[bits] = bl_count[bits].wrapping_sub(1);
        bl_count[bits + 1] = bl_count[bits + 1].wrapping_add(2);
        bl_count[max_length] = bl_count[max_length].wrapping_sub(1);
        overflow -= 2;
    }
    let mut h = HEAP_SIZE;
    for bits in (1..=max_length).rev() {
        let mut n = bl_count[bits];
        while n != 0 {
            h -= 1;
            let m = heap[h] as usize;
            if m as i32 > max_code {
                continue;
            }
            if tree[m].len as usize != bits {
                let delta = (bits as u32).wrapping_sub(tree[m].len as u32);
                *opt_len = opt_len.wrapping_add(delta.wrapping_mul(tree[m].freq as u32));
                tree[m].len = bits as u16;
            }
            n -= 1;
        }
    }
}

fn build_tree(
    tree: &mut [Ct],
    elems: usize,
    extra: &[u8],
    base: usize,
    max_length: usize,
    static_lens: Option<&[u16]>,
    opt_len: &mut u32,
    static_len: &mut u32,
    heap: &mut [i32],
    depth: &mut [u8],
    bl_count: &mut [u16],
) -> i32 {
    let mut heap_len = 0usize;
    let mut heap_max = HEAP_SIZE;
    let mut max_code: i32 = -1;
    for n in 0..elems {
        if tree[n].freq != 0 {
            heap_len += 1;
            heap[heap_len] = n as i32;
            max_code = n as i32;
            depth[n] = 0;
        } else {
            tree[n].len = 0;
        }
    }
    while heap_len < 2 {
        let node = if max_code < 2 {
            max_code += 1;
            max_code as usize
        } else {
            0
        };
        heap_len += 1;
        heap[heap_len] = node as i32;
        tree[node].freq = 1;
        depth[node] = 0;
        *opt_len = opt_len.wrapping_sub(1);
        if let Some(lens) = static_lens {
            *static_len = static_len.wrapping_sub(lens[node] as u32);
        }
    }
    for n in (1..=heap_len / 2).rev() {
        pq_down(heap, depth, tree, heap_len, n);
    }
    let mut node = elems;
    while heap_len >= 2 {
        let n = heap[1] as usize;
        heap[1] = heap[heap_len];
        heap_len -= 1;
        pq_down(heap, depth, tree, heap_len, 1);
        let m = heap[1] as usize;
        heap_max -= 1;
        heap[heap_max] = n as i32;
        heap_max -= 1;
        heap[heap_max] = m as i32;
        tree[node].freq = tree[n].freq.wrapping_add(tree[m].freq);
        depth[node] = depth[n].max(depth[m]).wrapping_add(1);
        tree[n].dad = node as u16;
        tree[m].dad = node as u16;
        heap[1] = node as i32;
        node += 1;
        pq_down(heap, depth, tree, heap_len, 1);
    }
    heap_max -= 1;
    heap[heap_max] = heap[1];
    gen_bitlen(
        tree,
        heap,
        heap_max,
        max_code,
        max_length,
        extra,
        base,
        static_lens,
        bl_count,
        opt_len,
        static_len,
    );
    gen_codes(tree, max_code, bl_count);
    max_code
}

fn scan_tree(tree: &mut [Ct], max_code: i32, bl: &mut [Ct]) {
    let mut prevlen: i32 = -1;
    let mut nextlen = tree[0].len as i32;
    let mut count = 0i32;
    let mut max_count = 7i32;
    let mut min_count = 4i32;
    if nextlen == 0 {
        max_count = 138;
        min_count = 3;
    }
    tree[max_code as usize + 1].len = 0xffff;
    for n in 0..=max_code {
        let curlen = nextlen;
        nextlen = tree[n as usize + 1].len as i32;
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        } else if count < min_count {
            bl[curlen as usize].freq = bl[curlen as usize].freq.wrapping_add(count as u16);
        } else if curlen != 0 {
            if curlen != prevlen {
                bl[curlen as usize].freq = bl[curlen as usize].freq.wrapping_add(1);
            }
            bl[REP_3_6].freq = bl[REP_3_6].freq.wrapping_add(1);
        } else if count <= 10 {
            bl[REPZ_3_10].freq = bl[REPZ_3_10].freq.wrapping_add(1);
        } else {
            bl[REPZ_11_138].freq = bl[REPZ_11_138].freq.wrapping_add(1);
        }
        count = 0;
        prevlen = curlen;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        } else if curlen == nextlen {
            max_count = 6;
            min_count = 3;
        } else {
            max_count = 7;
            min_count = 4;
        }
    }
}

struct State<'a> {
    input: &'a [u8],
    input_pos: usize,
    pending: Vec<u8>,
    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    w_size: u32,
    w_mask: usize,
    window_size: usize,
    hash_shift: u32,
    hash_mask: u32,
    ins_h: u32,
    block_start: i64,
    match_length: u32,
    prev_match: u32,
    match_available: bool,
    strstart: u32,
    match_start: u32,
    lookahead: u32,
    prev_length: u32,
    insert: u32,
    dyn_ltree: Vec<Ct>,
    dyn_dtree: Vec<Ct>,
    bl_tree: Vec<Ct>,
    bl_count: [u16; MAX_BITS + 1],
    heap: Vec<i32>,
    depth: Vec<u8>,
    opt_len: u32,
    static_len: u32,
    sym_buf: Vec<u8>,
    sym_next: usize,
    sym_end: usize,
    bi_buf: u16,
    bi_valid: i32,
    high_water: usize,
    lit_max: i32,
    dist_max: i32,
    tables: Static,
}

impl<'a> State<'a> {
    fn new(input: &'a [u8]) -> Self {
        let w_size = 1u32 << 15;
        let hash_bits = 8u32 + 7;
        let hash_size = 1usize << hash_bits;
        let lit_bufsize = 1usize << (8 + 6);
        let window_size = 2 * w_size as usize;
        Self {
            input,
            input_pos: 0,
            pending: Vec::with_capacity(input.len() / 2 + 64),
            window: vec![0u8; window_size],
            prev: vec![0u16; w_size as usize],
            head: vec![0u16; hash_size],
            w_size,
            w_mask: w_size as usize - 1,
            window_size,
            hash_shift: (hash_bits + MIN_MATCH as u32 - 1) / MIN_MATCH as u32,
            hash_mask: (hash_size as u32) - 1,
            ins_h: 0,
            block_start: 0,
            match_length: MIN_MATCH as u32 - 1,
            prev_match: 0,
            match_available: false,
            strstart: 0,
            match_start: 0,
            lookahead: 0,
            prev_length: MIN_MATCH as u32 - 1,
            insert: 0,
            dyn_ltree: vec![Ct::zero(); HEAP_SIZE],
            dyn_dtree: vec![Ct::zero(); 2 * D_CODES + 1],
            bl_tree: vec![Ct::zero(); 2 * BL_CODES + 1],
            bl_count: [0; MAX_BITS + 1],
            heap: vec![0i32; HEAP_SIZE],
            depth: vec![0u8; HEAP_SIZE],
            opt_len: 0,
            static_len: 0,
            sym_buf: vec![0u8; (lit_bufsize - 1) * 3],
            sym_next: 0,
            sym_end: (lit_bufsize - 1) * 3,
            bi_buf: 0,
            bi_valid: 0,
            high_water: 0,
            lit_max: 0,
            dist_max: 0,
            tables: build_static(),
        }
    }

    fn max_dist(&self) -> u32 {
        self.w_size - MIN_LOOKAHEAD
    }

    fn init_block(&mut self) {
        for node in &mut self.dyn_ltree[..L_CODES] {
            node.freq = 0;
        }
        for node in &mut self.dyn_dtree[..D_CODES] {
            node.freq = 0;
        }
        for node in &mut self.bl_tree[..BL_CODES] {
            node.freq = 0;
        }
        self.dyn_ltree[END_BLOCK].freq = 1;
        self.opt_len = 0;
        self.static_len = 0;
        self.sym_next = 0;
    }

    fn put_byte(&mut self, byte: u8) {
        self.pending.push(byte);
    }

    fn put_short(&mut self, value: u16) {
        self.pending.push((value & 0xff) as u8);
        self.pending.push((value >> 8) as u8);
    }

    fn send_bits(&mut self, value: i32, length: i32) {
        if self.bi_valid > 16 - length {
            let shifted = (value as u32) << self.bi_valid;
            self.bi_buf |= shifted as u16;
            self.put_short(self.bi_buf);
            self.bi_buf = ((value as u32) >> (16 - self.bi_valid)) as u16;
            self.bi_valid += length - 16;
        } else {
            let shifted = (value as u32) << self.bi_valid;
            self.bi_buf |= shifted as u16;
            self.bi_valid += length;
        }
    }

    fn send_code_pair(&mut self, code: u16, len: u16) {
        self.send_bits(code as i32, len as i32);
    }

    fn bi_windup(&mut self) {
        if self.bi_valid > 8 {
            self.put_short(self.bi_buf);
        } else if self.bi_valid > 0 {
            self.put_byte(self.bi_buf as u8);
        }
        self.bi_buf = 0;
        self.bi_valid = 0;
    }

    fn slide_hash(&mut self) {
        let wsize = self.w_size;
        for slot in &mut self.head {
            let value = *slot as u32;
            *slot = if value >= wsize { (value - wsize) as u16 } else { 0 };
        }
        for slot in &mut self.prev {
            let value = *slot as u32;
            *slot = if value >= wsize { (value - wsize) as u16 } else { 0 };
        }
    }

    fn read_input(&mut self, at: usize, size: usize) -> usize {
        let avail = self.input.len() - self.input_pos;
        let len = avail.min(size);
        if len == 0 {
            return 0;
        }
        let from = self.input_pos;
        self.window[at..at + len].copy_from_slice(&self.input[from..from + len]);
        self.input_pos += len;
        len
    }

    fn fill_window(&mut self) {
        let wsize = self.w_size;
        loop {
            let mut more = self.window_size - self.lookahead as usize - self.strstart as usize;
            if self.strstart >= wsize + self.max_dist() {
                let copy_len = wsize as usize - more;
                self.window.copy_within(wsize as usize..wsize as usize + copy_len, 0);
                self.match_start = self.match_start.wrapping_sub(wsize);
                self.strstart -= wsize;
                self.block_start -= wsize as i64;
                if self.insert > self.strstart {
                    self.insert = self.strstart;
                }
                self.slide_hash();
                more += wsize as usize;
            }
            if self.input_pos >= self.input.len() {
                break;
            }
            let n = self.read_input(self.strstart as usize + self.lookahead as usize, more);
            self.lookahead += n as u32;
            if self.lookahead + self.insert >= MIN_MATCH as u32 {
                let mut str_pos = self.strstart - self.insert;
                self.ins_h = self.window[str_pos as usize] as u32;
                self.ins_h = ((self.ins_h << self.hash_shift) ^ self.window[str_pos as usize + 1] as u32) & self.hash_mask;
                while self.insert != 0 {
                    let byte = self.window[str_pos as usize + MIN_MATCH - 1];
                    self.ins_h = ((self.ins_h << self.hash_shift) ^ byte as u32) & self.hash_mask;
                    let hash = self.ins_h as usize;
                    self.prev[(str_pos as usize) & self.w_mask] = self.head[hash];
                    self.head[hash] = str_pos as u16;
                    str_pos += 1;
                    self.insert -= 1;
                    if self.lookahead + self.insert < MIN_MATCH as u32 {
                        break;
                    }
                }
            }
            if self.lookahead >= MIN_LOOKAHEAD || self.input_pos >= self.input.len() {
                break;
            }
        }
        if self.high_water < self.window_size {
            let curr = self.strstart as usize + self.lookahead as usize;
            if self.high_water < curr {
                let mut init = self.window_size - curr;
                if init > WIN_INIT {
                    init = WIN_INIT;
                }
                self.window[curr..curr + init].fill(0);
                self.high_water = curr + init;
            } else if self.high_water < curr + WIN_INIT {
                let mut init = curr + WIN_INIT - self.high_water;
                if init > self.window_size - self.high_water {
                    init = self.window_size - self.high_water;
                }
                let start = self.high_water;
                self.window[start..start + init].fill(0);
                self.high_water += init;
            }
        }
    }

    fn insert_string(&mut self, str_pos: u32) -> u32 {
        let byte = self.window[str_pos as usize + MIN_MATCH - 1];
        self.ins_h = ((self.ins_h << self.hash_shift) ^ byte as u32) & self.hash_mask;
        let hash = self.ins_h as usize;
        let head = self.head[hash];
        self.prev[(str_pos as usize) & self.w_mask] = head;
        self.head[hash] = str_pos as u16;
        head as u32
    }

    fn longest_match(&mut self, mut cur_match: u32) -> u32 {
        let mut chain_length = MAX_CHAIN_LENGTH;
        let strstart = self.strstart as usize;
        let mut best_len = self.prev_length as i32;
        let mut nice_match = NICE_MATCH;
        let limit = if self.strstart > self.max_dist() { self.strstart - self.max_dist() } else { 0 };
        let wmask = self.w_mask;
        if self.prev_length >= GOOD_MATCH {
            chain_length >>= 2;
        }
        if (nice_match as u32) > self.lookahead {
            nice_match = self.lookahead as i32;
        }
        let strend = strstart + MAX_MATCH;
        loop {
            let match_at = cur_match as usize;
            let best = best_len as usize;
            let scan_end1 = self.window[strstart + best - 1];
            let scan_end = self.window[strstart + best];
            if self.window[match_at + best] != scan_end
                || self.window[match_at + best - 1] != scan_end1
                || self.window[match_at] != self.window[strstart]
                || self.window[match_at + 1] != self.window[strstart + 1]
            {
                // The chain step is the loop condition below.
            } else {
                let mut scan_i = strstart + 2;
                let mut match_i = match_at + 2;
                loop {
                    scan_i += 1;
                    match_i += 1;
                    if self.window[scan_i] != self.window[match_i] {
                        break;
                    }
                    scan_i += 1;
                    match_i += 1;
                    if self.window[scan_i] != self.window[match_i] {
                        break;
                    }
                    scan_i += 1;
                    match_i += 1;
                    if self.window[scan_i] != self.window[match_i] {
                        break;
                    }
                    scan_i += 1;
                    match_i += 1;
                    if self.window[scan_i] != self.window[match_i] {
                        break;
                    }
                    scan_i += 1;
                    match_i += 1;
                    if self.window[scan_i] != self.window[match_i] {
                        break;
                    }
                    scan_i += 1;
                    match_i += 1;
                    if self.window[scan_i] != self.window[match_i] {
                        break;
                    }
                    scan_i += 1;
                    match_i += 1;
                    if self.window[scan_i] != self.window[match_i] {
                        break;
                    }
                    scan_i += 1;
                    match_i += 1;
                    if self.window[scan_i] != self.window[match_i] {
                        break;
                    }
                    if scan_i >= strend {
                        break;
                    }
                }
                let len = MAX_MATCH as i32 - (strend as i32 - scan_i as i32);
                if len > best_len {
                    self.match_start = cur_match;
                    best_len = len;
                    if len >= nice_match {
                        break;
                    }
                }
            }
            let next = self.prev[(cur_match as usize) & wmask] as u32;
            if next <= limit {
                break;
            }
            chain_length -= 1;
            if chain_length == 0 {
                break;
            }
            cur_match = next;
        }
        if (best_len as u32) <= self.lookahead {
            best_len as u32
        } else {
            self.lookahead
        }
    }

    fn tally_lit(&mut self, byte: u8) -> bool {
        self.sym_buf[self.sym_next] = 0;
        self.sym_next += 1;
        self.sym_buf[self.sym_next] = 0;
        self.sym_next += 1;
        self.sym_buf[self.sym_next] = byte;
        self.sym_next += 1;
        self.dyn_ltree[byte as usize].freq = self.dyn_ltree[byte as usize].freq.wrapping_add(1);
        self.sym_next == self.sym_end
    }

    fn tally_dist(&mut self, distance: u32, length: u32) -> bool {
        let len = length as u8;
        let dist = distance as u16;
        self.sym_buf[self.sym_next] = dist as u8;
        self.sym_next += 1;
        self.sym_buf[self.sym_next] = (dist >> 8) as u8;
        self.sym_next += 1;
        self.sym_buf[self.sym_next] = len;
        self.sym_next += 1;
        let dist_m1 = dist as u32 - 1;
        let lcode = self.tables.length_code[len as usize] as usize;
        self.dyn_ltree[lcode + LITERALS + 1].freq = self.dyn_ltree[lcode + LITERALS + 1].freq.wrapping_add(1);
        let dcode = d_code(&self.tables, dist_m1);
        self.dyn_dtree[dcode].freq = self.dyn_dtree[dcode].freq.wrapping_add(1);
        self.sym_next == self.sym_end
    }

    fn send_tree(&mut self, which_lit: bool, max_code: i32) {
        let tree_len = if which_lit { self.dyn_ltree[0].len } else { self.dyn_dtree[0].len };
        let mut prevlen: i32 = -1;
        let mut nextlen = tree_len as i32;
        let mut count = 0i32;
        let mut max_count = 7i32;
        let mut min_count = 4i32;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = if which_lit { self.dyn_ltree[n as usize + 1].len } else { self.dyn_dtree[n as usize + 1].len } as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                loop {
                    let code = self.bl_tree[curlen as usize].code;
                    let len = self.bl_tree[curlen as usize].len;
                    self.send_code_pair(code, len);
                    count -= 1;
                    if count == 0 {
                        break;
                    }
                }
            } else if curlen != 0 {
                if curlen != prevlen {
                    let code = self.bl_tree[curlen as usize].code;
                    let len = self.bl_tree[curlen as usize].len;
                    self.send_code_pair(code, len);
                    count -= 1;
                }
                let code = self.bl_tree[REP_3_6].code;
                let len = self.bl_tree[REP_3_6].len;
                self.send_code_pair(code, len);
                self.send_bits(count - 3, 2);
            } else if count <= 10 {
                let code = self.bl_tree[REPZ_3_10].code;
                let len = self.bl_tree[REPZ_3_10].len;
                self.send_code_pair(code, len);
                self.send_bits(count - 3, 3);
            } else {
                let code = self.bl_tree[REPZ_11_138].code;
                let len = self.bl_tree[REPZ_11_138].len;
                self.send_code_pair(code, len);
                self.send_bits(count - 11, 7);
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    fn compress_block(&mut self, static_trees: bool) {
        let mut sx = 0usize;
        if self.sym_next != 0 {
            loop {
                let dist = self.sym_buf[sx] as u32 + ((self.sym_buf[sx + 1] as u32) << 8);
                sx += 2;
                let lc = self.sym_buf[sx];
                sx += 1;
                if dist == 0 {
                    if static_trees {
                        let code = self.tables.lit_code[lc as usize];
                        let len = self.tables.lit_len[lc as usize];
                        self.send_code_pair(code, len);
                    } else {
                        let code = self.dyn_ltree[lc as usize].code;
                        let len = self.dyn_ltree[lc as usize].len;
                        self.send_code_pair(code, len);
                    }
                } else {
                    let lcode = self.tables.length_code[lc as usize] as usize;
                    let lit_symbol = lcode + LITERALS + 1;
                    if static_trees {
                        self.send_code_pair(self.tables.lit_code[lit_symbol], self.tables.lit_len[lit_symbol]);
                    } else {
                        self.send_code_pair(self.dyn_ltree[lit_symbol].code, self.dyn_ltree[lit_symbol].len);
                    }
                    let extra = EXTRA_LBITS[lcode] as i32;
                    if extra != 0 {
                        let value = lc as i32 - self.tables.base_length[lcode];
                        self.send_bits(value, extra);
                        let _ = value;
                    }
                    let dist_m1 = dist - 1;
                    let dcode = d_code(&self.tables, dist_m1);
                    if static_trees {
                        self.send_code_pair(self.tables.dist_code[dcode], 5);
                    } else {
                        self.send_code_pair(self.dyn_dtree[dcode].code, self.dyn_dtree[dcode].len);
                    }
                    let extra = EXTRA_DBITS[dcode] as i32;
                    if extra != 0 {
                        let value = dist_m1 as i32 - self.tables.base_dist[dcode];
                        self.send_bits(value, extra);
                    }
                }
                if sx >= self.sym_next {
                    break;
                }
            }
        }
        if static_trees {
            self.send_code_pair(self.tables.lit_code[END_BLOCK], self.tables.lit_len[END_BLOCK]);
        } else {
            self.send_code_pair(self.dyn_ltree[END_BLOCK].code, self.dyn_ltree[END_BLOCK].len);
        }
    }

    fn flush_block(&mut self, last: bool) {
        let stored = if self.block_start >= 0 {
            let start = self.block_start as usize;
            let len = self.strstart as usize - start;
            Some(self.window[start..start + len].to_vec())
        } else {
            None
        };
        let stored_len = stored.as_ref().map(|bytes| bytes.len()).unwrap_or(0);
        self.lit_max = build_tree(
            &mut self.dyn_ltree,
            L_CODES,
            &EXTRA_LBITS,
            LITERALS + 1,
            MAX_BITS,
            Some(&self.tables.lit_len),
            &mut self.opt_len,
            &mut self.static_len,
            &mut self.heap,
            &mut self.depth,
            &mut self.bl_count,
        );
        let dist_lens = [5u16; D_CODES];
        self.dist_max = build_tree(
            &mut self.dyn_dtree,
            D_CODES,
            &EXTRA_DBITS,
            0,
            MAX_BITS,
            Some(&dist_lens),
            &mut self.opt_len,
            &mut self.static_len,
            &mut self.heap,
            &mut self.depth,
            &mut self.bl_count,
        );
        scan_tree(&mut self.dyn_ltree, self.lit_max, &mut self.bl_tree);
        scan_tree(&mut self.dyn_dtree, self.dist_max, &mut self.bl_tree);
        let _bl_max = build_tree(
            &mut self.bl_tree,
            BL_CODES,
            &EXTRA_BLBITS,
            0,
            MAX_BL_BITS,
            None,
            &mut self.opt_len,
            &mut self.static_len,
            &mut self.heap,
            &mut self.depth,
            &mut self.bl_count,
        );
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 && self.bl_tree[BL_ORDER[max_blindex]].len == 0 {
            max_blindex -= 1;
        }
        self.opt_len = self.opt_len.wrapping_add(3 * (max_blindex as u32 + 1) + 5 + 5 + 4);
        let mut opt_lenb = self.opt_len.wrapping_add(3 + 7) >> 3;
        let static_lenb = self.static_len.wrapping_add(3 + 7) >> 3;
        if static_lenb <= opt_lenb {
            opt_lenb = static_lenb;
        }
        let use_stored = stored.as_ref().is_some() && (stored_len as u32).wrapping_add(4) <= opt_lenb;
        if use_stored {
            self.send_bits(i32::from(last), 3);
            self.bi_windup();
            let len = stored_len as u16;
            self.put_short(len);
            self.put_short(!len);
            if let Some(bytes) = stored {
                self.pending.extend_from_slice(&bytes);
            }
        } else if static_lenb == opt_lenb {
            self.send_bits((1 << 1) + i32::from(last), 3);
            self.compress_block(true);
        } else {
            self.send_bits((2 << 1) + i32::from(last), 3);
            self.send_bits(self.lit_max + 1 - 257, 5);
            self.send_bits(self.dist_max + 1 - 1, 5);
            self.send_bits(max_blindex as i32 + 1 - 4, 4);
            for rank in 0..=max_blindex {
                self.send_bits(self.bl_tree[BL_ORDER[rank]].len as i32, 3);
            }
            self.send_tree(true, self.lit_max);
            self.send_tree(false, self.dist_max);
            self.compress_block(false);
        }
        self.init_block();
        if last {
            self.bi_windup();
        }
        self.block_start = self.strstart as i64;
    }

    fn deflate_slow(&mut self) {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0u32;
            if self.lookahead >= MIN_MATCH as u32 {
                hash_head = self.insert_string(self.strstart);
            }
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH as u32 - 1;
            if hash_head != 0 && self.prev_length < MAX_LAZY_MATCH && self.strstart.wrapping_sub(hash_head) <= self.max_dist() {
                self.match_length = self.longest_match(hash_head);
                if self.match_length <= 5 && self.match_length == MIN_MATCH as u32 && self.strstart.wrapping_sub(self.match_start) > TOO_FAR {
                    self.match_length = MIN_MATCH as u32 - 1;
                }
            }
            if self.prev_length >= MIN_MATCH as u32 && self.match_length <= self.prev_length {
                let max_insert = self.strstart + self.lookahead - MIN_MATCH as u32;
                let bflush = self.tally_dist(self.strstart - 1 - self.prev_match, self.prev_length - MIN_MATCH as u32);
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        let _ = self.insert_string(self.strstart);
                    }
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                self.match_available = false;
                self.match_length = MIN_MATCH as u32 - 1;
                self.strstart += 1;
                if bflush {
                    self.flush_block(false);
                }
            } else if self.match_available {
                let bflush = self.tally_lit(self.window[self.strstart as usize - 1]);
                if bflush {
                    self.flush_block(false);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
                self.match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            let _ = self.tally_lit(self.window[self.strstart as usize - 1]);
            self.match_available = false;
        }
        self.flush_block(true);
    }
}

/// Compress `data` to raw DEFLATE, the same bytes zlib 1.3.1 emits at level 9
/// with a negative window size.
pub fn deflate_raw(data: &[u8]) -> Vec<u8> {
    let mut state = State::new(data);
    state.init_block();
    state.deflate_slow();
    state.pending
}
