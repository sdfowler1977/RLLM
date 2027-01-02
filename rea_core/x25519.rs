//! The X25519 key exchange (RFC 7748).
//!
//! The module holds the product's one implementation of the X25519 function
//! over the field of integers modulo 2^255 - 19, using the Montgomery ladder
//! and the field arithmetic over five 51-bit limbs.

#[derive(Clone, Copy)]
struct Fe(pub [u64; 5]);

pub(crate) fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *scalar;
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    let x1 = fe_from_bytes(point);
    let mut x2 = fe_one();
    let mut z2 = fe_zero();
    let mut x3 = x1;
    let mut z3 = fe_one();
    let mut swap = 0u8;
    for pos in (0..255).rev() {
        let bit = (clamped[pos / 8] >> (pos & 7)) & 1;
        let mask = swap ^ bit;
        fe_cswap(&mut x2, &mut x3, mask);
        fe_cswap(&mut z2, &mut z3, mask);
        swap = bit;
        let a = fe_add(x2, z2);
        let aa = fe_sq(a);
        let b = fe_sub(x2, z2);
        let bb = fe_sq(b);
        let e = fe_sub(aa, bb);
        let c = fe_add(x3, z3);
        let d = fe_sub(x3, z3);
        let da = fe_mul(d, a);
        let cb = fe_mul(c, b);
        x3 = fe_sq(fe_add(da, cb));
        z3 = fe_mul(x1, fe_sq(fe_sub(da, cb)));
        x2 = fe_mul(aa, bb);
        z2 = fe_mul(e, fe_add(aa, fe_mul(fe_a24(), e)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);
    fe_to_bytes(fe_mul(x2, fe_invert(z2)))
}

fn fe_zero() -> Fe { Fe([0; 5]) }
fn fe_one() -> Fe { Fe([1, 0, 0, 0, 0]) }
fn fe_a24() -> Fe { Fe([121665, 0, 0, 0, 0]) }

fn fe_from_bytes(src: &[u8; 32]) -> Fe {
    let mut bytes = *src;
    bytes[31] &= 127;
    let mut acc = 0u128;
    let mut bits = 0u32;
    let mut limbs = [0u64; 5];
    let mut index = 0usize;
    for byte in bytes {
        acc |= (byte as u128) << bits;
        bits += 8;
        if bits >= 51 && index < 5 {
            limbs[index] = (acc & ((1u128 << 51) - 1)) as u64;
            acc >>= 51;
            bits -= 51;
            index += 1;
        }
    }
    if index < 5 {
        limbs[index] = (acc & ((1u128 << 51) - 1)) as u64;
    }
    fe_carry(limbs.map(|limb| limb as u128))
}

fn fe_to_bytes(value: Fe) -> [u8; 32] {
    let value = fe_freeze(value);
    let mut acc = 0u128;
    let mut bits = 0u32;
    let mut out = [0u8; 32];
    let mut index = 0usize;
    for limb in value.0 {
        acc |= (limb as u128) << bits;
        bits += 51;
        while bits >= 8 && index < 32 {
            out[index] = (acc & 0xff) as u8;
            acc >>= 8;
            bits -= 8;
            index += 1;
        }
    }
    if index < 32 {
        out[index] = (acc & 0xff) as u8;
    }
    out
}

fn fe_add(left: Fe, right: Fe) -> Fe {
    let mut limbs = [0u128; 5];
    for index in 0..5 {
        limbs[index] = left.0[index] as u128 + right.0[index] as u128;
    }
    fe_carry(limbs)
}

fn fe_sub(left: Fe, right: Fe) -> Fe {
    const MASK: u64 = (1 << 51) - 1;
    let prime = [MASK - 18, MASK, MASK, MASK, MASK];
    let mut limbs = [0u128; 5];
    for index in 0..5 {
        limbs[index] = left.0[index] as u128 + (prime[index] as u128) * 2 - right.0[index] as u128;
    }
    fe_carry(limbs)
}

fn fe_mul(left: Fe, right: Fe) -> Fe {
    let a = left.0.map(|limb| limb as u128);
    let b = right.0.map(|limb| limb as u128);
    let mut t = [0u128; 5];
    t[0] = a[0] * b[0] + 19 * (a[1] * b[4] + a[2] * b[3] + a[3] * b[2] + a[4] * b[1]);
    t[1] = a[0] * b[1] + a[1] * b[0] + 19 * (a[2] * b[4] + a[3] * b[3] + a[4] * b[2]);
    t[2] = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + 19 * (a[3] * b[4] + a[4] * b[3]);
    t[3] = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + 19 * a[4] * b[4];
    t[4] = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];
    fe_carry(t)
}

fn fe_sq(value: Fe) -> Fe { fe_mul(value, value) }

fn fe_carry(mut limbs: [u128; 5]) -> Fe {
    const MASK: u128 = (1 << 51) - 1;
    for _ in 0..2 {
        let mut carry = 0u128;
        for limb in &mut limbs {
            *limb += carry;
            carry = *limb >> 51;
            *limb &= MASK;
        }
        limbs[0] += carry * 19;
    }
    let mut carry = limbs[0] >> 51;
    limbs[0] &= MASK;
    for limb in limbs.iter_mut().skip(1) {
        *limb += carry;
        carry = *limb >> 51;
        *limb &= MASK;
    }
    Fe([limbs[0] as u64, limbs[1] as u64, limbs[2] as u64, limbs[3] as u64, limbs[4] as u64])
}

fn fe_freeze(value: Fe) -> Fe {
    const MASK: u64 = (1 << 51) - 1;
    let value = fe_carry(value.0.map(|limb| limb as u128));
    let prime0 = MASK - 18;
    let greater = value.0[1] == MASK && value.0[2] == MASK && value.0[3] == MASK && value.0[4] == MASK && value.0[0] >= prime0;
    if greater {
        Fe([value.0[0] - prime0, 0, 0, 0, 0])
    } else {
        value
    }
}

fn fe_invert(value: Fe) -> Fe {
    let mut result = fe_one();
    let exponent = {
        let mut bytes = [0xffu8; 32];
        bytes[0] = 0xeb;
        bytes[31] = 0x7f;
        bytes
    };
    for byte_index in (0..32).rev() {
        for bit in (0..8).rev() {
            result = fe_sq(result);
            if (exponent[byte_index] >> bit) & 1 == 1 {
                result = fe_mul(result, value);
            }
        }
    }
    result
}

fn fe_cswap(left: &mut Fe, right: &mut Fe, swap: u8) {
    let mask = 0u64.wrapping_sub(swap as u64);
    for index in 0..5 {
        let mixed = mask & (left.0[index] ^ right.0[index]);
        left.0[index] ^= mixed;
        right.0[index] ^= mixed;
    }
}
