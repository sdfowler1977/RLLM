//! Encoding and public-key verification for the product's TLS client.
//!
//! DER (X.690) parsing, base64 (RFC 4648) decoding, arbitrary-precision
//! integers, RSA PKCS#1 v1.5 and RSA-PSS verification (RFC 8017), and ECDSA
//! verification (FIPS 186-4) over the NIST P-256 and P-384 curves.
//! Research: RFC 8017, RFC 5280, RFC 8420, RFC 8446, FIPS 186-4, FIPS 197,
//! NIST SP 800-38C, NIST SP 800-38D, X.690, RFC 4648, SEC 1.

use crate::tls_keylog::{sha256, sha512_var, Dig};

/// Errors raised by this module. Every message names the reason.
pub type Error = String;

fn fail<T>(message: &str) -> Result<T, Error> {
    Err(message.to_owned())
}

// ---------------------------------------------------------------------------
// base64 (RFC 4648, standard alphabet with padding)
// ---------------------------------------------------------------------------

const BASE64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_value(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode a padded base64 string, ignoring ASCII whitespace.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, Error> {
    let mut symbols: Vec<u32> = Vec::new();
    let mut padding = 0usize;
    for byte in text.bytes() {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'=' => {
                padding += 1;
                if padding > 2 {
                    return fail("base64 data carries more than two padding characters.");
                }
                continue;
            }
            _ => {}
        }
        if padding > 0 {
            return fail("base64 data continues after its padding.");
        }
        let value = base64_value(byte)
            .ok_or_else(|| format!("base64 data contains the invalid character {:?}.", byte as char))?;
        symbols.push(value);
    }
    if padding > 0 && (symbols.len() + padding) % 4 != 0 {
        return fail("base64 data has a padded length that is not a multiple of four.");
    }
    if symbols.len() % 4 == 1 {
        return fail("base64 data carries a trailing group of one symbol.");
    }
    let mut out = Vec::with_capacity(symbols.len() / 4 * 3);
    let mut index = 0usize;
    while index + 4 <= symbols.len() {
        let group = &symbols[index..index + 4];
        let bits = (group[0] << 18) | (group[1] << 12) | (group[2] << 6) | group[3];
        out.push((bits >> 16) as u8);
        out.push((bits >> 8) as u8);
        out.push(bits as u8);
        index += 4;
    }
    let rest = symbols.len() - index;
    if rest == 2 {
        let bits = (symbols[index] << 18) | (symbols[index + 1] << 12);
        out.push((bits >> 16) as u8);
    } else if rest == 3 {
        let bits = (symbols[index] << 18) | (symbols[index + 1] << 12) | (symbols[index + 2] << 6);
        out.push((bits >> 16) as u8);
        out.push((bits >> 8) as u8);
    }
    Ok(out)
}

/// Encode bytes as padded base64.
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut index = 0usize;
    while index + 3 <= data.len() {
        let bits = (u32::from(data[index]) << 16) | (u32::from(data[index + 1]) << 8) | u32::from(data[index + 2]);
        out.push(BASE64_ALPHABET[((bits >> 18) & 63) as usize] as char);
        out.push(BASE64_ALPHABET[((bits >> 12) & 63) as usize] as char);
        out.push(BASE64_ALPHABET[((bits >> 6) & 63) as usize] as char);
        out.push(BASE64_ALPHABET[(bits & 63) as usize] as char);
        index += 3;
    }
    let rest = data.len() - index;
    if rest == 1 {
        let bits = u32::from(data[index]) << 16;
        out.push(BASE64_ALPHABET[((bits >> 18) & 63) as usize] as char);
        out.push(BASE64_ALPHABET[((bits >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let bits = (u32::from(data[index]) << 16) | (u32::from(data[index + 1]) << 8);
        out.push(BASE64_ALPHABET[((bits >> 18) & 63) as usize] as char);
        out.push(BASE64_ALPHABET[((bits >> 12) & 63) as usize] as char);
        out.push(BASE64_ALPHABET[((bits >> 6) & 63) as usize] as char);
        out.push('=');
    }
    out
}

// ---------------------------------------------------------------------------
// DER (X.690) distinguished encoding rules
// ---------------------------------------------------------------------------

/// One decoded DER element: its tag byte, its content, and the whole element.
#[derive(Clone, Copy)]
pub struct Element<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub whole: &'a [u8],
}

/// A cursor over a DER document.
pub struct Der<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Der<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Der { data, position: 0 }
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.data[self.position..]
    }

    pub fn is_empty(&self) -> bool {
        self.position >= self.data.len()
    }

    /// Read the next element. Only definite, minimally encoded lengths are
    /// accepted; indefinite length and non-minimal long form are refused.
    pub fn next(&mut self) -> Result<Element<'a>, Error> {
        if self.is_empty() {
            return fail("A DER element is expected but the document ended.");
        }
        let start = self.position;
        let tag = self.data[self.position];
        self.position += 1;
        if self.position >= self.data.len() {
            return fail("A DER element ended before its length was read.");
        }
        let first = self.data[self.position];
        self.position += 1;
        let length = if first < 0x80 {
            usize::from(first)
        } else if first == 0x80 {
            return fail("A DER element uses the indefinite length form, which is not allowed.");
        } else {
            let count = usize::from(first & 0x7f);
            if count > 4 {
                return fail("A DER element length exceeds the four byte limit.");
            }
            if self.position + count > self.data.len() {
                return fail("A DER element ended before its length was read.");
            }
            let mut value = 0usize;
            for index in 0..count {
                value = (value << 8) | usize::from(self.data[self.position + index]);
            }
            self.position += count;
            if value < 0x80 {
                return fail("A DER element uses a long length form for a short value.");
            }
            if count > 1 && self.data[self.position - count] == 0 {
                return fail("A DER element length has a leading zero octet.");
            }
            value
        };
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| "A DER element length overflows the document.".to_owned())?;
        if end > self.data.len() {
            return fail("A DER element extends past the end of the document.");
        }
        let content = &self.data[self.position..end];
        let whole = &self.data[start..end];
        self.position = end;
        Ok(Element { tag, content, whole })
    }
}

/// Read the next element and require a universal tag.
pub fn next_tagged<'a>(der: &mut Der<'a>, tag: u8, what: &str) -> Result<Element<'a>, Error> {
    let element = der.next()?;
    if element.tag != tag {
        return Err(format!("{what} has DER tag 0x{:02x} where 0x{tag:02x} was expected.", element.tag));
    }
    Ok(element)
}

/// Read a DER INTEGER and return its big-endian magnitude.
pub fn integer_magnitude(element: &Element<'_>) -> Result<Vec<u8>, Error> {
    if element.content.is_empty() {
        return fail("A DER INTEGER is empty.");
    }
    if element.content[0] & 0x80 != 0 {
        return fail("A DER INTEGER is negative, which is not allowed here.");
    }
    let mut bytes = element.content.to_vec();
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes.remove(0);
    }
    if bytes.len() == 1 && bytes[0] == 0 {
        bytes.clear();
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Big integers (unsigned)
// ---------------------------------------------------------------------------

/// An unsigned arbitrary-precision integer, little-endian 64-bit limbs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Big {
    limbs: Vec<u64>,
}

impl Big {
    pub fn zero() -> Self {
        Big { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Big { limbs: vec![1] }
    }

    pub fn from_u64(value: u64) -> Self {
        if value == 0 {
            return Big::zero();
        }
        Big { limbs: vec![value] }
    }

    pub fn from_bytes_be(bytes: &[u8]) -> Self {
        let mut limbs = vec![0u64; bytes.len().div_ceil(8)];
        for (index, byte) in bytes.iter().rev().enumerate() {
            limbs[index / 8] |= u64::from(*byte) << ((index % 8) * 8);
        }
        let mut value = Big { limbs };
        value.normalize();
        value
    }

    pub fn to_bytes_be(&self, length: usize) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; length];
        for (index, limb) in self.limbs.iter().enumerate() {
            for byte in 0..8usize {
                let position = index * 8 + byte;
                if position >= length {
                    break;
                }
                out[length - 1 - position] = ((limb >> (byte * 8)) & 0xff) as u8;
            }
        }
        if self.bit_length() > length * 8 {
            return fail("An integer does not fit into the requested byte length.");
        }
        Ok(out)
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn bit_length(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(top) => (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
        }
    }

    pub fn bit(&self, index: usize) -> bool {
        let limb = index / 64;
        if limb >= self.limbs.len() {
            return false;
        }
        (self.limbs[limb] >> (index % 64)) & 1 == 1
    }

    pub fn compare(&self, other: &Big) -> std::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for index in (0..self.limbs.len()).rev() {
            match self.limbs[index].cmp(&other.limbs[index]) {
                std::cmp::Ordering::Equal => continue,
                order => return order,
            }
        }
        std::cmp::Ordering::Equal
    }

    pub fn add(&self, other: &Big) -> Big {
        let mut out = Vec::with_capacity(self.limbs.len().max(other.limbs.len()) + 1);
        let mut carry = 0u128;
        for index in 0..self.limbs.len().max(other.limbs.len()) {
            let left = u128::from(self.limbs.get(index).copied().unwrap_or(0));
            let right = u128::from(other.limbs.get(index).copied().unwrap_or(0));
            let sum = left + right + carry;
            out.push(sum as u64);
            carry = sum >> 64;
        }
        if carry != 0 {
            out.push(carry as u64);
        }
        let mut value = Big { limbs: out };
        value.normalize();
        value
    }

    /// Subtract `other`, which must not be larger than `self`.
    pub fn subtract(&self, other: &Big) -> Big {
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i128;
        for index in 0..self.limbs.len() {
            let left = i128::from(self.limbs[index]);
            let right = i128::from(other.limbs.get(index).copied().unwrap_or(0));
            let mut difference = left - right - borrow;
            if difference < 0 {
                difference += 1i128 << 64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(difference as u64);
        }
        let mut value = Big { limbs: out };
        value.normalize();
        value
    }

    pub fn multiply(&self, other: &Big) -> Big {
        if self.is_zero() || other.is_zero() {
            return Big::zero();
        }
        let mut out = vec![0u64; self.limbs.len() + other.limbs.len()];
        for (i, left) in self.limbs.iter().enumerate() {
            let mut carry = 0u128;
            for (j, right) in other.limbs.iter().enumerate() {
                let sum = u128::from(out[i + j]) + u128::from(*left) * u128::from(*right) + carry;
                out[i + j] = sum as u64;
                carry = sum >> 64;
            }
            let mut position = i + other.limbs.len();
            while carry != 0 {
                let sum = u128::from(out[position]) + carry;
                out[position] = sum as u64;
                carry = sum >> 64;
                position += 1;
            }
        }
        let mut value = Big { limbs: out };
        value.normalize();
        value
    }

    fn shift_left_one(&self) -> Big {
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0u64;
        for limb in &self.limbs {
            out.push((limb << 1) | carry);
            carry = limb >> 63;
        }
        if carry != 0 {
            out.push(carry);
        }
        let mut value = Big { limbs: out };
        value.normalize();
        value
    }

    fn set_bit_zero(&mut self) {
        if self.limbs.is_empty() {
            self.limbs.push(1);
        } else {
            self.limbs[0] |= 1;
        }
    }

    /// Divide and remainder by shift-and-subtract long division.
    pub fn divide(&self, divisor: &Big) -> Result<(Big, Big), Error> {
        if divisor.is_zero() {
            return fail("Division by zero.");
        }
        let mut quotient = Big::zero();
        let mut remainder = Big::zero();
        for index in (0..self.bit_length()).rev() {
            remainder = remainder.shift_left_one();
            if self.bit(index) {
                remainder.set_bit_zero();
            }
            if remainder.compare(divisor) != std::cmp::Ordering::Less {
                remainder = remainder.subtract(divisor);
                let limb = index / 64;
                if limb >= quotient.limbs.len() {
                    quotient.limbs.resize(limb + 1, 0);
                }
                quotient.limbs[limb] |= 1u64 << (index % 64);
            }
        }
        quotient.normalize();
        Ok((quotient, remainder))
    }

    pub fn remainder(&self, modulus: &Big) -> Result<Big, Error> {
        Ok(self.divide(modulus)?.1)
    }

    /// Reduce modulo a non-zero modulus.
    ///
    /// The modulus must not be zero. Every call site in this module reduces
    /// by a fixed curve or key parameter that is never zero, so the check is
    /// an internal invariant rather than a runtime condition.
    pub fn reduce(&self, modulus: &Big) -> Big {
        debug_assert!(!modulus.is_zero(), "reduction requires a non-zero modulus");
        let mut remainder = Big::zero();
        for index in (0..self.bit_length()).rev() {
            remainder = remainder.shift_left_one();
            if self.bit(index) {
                remainder.set_bit_zero();
            }
            if remainder.compare(modulus) != std::cmp::Ordering::Less {
                remainder = remainder.subtract(modulus);
            }
        }
        remainder
    }

    pub fn multiply_mod(&self, other: &Big, modulus: &Big) -> Result<Big, Error> {
        if modulus.is_zero() {
            return fail("Modular multiplication with a zero modulus.");
        }
        Ok(self.multiply(other).reduce(modulus))
    }

    /// Modular exponentiation by square and multiply.
    pub fn power_mod(&self, exponent: &Big, modulus: &Big) -> Result<Big, Error> {
        if modulus.is_zero() {
            return fail("Modular exponentiation with a zero modulus.");
        }
        let mut result = Big::one();
        let mut base = self.remainder(modulus)?;
        for index in 0..exponent.bit_length() {
            if exponent.bit(index) {
                result = result.multiply_mod(&base, modulus)?;
            }
            base = base.multiply_mod(&base, modulus)?;
        }
        Ok(result)
    }

    /// Modular inverse by the extended Euclidean algorithm.
    ///
    /// The Bezout coefficient is carried with its sign, because the running
    /// identity needs `old - quotient * current` and dropping the sign
    /// yields the negative of the inverse.
    pub fn inverse_mod(&self, modulus: &Big) -> Result<Big, Error> {
        if modulus.is_zero() {
            return fail("Modular inversion with a zero modulus.");
        }
        let mut old_remainder = self.remainder(modulus)?;
        let mut remainder = modulus.clone();
        // The coefficient of `old_remainder` in the running Bezout identity,
        // as a magnitude and a sign. The identity is
        // `remainder = coefficient * self - (multiple of modulus)`, so the
        // coefficient of `self` in `old_remainder` starts at one and the
        // coefficient of `modulus` starts at zero.
        let mut old_magnitude = Big::one();
        let mut old_negative = false;
        let mut magnitude = Big::zero();
        let mut negative = false;
        while !remainder.is_zero() {
            let (quotient, next) = old_remainder.divide(&remainder)?;
            old_remainder = remainder;
            remainder = next;
            let product = quotient.multiply(&magnitude);
            let (next_magnitude, next_negative) = if old_negative == negative {
                if old_magnitude.compare(&product) != std::cmp::Ordering::Less {
                    (old_magnitude.subtract(&product), old_negative)
                } else {
                    (product.subtract(&old_magnitude), !old_negative)
                }
            } else {
                (old_magnitude.add(&product), old_negative)
            };
            old_magnitude = magnitude;
            old_negative = negative;
            magnitude = next_magnitude;
            negative = next_negative;
        }
        if old_remainder.compare(&Big::one()) != std::cmp::Ordering::Equal {
            return fail("An integer has no modular inverse.");
        }
        let mut value = old_magnitude.remainder(modulus)?;
        if old_negative && !value.is_zero() {
            value = modulus.subtract(&value);
        }
        Ok(value)
    }
}

/// The DER content octets of the `id-ecPublicKey` object identifier.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// The DER content octets of the `secp256r1` named curve object identifier.
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// The DER content octets of the `secp384r1` named curve object identifier.
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// The DER content octets of the `rsaEncryption` object identifier.
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// A public key parsed from a `SubjectPublicKeyInfo` structure.
#[derive(Clone)]
pub enum PublicKey {
    Rsa(RsaPublicKey),
    Ec { curve: Curve, point: Vec<u8> },
}

/// Parse a `SubjectPublicKeyInfo` structure (RFC 5280 section 4.1).
///
/// The RSA and the NIST prime curves are the only key kinds this product
/// verifies; any other algorithm is refused by name rather than skipped.
pub fn parse_spki(der_bytes: &[u8]) -> Result<PublicKey, Error> {
    let mut outer = Der::new(der_bytes);
    let sequence = next_tagged(&mut outer, 0x30, "A subject public key info")?;
    if !outer.is_empty() {
        return fail("A subject public key info carries extra data after the sequence.");
    }
    let mut body = Der::new(sequence.content);
    let algorithm = next_tagged(&mut body, 0x30, "A public key algorithm identifier")?;
    let key_bits = next_tagged(&mut body, 0x03, "A public key bit string")?;
    if !body.is_empty() {
        return fail("A subject public key info carries extra fields.");
    }
    if key_bits.content.is_empty() {
        return fail("A public key bit string is empty.");
    }
    if key_bits.content[0] != 0 {
        return fail("A public key bit string carries unused bits.");
    }
    let key = &key_bits.content[1..];
    let mut algorithm_body = Der::new(algorithm.content);
    let oid = next_tagged(&mut algorithm_body, 0x06, "A public key algorithm identifier")?;
    if oid.content == OID_RSA_ENCRYPTION {
        let mut key_body = Der::new(key);
        let rsa_element = next_tagged(&mut key_body, 0x30, "An RSA public key")?;
        if !key_body.is_empty() {
            return fail("An RSA public key carries extra data.");
        }
        let rsa = RsaPublicKey::from_der(&rsa_element)?;
        if rsa.modulus.bit_length() < 1024 {
            return fail("An RSA public key modulus is shorter than 1024 bits.");
        }
        return Ok(PublicKey::Rsa(rsa));
    }
    if oid.content != OID_EC_PUBLIC_KEY {
        return fail("A public key uses an algorithm this product does not verify.");
    }
    let curve_oid = next_tagged(&mut algorithm_body, 0x06, "An elliptic curve identifier")?;
    let curve = if curve_oid.content == OID_SECP256R1 {
        p256()
    } else if curve_oid.content == OID_SECP384R1 {
        p384()
    } else {
        return fail("A public key uses an elliptic curve this product does not verify.");
    };
    Ok(PublicKey::Ec { curve, point: key.to_vec() })
}

/// Compare two byte strings without an early exit.
pub fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for index in 0..left.len() {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}

// ---------------------------------------------------------------------------
// RSA (RFC 8017)
// ---------------------------------------------------------------------------

/// An RSA public key.
#[derive(Clone)]
pub struct RsaPublicKey {
    pub modulus: Big,
    pub exponent: Big,
}

impl RsaPublicKey {
    pub fn from_der(element: &Element<'_>) -> Result<Self, Error> {
        let mut sequence = Der::new(element.content);
        let modulus = next_tagged(&mut sequence, 0x02, "An RSA modulus")?;
        let exponent = next_tagged(&mut sequence, 0x02, "An RSA public exponent")?;
        if !sequence.is_empty() {
            return fail("An RSA public key carries extra fields.");
        }
        Ok(RsaPublicKey {
            modulus: Big::from_bytes_be(&integer_magnitude(&modulus)?),
            exponent: Big::from_bytes_be(&integer_magnitude(&exponent)?),
        })
    }

    /// The modulus size in bytes.
    pub fn size(&self) -> usize {
        self.modulus.bit_length().div_ceil(8)
    }
}

/// The DigestInfo prefix for a PKCS#1 v1.5 signature over a SHA-256 digest.
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

/// The DigestInfo prefix for a PKCS#1 v1.5 signature over a SHA-384 digest.
const SHA384_DIGEST_INFO: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
];

fn digest_info(hash: Dig, digest: &[u8]) -> Result<Vec<u8>, Error> {
    match hash {
        Dig::Sha256 => {
            if digest.len() != 32 {
                return fail("A SHA-256 signature needs a 32 byte digest.");
            }
            let mut out = SHA256_DIGEST_INFO.to_vec();
            out.extend_from_slice(digest);
            Ok(out)
        }
        Dig::Sha384 => {
            if digest.len() != 48 {
                return fail("A SHA-384 signature needs a 48 byte digest.");
            }
            let mut out = SHA384_DIGEST_INFO.to_vec();
            out.extend_from_slice(digest);
            Ok(out)
        }
    }
}

/// Verify an RSASSA-PKCS1-v1_5 signature over the given message digest.
pub fn rsa_pkcs1_verify(key: &RsaPublicKey, hash: Dig, message_digest: &[u8], signature: &[u8]) -> Result<(), Error> {
    let size = key.size();
    if signature.len() != size {
        return Err(format!("An RSA signature must be {size} bytes and this one is {}.", signature.len()));
    }
    let recovered = Big::from_bytes_be(signature).power_mod(&key.exponent, &key.modulus)?;
    let recovered_bytes = recovered.to_bytes_be(size)?;
    let prefix = digest_info(hash, message_digest)?;
    let mut expected = Vec::with_capacity(size);
    expected.push(0x00);
    expected.push(0x01);
    let padding = size
        .checked_sub(prefix.len() + 3)
        .ok_or_else(|| "The RSA modulus is too short for this signature encoding.".to_owned())?;
    if padding < 8 {
        return fail("The RSA modulus is too short for a standards-compliant PKCS#1 v1.5 signature.");
    }
    expected.resize(expected.len() + padding, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(&prefix);
    if !constant_time_equal(&expected, &recovered_bytes) {
        return fail("An RSA PKCS#1 v1.5 signature did not verify.");
    }
    Ok(())
}

/// The MGF1 mask generation function (RFC 8017 appendix B.2.1).
fn mgf1(seed: &[u8], length: usize, hash: Dig) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(length + 48);
    let mut counter = 0u32;
    while out.len() < length {
        let mut block = seed.to_vec();
        block.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hash_bytes(hash, &block));
        counter += 1;
        if counter > 0x100_0000 {
            return fail("MGF1 produced more blocks than the output length allows.");
        }
    }
    out.truncate(length);
    Ok(out)
}

/// The digest length in bytes for one of the product's hash primitives.
pub fn hash_length(hash: Dig) -> usize {
    match hash {
        Dig::Sha256 => 32,
        Dig::Sha384 => 48,
    }
}

/// Hash bytes with the product's hash primitives.
///
/// SHA-384 is the SHA-512 compression function with the SHA-384 initial
/// state, truncated to its leftmost 384 bits, so the digest is 48 bytes.
pub fn hash_bytes(hash: Dig, data: &[u8]) -> Vec<u8> {
    match hash {
        Dig::Sha256 => sha256(data).to_vec(),
        Dig::Sha384 => sha512_var(data, true)[..48].to_vec(),
    }
}

/// Verify an RSASSA-PSS signature over the given message digest.
///
/// The salt length equals the digest length, as RFC 8446 requires for the
/// `rsa_pss_*` signature schemes.
pub fn rsa_pss_verify(key: &RsaPublicKey, hash: Dig, message_digest: &[u8], signature: &[u8]) -> Result<(), Error> {
    let size = key.size();
    if signature.len() != size {
        return Err(format!("An RSA signature must be {size} bytes and this one is {}.", signature.len()));
    }
    let hash_length = hash_length(hash);
    if message_digest.len() != hash_length {
        return fail("An RSA-PSS signature needs a digest of the signature hash length.");
    }
    // The encoded message is one byte shorter than the modulus because the
    // leading bit of the first byte is always zero (RFC 8017 section 9.1.1).
    let em_bits = key.modulus.bit_length() - 1;
    let em_len = em_bits.div_ceil(8);
    if em_len < hash_length + 2 {
        return fail("The RSA modulus is too short for an RSA-PSS signature.");
    }
    let recovered = Big::from_bytes_be(signature).power_mod(&key.exponent, &key.modulus)?;
    let em = recovered.to_bytes_be(em_len)?;
    if em[em_len - 1] != 0xbc {
        return fail("An RSA-PSS signature does not end with the required trailer byte.");
    }
    let masked_db_len = em_len - hash_length - 1;
    let masked_db = &em[..masked_db_len];
    let masked_hash = &em[masked_db_len..masked_db_len + hash_length];
    let unused_bits = 8 * em_len - em_bits;
    // RFC 8017 section 9.1.2 step 6: the leftmost 8*emLen - emBits bits of
    // the first octet of maskedDB must be zero.
    if unused_bits > 0 && masked_db[0] & (0xffu8 << (8 - unused_bits)) != 0 {
        return fail("An RSA-PSS signature has non-zero bits outside the encoded message.");
    }
    let mask = mgf1(masked_hash, masked_db_len, hash)?;
    let mut db = vec![0u8; masked_db_len];
    for index in 0..masked_db_len {
        db[index] = masked_db[index] ^ mask[index];
    }
    // RFC 8017 section 9.1.2 step 9: set the same leading bits of DB to zero.
    if unused_bits > 0 {
        db[0] &= 0xffu8 >> unused_bits;
    }
    let separator = db
        .iter()
        .position(|byte| *byte != 0)
        .ok_or_else(|| "An RSA-PSS signature has no salt separator.".to_owned())?;
    if db[separator] != 0x01 {
        return fail("An RSA-PSS signature has no salt separator.");
    }
    let salt = &db[separator + 1..];
    if salt.len() != hash_length {
        return Err(format!("An RSA-PSS signature must carry a {hash_length} byte salt and this one carries {}.", salt.len()));
    }
    let mut m_prime = vec![0u8; 8];
    m_prime.extend_from_slice(message_digest);
    m_prime.extend_from_slice(salt);
    let computed = hash_bytes(hash, &m_prime);
    if !constant_time_equal(&computed, masked_hash) {
        return fail("An RSA-PSS signature did not verify.");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ECDSA (FIPS 186-4) over NIST P-256 and P-384
// ---------------------------------------------------------------------------

/// A short Weierstrass curve `y^2 = x^3 + a x + b` over a prime field.
#[derive(Clone)]
pub struct Curve {
    pub name: &'static str,
    pub p: Big,
    pub a: Big,
    pub b: Big,
    pub n: Big,
    pub g: AffinePoint,
    pub size: usize,
}

/// A point in affine coordinates.
#[derive(Clone)]
pub struct AffinePoint {
    pub x: Big,
    pub y: Big,
}

/// A point in Jacobian coordinates; `z == 0` is the point at infinity.
#[derive(Clone)]
struct JacobianPoint {
    x: Big,
    y: Big,
    z: Big,
}

impl JacobianPoint {
    fn infinity() -> Self {
        JacobianPoint { x: Big::one(), y: Big::one(), z: Big::zero() }
    }

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }

    fn from_affine(point: &AffinePoint) -> Self {
        JacobianPoint { x: point.x.clone(), y: point.y.clone(), z: Big::one() }
    }
}

impl Curve {
    fn field_add(&self, left: &Big, right: &Big) -> Big {
        let sum = left.add(right);
        if sum.compare(&self.p) != std::cmp::Ordering::Less {
            sum.subtract(&self.p)
        } else {
            sum
        }
    }

    fn field_sub(&self, left: &Big, right: &Big) -> Big {
        if left.compare(right) == std::cmp::Ordering::Less {
            left.add(&self.p).subtract(right)
        } else {
            left.subtract(right)
        }
    }

    fn field_mul(&self, left: &Big, right: &Big) -> Big {
        left.multiply(right).reduce(&self.p)
    }

    fn field_sqr(&self, value: &Big) -> Big {
        self.field_mul(value, value)
    }

    fn field_neg(&self, value: &Big) -> Big {
        if value.is_zero() {
            value.clone()
        } else {
            self.p.subtract(value)
        }
    }

    fn field_inv(&self, value: &Big) -> Result<Big, Error> {
        value.inverse_mod(&self.p)
    }

    /// Jacobian point doubling for a curve with `a = -3`.
    ///
    /// The formulas are the "dbl-2001-b" ladder from the NIST curve
    /// implementation notes, written for Jacobian coordinates.
    fn double(&self, point: &JacobianPoint) -> JacobianPoint {
        debug_assert_eq!(self.a, self.p.subtract(&Big::from_u64(3)), "the doubling formula needs a = -3");
        if point.is_infinity() || point.y.is_zero() {
            return JacobianPoint::infinity();
        }
        let delta = self.field_sqr(&point.z);
        let gamma = self.field_sqr(&point.y);
        let beta = self.field_mul(&point.x, &gamma);
        // alpha = 3 * (X - delta) * (X + delta)
        let sum = self.field_mul(&self.field_sub(&point.x, &delta), &self.field_add(&point.x, &delta));
        let alpha = self.field_mul(&sum, &Big::from_u64(3));
        // X3 = alpha^2 - 8 * beta
        let x3 = self.field_sub(&self.field_sqr(&alpha), &self.field_mul(&Big::from_u64(8), &beta));
        // Z3 = (Y + Z)^2 - gamma - delta
        let z3 = self.field_sub(&self.field_sub(&self.field_sqr(&self.field_add(&point.y, &point.z)), &gamma), &delta);
        // Y3 = alpha * (4 * beta - X3) - 8 * gamma^2
        let y3 = self.field_sub(
            &self.field_mul(&alpha, &self.field_sub(&self.field_mul(&Big::from_u64(4), &beta), &x3)),
            &self.field_mul(&Big::from_u64(8), &self.field_sqr(&gamma)),
        );
        JacobianPoint { x: x3, y: y3, z: z3 }
    }

    /// Jacobian point addition.
    fn add(&self, left: &JacobianPoint, right: &JacobianPoint) -> JacobianPoint {
        if left.is_infinity() {
            return right.clone();
        }
        if right.is_infinity() {
            return left.clone();
        }
        let z1z1 = self.field_sqr(&left.z);
        let z2z2 = self.field_sqr(&right.z);
        let u1 = self.field_mul(&left.x, &z2z2);
        let u2 = self.field_mul(&right.x, &z1z1);
        let s1 = self.field_mul(&self.field_mul(&left.y, &right.z), &z2z2);
        let s2 = self.field_mul(&self.field_mul(&right.y, &left.z), &z1z1);
        if u1.compare(&u2) == std::cmp::Ordering::Equal {
            if s1.compare(&s2) != std::cmp::Ordering::Equal {
                return JacobianPoint::infinity();
            }
            return self.double(left);
        }
        let h = self.field_sub(&u2, &u1);
        let i = self.field_sqr(&self.field_add(&h, &h));
        let j = self.field_mul(&h, &i);
        let r = self.field_add(&self.field_sub(&s2, &s1), &self.field_sub(&s2, &s1));
        let v = self.field_mul(&u1, &i);
        let x3 = self.field_sub(&self.field_sub(&self.field_sqr(&r), &j), &self.field_add(&v, &v));
        let y3 = self.field_sub(
            &self.field_mul(&r, &self.field_sub(&v, &x3)),
            &self.field_add(&self.field_mul(&s1, &j), &self.field_mul(&s1, &j)),
        );
        let z3 = self.field_mul(
            &self.field_sub(&self.field_sub(&self.field_sqr(&self.field_add(&left.z, &right.z)), &z1z1), &z2z2),
            &h,
        );
        JacobianPoint { x: x3, y: y3, z: z3 }
    }

    fn multiply(&self, point: &JacobianPoint, scalar: &Big) -> Result<JacobianPoint, Error> {
        let mut result = JacobianPoint::infinity();
        for index in (0..scalar.bit_length()).rev() {
            result = self.double(&result);
            if scalar.bit(index) {
                result = self.add(&result, point);
            }
        }
        Ok(result)
    }

    fn to_affine(&self, point: &JacobianPoint) -> Result<Option<AffinePoint>, Error> {
        if point.is_infinity() {
            return Ok(None);
        }
        let z_inv = self.field_inv(&point.z)?;
        let z_inv2 = self.field_sqr(&z_inv);
        let z_inv3 = self.field_mul(&z_inv2, &z_inv);
        Ok(Some(AffinePoint {
            x: self.field_mul(&point.x, &z_inv2),
            y: self.field_mul(&point.y, &z_inv3),
        }))
    }

    /// Is the affine point on the curve?
    fn contains(&self, point: &AffinePoint) -> bool {
        if point.x.compare(&self.p) != std::cmp::Ordering::Less
            || point.y.compare(&self.p) != std::cmp::Ordering::Less
        {
            return false;
        }
        let left = self.field_sqr(&point.y);
        let right = self.field_add(
            &self.field_add(&self.field_mul(&self.field_sqr(&point.x), &point.x), &self.field_mul(&self.a, &point.x)),
            &self.b,
        );
        left.compare(&right) == std::cmp::Ordering::Equal
    }
}

fn hex_to_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        let high = (bytes[index] as char).to_digit(16).unwrap_or(0) as u8;
        let low = (bytes[index + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((high << 4) | low);
        index += 2;
    }
    out
}

/// The NIST P-256 curve.
pub fn p256() -> Curve {
    Curve {
        name: "P-256",
        p: Big::from_bytes_be(&hex_to_bytes("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")),
        a: Big::from_bytes_be(&hex_to_bytes("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc")),
        b: Big::from_bytes_be(&hex_to_bytes("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b")),
        n: Big::from_bytes_be(&hex_to_bytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")),
        g: AffinePoint {
            x: Big::from_bytes_be(&hex_to_bytes("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")),
            y: Big::from_bytes_be(&hex_to_bytes("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")),
        },
        size: 32,
    }
}

/// The NIST P-384 curve.
pub fn p384() -> Curve {
    Curve {
        name: "P-384",
        p: Big::from_bytes_be(&hex_to_bytes(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        )),
        a: Big::from_bytes_be(&hex_to_bytes(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
        )),
        b: Big::from_bytes_be(&hex_to_bytes(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        )),
        n: Big::from_bytes_be(&hex_to_bytes(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        )),
        g: AffinePoint {
            x: Big::from_bytes_be(&hex_to_bytes(
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            )),
            y: Big::from_bytes_be(&hex_to_bytes(
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            )),
        },
        size: 48,
    }
}

/// The curve that matches a public key length.
pub fn curve_for_size(size: usize) -> Option<Curve> {
    match size {
        32 => Some(p256()),
        48 => Some(p384()),
        _ => None,
    }
}

/// Decode an X.509 `SubjectPublicKeyInfo` EC public key.
fn ec_public_point(curve: &Curve, key: &[u8]) -> Result<AffinePoint, Error> {
    match key.first() {
        Some(0x04) => {
            if key.len() != 1 + curve.size * 2 {
                return Err(format!("An uncompressed EC point must be {} bytes.", 1 + curve.size * 2));
            }
            let x = Big::from_bytes_be(&key[1..1 + curve.size]);
            let y = Big::from_bytes_be(&key[1 + curve.size..]);
            Ok(AffinePoint { x, y })
        }
        Some(0x02) | Some(0x03) => {
            if key.len() != 1 + curve.size {
                return Err(format!("A compressed EC point must be {} bytes.", 1 + curve.size));
            }
            let x = Big::from_bytes_be(&key[1..]);
            let y2 = curve.field_add(
                &curve.field_add(&curve.field_mul(&curve.field_sqr(&x), &x), &curve.field_mul(&curve.a, &x)),
                &curve.b,
            );
            // Both NIST primes are congruent to 3 modulo 4, so the square root
            // of a quadratic residue is a^((p+1)/4).
            let exponent = curve.p.add(&Big::one()).divide(&Big::from_u64(4)).map(|(q, _)| q)?;
            let mut root = y2.power_mod(&exponent, &curve.p)?;
            let recovered = curve.field_sqr(&root);
            if recovered.compare(&y2) != std::cmp::Ordering::Equal {
                return fail("An EC public key point is not on the curve.");
            }
            let odd = key[0] == 0x03;
            let is_odd = !root.bit(0);
            if odd != is_odd {
                root = curve.field_neg(&root);
            }
            Ok(AffinePoint { x, y: root })
        }
        _ => fail("An EC public key uses an unsupported point format."),
    }
}

/// Verify an ECDSA signature over a message digest.
///
/// The signature is the DER encoding of `SEQUENCE { r INTEGER, s INTEGER }`.
pub fn ecdsa_verify(curve: &Curve, public_key: &[u8], message_digest: &[u8], signature: &[u8]) -> Result<(), Error> {
    let point = ec_public_point(curve, public_key)?;
    if !curve.contains(&point) {
        return fail("An EC public key point is not on the curve.");
    }
    let mut der = Der::new(signature);
    let sequence = next_tagged(&mut der, 0x30, "An ECDSA signature")?;
    if !der.is_empty() {
        return fail("An ECDSA signature carries extra data.");
    }
    let mut inner = Der::new(sequence.content);
    let r_element = next_tagged(&mut inner, 0x02, "An ECDSA signature r value")?;
    let s_element = next_tagged(&mut inner, 0x02, "An ECDSA signature s value")?;
    if !inner.is_empty() {
        return fail("An ECDSA signature carries extra fields.");
    }
    let r = Big::from_bytes_be(&integer_magnitude(&r_element)?);
    let s = Big::from_bytes_be(&integer_magnitude(&s_element)?);
    if r.is_zero() || s.is_zero() {
        return fail("An ECDSA signature has a zero value.");
    }
    if r.compare(&curve.n) != std::cmp::Ordering::Less || s.compare(&curve.n) != std::cmp::Ordering::Less {
        return fail("An ECDSA signature value is outside the curve order.");
    }
    // The message digest is truncated to the bit length of the order
    // (FIPS 186-4 section 6.4): the leftmost `min(len(hash), bitlen(n))`
    // bits of the digest are the integer `e`.
    let order_bits = curve.n.bit_length();
    let digest_bits = message_digest.len() * 8;
    let taken = order_bits.min(digest_bits);
    let byte_count = taken.div_ceil(8);
    let mut truncated = message_digest[..byte_count].to_vec();
    let spare_bits = byte_count * 8 - taken;
    if spare_bits > 0 {
        let mut carry = 0u8;
        for index in (0..truncated.len()).rev() {
            let current = truncated[index];
            truncated[index] = (current >> spare_bits) | (carry << (8 - spare_bits));
            carry = current & ((1u8 << spare_bits) - 1);
        }
    }
    let e = Big::from_bytes_be(&truncated).remainder(&curve.n)?;
    let w = s.inverse_mod(&curve.n)?;
    let u1 = e.multiply_mod(&w, &curve.n)?;
    let u2 = r.multiply_mod(&w, &curve.n)?;
    let g = JacobianPoint::from_affine(&curve.g);
    let q = JacobianPoint::from_affine(&point);
    let sum = curve.add(&curve.multiply(&g, &u1)?, &curve.multiply(&q, &u2)?);
    let affine = match curve.to_affine(&sum)? {
        Some(point) => point,
        None => return fail("An ECDSA signature produced the point at infinity."),
    };
    if affine.x.remainder(&curve.n)?.compare(&r) != std::cmp::Ordering::Equal {
        return fail("An ECDSA signature did not verify.");
    }
    Ok(())
}

// The modular inverse contract: for a value that is coprime with the modulus,
// the value `Big::inverse_mod` returns is that value's inverse, so the two
// multiply back to one modulo the modulus.
//
// Every modulus named below is prime, so every value paired with it is
// coprime with it. Each pair carries a name, so a failure names the pair that
// broke.
#[cfg(test)]
mod inverse_mod_contract {
    use super::Big;

    /// Named coprime pairs: the pair's name, its modulus, and its value.
    const COPRIME_PAIRS: &[(&str, u64, u64)] = &[
        ("five", 5, 1),
        ("five", 5, 2),
        ("five", 5, 3),
        ("five", 5, 4),
        ("seven", 7, 1),
        ("seven", 7, 2),
        ("seven", 7, 3),
        ("seven", 7, 5),
        ("seven", 7, 6),
        ("eleven", 11, 1),
        ("eleven", 11, 2),
        ("eleven", 11, 3),
        ("eleven", 11, 7),
        ("eleven", 11, 10),
        ("thirteen", 13, 1),
        ("thirteen", 13, 2),
        ("thirteen", 13, 5),
        ("thirteen", 13, 11),
        ("thirteen", 13, 12),
        ("seventeen", 17, 1),
        ("seventeen", 17, 2),
        ("seventeen", 17, 3),
        ("seventeen", 17, 8),
        ("seventeen", 17, 16),
        ("nineteen", 19, 1),
        ("nineteen", 19, 2),
        ("nineteen", 19, 3),
        ("nineteen", 19, 9),
        ("nineteen", 19, 18),
        ("twenty_three", 23, 1),
        ("twenty_three", 23, 2),
        ("twenty_three", 23, 3),
        ("twenty_three", 23, 11),
        ("twenty_three", 23, 22),
        ("twenty_nine", 29, 1),
        ("twenty_nine", 29, 2),
        ("twenty_nine", 29, 3),
        ("twenty_nine", 29, 14),
        ("twenty_nine", 29, 28),
        ("thirty_one", 31, 1),
        ("thirty_one", 31, 2),
        ("thirty_one", 31, 3),
        ("thirty_one", 31, 15),
        ("thirty_one", 31, 30),
        ("thirty_seven", 37, 1),
        ("thirty_seven", 37, 2),
        ("thirty_seven", 37, 3),
        ("thirty_seven", 37, 18),
        ("thirty_seven", 37, 36),
        ("one_hundred_one", 101, 1),
        ("one_hundred_one", 101, 2),
        ("one_hundred_one", 101, 50),
        ("one_hundred_one", 101, 99),
        ("one_hundred_one", 101, 100),
        ("one_thousand_nine", 1009, 1),
        ("one_thousand_nine", 1009, 2),
        ("one_thousand_nine", 1009, 504),
        ("one_thousand_nine", 1009, 1007),
        ("one_thousand_nine", 1009, 1008),
        ("sixty_five_thousand_five_hundred_thirty_seven", 65537, 1),
        ("sixty_five_thousand_five_hundred_thirty_seven", 65537, 2),
        ("sixty_five_thousand_five_hundred_thirty_seven", 65537, 32768),
        ("sixty_five_thousand_five_hundred_thirty_seven", 65537, 65535),
        ("sixty_five_thousand_five_hundred_thirty_seven", 65537, 65536),
        ("a value larger than the modulus", 65537, 131075),
    ];

    /// The inverse of a coprime value multiplies back to one modulo the
    /// modulus.
    #[test]
    fn the_inverse_of_a_coprime_value_multiplies_back_to_one() {
        for (name, modulus, value) in COPRIME_PAIRS {
            let m = Big::from_u64(*modulus);
            let a = Big::from_u64(*value);
            let inverse = match a.inverse_mod(&m) {
                Ok(inverse) => inverse,
                Err(why) => panic!(
                    "{name}: the inverse of {value} modulo {modulus} was refused: {why}"
                ),
            };
            let product = a.multiply(&inverse).remainder(&m).unwrap_or_else(|why| {
                panic!("{name}: the product of {value} and its inverse could not be reduced: {why}")
            });
            assert_eq!(
                product,
                Big::one(),
                "{name}: {value} times its inverse modulo {modulus} is not one"
            );
        }
    }
}
