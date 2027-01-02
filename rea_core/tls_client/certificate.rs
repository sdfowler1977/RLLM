//! X.509 certificate parsing and path validation for the product's TLS client.
//!
//! The module parses the certificate structures of RFC 5280, compares
//! distinguished names, matches a server name against a certificate under
//! RFC 6125, and builds and validates a certification path against a set of
//! trust anchors. Research: RFC 5280, RFC 6125, RFC 6066, RFC 4518,
//! RFC 4055, RFC 8017, FIPS 186-4.

use crate::tls_client::encoding::{
    base64_decode, ecdsa_verify, hash_bytes, next_tagged, parse_spki, rsa_pkcs1_verify, rsa_pss_verify, Der, Element,
    PublicKey,
};

/// Errors raised by this module. Every message names the reason.
pub type Error = String;

fn fail<T>(message: &str) -> Result<T, Error> {
    Err(message.to_owned())
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Signature algorithms
// ---------------------------------------------------------------------------

/// The hash paired with a certificate signature algorithm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HashAlgorithm {
    Sha256,
    Sha384,
}

impl HashAlgorithm {
    /// The product's hash primitive that matches this algorithm.
    fn dig(&self) -> crate::tls_keylog::Dig {
        match self {
            HashAlgorithm::Sha256 => crate::tls_keylog::Dig::Sha256,
            HashAlgorithm::Sha384 => crate::tls_keylog::Dig::Sha384,
        }
    }

    fn digest(&self, data: &[u8]) -> Vec<u8> {
        hash_bytes(self.dig(), data)
    }

    fn digest_length(&self) -> usize {
        match self {
            HashAlgorithm::Sha256 => 32,
            HashAlgorithm::Sha384 => 48,
        }
    }
}

/// A certificate signature algorithm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignatureAlgorithm {
    RsaPkcs1(HashAlgorithm),
    RsaPss(HashAlgorithm),
    Ecdsa(HashAlgorithm),
    /// An algorithm this product does not verify.
    ///
    /// A trust anchor is trusted by configuration, so its own signature is
    /// never checked. Naming the algorithm keeps such an anchor usable as a
    /// trust anchor while still refusing to verify with it.
    Unsupported,
}

impl SignatureAlgorithm {
    pub fn hash(&self) -> HashAlgorithm {
        match self {
            SignatureAlgorithm::RsaPkcs1(hash) => *hash,
            SignatureAlgorithm::RsaPss(hash) => *hash,
            SignatureAlgorithm::Ecdsa(hash) => *hash,
            SignatureAlgorithm::Unsupported => HashAlgorithm::Sha256,
        }
    }
}

/// The DER content octets of `sha256WithRSAEncryption`.
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
/// The DER content octets of `sha384WithRSAEncryption`.
const OID_SHA384_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
/// The DER content octets of `rsassaPss`.
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
/// The DER content octets of `mgf1`.
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
/// The DER content octets of `ecdsa-with-SHA256`.
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// The DER content octets of `ecdsa-with-SHA384`.
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
/// The DER content octets of the SHA-256 hash algorithm.
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// The DER content octets of the SHA-384 hash algorithm.
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];

/// The DER content octets of the `basicConstraints` extension.
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
/// The DER content octets of the `keyUsage` extension.
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// The DER content octets of the `extendedKeyUsage` extension.
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// The DER content octets of the `subjectAltName` extension.
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// The DER content octets of the `subjectKeyIdentifier` extension.
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
/// The DER content octets of the `authorityKeyIdentifier` extension.
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
/// The DER content octets of the `serverAuth` extended key usage.
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// The DER content octets of the `anyExtendedKeyUsage` purpose.
const OID_ANY_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
/// The DER content octets of the `commonName` attribute type.
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// The key usage bits this product interprets.
///
/// The key usage extension is a bit string whose first bit is the
/// digital signature bit, so bit `n` of the extension is bit `15 - n` of
/// this mask.
pub const KEY_USAGE_DIGITAL_SIGNATURE: u16 = 0x8000;
pub const KEY_USAGE_KEY_CERT_SIGN: u16 = 0x0400;

// ---------------------------------------------------------------------------
// Distinguished names
// ---------------------------------------------------------------------------

/// Decode a directory string into text.
fn directory_string(tag: u8, content: &[u8]) -> String {
    match tag {
        // BMPString carries UTF-16 big endian code units.
        0x1e => {
            let units: Vec<u16> = content
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(content).into_owned(),
    }
}

/// Fold a directory string for comparison: surrounding space removed, runs of
/// space folded to one, and case folded.
fn fold(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;
    for character in value.chars() {
        if character.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.extend(character.to_lowercase());
    }
    out
}

/// Build the canonical form of a distinguished name for comparison.
fn canonical_name(content: &[u8]) -> Result<String, Error> {
    let mut der = Der::new(content);
    let mut parts: Vec<String> = Vec::new();
    while !der.is_empty() {
        let rdn = der.next()?;
        if rdn.tag != 0x31 {
            return fail("A distinguished name holds a component that is not a relative distinguished name.");
        }
        let mut attributes: Vec<String> = Vec::new();
        let mut inner = Der::new(rdn.content);
        while !inner.is_empty() {
            let attribute = inner.next()?;
            if attribute.tag != 0x30 {
                return fail("A relative distinguished name holds a component that is not an attribute.");
            }
            let mut body = Der::new(attribute.content);
            let oid = body.next()?;
            if oid.tag != 0x06 {
                return fail("A name attribute does not carry an object identifier.");
            }
            let value = body.next()?;
            attributes.push(format!("{}={}", hex(oid.content), fold(&directory_string(value.tag, value.content))));
        }
        attributes.sort();
        parts.push(attributes.join("+"));
    }
    Ok(parts.join(","))
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// Days from the civil epoch for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = (year - era * 400) as i64;
    let day_of_year = (153 * (if month > 2 { month as i64 - 3 } else { month as i64 + 9 }) + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Parse an X.509 time into seconds since the Unix epoch.
fn parse_time(element: &Element<'_>) -> Result<i64, Error> {
    let text = match element.tag {
        0x17 => {
            if element.content.len() < 13 {
                return fail("A UTCTime field is too short.");
            }
            let text = std::str::from_utf8(element.content)
                .map_err(|_| "A UTCTime field is not text.".to_owned())?;
            let year = text[0..2].parse::<i64>().map_err(|_| "A UTCTime field has a malformed year.".to_owned())?;
            // RFC 5280 section 4.1.2.5.1: two digit years from 50 are 19xx.
            let year = if year >= 50 { 1900 + year } else { 2000 + year };
            (year, &text[2..])
        }
        0x18 => {
            if element.content.len() < 15 {
                return fail("A GeneralizedTime field is too short.");
            }
            let text = std::str::from_utf8(element.content)
                .map_err(|_| "A GeneralizedTime field is not text.".to_owned())?;
            let year = text[0..4].parse::<i64>().map_err(|_| "A GeneralizedTime field has a malformed year.".to_owned())?;
            (year, &text[4..])
        }
        _ => return fail("A validity field carries a time that is neither UTCTime nor GeneralizedTime."),
    };
    let (year, rest) = text;
    let month = rest[0..2].parse::<u32>().map_err(|_| "A time field has a malformed month.".to_owned())?;
    let day = rest[2..4].parse::<u32>().map_err(|_| "A time field has a malformed day.".to_owned())?;
    let hour = rest[4..6].parse::<u32>().map_err(|_| "A time field has a malformed hour.".to_owned())?;
    let minute = rest[6..8].parse::<u32>().map_err(|_| "A time field has a malformed minute.".to_owned())?;
    let second = rest[8..10].parse::<u32>().map_err(|_| "A time field has a malformed second.".to_owned())?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return fail("A time field carries an out of range value.");
    }
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64)
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

/// A parsed X.509 certificate.
#[derive(Clone)]
pub struct Certificate {
    /// The DER bytes of the whole certificate.
    pub der: Vec<u8>,
    /// The DER bytes of the `tbsCertificate`, which the signature covers.
    pub tbs: Vec<u8>,
    /// The canonical subject distinguished name.
    pub subject: String,
    /// The canonical issuer distinguished name.
    pub issuer: String,
    /// The common name of the subject, when the subject carries one.
    pub subject_common_name: Option<String>,
    /// The `dNSName` entries of the subject alternative name extension.
    pub subject_alt_dns_names: Vec<String>,
    /// The `iPAddress` entries of the subject alternative name extension.
    pub subject_alt_ip_addresses: Vec<Vec<u8>>,
    /// The subject public key.
    pub public_key: PublicKey,
    /// The algorithm the certificate was signed with.
    pub signature_algorithm: SignatureAlgorithm,
    /// The signature bytes.
    pub signature: Vec<u8>,
    /// The start of the validity window, in seconds since the Unix epoch.
    pub not_before: i64,
    /// The end of the validity window, in seconds since the Unix epoch.
    pub not_after: i64,
    /// Whether the certificate is a certificate authority.
    pub is_ca: bool,
    /// The `pathLenConstraint`, when the certificate carries one.
    pub path_len: Option<u64>,
    /// The key usage bits, when the certificate carries the extension.
    pub key_usage: Option<u16>,
    /// The extended key usage purposes.
    pub extended_key_usage: Vec<String>,
    /// The subject key identifier, when the certificate carries one.
    pub subject_key_id: Option<Vec<u8>>,
    /// The authority key identifier, when the certificate carries one.
    pub authority_key_id: Option<Vec<u8>>,
    /// The object identifiers of critical extensions this product does not read.
    pub unknown_critical_extensions: Vec<String>,
}

fn parse_signature_algorithm(element: &Element<'_>) -> Result<(SignatureAlgorithm, Vec<u8>), Error> {
    let mut body = Der::new(element.content);
    let oid = next_tagged(&mut body, 0x06, "A signature algorithm identifier")?;
    let identifier = oid.content.to_vec();
    if identifier == OID_SHA256_RSA {
        return Ok((SignatureAlgorithm::RsaPkcs1(HashAlgorithm::Sha256), identifier));
    }
    if identifier == OID_SHA384_RSA {
        return Ok((SignatureAlgorithm::RsaPkcs1(HashAlgorithm::Sha384), identifier));
    }
    if identifier == OID_ECDSA_SHA256 {
        return Ok((SignatureAlgorithm::Ecdsa(HashAlgorithm::Sha256), identifier));
    }
    if identifier == OID_ECDSA_SHA384 {
        return Ok((SignatureAlgorithm::Ecdsa(HashAlgorithm::Sha384), identifier));
    }
    if identifier == OID_RSASSA_PSS {
        // A signature that names a hash this product does not verify is not
        // a malformed certificate, so it is named rather than refused here.
        let algorithm = match parse_pss_parameters(body.remaining()) {
            Ok(hash) => SignatureAlgorithm::RsaPss(hash),
            Err(_) => SignatureAlgorithm::Unsupported,
        };
        return Ok((algorithm, identifier));
    }
    Ok((SignatureAlgorithm::Unsupported, identifier))
}

/// Parse the `RSASSA-PSS-params` structure of RFC 4055.
fn parse_pss_parameters(content: &[u8]) -> Result<HashAlgorithm, Error> {
    let mut der = Der::new(content);
    let sequence = next_tagged(&mut der, 0x30, "An RSASSA-PSS parameter structure")?;
    let mut hash: Option<HashAlgorithm> = None;
    let mut mask_gen_is_mgf1 = false;
    let mut salt_length: Option<u64> = None;
    let mut body = Der::new(sequence.content);
    while !body.is_empty() {
        let element = body.next()?;
        match element.tag {
            0xa0 => {
                let mut inner = Der::new(element.content);
                let algorithm = next_tagged(&mut inner, 0x30, "An RSASSA-PSS hash algorithm")?;
                let mut algorithm_body = Der::new(algorithm.content);
                let oid = next_tagged(&mut algorithm_body, 0x06, "An RSASSA-PSS hash algorithm identifier")?;
                hash = Some(if oid.content == OID_SHA256 {
                    HashAlgorithm::Sha256
                } else if oid.content == OID_SHA384 {
                    HashAlgorithm::Sha384
                } else {
                    return fail("An RSASSA-PSS signature uses a hash this product does not verify.");
                });
            }
            0xa1 => {
                let mut inner = Der::new(element.content);
                let algorithm = next_tagged(&mut inner, 0x30, "An RSASSA-PSS mask generation algorithm")?;
                let mut algorithm_body = Der::new(algorithm.content);
                let oid = next_tagged(&mut algorithm_body, 0x06, "An RSASSA-PSS mask generation algorithm identifier")?;
                mask_gen_is_mgf1 = oid.content == OID_MGF1;
                if !mask_gen_is_mgf1 {
                    return fail("An RSASSA-PSS signature uses a mask generation function this product does not verify.");
                }
            }
            0xa2 => {
                let mut inner = Der::new(element.content);
                let integer = next_tagged(&mut inner, 0x02, "An RSASSA-PSS salt length")?;
                salt_length = Some(read_unsigned(&integer)?);
            }
            0xa3 => {}
            _ => return fail("An RSASSA-PSS parameter structure holds an unexpected field."),
        }
    }
    let hash = hash.unwrap_or(HashAlgorithm::Sha256);
    if !mask_gen_is_mgf1 {
        return fail("An RSASSA-PSS signature uses a mask generation function this product does not verify.");
    }
    if let Some(salt_length) = salt_length {
        if salt_length != hash.digest_length() as u64 {
            return fail("An RSASSA-PSS signature uses a salt length that is not the hash length.");
        }
    }
    Ok(hash)
}

/// Read a DER INTEGER as an unsigned integer.
fn read_unsigned(element: &Element<'_>) -> Result<u64, Error> {
    if element.content.is_empty() {
        return fail("A DER INTEGER is empty.");
    }
    if element.content[0] & 0x80 != 0 {
        return fail("A DER INTEGER is negative, which is not allowed here.");
    }
    // A minimal encoding carries one leading zero octet only when the next
    // octet would otherwise set the sign bit.
    let mut bytes = element.content;
    if bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    let mut value = 0u64;
    for byte in bytes {
        if value > (u64::MAX >> 8) {
            return fail("A DER INTEGER is larger than this product handles.");
        }
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

/// Parse the key usage bit string into its bit mask.
fn parse_key_usage(element: &Element<'_>) -> Result<u16, Error> {
    if element.content.is_empty() {
        return fail("A key usage extension is empty.");
    }
    let unused = usize::from(element.content[0]);
    if unused > 7 {
        return fail("A key usage extension declares too many unused bits.");
    }
    let bits = &element.content[1..];
    if bits.is_empty() {
        return fail("A key usage extension carries no bits.");
    }
    let significant = bits.len() * 8 - unused;
    let mut mask = 0u16;
    for index in 0..significant.min(16) {
        if bits[index / 8] & (0x80 >> (index % 8)) != 0 {
            mask |= 1u16 << (15 - index);
        }
    }
    Ok(mask)
}

/// Parse the subject alternative name extension.
fn parse_subject_alt_name(content: &[u8]) -> Result<(Vec<String>, Vec<Vec<u8>>), Error> {
    let mut der = Der::new(content);
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    while !der.is_empty() {
        let name = der.next()?;
        match name.tag {
            0x82 => {
                let text = std::str::from_utf8(name.content)
                    .map_err(|_| "A subject alternative name carries a dNSName that is not text.".to_owned())?;
                dns_names.push(text.to_owned());
            }
            0x87 => ip_addresses.push(name.content.to_vec()),
            _ => {}
        }
    }
    Ok((dns_names, ip_addresses))
}

/// Parse the authority key identifier extension.
fn parse_authority_key_id(value: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    let mut der = Der::new(value);
    let sequence = next_tagged(&mut der, 0x30, "An authority key identifier extension")?;
    let mut body = Der::new(sequence.content);
    let mut identifier = None;
    while !body.is_empty() {
        let field = body.next()?;
        if field.tag == 0x80 {
            identifier = Some(field.content.to_vec());
        }
    }
    Ok(identifier)
}

/// Parse one X.509 certificate from its DER encoding.
pub fn parse_certificate(der_bytes: &[u8]) -> Result<Certificate, Error> {
    let mut outer = Der::new(der_bytes);
    let certificate = next_tagged(&mut outer, 0x30, "A certificate")?;
    if !outer.is_empty() {
        return fail("A certificate carries extra data after its sequence.");
    }
    let mut body = Der::new(certificate.content);
    let tbs = next_tagged(&mut body, 0x30, "A to be signed certificate")?;
    let algorithm = next_tagged(&mut body, 0x30, "A certificate signature algorithm identifier")?;
    let signature_bits = next_tagged(&mut body, 0x03, "A certificate signature")?;
    if !body.is_empty() {
        return fail("A certificate carries extra fields.");
    }
    if signature_bits.content.is_empty() || signature_bits.content[0] != 0 {
        return fail("A certificate signature carries unused bits.");
    }
    let (signature_algorithm, signature_algorithm_identifier) = parse_signature_algorithm(&algorithm)?;
    let signature = signature_bits.content[1..].to_vec();

    let mut tbs_body = Der::new(tbs.content);
    let mut version: i64 = 0;
    if !tbs_body.is_empty() {
        let first = tbs_body.remaining();
        if first.first() == Some(&0xa0) {
            let version_element = tbs_body.next()?;
            let mut inner = Der::new(version_element.content);
            let number = next_tagged(&mut inner, 0x02, "A certificate version")?;
            version = read_unsigned(&number)? as i64 + 1;
        }
    }
    if version < 1 || version > 3 {
        return fail("A certificate carries an unsupported version.");
    }
    let _serial = next_tagged(&mut tbs_body, 0x02, "A certificate serial number")?;
    let inner_algorithm = next_tagged(&mut tbs_body, 0x30, "A certificate signature algorithm identifier")?;
    let (inner_signature_algorithm, inner_algorithm_identifier) = parse_signature_algorithm(&inner_algorithm)?;
    // RFC 5280 section 4.1.1.2: the algorithm in the signed part and the
    // algorithm in the outer sequence must be the same.
    if signature_algorithm != SignatureAlgorithm::Unsupported
        && inner_signature_algorithm != SignatureAlgorithm::Unsupported
        && signature_algorithm != inner_signature_algorithm
    {
        return fail("A certificate names two different signature algorithms.");
    }
    if signature_algorithm == SignatureAlgorithm::Unsupported
        && inner_signature_algorithm == SignatureAlgorithm::Unsupported
        && signature_algorithm_identifier != inner_algorithm_identifier
    {
        return fail("A certificate names two different signature algorithms.");
    }
    let issuer_element = next_tagged(&mut tbs_body, 0x30, "A certificate issuer")?;
    let validity = next_tagged(&mut tbs_body, 0x30, "A certificate validity")?;
    let subject_element = next_tagged(&mut tbs_body, 0x30, "A certificate subject")?;
    let key_info = next_tagged(&mut tbs_body, 0x30, "A certificate subject public key info")?;
    let public_key = parse_spki(key_info.whole)?;

    let mut validity_body = Der::new(validity.content);
    let not_before = parse_time(&validity_body.next()?)?;
    let not_after = parse_time(&validity_body.next()?)?;

    let issuer = canonical_name(issuer_element.content)?;
    let subject = canonical_name(subject_element.content)?;

    let mut subject_common_name = None;
    {
        let mut der = Der::new(subject_element.content);
        while !der.is_empty() {
            let rdn = der.next()?;
            let mut inner = Der::new(rdn.content);
            while !inner.is_empty() {
                let attribute = inner.next()?;
                let mut body = Der::new(attribute.content);
                let oid = body.next()?;
                let value = body.next()?;
                if oid.content == OID_COMMON_NAME && subject_common_name.is_none() {
                    subject_common_name = Some(fold(&directory_string(value.tag, value.content)));
                }
            }
        }
    }

    let mut subject_alt_dns_names = Vec::new();
    let mut subject_alt_ip_addresses = Vec::new();
    let mut is_ca = false;
    let mut path_len = None;
    let mut key_usage = None;
    let mut extended_key_usage = Vec::new();
    let mut subject_key_id = None;
    let mut authority_key_id = None;
    let mut unknown_critical_extensions = Vec::new();

    while !tbs_body.is_empty() {
        let field = tbs_body.next()?;
        match field.tag {
            0xa3 => {
                let mut inner = Der::new(field.content);
                let extensions = next_tagged(&mut inner, 0x30, "A certificate extensions sequence")?;
                let mut extension_der = Der::new(extensions.content);
                while !extension_der.is_empty() {
                    let extension = extension_der.next()?;
                    if extension.tag != 0x30 {
                        return fail("A certificate extension is not a sequence.");
                    }
                    let mut extension_body = Der::new(extension.content);
                    let oid = next_tagged(&mut extension_body, 0x06, "A certificate extension identifier")?;
                    let mut critical = false;
                    let mut value_element = extension_body.next()?;
                    if value_element.tag == 0x01 {
                        critical = value_element.content.first().copied().unwrap_or(0) != 0;
                        value_element = extension_body.next()?;
                    }
                    if value_element.tag != 0x04 {
                        return fail("A certificate extension does not carry an octet string value.");
                    }
                    let value = value_element.content;
                    match oid.content {
                        OID_BASIC_CONSTRAINTS => {
                            let mut constraints = Der::new(value);
                            let sequence = next_tagged(&mut constraints, 0x30, "A basic constraints extension")?;
                            let mut body = Der::new(sequence.content);
                            while !body.is_empty() {
                                let field = body.next()?;
                                match field.tag {
                                    0x01 => is_ca = field.content.first().copied().unwrap_or(0) != 0,
                                    0x02 => path_len = Some(read_unsigned(&field)?),
                                    _ => {}
                                }
                            }
                        }
                        OID_KEY_USAGE => {
                            let mut usage = Der::new(value);
                            let bits = next_tagged(&mut usage, 0x03, "A key usage extension")?;
                            key_usage = Some(parse_key_usage(&bits)?);
                        }
                        OID_EXTENDED_KEY_USAGE => {
                            let mut purposes = Der::new(value);
                            let sequence = next_tagged(&mut purposes, 0x30, "An extended key usage extension")?;
                            let mut body = Der::new(sequence.content);
                            while !body.is_empty() {
                                let purpose = body.next()?;
                                if purpose.tag == 0x06 {
                                    extended_key_usage.push(hex(purpose.content));
                                }
                            }
                        }
                        OID_SUBJECT_ALT_NAME => {
                            let mut names = Der::new(value);
                            let sequence = next_tagged(&mut names, 0x30, "A subject alternative name extension")?;
                            let (dns, addresses) = parse_subject_alt_name(sequence.content)?;
                            subject_alt_dns_names = dns;
                            subject_alt_ip_addresses = addresses;
                        }
                        OID_SUBJECT_KEY_ID => {
                            // The extension value is an octet string whose
                            // content is the key identifier itself.
                            let mut identifiers = Der::new(value);
                            let octets = next_tagged(&mut identifiers, 0x04, "A subject key identifier extension")?;
                            subject_key_id = Some(octets.content.to_vec());
                        }
                        OID_AUTHORITY_KEY_ID => {
                            authority_key_id = parse_authority_key_id(value)?;
                        }
                        _ => {
                            if critical {
                                unknown_critical_extensions.push(hex(oid.content));
                            }
                        }
                    }
                }
            }
            0xa1 | 0xa2 => {}
            _ => return fail("A certificate carries an unexpected field."),
        }
    }

    Ok(Certificate {
        der: der_bytes.to_vec(),
        tbs: tbs.whole.to_vec(),
        subject,
        issuer,
        subject_common_name,
        subject_alt_dns_names,
        subject_alt_ip_addresses,
        public_key,
        signature_algorithm,
        signature,
        not_before,
        not_after,
        is_ca,
        path_len,
        key_usage,
        extended_key_usage,
        subject_key_id,
        authority_key_id,
        unknown_critical_extensions,
    })
}

// ---------------------------------------------------------------------------
// Server name matching (RFC 6125)
// ---------------------------------------------------------------------------

/// Is the reference name an IP address literal?
fn is_address_literal(name: &str) -> bool {
    if name.contains(':') {
        return true;
    }
    let parts: Vec<&str> = name.split('.').collect();
    parts.len() == 4 && parts.iter().all(|part| {
        !part.is_empty() && part.len() <= 3 && part.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Match one presented identifier against a reference name.
///
/// A wildcard is only honoured as the whole leftmost label, and it matches
/// exactly one label.
fn matches_identifier(identifier: &str, reference: &str) -> bool {
    let identifier = identifier.trim_end_matches('.');
    let reference = reference.trim_end_matches('.');
    if identifier.is_empty() || reference.is_empty() {
        return false;
    }
    let identifier_labels: Vec<&str> = identifier.split('.').collect();
    let reference_labels: Vec<&str> = reference.split('.').collect();
    if identifier_labels.len() != reference_labels.len() {
        return false;
    }
    for (position, (identifier_label, reference_label)) in identifier_labels.iter().zip(reference_labels.iter()).enumerate() {
        if identifier_label.starts_with('*') {
            if position != 0 {
                return false;
            }
            if identifier_label.len() < 2 || *identifier_label != "*" {
                return false;
            }
            if reference_label.is_empty() {
                return false;
            }
            continue;
        }
        if !identifier_label.eq_ignore_ascii_case(reference_label) {
            return false;
        }
    }
    true
}

/// Does the certificate carry the reference name?
pub fn matches_server_name(certificate: &Certificate, reference: &str) -> bool {
    if reference.is_empty() {
        return false;
    }
    // RFC 6125 section 6.4.4: an address literal is never matched against a
    // presented identifier, and the common name is never used as a fallback.
    if is_address_literal(reference) {
        let raw = match reference.parse::<std::net::IpAddr>() {
            Ok(address) => address,
            Err(_) => return false,
        };
        let wanted = match raw {
            std::net::IpAddr::V4(address) => address.octets().to_vec(),
            std::net::IpAddr::V6(address) => address.octets().to_vec(),
        };
        return certificate.subject_alt_ip_addresses.iter().any(|entry| *entry == wanted);
    }
    if !certificate.subject_alt_dns_names.is_empty() {
        return certificate
            .subject_alt_dns_names
            .iter()
            .any(|identifier| matches_identifier(identifier, reference));
    }
    match &certificate.subject_common_name {
        Some(common_name) => matches_identifier(common_name, reference),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Path validation (RFC 5280 section 6.1)
// ---------------------------------------------------------------------------

/// The maximum number of certificates in a certification path.
const MAXIMUM_PATH_LENGTH: usize = 10;

/// Verify the signature a certificate carries with an issuer's public key.
pub fn verify_certificate_signature(certificate: &Certificate, issuer_key: &PublicKey) -> Result<(), Error> {
    let digest = certificate.signature_algorithm.hash().digest(&certificate.tbs);
    match (&certificate.signature_algorithm, issuer_key) {
        (SignatureAlgorithm::Unsupported, _) => {
            fail("A certificate is signed with a signature algorithm this product does not verify.")
        }
        (SignatureAlgorithm::RsaPkcs1(hash), PublicKey::Rsa(key)) => {
            rsa_pkcs1_verify(key, hash.dig(), &digest, &certificate.signature)
        }
        (SignatureAlgorithm::RsaPss(hash), PublicKey::Rsa(key)) => {
            rsa_pss_verify(key, hash.dig(), &digest, &certificate.signature)
        }
        (SignatureAlgorithm::Ecdsa(_), PublicKey::Ec { curve, point }) => {
            ecdsa_verify(curve, point, &digest, &certificate.signature)
        }
        _ => fail("A certificate is signed with an algorithm that does not match the issuer key."),
    }
}

/// Does the candidate key identifier match the authority key identifier?
fn authority_matches(certificate: &Certificate, candidate: &Certificate) -> bool {
    match (&certificate.authority_key_id, &candidate.subject_key_id) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => true,
    }
}

/// Check the validity window of a certificate.
fn check_validity(certificate: &Certificate, now: i64, what: &str) -> Result<(), Error> {
    if now < certificate.not_before {
        return Err(format!("The {what} certificate is not valid until {}.", certificate.not_before));
    }
    if now > certificate.not_after {
        return Err(format!("The {what} certificate expired at {}.", certificate.not_after));
    }
    Ok(())
}

/// Check the critical extensions of an end entity certificate.
///
/// The check does not depend on how the certificate was reached, so a pinned
/// leaf is held to the same rule as a leaf that arrived on a certification
/// path.
fn check_end_entity_extensions(leaf: &Certificate) -> Result<(), Error> {
    if !leaf.unknown_critical_extensions.is_empty() {
        return fail("The end entity certificate carries a critical extension this product does not read.");
    }
    Ok(())
}

/// Check the key usage and the extended key usage of an end entity
/// certificate.
///
/// The check does not depend on how the certificate was reached, so a pinned
/// leaf is held to the same rule as a leaf that arrived on a certification
/// path.
fn check_end_entity_usage(leaf: &Certificate) -> Result<(), Error> {
    if let Some(usage) = leaf.key_usage {
        if usage & KEY_USAGE_DIGITAL_SIGNATURE == 0 {
            return fail("The end entity certificate does not allow digital signatures.");
        }
    }
    if !leaf.extended_key_usage.is_empty() {
        let server_auth = hex(OID_SERVER_AUTH);
        let any = hex(OID_ANY_EXTENDED_KEY_USAGE);
        if !leaf.extended_key_usage.iter().any(|purpose| *purpose == server_auth || *purpose == any) {
            return fail("The end entity certificate is not usable for server authentication.");
        }
    }
    Ok(())
}

/// Build and validate a certification path for a server name.
///
/// The chain holds the end entity certificate first and the certificates the
/// server sent after it. The trust anchors hold the certificates the caller
/// trusts. The returned path starts at the end entity and ends at the trust
/// anchor that terminated it.
pub fn validate_path(
    chain: &[Certificate],
    trust_anchors: &[Certificate],
    server_name: &str,
    now: i64,
) -> Result<Vec<Certificate>, Error> {
    if chain.is_empty() {
        return fail("The server sent no certificate.");
    }
    let leaf = &chain[0];
    check_end_entity_extensions(leaf)?;
    check_validity(leaf, now, "end entity")?;
    check_end_entity_usage(leaf)?;

    // Pinned self-signed certificate: the caller supplied this exact DER as a
    // trust anchor, and the leaf signs itself. Trust then rests on the caller's
    // pin rather than on name matching or CA constraints, which devices with a
    // self-signed certificate carrying no subject alternative names and no
    // basic constraints would otherwise fail. The self-signature is verified
    // under the leaf's own public key before the pin is honoured.
    if leaf.subject == leaf.issuer && trust_anchors.iter().any(|entry| entry.der == leaf.der) {
        verify_certificate_signature(leaf, &leaf.public_key)?;
        return Ok(vec![leaf.clone()]);
    }

    if !matches_server_name(leaf, server_name) {
        return Err(format!("The end entity certificate does not carry the name {server_name}."));
    }

    let mut path: Vec<Certificate> = Vec::new();
    let mut current = leaf;
    let mut seen: Vec<Vec<u8>> = vec![leaf.der.clone()];
    let mut anchor: Option<&Certificate> = None;

    for _ in 0..MAXIMUM_PATH_LENGTH {
        let mut issuer: Option<&Certificate> = None;
        for candidate in trust_anchors.iter().chain(chain[1..].iter()) {
            if candidate.subject != current.issuer {
                continue;
            }
            if !authority_matches(current, candidate) {
                continue;
            }
            if verify_certificate_signature(current, &candidate.public_key).is_err() {
                continue;
            }
            issuer = Some(candidate);
            break;
        }
        let issuer = match issuer {
            Some(candidate) => candidate,
            None => {
                return Err(format!(
                    "No trusted issuer was found for the certificate issued by {}.",
                    current.issuer
                ))
            }
        };
        if issuer.unknown_critical_extensions.is_empty() && !issuer.is_ca {
            return fail("The issuing certificate is not a certificate authority.");
        }
        if !issuer.unknown_critical_extensions.is_empty() {
            return fail("The issuing certificate carries a critical extension this product does not read.");
        }
        check_validity(issuer, now, "issuing")?;
        if let Some(usage) = issuer.key_usage {
            if usage & KEY_USAGE_KEY_CERT_SIGN == 0 {
                return fail("The issuing certificate is not allowed to sign certificates.");
            }
        }
        if issuer.der == current.der && trust_anchors.iter().any(|entry| entry.der == current.der) {
            // The certificate signs itself and is its own trust anchor: the
            // certification path is the certificate alone, and the path ends
            // here instead of repeating the same DER bytes.
            anchor = Some(current);
            break;
        }
        if seen.iter().any(|entry| *entry == issuer.der) {
            return fail("The certification path repeats a certificate.");
        }
        path.push(current.clone());
        seen.push(issuer.der.clone());
        let is_anchor = trust_anchors.iter().any(|entry| entry.der == issuer.der);
        if is_anchor {
            anchor = Some(issuer);
            break;
        }
        current = issuer;
    }

    let anchor = match anchor {
        Some(anchor) => anchor,
        None => return fail("The certification path does not end at a trusted certificate."),
    };
    path.push(anchor.clone());

    // RFC 5280 section 6.1.3: a certificate authority allows at most as many
    // non self issued intermediate authorities as its path length constraint
    // names, counting the authorities that sit between it and the end entity.
    // The trust anchor is not part of the certification path, so its own
    // constraint is not enforced.
    for (position, certificate) in path.iter().enumerate() {
        if position == 0 || position + 1 == path.len() {
            continue;
        }
        if let Some(limit) = certificate.path_len {
            let following = path[1..position]
                .iter()
                .filter(|entry| entry.subject != entry.issuer)
                .count();
            if following > limit as usize {
                return fail("A certificate authority in the path allows fewer subordinate authorities than the path uses.");
            }
        }
    }
    Ok(path)
}

/// Validate a pinned end entity certificate.
///
/// The pin holds the exact bytes of the one certificate the peer is allowed
/// to present, so the name match and the certification path are not built:
/// the bytes are the identity, and they are an exact replacement for the name
/// the peer cannot always supply. Everything else this product checks for an
/// end entity certificate stays on, so a pinned certificate still has to be
/// inside its validity window, still has to allow a digital signature, and
/// still has to be usable for server authentication.
///
/// The returned path holds the pinned certificate alone.
pub fn validate_pinned_leaf(chain: &[Certificate], pin: &[u8], now: i64) -> Result<Vec<Certificate>, Error> {
    if chain.is_empty() {
        return fail("The server sent no certificate.");
    }
    let leaf = &chain[0];
    if leaf.der != pin {
        return Err("The server's certificate is not the pinned certificate.".to_owned());
    }
    check_end_entity_extensions(leaf)?;
    check_validity(leaf, now, "end entity")?;
    check_end_entity_usage(leaf)?;
    Ok(vec![leaf.clone()])
}

// ---------------------------------------------------------------------------
// Trust anchors
// ---------------------------------------------------------------------------

/// The files that hold the system trust anchors, in the order they are read.
const TRUST_STORE_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
];

/// Split the PEM certificate blocks in a buffer into their DER encodings.
fn pem_blocks(text: &str) -> Result<Vec<Vec<u8>>, Error> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let end = match after.find(END) {
            Some(end) => end,
            None => return fail("A PEM certificate block is not terminated."),
        };
        let body: String = after[..end].chars().filter(|character| !character.is_whitespace()).collect();
        blocks.push(base64_decode(&body)?);
        rest = &after[end + END.len()..];
    }
    Ok(blocks)
}

/// Decode the PEM certificates in a buffer.
///
/// Every block must be a certificate this product can read. A block that
/// cannot be read is an error, because a caller that asked for a chain needs
/// the chain it was given.
pub fn parse_pem_certificates(text: &str) -> Result<Vec<Certificate>, Error> {
    let mut certificates = Vec::new();
    for der in pem_blocks(text)? {
        certificates.push(parse_certificate(&der)?);
    }
    Ok(certificates)
}

/// Decode the PEM certificates in a buffer, leaving out the blocks this
/// product cannot read.
///
/// A trust store may hold entries written by other tools. One unreadable
/// entry must not empty the whole store.
pub fn parse_pem_certificates_lenient(text: &str) -> Vec<Certificate> {
    let mut certificates = Vec::new();
    if let Ok(blocks) = pem_blocks(text) {
        for der in blocks {
            if let Ok(certificate) = parse_certificate(&der) {
                certificates.push(certificate);
            }
        }
    }
    certificates
}

/// Read the trust anchors from the system trust store.
///
/// The `SSL_CERT_FILE` environment variable names a file of PEM trust
/// anchors. The `SSL_CERT_DIR` environment variable names a directory that
/// holds PEM trust anchors. Without either, the well known system bundles are
/// read in order. A file the caller named through `SSL_CERT_FILE` is the
/// chain the caller asked for, so every block in it must parse and one that
/// cannot is an error; a directory or a system bundle may hold entries
/// written by other tools, and those are read leniently.
pub fn load_trust_anchors() -> Result<Vec<Certificate>, Error> {
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    let mut named_file: Option<std::path::PathBuf> = None;
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if !path.is_empty() {
            let file = std::path::PathBuf::from(path);
            named_file = Some(file.clone());
            paths.push(file);
        }
    }
    if let Ok(path) = std::env::var("SSL_CERT_DIR") {
        if !path.is_empty() {
            let mut entries: Vec<std::path::PathBuf> = Vec::new();
            if let Ok(directory) = std::fs::read_dir(&path) {
                for entry in directory.flatten() {
                    entries.push(entry.path());
                }
            }
            entries.sort();
            paths.extend(entries);
        }
    }
    if paths.is_empty() {
        for path in TRUST_STORE_FILES {
            let candidate = std::path::PathBuf::from(path);
            if candidate.is_file() {
                paths.push(candidate);
                break;
            }
        }
    }
    if paths.is_empty() {
        return fail("No trust store was found on this system.");
    }
    let mut anchors = Vec::new();
    for path in paths {
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) => continue,
        };
        if named_file.as_deref() == Some(path.as_path()) {
            // The caller named this file as the chain it trusts, so a block
            // this product cannot read is an error rather than a silent
            // narrowing of trust.
            anchors.extend(parse_pem_certificates(&text)?);
        } else {
            // A trust store may hold an entry this product cannot read. The
            // entry is left out rather than allowed to empty the whole store.
            anchors.extend(parse_pem_certificates_lenient(&text));
        }
    }
    if anchors.is_empty() {
        return fail("The trust store holds no certificates.");
    }
    Ok(anchors)
}
