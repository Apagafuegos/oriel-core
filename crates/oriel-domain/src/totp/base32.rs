//! RFC 4648 Base32 decoding for OTP shared secrets.
//!
//! Authenticator exports are not canonical: they mix case, insert spaces or
//! hyphens for readability, and may or may not carry `=` padding. This decoder
//! accepts all of those spellings and rejects everything else without ever
//! echoing the input back in an error.

use oriel_crypto::SecretVec;
use zeroize::Zeroize;

use super::TotpError;

/// Decode a Base32-encoded OTP secret.
///
/// Accepts upper/lowercase `A-Z`, digits `2-7`, ignores ASCII whitespace and
/// hyphens, and tolerates optional trailing `=` padding.
pub(crate) fn decode_base32(input: &str) -> Result<SecretVec, TotpError> {
    // Drop the characters that carry no information. `cleaned` still holds
    // secret material until it is wiped below.
    let mut cleaned: Vec<u8> = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' | b'-' => {}
            _ => cleaned.push(byte),
        }
    }

    if cleaned.is_empty() {
        cleaned.zeroize();
        return Err(TotpError::EmptySecret);
    }

    let mut data: Vec<u8> = Vec::with_capacity(cleaned.len());
    let mut padding: usize = 0;
    let mut in_padding = false;
    for &byte in &cleaned {
        if byte == b'=' {
            in_padding = true;
            padding += 1;
        } else if in_padding {
            // A non-`=` character after the first `=` is malformed.
            cleaned.zeroize();
            data.zeroize();
            return Err(TotpError::InvalidBase32);
        } else {
            data.push(byte);
        }
    }
    cleaned.zeroize();

    let total = data.len() + padding;
    let valid = if padding == 0 {
        // An unpadded tail of 1, 3, or 6 characters cannot encode whole bytes.
        !matches!(data.len() % 8, 1 | 3 | 6)
    } else {
        matches!(padding, 1 | 3 | 4 | 6) && total.is_multiple_of(8)
    };
    if !valid {
        data.zeroize();
        return Err(TotpError::InvalidBase32);
    }

    // Preallocate the exact decoded length so `out` never reallocates and
    // leaves an unwiped copy of secret bytes behind on the heap.
    let mut out: Vec<u8> = Vec::with_capacity((data.len() * 5) / 8);
    let mut buffer: u64 = 0;
    let mut bits: u32 = 0;
    for &byte in &data {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => {
                data.zeroize();
                out.zeroize();
                buffer.zeroize();
                return Err(TotpError::InvalidBase32);
            }
        };
        buffer = (buffer << 5) | u64::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    data.zeroize();
    buffer.zeroize();

    if out.is_empty() {
        return Err(TotpError::EmptySecret);
    }

    Ok(SecretVec::new(out))
}
