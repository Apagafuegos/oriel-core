//! Unpadded RFC 4648 §5 base64url encoding and decoding with zeroization.
//!
//! Used for `Passkey` fields (`credential_id`, `private_key`, `user_handle`)
//! and WebAuthn `clientDataJSON.challenge`.

use pk_crypto::SecretVec;
use zeroize::Zeroize;

use super::WebAuthnError;
use crate::secret::SecretString;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode `input` as unpadded RFC 4648 §5 base64url.
pub(crate) fn encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(encoded_len(input.len()));
    encode_into(input, &mut out);
    out
}

/// Encode secret bytes as unpadded base64url inside a [`SecretString`].
///
/// Exact capacity is preallocated so the string never reallocates and leaves
/// an unwiped copy of secret material behind on the heap.
pub(crate) fn encode_secret(input: &[u8]) -> SecretString {
    let mut out = String::with_capacity(encoded_len(input.len()));
    encode_into(input, &mut out);
    SecretString::new(out)
}

/// Decode unpadded RFC 4648 §5 base64url into a plain `Vec<u8>`.
pub(crate) fn decode(input: &str) -> Result<Vec<u8>, WebAuthnError> {
    let bytes = input.as_bytes();
    let len = decoded_len(bytes.len())?;
    let mut out = Vec::with_capacity(len);
    decode_into(bytes, &mut out)?;
    Ok(out)
}

/// Decode unpadded RFC 4648 §5 base64url into a zeroizing [`SecretVec`].
pub(crate) fn decode_secret(input: &str) -> Result<SecretVec, WebAuthnError> {
    let bytes = input.as_bytes();
    let len = decoded_len(bytes.len())?;
    let mut out = Vec::with_capacity(len);
    if let Err(err) = decode_into(bytes, &mut out) {
        out.zeroize();
        return Err(err);
    }
    Ok(SecretVec::new(out))
}

const fn encoded_len(byte_len: usize) -> usize {
    let full_chunks = byte_len / 3;
    let rem = match byte_len % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    full_chunks * 4 + rem
}

const fn decoded_len(char_len: usize) -> Result<usize, WebAuthnError> {
    let rem = match char_len % 4 {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return Err(WebAuthnError::InvalidBase64Url),
    };
    Ok((char_len / 4) * 3 + rem)
}

fn encode_into(input: &[u8], out: &mut String) {
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(ALPHABET[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(ALPHABET[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(ALPHABET[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(ALPHABET[(n & 0x3f) as usize]));
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(char::from(ALPHABET[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(ALPHABET[((n >> 12) & 0x3f) as usize]));
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(char::from(ALPHABET[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(ALPHABET[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(ALPHABET[((n >> 6) & 0x3f) as usize]));
        }
        _ => {}
    }
}

fn decode_into(input: &[u8], out: &mut Vec<u8>) -> Result<(), WebAuthnError> {
    let (chunks, remainder) = input.as_chunks::<4>();
    for chunk in chunks {
        let a = decode_byte(chunk[0])?;
        let b = decode_byte(chunk[1])?;
        let c = decode_byte(chunk[2])?;
        let d = decode_byte(chunk[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }
    match remainder {
        [] => Ok(()),
        [x, y] => {
            let a = decode_byte(*x)?;
            let b = decode_byte(*y)?;
            // Reject non-canonical trailing bits per RFC 4648 §3.5.
            if (b & 0x0f) != 0 {
                return Err(WebAuthnError::InvalidBase64Url);
            }
            out.push((a << 2) | (b >> 4));
            Ok(())
        }
        [x, y, z] => {
            let a = decode_byte(*x)?;
            let b = decode_byte(*y)?;
            let c = decode_byte(*z)?;
            if (c & 0x03) != 0 {
                return Err(WebAuthnError::InvalidBase64Url);
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            Ok(())
        }
        _ => Err(WebAuthnError::InvalidBase64Url),
    }
}

const fn decode_byte(byte: u8) -> Result<u8, WebAuthnError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(WebAuthnError::InvalidBase64Url),
    }
}
