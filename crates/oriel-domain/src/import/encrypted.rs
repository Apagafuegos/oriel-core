//! Password-encrypted Bitwarden JSON export decryption (`EncString` v2:
//! AES-256-CBC + HMAC-SHA256, Encrypt-then-MAC).

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac as HmacMac};
use oriel_crypto::SecretVec;
use pbkdf2::pbkdf2_hmac;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::{BitwardenImportResult, ImportError, json};
use crate::models::UnixMillis;

const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
const MIN_ARGON2_MEMORY_MIB: u32 = 16;
const MAX_ARGON2_MEMORY_MIB: u32 = 512;
const MAX_ARGON2_ITERATIONS: u32 = 16;
const MAX_ARGON2_PARALLELISM: u32 = 16;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    password_protected: bool,
    salt: Option<String>,
    kdf_type: Option<u8>,
    kdf_iterations: Option<u32>,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
    #[serde(rename = "encKeyValidation_MAC")]
    enc_key_validation_mac: Option<String>,
    data: Option<String>,
}

/// Whether only the Bitwarden account that made this export can open it.
pub(crate) fn is_account_restricted(input: &str) -> bool {
    serde_json::from_str::<EncryptedExport>(input)
        .is_ok_and(|header| header.encrypted && !header.password_protected)
}

/// Decrypt and import a password-protected Bitwarden JSON export.
///
/// Supports both PBKDF2-SHA256 (`kdfType = 0`) and Argon2id (`kdfType = 1`)
/// exports using Bitwarden's `EncString` v2 (`2.<iv>|<ct>|<mac>`) Encrypt-then-MAC
/// format. All derived keys and decrypted JSON bytes are zeroized on drop.
pub(crate) fn import_encrypted(
    input: &str,
    password: &str,
    now: UnixMillis,
) -> Result<BitwardenImportResult, ImportError> {
    let header: EncryptedExport =
        serde_json::from_str(input).map_err(|_| ImportError::InvalidJson)?;

    if !header.encrypted {
        return json::import(input, now);
    }
    if !header.password_protected {
        return Err(ImportError::AccountRestrictedExportUnsupported);
    }

    let salt = header
        .salt
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(ImportError::InvalidJson)?;
    let data = header
        .data
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(ImportError::InvalidJson)?;

    let mut master_key = derive_master_key(password, salt, &header)?;
    let (mut enc_key, mut mac_key) = stretch_key(&master_key)?;
    master_key.zeroize();

    if let Some(validation_mac) = header.enc_key_validation_mac.as_deref()
        && let Err(err) = decrypt_enc_string(validation_mac, &enc_key, &mac_key)
    {
        enc_key.zeroize();
        mac_key.zeroize();
        return Err(err);
    }

    let plaintext = decrypt_enc_string(data, &enc_key, &mac_key);
    enc_key.zeroize();
    mac_key.zeroize();
    let plaintext = plaintext?;

    let plaintext_str =
        std::str::from_utf8(plaintext.expose()).map_err(|_| ImportError::InvalidJson)?;
    json::import(plaintext_str, now)
}

fn derive_master_key(
    password: &str,
    salt: &str,
    header: &EncryptedExport,
) -> Result<[u8; 32], ImportError> {
    let kdf_type = header.kdf_type.ok_or(ImportError::InvalidKdfParameters)?;
    let iterations = header
        .kdf_iterations
        .ok_or(ImportError::InvalidKdfParameters)?;

    let mut master_key = [0u8; 32];
    match kdf_type {
        // PBKDF2-SHA256
        0 => {
            if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
                return Err(ImportError::InvalidKdfParameters);
            }
            pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                salt.as_bytes(),
                iterations,
                &mut master_key,
            );
            Ok(master_key)
        }
        // Argon2id (Bitwarden hashes the UTF-8 salt with SHA-256)
        1 => {
            let memory_mib = header.kdf_memory.ok_or(ImportError::InvalidKdfParameters)?;
            let parallelism = header
                .kdf_parallelism
                .ok_or(ImportError::InvalidKdfParameters)?;
            if iterations == 0
                || iterations > MAX_ARGON2_ITERATIONS
                || !(MIN_ARGON2_MEMORY_MIB..=MAX_ARGON2_MEMORY_MIB).contains(&memory_mib)
                || parallelism == 0
                || parallelism > MAX_ARGON2_PARALLELISM
            {
                return Err(ImportError::InvalidKdfParameters);
            }
            let memory_kib = memory_mib
                .checked_mul(1024)
                .ok_or(ImportError::InvalidKdfParameters)?;
            let params = Params::new(memory_kib, iterations, parallelism, Some(32))
                .map_err(|_| ImportError::InvalidKdfParameters)?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let salt_hash: [u8; 32] = Sha256::digest(salt.as_bytes()).into();
            argon2
                .hash_password_into(password.as_bytes(), &salt_hash, &mut master_key)
                .map_err(|_| ImportError::DecryptionFailed)?;
            Ok(master_key)
        }
        _ => Err(ImportError::UnsupportedKdf),
    }
}

fn stretch_key(master_key: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), ImportError> {
    let hk = Hkdf::<Sha256>::from_prk(master_key).map_err(|_| ImportError::DecryptionFailed)?;
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hk.expand(b"enc", &mut enc_key)
        .map_err(|_| ImportError::DecryptionFailed)?;
    hk.expand(b"mac", &mut mac_key)
        .map_err(|_| ImportError::DecryptionFailed)?;
    Ok((enc_key, mac_key))
}

fn decrypt_enc_string(
    enc_str: &str,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
) -> Result<SecretVec, ImportError> {
    let body = enc_str
        .strip_prefix("2.")
        .ok_or(ImportError::DecryptionFailed)?;
    let mut parts = body.split('|');
    let iv_b64 = parts.next().ok_or(ImportError::DecryptionFailed)?;
    let ct_b64 = parts.next().ok_or(ImportError::DecryptionFailed)?;
    let mac_b64 = parts.next().ok_or(ImportError::DecryptionFailed)?;
    if parts.next().is_some() {
        return Err(ImportError::DecryptionFailed);
    }

    let iv = decode_b64_std(iv_b64)?;
    let ct = decode_b64_std(ct_b64)?;
    let expected_mac = decode_b64_std(mac_b64)?;
    if iv.len() != 16 || expected_mac.len() != 32 || ct.is_empty() || !ct.len().is_multiple_of(16) {
        return Err(ImportError::DecryptionFailed);
    }

    // Encrypt-then-MAC: verify HMAC-SHA256(mac_key, iv || ct) in constant time
    // BEFORE decrypting any ciphertext block.
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(mac_key)
        .map_err(|_| ImportError::DecryptionFailed)?;
    mac.update(&iv);
    mac.update(&ct);
    let mut computed = mac.finalize().into_bytes();
    let mac_ok = bool::from(computed.as_slice().ct_eq(&expected_mac));
    computed.zeroize();
    if !mac_ok {
        return Err(ImportError::DecryptionFailed);
    }

    let mut buf = ct;
    let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(enc_key, &iv)
        .map_err(|_| ImportError::DecryptionFailed)?;
    if decryptor.decrypt_blocks_b2b_or_inplace(&mut buf).is_err() {
        buf.zeroize();
        return Err(ImportError::DecryptionFailed);
    }

    // Validate and strip PKCS#7 padding.
    let pad_len = usize::from(*buf.last().ok_or(ImportError::DecryptionFailed)?);
    if pad_len == 0 || pad_len > 16 || pad_len > buf.len() {
        buf.zeroize();
        return Err(ImportError::DecryptionFailed);
    }
    let valid_pad = buf[buf.len() - pad_len..]
        .iter()
        .all(|&b| usize::from(b) == pad_len);
    if !valid_pad {
        buf.zeroize();
        return Err(ImportError::DecryptionFailed);
    }
    let plain_len = buf.len() - pad_len;
    buf[plain_len..].zeroize();
    buf.truncate(plain_len);
    Ok(SecretVec::new(buf))
}

trait DecryptInPlaceExt {
    fn decrypt_blocks_b2b_or_inplace(self, buf: &mut [u8]) -> Result<(), ImportError>;
}

impl DecryptInPlaceExt for cbc::Decryptor<Aes256> {
    fn decrypt_blocks_b2b_or_inplace(mut self, buf: &mut [u8]) -> Result<(), ImportError> {
        let (blocks, rem) = buf.as_chunks_mut::<16>();
        if !rem.is_empty() {
            return Err(ImportError::DecryptionFailed);
        }
        for block in blocks {
            self.decrypt_block(block.into());
        }
        Ok(())
    }
}

/// Standard RFC 4648 Base64 decoder (with optional `=` padding) for Bitwarden `EncString`.
fn decode_b64_std(input: &str) -> Result<Vec<u8>, ImportError> {
    let trimmed = input.trim_end_matches('=');
    let bytes = trimmed.as_bytes();
    let rem = match bytes.len() % 4 {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return Err(ImportError::DecryptionFailed),
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + rem);
    let (chunks, tail) = bytes.as_chunks::<4>();
    for c in chunks {
        let a = b64_val(c[0])?;
        let b = b64_val(c[1])?;
        let d = b64_val(c[2])?;
        let e = b64_val(c[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (d >> 2));
        out.push((d << 6) | e);
    }
    match tail {
        [] => {}
        [x, y] => {
            let a = b64_val(*x)?;
            let b = b64_val(*y)?;
            out.push((a << 2) | (b >> 4));
        }
        [x, y, z] => {
            let a = b64_val(*x)?;
            let b = b64_val(*y)?;
            let c = b64_val(*z)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return Err(ImportError::DecryptionFailed),
    }
    Ok(out)
}

const fn b64_val(b: u8) -> Result<u8, ImportError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(ImportError::DecryptionFailed),
    }
}
