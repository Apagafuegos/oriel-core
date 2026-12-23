//! Canonical master password normalization (`MasterPassword`), Argon2id
//! parameter governance (`KdfParams`), and memory-zeroizing Argon2id key
//! derivation.
//!
//! # Master Password Normalization
//!
//! Follows the space-mapping and NFC normalization rules of RFC 8265 §4.2
//! (`OpaqueString`):
//! 1. Rejects empty input and raw UTF-8 inputs exceeding [`MAX_PASSWORD_BYTES`]
//!    (1,024 bytes) before normalization (no silent truncation).
//! 2. Rejects Unicode control characters (`Cc`: `U+0000..=U+001F`,
//!    `U+007F..=U+009F`) and Unicode noncharacters (`U+FDD0..=U+FDEF`,
//!    `U+xxFFFE`, `U+xxFFFF`).
//! 3. Maps all 16 non-ASCII Unicode `Space_Separator` (`Zs`) characters to
//!    ASCII space (`U+0020`).
//! 4. Applies Unicode Normalization Form C (NFC) without trimming, case
//!    folding, or compatibility folding, and verifies the normalized UTF-8
//!    length does not exceed [`MAX_PASSWORD_BYTES`].
//! 5. Deliberately accepts unassigned code points (`Cn`) and ZWJ emoji
//!    sequences unchanged, so an older client does not refuse a password that
//!    contains newer characters.
//!
//! Unicode only guarantees stable NFC output for *assigned* characters. If a
//! later Unicode version gives a formerly unassigned character a decomposition
//! or combining class, upgrading `unicode-normalization` can change the
//! normalized form of a password containing it. Treat a Unicode table upgrade
//! as a compatibility change.
//!
//! # Password Memory Hygiene
//!
//! The normalized output buffer is reserved at its maximum size up front, so
//! it never reallocates and leaves an unwiped copy behind. The small lookahead
//! buffers inside `unicode-normalization` cannot be wiped from here, and the
//! caller owns (and must wipe) the raw input string.
//!
//! # Argon2id Memory Wiping
//!
//! `argon2` 0.6.0's internal `Blocks::drop` does not zeroize its allocated
//! work area even when the `zeroize` feature is enabled. Every Argon2id
//! invocation in `oriel-crypto` therefore allocates its own zeroizing block
//! buffer and calls [`argon2::Argon2::hash_password_into_with_memory`],
//! guaranteeing the entire work buffer (e.g. 64 MiB) is wiped with `zeroize`
//! on both normal return and error/unwind paths.

use core::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::keys::{KEY_LEN, SecretBytes, SecretVec, WrappingKey};

/// Maximum permitted master password length in UTF-8 bytes (both raw input and
/// post-normalization).
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Canonical KDF algorithm identifier for Argon2id v0x13 (v19).
pub const KDF_ALG_ARGON2ID_V19: u8 = 1;

/// Exact byte length of the canonical [`KdfParams`] wire encoding:
/// `alg_id (1 B) || memory_kib (4 B BE) || iterations (4 B BE) || parallelism (4 B BE)`.
pub const KDF_PARAMS_ENCODED_LEN: usize = 13;

/// Hardcoded minimum Argon2id memory cost in kibibytes (`32 MiB`).
pub const MIN_KDF_MEMORY_KIB: u32 = 32 * 1024;

/// Hardcoded upper DoS cap for Argon2id memory cost in kibibytes (`512 MiB`).
pub const MAX_KDF_MEMORY_KIB: u32 = 512 * 1024;

/// Hardcoded minimum Argon2id iteration count (`t >= 3`).
pub const MIN_KDF_ITERATIONS: u32 = 3;

/// Hardcoded upper DoS cap for Argon2id iteration count (`t <= 16`).
pub const MAX_KDF_ITERATIONS: u32 = 16;

/// Hardcoded minimum Argon2id parallelism (`p >= 1`).
pub const MIN_KDF_PARALLELISM: u32 = 1;

/// Hardcoded upper DoS cap for Argon2id parallelism (`p <= 16`).
pub const MAX_KDF_PARALLELISM: u32 = 16;

/// Hardcoded minimum memory-time product in `KiB · iterations`
/// (`128 MiB · iterations`).
pub const MIN_KDF_MEMORY_TIME_PRODUCT_KIB: u64 = 128 * 1024;

/// Default Argon2id profile memory cost (`64 MiB` = `65,536 KiB`).
pub const DEFAULT_KDF_MEMORY_KIB: u32 = 64 * 1024;

/// Default Argon2id profile iteration count (`t = 3`).
pub const DEFAULT_KDF_ITERATIONS: u32 = 3;

/// Default Argon2id profile parallelism (`p = 4`).
pub const DEFAULT_KDF_PARALLELISM: u32 = 4;

/// Constrained Argon2id profile memory cost (`48 MiB` = `49,152 KiB`).
pub const CONSTRAINED_KDF_MEMORY_KIB: u32 = 48 * 1024;

/// Constrained Argon2id profile iteration count (`t = 4`).
pub const CONSTRAINED_KDF_ITERATIONS: u32 = 4;

/// Constrained Argon2id profile parallelism (`p = 1`).
pub const CONSTRAINED_KDF_PARALLELISM: u32 = 1;

/// Salt length in bytes for [`derive_wrapping_key`] and device unlock records.
pub const PASSWORD_SALT_LEN: usize = 32;

/// Normalized master password bytes.
///
/// Normalized on construction, zeroized on drop, redacted in `Debug`, omits
/// `Clone` and `Display`, compares in constant time, and exposes **no** raw
/// byte accessor outside `oriel-crypto`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterPassword {
    normalized: SecretVec,
}

impl MasterPassword {
    /// Validate and canonically normalize a master password string.
    ///
    /// Rejects empty strings, strings exceeding [`MAX_PASSWORD_BYTES`] UTF-8
    /// bytes, Unicode control characters (`Cc`), and Unicode noncharacters.
    /// Maps all 16 non-ASCII Unicode `Space_Separator` (`Zs`) characters to
    /// ASCII space (`U+0020`) and normalizes to Unicode NFC without trimming
    /// or case folding.
    pub fn new(raw: &str) -> Result<Self, CryptoError> {
        if raw.is_empty() {
            return Err(CryptoError::InvalidPassword(
                "master password must not be empty",
            ));
        }
        if raw.len() > MAX_PASSWORD_BYTES {
            return Err(CryptoError::InvalidPassword(
                "master password exceeds 1024 UTF-8 bytes",
            ));
        }

        for ch in raw.chars() {
            if ch.is_control() {
                return Err(CryptoError::InvalidPassword(
                    "master password must not contain control characters",
                ));
            }
            if is_unicode_noncharacter(ch) {
                return Err(CryptoError::InvalidPassword(
                    "master password must not contain Unicode noncharacters",
                ));
            }
        }

        // NFC can lengthen the input, so reserve the maximum: growing the
        // buffer would free a partial copy of the password without wiping it.
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES));
        let mut utf8 = [0u8; 4];
        for ch in raw.chars().map(map_non_ascii_space).nfc() {
            let encoded = ch.encode_utf8(&mut utf8).as_bytes();
            if buf.len().saturating_add(encoded.len()) > MAX_PASSWORD_BYTES {
                utf8.zeroize();
                return Err(CryptoError::InvalidPassword(
                    "normalized master password exceeds 1024 UTF-8 bytes",
                ));
            }
            buf.extend_from_slice(encoded);
        }
        utf8.zeroize();

        if buf.is_empty() {
            return Err(CryptoError::InvalidPassword(
                "master password must not be empty",
            ));
        }

        // Move the normalized bytes into `SecretVec` without copying an
        // unzeroized intermediate buffer.
        let normalized_bytes = core::mem::take(&mut *buf);
        Ok(Self {
            normalized: SecretVec::new(normalized_bytes),
        })
    }

    /// Borrow the canonically normalized UTF-8 password bytes (crate-internal
    /// only; never exposed outside `oriel-crypto`).
    #[must_use]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.normalized.expose()
    }
}

impl fmt::Debug for MasterPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MasterPassword([REDACTED])")
    }
}

impl PartialEq for MasterPassword {
    fn eq(&self, other: &Self) -> bool {
        self.normalized == other.normalized
    }
}

impl Eq for MasterPassword {}

/// Validated Argon2id v0x13 KDF parameters with explicit units and hardcoded
/// minimum-floor and DoS-cap enforcement.
///
/// Fields are private so out-of-range parameters cannot be constructed through
/// the public API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

impl KdfParams {
    /// Default Argon2id profile: `64 MiB` (`65,536 KiB`), `t = 3`, `p = 4`.
    pub const DEFAULT: Self = Self {
        memory_kib: DEFAULT_KDF_MEMORY_KIB,
        iterations: DEFAULT_KDF_ITERATIONS,
        parallelism: DEFAULT_KDF_PARALLELISM,
    };

    /// Constrained Argon2id profile: `48 MiB` (`49,152 KiB`), `t = 4`, `p = 1`.
    pub const CONSTRAINED: Self = Self {
        memory_kib: CONSTRAINED_KDF_MEMORY_KIB,
        iterations: CONSTRAINED_KDF_ITERATIONS,
        parallelism: CONSTRAINED_KDF_PARALLELISM,
    };

    /// Construct and validate Argon2id parameters with explicit units:
    /// - `memory_kib`: memory size in kibibytes (`32,768..=524,288`)
    /// - `iterations`: time cost / passes (`3..=16`)
    /// - `parallelism`: lanes (`1..=16`)
    /// - checked `memory_kib * iterations >= 131,072 KiB · iterations`
    ///
    /// Returns [`CryptoError::WeakKdfParameters`] if any bound is violated.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, CryptoError> {
        validate_kdf_params(memory_kib, iterations, parallelism)?;
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
        })
    }

    /// Return the default Argon2id profile (`64 MiB`, `t = 3`, `p = 4`).
    #[must_use]
    pub const fn default_profile() -> Self {
        Self::DEFAULT
    }

    /// Return the constrained Argon2id profile (`48 MiB`, `t = 4`, `p = 1`).
    #[must_use]
    pub const fn constrained_profile() -> Self {
        Self::CONSTRAINED
    }

    /// Memory cost in kibibytes (`KiB`).
    #[must_use]
    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    /// Iteration count (`t` passes).
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Degree of parallelism (`p` lanes).
    #[must_use]
    pub const fn parallelism(&self) -> u32 {
        self.parallelism
    }

    /// Memory-time product `memory_kib * iterations` in `KiB · iterations`.
    #[must_use]
    pub const fn memory_time_product_kib(&self) -> u64 {
        (self.memory_kib as u64) * (self.iterations as u64)
    }

    /// Encode into the canonical 13-byte wire representation:
    /// `0x01 (Argon2id v0x13) || u32_be(memory_kib) || u32_be(iterations) || u32_be(parallelism)`.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; KDF_PARAMS_ENCODED_LEN] {
        let m = self.memory_kib.to_be_bytes();
        let t = self.iterations.to_be_bytes();
        let p = self.parallelism.to_be_bytes();
        [
            KDF_ALG_ARGON2ID_V19,
            m[0],
            m[1],
            m[2],
            m[3],
            t[0],
            t[1],
            t[2],
            t[3],
            p[0],
            p[1],
            p[2],
            p[3],
        ]
    }

    /// Strictly decode from the canonical 13-byte wire representation,
    /// enforcing algorithm ID and all floor/cap bounds before returning.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KDF_PARAMS_ENCODED_LEN {
            return Err(CryptoError::InvalidLength {
                expected: KDF_PARAMS_ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        let alg = bytes[0];
        if alg != KDF_ALG_ARGON2ID_V19 {
            return Err(CryptoError::UnsupportedKdf(alg));
        }
        let memory_kib = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let iterations = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        let parallelism = u32::from_be_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]);
        Self::new(memory_kib, iterations, parallelism)
    }

    /// Defense-in-depth re-validation called on every path that executes
    /// Argon2id before any memory is allocated.
    pub(crate) fn validate(&self) -> Result<(), CryptoError> {
        validate_kdf_params(self.memory_kib, self.iterations, self.parallelism)
    }
}

/// Derive a 256-bit [`WrappingKey`] from a normalized [`MasterPassword`], a
/// 32-byte salt, and validated [`KdfParams`] using Argon2id v0x13 with
/// caller-owned zeroizing work memory.
pub fn derive_password_wrapping_key(
    password: &MasterPassword,
    salt: &[u8; PASSWORD_SALT_LEN],
    params: KdfParams,
) -> Result<WrappingKey, CryptoError> {
    let mut out = SecretBytes::<KEY_LEN>::from_array([0u8; KEY_LEN]);
    derive_argon2id_into(password.as_bytes(), salt, params, out.expose_mut())?;
    Ok(WrappingKey::from_secret_bytes(out))
}

/// Run Argon2id v0x13 into `out`, validating `params` before allocating any
/// work memory and zeroizing the entire work buffer on drop.
///
/// Supports arbitrary output lengths (32 bytes for `LocalUnlockKey`, 64 bytes
/// for OPAQUE `Ksf::hash`) and salts (`>= 8` bytes, e.g. 16-byte all-zero salt
/// per RFC 9807 OPAQUE KSF or 32-byte random salt for `DeviceUnlockRecord`).
pub(crate) fn derive_argon2id_into(
    secret: &[u8],
    salt: &[u8],
    params: KdfParams,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    params.validate()?;

    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(out.len()),
    )
    .map_err(|_| CryptoError::KeyDerivationFailed)?;

    run_argon2id_with_zeroizing_memory(secret, salt, None, argon2_params, out)
}

/// Caller-owned Argon2 work buffer that wipes every 1 KiB [`Block`] with
/// `zeroize` on drop (including error and unwind paths).
struct ZeroizingBlocks {
    blocks: Vec<Block>,
}

impl ZeroizingBlocks {
    fn allocate(block_count: usize) -> Result<Self, CryptoError> {
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(block_count)
            .map_err(|_| CryptoError::AllocationFailed)?;
        blocks.resize(block_count, Block::new());
        Ok(Self { blocks })
    }

    fn as_mut_slice(&mut self) -> &mut [Block] {
        &mut self.blocks
    }
}

impl Drop for ZeroizingBlocks {
    fn drop(&mut self) {
        self.blocks.zeroize();
    }
}

fn run_argon2id_with_zeroizing_memory(
    secret: &[u8],
    salt: &[u8],
    pepper: Option<&[u8]>,
    argon2_params: Params,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let block_count = argon2_params.block_count();
    let mut work_memory = ZeroizingBlocks::allocate(block_count)?;

    let argon2 = match pepper {
        Some(key) => {
            Argon2::new_with_secret(key, Algorithm::Argon2id, Version::V0x13, argon2_params)
                .map_err(|_| CryptoError::KeyDerivationFailed)?
        }
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params),
    };

    argon2
        .hash_password_into_with_memory(secret, salt, out, work_memory.as_mut_slice())
        .map_err(|_| CryptoError::KeyDerivationFailed)
}

fn validate_kdf_params(
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(), CryptoError> {
    if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&memory_kib) {
        return Err(CryptoError::WeakKdfParameters);
    }
    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&iterations) {
        return Err(CryptoError::WeakKdfParameters);
    }
    if !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&parallelism) {
        return Err(CryptoError::WeakKdfParameters);
    }
    let Some(product) = u64::from(memory_kib).checked_mul(u64::from(iterations)) else {
        return Err(CryptoError::WeakKdfParameters);
    };
    if product < MIN_KDF_MEMORY_TIME_PRODUCT_KIB {
        return Err(CryptoError::WeakKdfParameters);
    }
    let Some(min_argon2_memory) = u64::from(parallelism).checked_mul(8) else {
        return Err(CryptoError::WeakKdfParameters);
    };
    if u64::from(memory_kib) < min_argon2_memory {
        return Err(CryptoError::WeakKdfParameters);
    }
    Ok(())
}

/// Map all 16 non-ASCII Unicode `Space_Separator` (`Zs`) code points to ASCII
/// space (`U+0020`), per RFC 8265 §4.2.2 (`OpaqueString`).
#[inline]
const fn map_non_ascii_space(ch: char) -> char {
    match ch {
        '\u{00A0}' // NO-BREAK SPACE
        | '\u{1680}' // OGHAM SPACE MARK
        | '\u{2000}'..='\u{200A}' // EN QUAD .. HAIR SPACE
        | '\u{202F}' // NARROW NO-BREAK SPACE
        | '\u{205F}' // MEDIUM MATHEMATICAL SPACE
        | '\u{3000}' // IDEOGRAPHIC SPACE
        => ' ',
        other => other,
    }
}

/// Returns `true` for the 66 permanently reserved Unicode noncharacters
/// (`U+FDD0..=U+FDEF`, plus `U+xxFFFE` and `U+xxFFFF` in every plane).
#[inline]
const fn is_unicode_noncharacter(ch: char) -> bool {
    let cp = ch as u32;
    (cp >= 0xFDD0 && cp <= 0xFDEF) || (cp & 0xFFFE) == 0xFFFE
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use argon2::ParamsBuilder;

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Official RFC 9106 Section 5.3 Known-Answer Test vector for Argon2id v19
    /// (`p = 4, T = 32, m = 32 KiB, t = 3, K = 0x03*8, X = 0x04*12`), run
    /// directly through [`run_argon2id_with_zeroizing_memory`] without lowering
    /// [`KdfParams`]'s security floor.
    #[test]
    fn rfc_9106_section_5_3_argon2id_kat() {
        let mut builder = ParamsBuilder::new();
        builder
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[0x04u8; 12]).unwrap());
        let params = builder.build().unwrap();

        let mut out = [0u8; 32];
        run_argon2id_with_zeroizing_memory(
            &[0x01u8; 32],
            &[0x02u8; 16],
            Some(&[0x03u8; 8]),
            params,
            &mut out,
        )
        .unwrap();

        assert_eq!(
            out.as_slice(),
            decode_hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
                .as_slice()
        );
    }

    #[test]
    fn master_password_normalization_unit_checks() {
        // Composed vs decomposed match
        let nfc = MasterPassword::new("caf\u{00E9} \u{212B} \u{00C5}ngstr\u{00F6}m").unwrap();
        let nfd =
            MasterPassword::new("cafe\u{0301}\u{00A0}A\u{030A}\u{3000}A\u{030A}ngstro\u{0308}m")
                .unwrap();
        assert_eq!(nfc, nfd);
        assert_eq!(
            nfc.as_bytes(),
            "caf\u{00E9} \u{00C5} \u{00C5}ngstr\u{00F6}m".as_bytes()
        );

        // All 16 non-ASCII Zs spaces map to ASCII 0x20
        let non_ascii_spaces = [
            '\u{00A0}', '\u{1680}', '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}',
            '\u{2005}', '\u{2006}', '\u{2007}', '\u{2008}', '\u{2009}', '\u{200A}', '\u{202F}',
            '\u{205F}', '\u{3000}',
        ];
        for sp in non_ascii_spaces {
            let s = format!("a{sp}b");
            let pw = MasterPassword::new(&s).unwrap();
            assert_eq!(pw.as_bytes(), b"a b", "failed for U+{:04X}", sp as u32);
        }

        // Unassigned code point passes through unchanged (e.g. U+0378 unassigned in Unicode)
        let unassigned = MasterPassword::new("pass\u{0378}word").unwrap();
        assert_eq!(unassigned.as_bytes(), "pass\u{0378}word".as_bytes());

        // ZWJ emoji sequence preserved
        let emoji =
            MasterPassword::new("\u{1F469}\u{200D}\u{1F4BB}-\u{65E5}\u{672C}\u{8A9E}").unwrap();
        assert_eq!(
            emoji.as_bytes(),
            "\u{1F469}\u{200D}\u{1F4BB}-\u{65E5}\u{672C}\u{8A9E}".as_bytes()
        );

        // NFC expansion crossing 1024-byte boundary rejected
        // U+FB1D (HEBREW LETTER YOD WITH HIRIQ, 3 UTF-8 bytes) decomposes in NFC to
        // U+05D9 + U+05B4 (2 + 2 = 4 UTF-8 bytes). 257 * 3 = 771 <= 1024 raw,
        // 257 * 4 = 1028 > 1024 normalized!
        let expanding: String = core::iter::repeat_n('\u{FB1D}', 257).collect();
        assert!(expanding.len() <= MAX_PASSWORD_BYTES);
        assert!(matches!(
            MasterPassword::new(&expanding),
            Err(CryptoError::InvalidPassword(_))
        ));
    }

    #[test]
    fn normalization_that_lengthens_the_password_never_reallocates_the_buffer() {
        // 256 * 3 = 768 raw bytes become 256 * 4 = 1,024 normalized bytes.
        let expanding: String = core::iter::repeat_n('\u{FB1D}', 256).collect();
        let password = MasterPassword::new(&expanding).unwrap();
        assert_eq!(password.as_bytes().len(), MAX_PASSWORD_BYTES);

        for pw in [password, MasterPassword::new("short").unwrap()] {
            assert_eq!(pw.normalized.capacity(), MAX_PASSWORD_BYTES);
        }
    }

    #[test]
    fn kdf_params_checked_mul_cannot_overflow_for_max_u32() {
        assert_eq!(
            validate_kdf_params(u32::MAX, u32::MAX, 1),
            Err(CryptoError::WeakKdfParameters)
        );
        assert_eq!(
            validate_kdf_params(MIN_KDF_MEMORY_KIB, u32::MAX, 1),
            Err(CryptoError::WeakKdfParameters)
        );
    }
}
