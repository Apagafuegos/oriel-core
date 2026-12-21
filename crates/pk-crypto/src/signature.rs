//! Post-quantum hybrid digital signatures (`Ed25519 + ML-DSA-65`, FIPS 204)
//! with mandatory caller-supplied domain context, public-key pair binding,
//! strict Ed25519 verification, hedged ML-DSA-65 signing, and non-short-circuit
//! opaque verification errors.
//!
//! # Construction (`sig_suite_id = 1`)
//!
//! - `pk_hash  = SHA-512(0x01 || ed25519_pk (32 B) || mldsa65_pk (1,952 B))`
//! - `msg_hash = SHA-512(message)`
//! - `M' = "pk-hybrid-sig-ed25519-mldsa65-v1" (32 B) || 0x01 (1 B) || pk_hash (64 B) || u8(ctx.len()) (1 B) || ctx || msg_hash (64 B)`
//! - `ed25519_sig = Ed25519.Sign(ed25519_sk, M')` (verified via `verify_strict`)
//! - `mldsa65_sig = ML-DSA-65.Sign(mldsa65_sk, M', ctx = "pk-hybrid-sig-v1")` (hedged with 32-byte OS CSPRNG `rnd`)
//!
//! This format is intentionally distinct from IETF LAMPS
//! `draft-ietf-lamps-pq-composite-sigs-13` (it mandates a non-empty `ctx`,
//! hashes both public keys into `M'`, prepends a self-identifying suite byte,
//! evaluates both halves without short-circuiting, and enforces strict Ed25519
//! verification).

use core::fmt;

use ed25519_dalek::Signer as Ed25519Signer;
use ml_dsa::{
    EncodedVerifyingKey, MlDsa65,
    common::rand_core::{TryCryptoRng, TryRng},
};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::keys::{SecretBytes, fill_random};

/// Hybrid signature suite identifier (`1` = `Ed25519 + ML-DSA-65`).
pub const HYBRID_SIG_SUITE_V1: u8 = 1;

/// Fixed 32-byte domain-separation prefix for `pk` v1 hybrid signatures.
pub const HYBRID_SIG_DOMAIN_LABEL: &str = "pk-hybrid-sig-ed25519-mldsa65-v1";

/// Fixed FIPS 204 internal context string passed to `ML-DSA-65.Sign` / `Verify`.
pub const HYBRID_SIG_MLDSA_CTX: &str = "pk-hybrid-sig-v1";

/// Maximum permitted UTF-8 byte length of the mandatory application `context`.
pub const MAX_SIGNATURE_CONTEXT_LEN: usize = 255;

/// Length in bytes of an Ed25519 signing seed.
pub const ED25519_SEED_LEN: usize = 32;

/// Length in bytes of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Length in bytes of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Length in bytes of an ML-DSA-65 signing seed.
pub const MLDSA65_SEED_LEN: usize = 32;

/// Length in bytes of an ML-DSA-65 public (verifying) key.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;

/// Length in bytes of an ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// Exact encoded length of [`HybridSigningKey`] seed bytes:
/// `suite_id (1 B) || ed25519_seed (32 B) || mldsa65_seed (32 B)`.
pub const HYBRID_SIGNING_KEY_LEN: usize = 1 + ED25519_SEED_LEN + MLDSA65_SEED_LEN;

/// Exact encoded length of [`HybridVerifyingKey`]:
/// `suite_id (1 B) || ed25519_pk (32 B) || mldsa65_pk (1,952 B)`.
pub const HYBRID_VERIFYING_KEY_LEN: usize = 1 + ED25519_PUBLIC_KEY_LEN + MLDSA65_PUBLIC_KEY_LEN;

/// Exact encoded length of [`HybridSignature`]:
/// `suite_id (1 B) || ed25519_sig (64 B) || mldsa65_sig (3,309 B)`.
pub const HYBRID_SIGNATURE_LEN: usize = 1 + ED25519_SIGNATURE_LEN + MLDSA65_SIGNATURE_LEN;

/// Maximum byte length of the signed message representative `M'`:
/// `32 (label) + 1 (suite) + 64 (pk_hash) + 1 (ctx_len) + 255 (ctx) + 64 (msg_hash)`.
const MAX_M_PRIME_LEN: usize = 32 + 1 + 64 + 1 + MAX_SIGNATURE_CONTEXT_LEN + 64;

/// Supported hybrid digital signature suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HybridSignatureSuite {
    /// Dual `Ed25519` (strict) + `ML-DSA-65` (FIPS 204).
    Ed25519MlDsa65 = HYBRID_SIG_SUITE_V1,
}

impl HybridSignatureSuite {
    /// Numeric wire identifier (`sig_suite_id`).
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for HybridSignatureSuite {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            HYBRID_SIG_SUITE_V1 => Ok(Self::Ed25519MlDsa65),
            other => Err(CryptoError::UnsupportedSignatureSuite(other)),
        }
    }
}

/// Zero-sized OS CSPRNG adapter bridging [`crate::keys::fill_random`] to
/// `rand_core::TryCryptoRng` for hedged FIPS 204 ML-DSA-65 signing.
struct OsTryRng;

impl TryRng for OsTryRng {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        fill_random(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        fill_random(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        fill_random(dst)
    }
}

impl TryCryptoRng for OsTryRng {}

/// Hybrid signing key storing two independent 32-byte random seeds (Ed25519
/// and ML-DSA-65) rather than expanded private keys.
///
/// Zeroizes on drop, omits `Clone` and `Display`, redacts `Debug`, and
/// compares in constant time.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSigningKey {
    ed25519_seed: SecretBytes<ED25519_SEED_LEN>,
    mldsa65_seed: SecretBytes<MLDSA65_SEED_LEN>,
}

impl HybridSigningKey {
    /// Generate a fresh hybrid signing key from two independent 32-byte OS
    /// CSPRNG seeds.
    pub fn generate() -> Result<Self, CryptoError> {
        let ed25519_seed = SecretBytes::random()?;
        let mldsa65_seed = SecretBytes::random()?;
        Ok(Self {
            ed25519_seed,
            mldsa65_seed,
        })
    }

    /// Strictly decode a hybrid signing key from its 65-byte seed encoding:
    /// `suite_id (1 B = 0x01) || ed25519_seed (32 B) || mldsa65_seed (32 B)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.is_empty() {
            return Err(CryptoError::InvalidLength {
                expected: HYBRID_SIGNING_KEY_LEN,
                actual: 0,
            });
        }
        let suite = HybridSignatureSuite::try_from(bytes[0])?;
        match suite {
            HybridSignatureSuite::Ed25519MlDsa65 => {
                if bytes.len() != HYBRID_SIGNING_KEY_LEN {
                    return Err(CryptoError::InvalidLength {
                        expected: HYBRID_SIGNING_KEY_LEN,
                        actual: bytes.len(),
                    });
                }
                let ed25519_seed = SecretBytes::try_from_slice(&bytes[1..1 + ED25519_SEED_LEN])?;
                let mldsa65_seed = SecretBytes::try_from_slice(&bytes[1 + ED25519_SEED_LEN..])?;
                Ok(Self {
                    ed25519_seed,
                    mldsa65_seed,
                })
            }
        }
    }

    /// Serialize this signing key into a zeroizing 65-byte seed buffer:
    /// `0x01 || ed25519_seed (32 B) || mldsa65_seed (32 B)`.
    #[must_use]
    pub fn to_seed_bytes(&self) -> SecretBytes<HYBRID_SIGNING_KEY_LEN> {
        let mut out =
            SecretBytes::<HYBRID_SIGNING_KEY_LEN>::from_array([0u8; HYBRID_SIGNING_KEY_LEN]);
        let buf = out.expose_mut();
        buf[0] = HYBRID_SIG_SUITE_V1;
        buf[1..1 + ED25519_SEED_LEN].copy_from_slice(self.ed25519_seed.expose());
        buf[1 + ED25519_SEED_LEN..].copy_from_slice(self.mldsa65_seed.expose());
        out
    }

    /// Derive the corresponding [`HybridVerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> HybridVerifyingKey {
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(self.ed25519_seed.expose());
        let ed_vk = ed_sk.verifying_key();

        let mldsa_sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(self.mldsa65_seed.expose().into());
        let mldsa_vk = mldsa_sk.as_ref().clone();
        let mldsa_enc = mldsa_vk.encode();

        let pk_hash = compute_pk_hash(
            HybridSignatureSuite::Ed25519MlDsa65,
            ed_vk.as_bytes(),
            mldsa_enc.as_slice(),
        );

        HybridVerifyingKey {
            inner: Box::new(HybridVerifyingKeyInner {
                suite: HybridSignatureSuite::Ed25519MlDsa65,
                ed25519: ed_vk,
                mldsa65: mldsa_vk,
                pk_hash,
            }),
        }
    }

    /// Sign `message` under the mandatory non-empty domain `context`
    /// (`1 <= context.len() <= 255`) using Ed25519 and hedged ML-DSA-65
    /// (32 bytes of fresh OS CSPRNG randomness per FIPS 204).
    pub fn sign(&self, context: &str, message: &[u8]) -> Result<HybridSignature, CryptoError> {
        self.sign_inner(context, message, false)
    }

    /// Internal signing routine supporting deterministic ML-DSA-65 only for
    /// internal golden-vector tests.
    fn sign_inner(
        &self,
        context: &str,
        message: &[u8],
        deterministic_for_test: bool,
    ) -> Result<HybridSignature, CryptoError> {
        validate_context(context)?;

        let ed_sk = ed25519_dalek::SigningKey::from_bytes(self.ed25519_seed.expose());
        let ed_vk = ed_sk.verifying_key();

        let mldsa_sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(self.mldsa65_seed.expose().into());
        let mldsa_enc = mldsa_sk.as_ref().encode();

        let pk_hash = compute_pk_hash(
            HybridSignatureSuite::Ed25519MlDsa65,
            ed_vk.as_bytes(),
            mldsa_enc.as_slice(),
        );

        let mut m_prime_buf = [0u8; MAX_M_PRIME_LEN];
        let m_prime_len = build_message_representative(
            HybridSignatureSuite::Ed25519MlDsa65,
            &pk_hash,
            context,
            message,
            &mut m_prime_buf,
        )?;
        let m_prime = &m_prime_buf[..m_prime_len];

        let ed_sig = ed_sk.sign(m_prime);
        let mldsa_sig = if deterministic_for_test {
            mldsa_sk
                .expanded_key()
                .sign_deterministic(m_prime, HYBRID_SIG_MLDSA_CTX.as_bytes())
                .map_err(|_| CryptoError::SigningFailed)?
        } else {
            mldsa_sk
                .expanded_key()
                .sign_randomized(m_prime, HYBRID_SIG_MLDSA_CTX.as_bytes(), &mut OsTryRng)
                .map_err(|_| CryptoError::SigningFailed)?
        };

        let mldsa_sig_enc = mldsa_sig.encode();
        let mut inner = Box::new(HybridSignatureInner {
            suite: HybridSignatureSuite::Ed25519MlDsa65,
            ed25519: ed_sig.to_bytes(),
            mldsa65: [0u8; MLDSA65_SIGNATURE_LEN],
        });
        inner.mldsa65.copy_from_slice(mldsa_sig_enc.as_slice());

        Ok(HybridSignature { inner })
    }
}

impl fmt::Debug for HybridSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridSigningKey([REDACTED])")
    }
}

impl PartialEq for HybridSigningKey {
    fn eq(&self, other: &Self) -> bool {
        self.ed25519_seed == other.ed25519_seed && self.mldsa65_seed == other.mldsa65_seed
    }
}

impl Eq for HybridSigningKey {}

#[derive(Clone, PartialEq)]
struct HybridVerifyingKeyInner {
    suite: HybridSignatureSuite,
    ed25519: ed25519_dalek::VerifyingKey,
    mldsa65: ml_dsa::VerifyingKey<MlDsa65>,
    pk_hash: [u8; 64],
}

// `ml_dsa::VerifyingKey<MlDsa65>` compares integer polynomial arrays and byte
// seeds, which is a true equivalence relation even though `ml-dsa` only derives
// `PartialEq`.
impl Eq for HybridVerifyingKeyInner {}

/// Hybrid verifying (public) key (`1,985` bytes:
/// `suite_id (1 B = 0x01) || ed25519_pk (32 B) || mldsa65_pk (1,952 B)`).
///
/// Heap-boxed internally to keep stack frames small on WASM and mobile targets.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridVerifyingKey {
    inner: Box<HybridVerifyingKeyInner>,
}

impl HybridVerifyingKey {
    /// Strictly decode a hybrid verifying key from its exact 1,985-byte wire
    /// representation.
    ///
    /// Rejects unknown suite IDs with [`CryptoError::UnsupportedSignatureSuite`],
    /// truncated/trailing inputs with [`CryptoError::InvalidLength`], and
    /// small-order or non-canonical Ed25519 public keys with
    /// [`CryptoError::InvalidPublicKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.is_empty() {
            return Err(CryptoError::InvalidLength {
                expected: HYBRID_VERIFYING_KEY_LEN,
                actual: 0,
            });
        }
        let suite = HybridSignatureSuite::try_from(bytes[0])?;
        match suite {
            HybridSignatureSuite::Ed25519MlDsa65 => {
                if bytes.len() != HYBRID_VERIFYING_KEY_LEN {
                    return Err(CryptoError::InvalidLength {
                        expected: HYBRID_VERIFYING_KEY_LEN,
                        actual: bytes.len(),
                    });
                }

                let ed_slice = &bytes[1..1 + ED25519_PUBLIC_KEY_LEN];
                let ed_arr: &[u8; ED25519_PUBLIC_KEY_LEN] =
                    ed_slice
                        .try_into()
                        .map_err(|_| CryptoError::InvalidLength {
                            expected: HYBRID_VERIFYING_KEY_LEN,
                            actual: bytes.len(),
                        })?;

                let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(ed_arr).map_err(|_| {
                    CryptoError::InvalidPublicKey("invalid Ed25519 public key encoding")
                })?;
                if ed_vk.is_weak() {
                    return Err(CryptoError::InvalidPublicKey(
                        "small-order Ed25519 public key rejected",
                    ));
                }
                if ed25519_dalek::VerifyingKey::from(ed_vk.to_edwards()) != ed_vk {
                    return Err(CryptoError::InvalidPublicKey(
                        "non-canonical Ed25519 public key encoding rejected",
                    ));
                }

                let mldsa_slice = &bytes[1 + ED25519_PUBLIC_KEY_LEN..];
                let mldsa_enc =
                    EncodedVerifyingKey::<MlDsa65>::try_from(mldsa_slice).map_err(|_| {
                        CryptoError::InvalidLength {
                            expected: HYBRID_VERIFYING_KEY_LEN,
                            actual: bytes.len(),
                        }
                    })?;
                let mldsa_vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&mldsa_enc);

                let pk_hash = compute_pk_hash(suite, ed_arr, mldsa_slice);

                Ok(Self {
                    inner: Box::new(HybridVerifyingKeyInner {
                        suite,
                        ed25519: ed_vk,
                        mldsa65: mldsa_vk,
                        pk_hash,
                    }),
                })
            }
        }
    }

    /// Encode this verifying key into its exact 1,985-byte wire format.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mldsa_enc = self.inner.mldsa65.encode();
        let mut out = Vec::with_capacity(HYBRID_VERIFYING_KEY_LEN);
        out.push(self.inner.suite.id());
        out.extend_from_slice(self.inner.ed25519.as_bytes());
        out.extend_from_slice(mldsa_enc.as_slice());
        out
    }

    /// Signature suite identifier for this verifying key.
    #[must_use]
    pub fn suite(&self) -> HybridSignatureSuite {
        self.inner.suite
    }

    /// Verify a [`HybridSignature`] over `message` under the mandatory
    /// non-empty domain `context` (`1 <= context.len() <= 255`).
    ///
    /// Always evaluates **both** Ed25519 strict verification and ML-DSA-65
    /// verification without short-circuiting, returning a single opaque
    /// [`CryptoError::SignatureVerificationFailed`] if either fails.
    pub fn verify(
        &self,
        context: &str,
        message: &[u8],
        signature: &HybridSignature,
    ) -> Result<(), CryptoError> {
        validate_context(context)?;

        if self.inner.suite != signature.inner.suite {
            return Err(CryptoError::SignatureVerificationFailed);
        }

        let mut m_prime_buf = [0u8; MAX_M_PRIME_LEN];
        let m_prime_len = build_message_representative(
            self.inner.suite,
            &self.inner.pk_hash,
            context,
            message,
            &mut m_prime_buf,
        )?;
        let m_prime = &m_prime_buf[..m_prime_len];

        let ed_sig = ed25519_dalek::Signature::from_bytes(&signature.inner.ed25519);
        let ed_ok = self.inner.ed25519.verify_strict(m_prime, &ed_sig).is_ok();

        let mldsa_ok = ml_dsa::Signature::<MlDsa65>::try_from(signature.inner.mldsa65.as_slice())
            .map(|sig| {
                self.inner.mldsa65.verify_with_context(
                    m_prime,
                    HYBRID_SIG_MLDSA_CTX.as_bytes(),
                    &sig,
                )
            })
            .unwrap_or(false);

        // Bitwise `&` ensures both halves are always evaluated without short-circuiting.
        if ed_ok & mldsa_ok {
            Ok(())
        } else {
            Err(CryptoError::SignatureVerificationFailed)
        }
    }
}

impl fmt::Debug for HybridVerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridVerifyingKey")
            .field("suite", &self.inner.suite)
            .field("len", &HYBRID_VERIFYING_KEY_LEN)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct HybridSignatureInner {
    suite: HybridSignatureSuite,
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    mldsa65: [u8; MLDSA65_SIGNATURE_LEN],
}

/// Hybrid digital signature (`3,374` bytes:
/// `suite_id (1 B = 0x01) || ed25519_sig (64 B) || mldsa65_sig (3,309 B)`).
///
/// Heap-boxed internally to keep stack frames small on WASM and mobile targets.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature {
    inner: Box<HybridSignatureInner>,
}

impl HybridSignature {
    /// Strictly decode a hybrid signature from its exact 3,374-byte wire
    /// encoding.
    ///
    /// Rejects unknown suite IDs with [`CryptoError::UnsupportedSignatureSuite`]
    /// and wrong lengths (truncation or trailing bytes) with
    /// [`CryptoError::InvalidLength`]. Component cryptographic validity is
    /// evaluated jointly and opaquely by [`HybridVerifyingKey::verify`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.is_empty() {
            return Err(CryptoError::InvalidLength {
                expected: HYBRID_SIGNATURE_LEN,
                actual: 0,
            });
        }
        let suite = HybridSignatureSuite::try_from(bytes[0])?;
        match suite {
            HybridSignatureSuite::Ed25519MlDsa65 => {
                if bytes.len() != HYBRID_SIGNATURE_LEN {
                    return Err(CryptoError::InvalidLength {
                        expected: HYBRID_SIGNATURE_LEN,
                        actual: bytes.len(),
                    });
                }
                let mut inner = Box::new(HybridSignatureInner {
                    suite,
                    ed25519: [0u8; ED25519_SIGNATURE_LEN],
                    mldsa65: [0u8; MLDSA65_SIGNATURE_LEN],
                });
                inner
                    .ed25519
                    .copy_from_slice(&bytes[1..1 + ED25519_SIGNATURE_LEN]);
                inner
                    .mldsa65
                    .copy_from_slice(&bytes[1 + ED25519_SIGNATURE_LEN..]);
                Ok(Self { inner })
            }
        }
    }

    /// Encode this signature into its exact 3,374-byte wire format.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_SIGNATURE_LEN);
        out.push(self.inner.suite.id());
        out.extend_from_slice(&self.inner.ed25519);
        out.extend_from_slice(&self.inner.mldsa65);
        out
    }

    /// Signature suite identifier for this signature.
    #[must_use]
    pub fn suite(&self) -> HybridSignatureSuite {
        self.inner.suite
    }
}

impl fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignature")
            .field("suite", &self.inner.suite)
            .field("len", &HYBRID_SIGNATURE_LEN)
            .finish_non_exhaustive()
    }
}

fn validate_context(context: &str) -> Result<(), CryptoError> {
    if context.is_empty() {
        return Err(CryptoError::InvalidContext(
            "signature context must not be empty",
        ));
    }
    if context.len() > MAX_SIGNATURE_CONTEXT_LEN {
        return Err(CryptoError::InvalidContext(
            "signature context exceeds 255 bytes",
        ));
    }
    Ok(())
}

fn compute_pk_hash(
    suite: HybridSignatureSuite,
    ed25519_pk: &[u8; ED25519_PUBLIC_KEY_LEN],
    mldsa65_pk: &[u8],
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update([suite.id()]);
    hasher.update(ed25519_pk);
    hasher.update(mldsa65_pk);
    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(digest.as_slice());
    out
}

fn build_message_representative(
    suite: HybridSignatureSuite,
    pk_hash: &[u8; 64],
    context: &str,
    message: &[u8],
    out: &mut [u8; MAX_M_PRIME_LEN],
) -> Result<usize, CryptoError> {
    let ctx_bytes = context.as_bytes();
    let ctx_len = u8::try_from(ctx_bytes.len())
        .map_err(|_| CryptoError::InvalidContext("signature context exceeds 255 bytes"))?;

    let msg_hash = Sha512::digest(message);

    let label = HYBRID_SIG_DOMAIN_LABEL.as_bytes();
    let mut pos = 0;

    out[pos..pos + label.len()].copy_from_slice(label);
    pos += label.len();

    out[pos] = suite.id();
    pos += 1;

    out[pos..pos + pk_hash.len()].copy_from_slice(pk_hash);
    pos += pk_hash.len();

    out[pos] = ctx_len;
    pos += 1;

    out[pos..pos + ctx_bytes.len()].copy_from_slice(ctx_bytes);
    pos += ctx_bytes.len();

    out[pos..pos + msg_hash.len()].copy_from_slice(msg_hash.as_slice());
    pos += msg_hash.len();

    Ok(pos)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde::Deserialize;

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[derive(Deserialize)]
    struct HybridSigGoldenVector {
        suite_id: u8,
        ed25519_seed: String,
        mldsa65_seed: String,
        context: String,
        message_utf8: String,
        verifying_key: String,
        pk_hash: String,
        message_representative: String,
        signature: String,
    }

    /// Pins our v1 hybrid signature wire layout, `pk_hash`, `M'`, and
    /// deterministic signature bytes against an independent implementation:
    /// OpenSSL 3.5.5 (FIPS 204 ML-DSA-65 deterministic signing with
    /// `context-string = "pk-hybrid-sig-v1"`), Python `cryptography` 46.0.5
    /// (Ed25519), and Python `hashlib.sha512`, seeded from RFC 8032 TEST 1 and
    /// NIST ACVP `ML-DSA-keyGen-FIPS204` `tcId=26`.
    #[test]
    fn hybrid_signature_v1_matches_pinned_golden_vector() {
        let v: HybridSigGoldenVector = serde_json::from_str(include_str!(
            "../../../test-vectors/pk_hybrid_sig_v1_golden.json"
        ))
        .unwrap();

        assert_eq!(v.suite_id, HYBRID_SIG_SUITE_V1);

        let mut seed_wire = Vec::with_capacity(HYBRID_SIGNING_KEY_LEN);
        seed_wire.push(v.suite_id);
        seed_wire.extend_from_slice(&decode_hex(&v.ed25519_seed));
        seed_wire.extend_from_slice(&decode_hex(&v.mldsa65_seed));

        let sk = HybridSigningKey::from_bytes(&seed_wire).unwrap();
        let vk = sk.verifying_key();
        assert_eq!(vk.to_bytes(), decode_hex(&v.verifying_key));
        assert_eq!(
            vk.inner.pk_hash.as_slice(),
            decode_hex(&v.pk_hash).as_slice()
        );

        let mut m_prime_buf = [0u8; MAX_M_PRIME_LEN];
        let m_prime_len = build_message_representative(
            HybridSignatureSuite::Ed25519MlDsa65,
            &vk.inner.pk_hash,
            &v.context,
            v.message_utf8.as_bytes(),
            &mut m_prime_buf,
        )
        .unwrap();
        assert_eq!(
            &m_prime_buf[..m_prime_len],
            decode_hex(&v.message_representative).as_slice()
        );

        let sig = sk
            .sign_inner(&v.context, v.message_utf8.as_bytes(), true)
            .unwrap();
        assert_eq!(sig.to_bytes(), decode_hex(&v.signature));

        let decoded_vk = HybridVerifyingKey::from_bytes(&decode_hex(&v.verifying_key)).unwrap();
        let decoded_sig = HybridSignature::from_bytes(&decode_hex(&v.signature)).unwrap();
        decoded_vk
            .verify(&v.context, v.message_utf8.as_bytes(), &decoded_sig)
            .unwrap();
    }

    /// A key holder can craft an Ed25519 half with a small-order `R` that
    /// ordinary verification accepts. Strict verification must reject it.
    #[test]
    fn hybrid_verify_uses_strict_ed25519_verification() {
        use curve25519_dalek::Scalar;
        use ed25519_dalek::Verifier;

        let (context, message) = ("pk-strict-check-v1", b"message");
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let mut buf = [0u8; MAX_M_PRIME_LEN];
        let len = build_message_representative(
            HybridSignatureSuite::Ed25519MlDsa65,
            &vk.inner.pk_hash,
            context,
            message,
            &mut buf,
        )
        .unwrap();
        let m_prime = &buf[..len];

        // Nonce r = 0 gives R = identity and s = H(R || A || M') * a.
        let mut r_identity = [0u8; 32];
        r_identity[0] = 1;
        let challenge = Sha512::new()
            .chain_update(r_identity)
            .chain_update(vk.inner.ed25519.as_bytes())
            .chain_update(m_prime)
            .finalize();
        let mut wide = [0u8; 64];
        wide.copy_from_slice(challenge.as_slice());
        let secret = ed25519_dalek::SigningKey::from_bytes(sk.ed25519_seed.expose()).to_scalar();
        let s = Scalar::from_bytes_mod_order_wide(&wide) * secret;

        let mut signature = sk.sign(context, message).unwrap();
        signature.inner.ed25519[..32].copy_from_slice(&r_identity);
        signature.inner.ed25519[32..].copy_from_slice(&s.to_bytes());

        let ed_half = ed25519_dalek::Signature::from_bytes(&signature.inner.ed25519);
        assert!(vk.inner.ed25519.verify(m_prime, &ed_half).is_ok());
        assert_eq!(
            vk.verify(context, message, &signature),
            Err(CryptoError::SignatureVerificationFailed)
        );
    }
}
