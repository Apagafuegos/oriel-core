//! Post-quantum hybrid Key Encapsulation Mechanism (X-Wing: `X25519 + ML-KEM-768`,
//! FIPS 203) with HKDF-SHA-512 domain-separated key derivation.
//!
//! Follows `draft-connolly-cfrg-xwing-kem` (SHAKE256 seed expansion,
//! `SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")` combiner, implicit
//! rejection). Callers never interact with underlying crate types and cannot
//! use raw X-Wing shared secrets directly as [`WrappingKey`]s.

use core::fmt;

use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use x_wing::{Decapsulate, Decapsulator, KeyExport, KeyInit};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::keys::{KEY_LEN, SecretBytes, WrappingKey};

/// Algorithm suite identifier for X-Wing (`X25519 + ML-KEM-768`), bound into
/// HKDF-SHA-512 salt and info inputs.
pub const KEM_SUITE_XWING: u8 = 1;

/// Exact byte length of an encoded X-Wing public (encapsulation) key (`1,184 + 32`).
pub const XWING_PUBLIC_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;

/// Exact byte length of an X-Wing secret (decapsulation) key seed.
pub const XWING_SECRET_KEY_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;

/// Exact byte length of an X-Wing ciphertext (`1,088 + 32`).
pub const XWING_CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;

/// Exact byte length of a raw X-Wing shared secret.
pub const XWING_SHARED_SECRET_LEN: usize = 32;

/// Maximum permitted UTF-8 byte length of a caller-supplied KEM KDF purpose label.
pub const MAX_KEM_PURPOSE_LEN: usize = 255;

/// Domain-separation label hashed into the HKDF-SHA-512 salt together with
/// the KEM suite ID, recipient public key, and KEM ciphertext.
pub const XWING_HKDF_SALT_DOMAIN: &str = "pk-xwing-hkdf-salt-v1";

/// Domain-separation label for deriving a 256-bit [`WrappingKey`] from an
/// [`XWingSharedSecret`].
pub const XWING_WRAP_KEY_DOMAIN: &str = "pk-xwing-wrap-v1";

/// Domain-separation label for deriving a generic fixed-size [`SecretBytes`]
/// subkey from an [`XWingSharedSecret`].
pub const XWING_SUBKEY_DOMAIN: &str = "pk-xwing-key-v1";

/// Encapsulation randomness length required by X-Wing (`32 B` ML-KEM + `32 B` X25519).
const XWING_ESEED_LEN: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE;

/// Maximum HKDF-SHA-512 output length (`255 * 64 = 16,320` bytes).
const MAX_HKDF_SHA512_OUT_LEN: usize = 255 * 64;

/// X-Wing hybrid KEM secret key stored strictly as its 32-byte seed.
///
/// Zeroizes on drop, omits `Clone` and `Display`, redacts `Debug`, and
/// compares in constant time.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct XWingSecretKey {
    seed: SecretBytes<XWING_SECRET_KEY_LEN>,
}

impl XWingSecretKey {
    /// Generate a fresh X-Wing secret key using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            seed: SecretBytes::random()?,
        })
    }

    /// Strictly decode an X-Wing secret key from its exact 32-byte seed.
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            seed: SecretBytes::try_from_slice(bytes)?,
        })
    }

    /// Borrow the underlying 32-byte seed explicitly (for encrypted key storage).
    #[must_use]
    pub const fn expose_seed(&self) -> &[u8; XWING_SECRET_KEY_LEN] {
        self.seed.expose()
    }

    /// Derive the corresponding [`XWingPublicKey`] from this secret key seed.
    #[must_use]
    pub fn public_key(&self) -> XWingPublicKey {
        let dk = x_wing::DecapsulationKey::new(self.seed.expose().into());
        let ek = dk.encapsulation_key().clone();
        XWingPublicKey {
            inner: Box::new(ek),
        }
    }

    /// Decapsulate an [`XWingCiphertext`] to recover the [`XWingSharedSecret`].
    ///
    /// # Implicit Rejection
    ///
    /// Per `draft-connolly-cfrg-xwing-kem` and FIPS 203, decapsulation does
    /// **not** return an error on a tampered or malformed ciphertext (including
    /// non-contributory X25519 shares). Instead, it deterministically yields an
    /// unrelated pseudorandom shared secret derived from the implicit-rejection
    /// key so callers cannot be turned into a decryption oracle. Tampering is
    /// detected when a subsequent authenticated operation (such as
    /// [`crate::CipherEnvelope::open`] under a derived [`WrappingKey`]) fails.
    #[must_use]
    pub fn decapsulate(&self, ciphertext: &XWingCiphertext) -> XWingSharedSecret {
        let dk = x_wing::DecapsulationKey::new(self.seed.expose().into());
        let mut raw_ss = dk.decapsulate(ciphertext.as_bytes().into());
        let mut inner =
            SecretBytes::<XWING_SHARED_SECRET_LEN>::from_array([0u8; XWING_SHARED_SECRET_LEN]);
        inner.expose_mut().copy_from_slice(raw_ss.as_slice());
        raw_ss.zeroize();
        XWingSharedSecret { inner }
    }
}

impl fmt::Debug for XWingSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XWingSecretKey([REDACTED])")
    }
}

impl PartialEq for XWingSecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.seed == other.seed
    }
}

impl Eq for XWingSecretKey {}

/// X-Wing hybrid KEM public (encapsulation) key (`1,216` bytes:
/// `ML-KEM-768 ek [1,184 B] || X25519 pk [32 B]`).
///
/// Heap-boxed internally to keep stack frames small on WASM and mobile targets.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey {
    inner: Box<x_wing::EncapsulationKey>,
}

impl XWingPublicKey {
    /// Strictly decode an X-Wing public key from its exact 1,216-byte encoding.
    ///
    /// Rejects wrong lengths (truncation or trailing bytes) with
    /// [`CryptoError::InvalidLength`] and rejects ML-KEM-768 keys failing the
    /// FIPS 203 §7.2 modulus check with [`CryptoError::InvalidPublicKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_PUBLIC_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                expected: XWING_PUBLIC_KEY_LEN,
                actual: bytes.len(),
            });
        }
        let ek = x_wing::EncapsulationKey::try_from(bytes).map_err(|_| {
            CryptoError::InvalidPublicKey(
                "X-Wing ML-KEM-768 encapsulation key failed FIPS 203 modulus check",
            )
        })?;
        Ok(Self {
            inner: Box::new(ek),
        })
    }

    /// Encode this public key into its exact 1,216-byte representation.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().as_slice().to_vec()
    }

    /// Encapsulate a fresh shared secret to this recipient public key using the
    /// OS CSPRNG.
    pub fn encapsulate(&self) -> Result<(XWingCiphertext, XWingSharedSecret), CryptoError> {
        let eseed = SecretBytes::<XWING_ESEED_LEN>::random()?;
        Ok(self.encapsulate_with_eseed(eseed.expose()))
    }

    /// Deterministic encapsulation strictly for internal Known-Answer Tests.
    /// Must NEVER be exposed in the public API.
    fn encapsulate_with_eseed(
        &self,
        eseed: &[u8; XWING_ESEED_LEN],
    ) -> (XWingCiphertext, XWingSharedSecret) {
        let (ct, mut raw_ss) = self.inner.encapsulate_deterministic(eseed.into());
        let mut boxed_ct = Box::new([0u8; XWING_CIPHERTEXT_LEN]);
        boxed_ct.copy_from_slice(ct.as_slice());

        let mut inner =
            SecretBytes::<XWING_SHARED_SECRET_LEN>::from_array([0u8; XWING_SHARED_SECRET_LEN]);
        inner.expose_mut().copy_from_slice(raw_ss.as_slice());
        raw_ss.zeroize();

        (
            XWingCiphertext { bytes: boxed_ct },
            XWingSharedSecret { inner },
        )
    }
}

impl fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWingPublicKey")
            .field("len", &XWING_PUBLIC_KEY_LEN)
            .finish_non_exhaustive()
    }
}

/// X-Wing hybrid KEM ciphertext (`1,120` bytes:
/// `ML-KEM-768 ct [1,088 B] || X25519 ephemeral pk [32 B]`).
///
/// Heap-boxed internally to keep stack frames small on WASM and mobile targets.
#[derive(Clone, PartialEq, Eq)]
pub struct XWingCiphertext {
    bytes: Box<[u8; XWING_CIPHERTEXT_LEN]>,
}

impl XWingCiphertext {
    /// Strictly decode an X-Wing ciphertext from its exact 1,120-byte encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_CIPHERTEXT_LEN {
            return Err(CryptoError::InvalidLength {
                expected: XWING_CIPHERTEXT_LEN,
                actual: bytes.len(),
            });
        }
        let mut boxed = Box::new([0u8; XWING_CIPHERTEXT_LEN]);
        boxed.copy_from_slice(bytes);
        Ok(Self { bytes: boxed })
    }

    /// Borrow the exact 1,120-byte ciphertext.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; XWING_CIPHERTEXT_LEN] {
        &self.bytes
    }

    /// Copy the ciphertext into a `Vec<u8>` of exact length 1,120.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.as_slice().to_vec()
    }
}

impl fmt::Debug for XWingCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWingCiphertext")
            .field("len", &XWING_CIPHERTEXT_LEN)
            .finish_non_exhaustive()
    }
}

/// Raw 32-byte X-Wing shared secret.
///
/// Intentionally opaque and **not** directly usable as a [`WrappingKey`]:
/// callers must derive purpose-bound keys via
/// [`XWingSharedSecret::derive_wrapping_key`] or
/// [`XWingSharedSecret::derive_subkey`], which run HKDF-SHA-512 bound to the
/// caller's purpose label, the recipient [`XWingPublicKey`], and the
/// [`XWingCiphertext`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct XWingSharedSecret {
    inner: SecretBytes<XWING_SHARED_SECRET_LEN>,
}

impl XWingSharedSecret {
    /// Derive a 256-bit [`WrappingKey`] from this shared secret using
    /// HKDF-SHA-512 bound to `purpose`, `recipient_pk`, and `ciphertext`.
    ///
    /// Construction:
    /// - `salt = SHA-512("pk-xwing-hkdf-salt-v1" || 0x01 || recipient_pk (1216 B) || ciphertext (1120 B))`
    /// - `prk  = HKDF-SHA-512-Extract(salt, ikm = shared_secret)`
    /// - `info = "pk-xwing-wrap-v1" || 0x01 || u8(purpose.len()) || purpose_utf8 || u16_be(32)`
    /// - `key  = HKDF-SHA-512-Expand(prk, info, 32)`
    ///
    /// Rejects empty or `> 255`-byte `purpose` labels with
    /// [`CryptoError::InvalidContext`].
    pub fn derive_wrapping_key(
        &self,
        purpose: &str,
        recipient_pk: &XWingPublicKey,
        ciphertext: &XWingCiphertext,
    ) -> Result<WrappingKey, CryptoError> {
        let material = self.derive_material::<KEY_LEN>(
            XWING_WRAP_KEY_DOMAIN,
            purpose,
            recipient_pk,
            ciphertext,
        )?;
        Ok(WrappingKey::from_secret_bytes(material))
    }

    /// Derive a fixed-size `N`-byte subkey (`1 <= N <= 16,320`) from this
    /// shared secret using HKDF-SHA-512 bound to `purpose`, `recipient_pk`,
    /// and `ciphertext`, domain-separated from [`Self::derive_wrapping_key`].
    pub fn derive_subkey<const N: usize>(
        &self,
        purpose: &str,
        recipient_pk: &XWingPublicKey,
        ciphertext: &XWingCiphertext,
    ) -> Result<SecretBytes<N>, CryptoError> {
        self.derive_material::<N>(XWING_SUBKEY_DOMAIN, purpose, recipient_pk, ciphertext)
    }

    fn derive_material<const N: usize>(
        &self,
        domain: &str,
        purpose: &str,
        recipient_pk: &XWingPublicKey,
        ciphertext: &XWingCiphertext,
    ) -> Result<SecretBytes<N>, CryptoError> {
        if purpose.is_empty() {
            return Err(CryptoError::InvalidContext(
                "KEM purpose label must not be empty",
            ));
        }
        if purpose.len() > MAX_KEM_PURPOSE_LEN {
            return Err(CryptoError::InvalidContext(
                "KEM purpose label exceeds 255 bytes",
            ));
        }
        if N == 0 || N > MAX_HKDF_SHA512_OUT_LEN {
            return Err(CryptoError::KeyDerivationFailed);
        }

        let purpose_len = [u8::try_from(purpose.len())
            .map_err(|_| CryptoError::InvalidContext("KEM purpose label exceeds 255 bytes"))?];
        let out_len_be = u16::try_from(N)
            .map_err(|_| CryptoError::KeyDerivationFailed)?
            .to_be_bytes();
        let suite = [KEM_SUITE_XWING];

        let pk_bytes = recipient_pk.inner.to_bytes();
        let mut salt_hasher = Sha512::new();
        salt_hasher.update(XWING_HKDF_SALT_DOMAIN.as_bytes());
        salt_hasher.update(suite);
        salt_hasher.update(pk_bytes.as_slice());
        salt_hasher.update(ciphertext.as_bytes());
        let salt = salt_hasher.finalize();

        let (mut prk, hkdf) = Hkdf::<Sha512>::extract(Some(salt.as_slice()), self.inner.expose());

        let mut out = SecretBytes::<N>::from_array([0u8; N]);
        let expand_res = hkdf.expand_multi_info(
            &[
                domain.as_bytes(),
                &suite,
                &purpose_len,
                purpose.as_bytes(),
                &out_len_be,
            ],
            out.expose_mut(),
        );
        prk.zeroize();
        expand_res.map_err(|_| CryptoError::KeyDerivationFailed)?;

        Ok(out)
    }
}

impl fmt::Debug for XWingSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XWingSharedSecret([REDACTED])")
    }
}

impl PartialEq for XWingSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for XWingSharedSecret {}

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
    struct XWingDraftVector {
        seed: String,
        sk: String,
        pk: String,
        eseed: String,
        ct: String,
        ss: String,
    }

    /// Official Known-Answer Test vectors from `draft-connolly-cfrg-xwing-kem`
    /// (`spec/test-vectors.json` at commit `984c2f7a`).
    #[test]
    fn xwing_draft_kat_vectors() {
        let vectors: Vec<XWingDraftVector> =
            serde_json::from_str(include_str!("../../../test-vectors/xwing_draft.json")).unwrap();
        assert_eq!(vectors.len(), 3);

        for (idx, v) in vectors.iter().enumerate() {
            let seed = decode_hex(&v.seed);
            let expected_sk = decode_hex(&v.sk);
            let expected_pk = decode_hex(&v.pk);
            let eseed_vec = decode_hex(&v.eseed);
            let expected_ct = decode_hex(&v.ct);
            let expected_ss = decode_hex(&v.ss);

            assert_eq!(seed, expected_sk, "vector {idx}: seed != sk");

            let sk = XWingSecretKey::from_seed_bytes(&seed).unwrap();
            assert_eq!(sk.expose_seed().as_slice(), expected_sk.as_slice());

            let pk = sk.public_key();
            assert_eq!(pk.to_bytes(), expected_pk, "vector {idx}: pk mismatch");

            let pk_decoded = XWingPublicKey::from_bytes(&expected_pk).unwrap();
            assert_eq!(pk, pk_decoded);

            let eseed: [u8; XWING_ESEED_LEN] = eseed_vec.try_into().unwrap();
            let (ct, ss_enc) = pk_decoded.encapsulate_with_eseed(&eseed);
            assert_eq!(ct.to_bytes(), expected_ct, "vector {idx}: ct mismatch");
            assert_eq!(
                ss_enc.inner.expose().as_slice(),
                expected_ss.as_slice(),
                "vector {idx}: encaps ss mismatch"
            );

            let ct_decoded = XWingCiphertext::from_bytes(&expected_ct).unwrap();
            let ss_dec = sk.decapsulate(&ct_decoded);
            assert_eq!(
                ss_dec.inner.expose().as_slice(),
                expected_ss.as_slice(),
                "vector {idx}: decaps ss mismatch"
            );
            assert_eq!(ss_enc, ss_dec);
        }
    }

    /// Pins the HKDF labels, field order and length encoding. Stored key wraps
    /// depend on these bytes. The expected values were computed with Python's
    /// `hmac` and `hashlib` from the first X-Wing draft vector.
    #[test]
    fn derived_keys_match_independent_golden_vector() {
        let vectors: Vec<XWingDraftVector> =
            serde_json::from_str(include_str!("../../../test-vectors/xwing_draft.json")).unwrap();
        let sk = XWingSecretKey::from_seed_bytes(&decode_hex(&vectors[0].seed)).unwrap();
        let pk = sk.public_key();
        let ct = XWingCiphertext::from_bytes(&decode_hex(&vectors[0].ct)).unwrap();
        let ss = sk.decapsulate(&ct);
        let purpose = "pk-org-collection-key-wrap-v1";

        let wrapping_key = ss.derive_wrapping_key(purpose, &pk, &ct).unwrap();
        assert_eq!(
            wrapping_key.expose().as_slice(),
            decode_hex("54864faa3fb347a711dcb2101d1956a67dce82d0154f5776fe6eac6a912ae8c5")
        );
        // Longer than one SHA-512 block, so HKDF expansion is covered too.
        let subkey = ss.derive_subkey::<80>(purpose, &pk, &ct).unwrap();
        assert_eq!(
            subkey.expose().as_slice(),
            decode_hex(
                "0e42e4d0de1cd60c06981675592f906a526a53e0224c8193eff38bb8ee1c54a3\
             ceaaf72d1d737ac3d050caa66264e00c057ae190ecae9588fb8925e5447ec2ab\
             adc0922d79075d21634494dcf3451604"
            )
        );
    }

    #[test]
    fn derived_wrapping_key_never_equals_raw_shared_secret() {
        let sk = XWingSecretKey::generate().unwrap();
        let pk = sk.public_key();
        let (ct, ss) = pk.encapsulate().unwrap();
        let wk = ss.derive_wrapping_key("pk-test-wrap-v1", &pk, &ct).unwrap();
        assert_ne!(wk.expose(), ss.inner.expose());
    }
}
