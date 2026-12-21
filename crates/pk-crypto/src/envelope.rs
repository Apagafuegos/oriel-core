//! Algorithm-agile `CipherEnvelope` (XChaCha20-Poly1305) with dual
//! domain-separated canonical CBOR AADs and strict deterministic decoding.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use minicbor::data::Type;

use crate::error::CryptoError;
use crate::keys::{ItemDek, KEY_LEN, NONCE_LEN, Nonce24, SecretVec, WrappingKey};

/// Current supported envelope format version (`v1`).
pub const ENVELOPE_VERSION_V1: u8 = 1;

/// Poly1305 authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// Exact wire length of an XChaCha20-Poly1305 wrapped 256-bit DEK (`32 + 16`).
pub const WRAPPED_DEK_LEN: usize = KEY_LEN + TAG_LEN;

/// Domain-separation label for DEK-wrapping AEAD associated data.
pub const DEK_AAD_DOMAIN: &str = "pk-env-dek-v1";

/// Domain-separation label for payload-encryption AEAD associated data.
pub const PAYLOAD_AAD_DOMAIN: &str = "pk-env-payload-v1";

/// Supported symmetric AEAD cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherSuite {
    /// `XChaCha20-Poly1305` (192-bit random nonces, 256-bit keys, 128-bit tags).
    XChaCha20Poly1305 = 1,
}

impl CipherSuite {
    /// Numeric wire identifier (`cipher_suite_id`).
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for CipherSuite {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::XChaCha20Poly1305),
            other => Err(CryptoError::UnsupportedCipherSuite(other)),
        }
    }
}

/// Identifies how the envelope's wrapping key was derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KdfId {
    /// Wrapping key is random or HKDF-derived (no password KDF involved in this
    /// envelope — e.g. `ItemWrapKey`, `CollectionKey`, or server `AccountWrap`).
    None = 0,
    /// Wrapping key is derived from a password via Argon2id v19 (e.g.
    /// device-local unlock record or password-encrypted export/Send).
    Argon2id = 1,
}

impl KdfId {
    /// Numeric wire identifier (`kdf_id`).
    #[must_use]
    pub const fn id(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for KdfId {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::Argon2id),
            other => Err(CryptoError::UnsupportedKdf(other)),
        }
    }
}

/// Domain context authenticated in both DEK-wrap and payload AEAD associated data.
///
/// Server-assigned revisions are intentionally excluded because clients encrypt
/// offline before revision assignment; same-item rollback detection is handled
/// at the vault domain and sync layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeContext<'a> {
    /// Account or organization tenant identifier.
    pub tenant_id: &'a str,
    /// Vault item UUID (or record identifier for non-item wraps).
    pub item_id: &'a str,
    /// Explicit field or envelope scope path (e.g. `"item"`, `"attachment/<id>"`,
    /// `"account_wrap"`, `"device_unlock"`).
    pub field_path: &'a str,
}

/// Authenticated per-item ciphertext envelope using two independent AEAD
/// operations (DEK wrap and payload encryption) with separate 192-bit nonces.
///
/// Contains only public headers, nonces, and authenticated ciphertexts (no
/// secret key material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherEnvelope {
    /// Envelope format version (currently [`ENVELOPE_VERSION_V1`] = `1`).
    pub envelope_version: u8,
    /// Symmetric AEAD suite identifier (currently `1` = `XChaCha20-Poly1305`).
    pub cipher_suite_id: u8,
    /// Wrapping-key KDF identifier (`0` = `None`, `1` = `Argon2id`).
    pub kdf_id: u8,
    /// 192-bit OS CSPRNG nonce for wrapping the per-item 256-bit DEK.
    pub dek_nonce: [u8; NONCE_LEN],
    /// 192-bit OS CSPRNG nonce for encrypting the payload under the DEK.
    pub payload_nonce: [u8; NONCE_LEN],
    /// AEAD-wrapped 256-bit per-item DEK (`48` bytes for `XChaCha20-Poly1305`).
    pub wrapped_dek: Vec<u8>,
    /// AEAD-encrypted payload (`plaintext.len() + 16` bytes).
    pub ciphertext: Vec<u8>,
}

impl CipherEnvelope {
    /// Encrypt `plaintext` under a freshly generated random 256-bit DEK and wrap
    /// that DEK under `wrapping_key` using two independent 192-bit OS CSPRNG
    /// nonces and dual domain-separated canonical CBOR AADs.
    pub fn seal(
        wrapping_key: &WrappingKey,
        kdf_id: KdfId,
        ctx: EnvelopeContext<'_>,
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        let dek = ItemDek::random()?;
        let dek_nonce = Nonce24::random()?;
        let payload_nonce = Nonce24::random()?;

        Self::seal_with_material(
            wrapping_key,
            &dek,
            dek_nonce,
            payload_nonce,
            kdf_id,
            ctx,
            plaintext,
        )
    }

    /// Authenticate and decrypt this envelope using `wrapping_key` and the
    /// expected [`EnvelopeContext`].
    ///
    /// Returns typed errors for unsupported header IDs (`UnsupportedEnvelopeVersion`,
    /// `UnsupportedCipherSuite`, `UnsupportedKdf`) and a single opaque
    /// [`CryptoError::DecryptionFailed`] for any authentication or tampering
    /// failure (without distinguishing DEK-unwrap vs payload failures).
    pub fn open(
        &self,
        wrapping_key: &WrappingKey,
        ctx: EnvelopeContext<'_>,
    ) -> Result<SecretVec, CryptoError> {
        if self.envelope_version != ENVELOPE_VERSION_V1 {
            return Err(CryptoError::UnsupportedEnvelopeVersion(
                self.envelope_version,
            ));
        }
        let suite = CipherSuite::try_from(self.cipher_suite_id)?;
        let kdf = KdfId::try_from(self.kdf_id)?;

        match suite {
            CipherSuite::XChaCha20Poly1305 => {
                if self.wrapped_dek.len() != WRAPPED_DEK_LEN || self.ciphertext.len() < TAG_LEN {
                    return Err(CryptoError::DecryptionFailed);
                }

                let dek_aad = encode_aad(
                    DEK_AAD_DOMAIN,
                    self.envelope_version,
                    suite.id(),
                    kdf.id(),
                    ctx,
                );
                let raw_dek = aead_decrypt_xchacha20poly1305(
                    wrapping_key.expose(),
                    &self.dek_nonce,
                    &dek_aad,
                    &self.wrapped_dek,
                )?;
                let dek = ItemDek::try_from_slice(raw_dek.expose())
                    .map_err(|_| CryptoError::DecryptionFailed)?;

                let payload_aad = encode_aad(
                    PAYLOAD_AAD_DOMAIN,
                    self.envelope_version,
                    suite.id(),
                    kdf.id(),
                    ctx,
                );
                aead_decrypt_xchacha20poly1305(
                    dek.expose(),
                    &self.payload_nonce,
                    &payload_aad,
                    &self.ciphertext,
                )
            }
        }
    }

    /// Encode this envelope into deterministic RFC 8949 CBOR wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(
            64 + self.wrapped_dek.len() + self.ciphertext.len(),
        ));
        // Writing to `Vec<u8>` is infallible.
        let _ = encoder.array(7);
        let _ = encoder.u8(self.envelope_version);
        let _ = encoder.u8(self.cipher_suite_id);
        let _ = encoder.u8(self.kdf_id);
        let _ = encoder.bytes(&self.dek_nonce);
        let _ = encoder.bytes(&self.payload_nonce);
        let _ = encoder.bytes(&self.wrapped_dek);
        let _ = encoder.bytes(&self.ciphertext);
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR-encoded [`CipherEnvelope`].
    ///
    /// Rejects unknown versions/suites/KDFs with typed errors, and rejects
    /// non-canonical CBOR encodings, indefinite-length items, wrong field
    /// lengths, truncated inputs, and trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.is_empty() {
            return Err(CryptoError::MalformedEnvelope("empty input"));
        }

        let mut d = minicbor::Decoder::new(bytes);

        match d.datatype() {
            Ok(Type::Array) => {}
            _ => {
                return Err(CryptoError::MalformedEnvelope(
                    "expected definite-length CBOR array",
                ));
            }
        }
        let arr_start = d.position();
        let array_len = d
            .array()
            .map_err(|_| CryptoError::MalformedEnvelope("invalid CBOR array header"))?
            .ok_or(CryptoError::MalformedEnvelope(
                "indefinite-length CBOR array is not allowed",
            ))?;
        verify_canonical_head_len(array_len, d.position() - arr_start)?;

        if array_len < 3 {
            return Err(CryptoError::MalformedEnvelope(
                "envelope header truncated (fewer than 3 elements)",
            ));
        }

        let envelope_version = decode_canonical_u8(&mut d)?;
        if envelope_version != ENVELOPE_VERSION_V1 {
            return Err(CryptoError::UnsupportedEnvelopeVersion(envelope_version));
        }

        let cipher_suite_id = decode_canonical_u8(&mut d)?;
        let suite = CipherSuite::try_from(cipher_suite_id)?;

        let kdf_id = decode_canonical_u8(&mut d)?;
        let _kdf = KdfId::try_from(kdf_id)?;

        if array_len != 7 {
            return Err(CryptoError::MalformedEnvelope(
                "v1 envelope must contain exactly 7 CBOR array elements",
            ));
        }

        let dek_nonce_slice = decode_canonical_bytes(&mut d)?;
        let dek_nonce: [u8; NONCE_LEN] = dek_nonce_slice
            .try_into()
            .map_err(|_| CryptoError::MalformedEnvelope("dek_nonce must be 24 bytes"))?;

        let payload_nonce_slice = decode_canonical_bytes(&mut d)?;
        let payload_nonce: [u8; NONCE_LEN] = payload_nonce_slice
            .try_into()
            .map_err(|_| CryptoError::MalformedEnvelope("payload_nonce must be 24 bytes"))?;

        let wrapped_dek = decode_canonical_bytes(&mut d)?.to_vec();
        let ciphertext = decode_canonical_bytes(&mut d)?.to_vec();

        if d.position() != bytes.len() {
            return Err(CryptoError::MalformedEnvelope(
                "trailing bytes after CBOR envelope",
            ));
        }

        match suite {
            CipherSuite::XChaCha20Poly1305 => {
                if wrapped_dek.len() != WRAPPED_DEK_LEN {
                    return Err(CryptoError::MalformedEnvelope(
                        "wrapped_dek must be 48 bytes for XChaCha20-Poly1305",
                    ));
                }
                if ciphertext.len() < TAG_LEN {
                    return Err(CryptoError::MalformedEnvelope(
                        "ciphertext must be at least 16 bytes (Poly1305 tag)",
                    ));
                }
            }
        }

        Ok(Self {
            envelope_version,
            cipher_suite_id,
            kdf_id,
            dek_nonce,
            payload_nonce,
            wrapped_dek,
            ciphertext,
        })
    }

    pub(crate) fn seal_with_material(
        wrapping_key: &WrappingKey,
        dek: &ItemDek,
        dek_nonce: Nonce24,
        payload_nonce: Nonce24,
        kdf_id: KdfId,
        ctx: EnvelopeContext<'_>,
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        let suite = CipherSuite::XChaCha20Poly1305;
        let dek_aad = encode_aad(
            DEK_AAD_DOMAIN,
            ENVELOPE_VERSION_V1,
            suite.id(),
            kdf_id.id(),
            ctx,
        );
        let wrapped_dek = aead_encrypt_xchacha20poly1305(
            wrapping_key.expose(),
            dek_nonce.as_bytes(),
            &dek_aad,
            dek.expose(),
        )?;

        let payload_aad = encode_aad(
            PAYLOAD_AAD_DOMAIN,
            ENVELOPE_VERSION_V1,
            suite.id(),
            kdf_id.id(),
            ctx,
        );
        let ciphertext = aead_encrypt_xchacha20poly1305(
            dek.expose(),
            payload_nonce.as_bytes(),
            &payload_aad,
            plaintext,
        )?;

        Ok(Self {
            envelope_version: ENVELOPE_VERSION_V1,
            cipher_suite_id: suite.id(),
            kdf_id: kdf_id.id(),
            dek_nonce: *dek_nonce.as_bytes(),
            payload_nonce: *payload_nonce.as_bytes(),
            wrapped_dek,
            ciphertext,
        })
    }
}

/// Canonical deterministic RFC 8949 CBOR AAD encoding covering the domain label,
/// all header fields, and all context components.
#[must_use]
pub fn encode_aad(
    domain: &str,
    envelope_version: u8,
    cipher_suite_id: u8,
    kdf_id: u8,
    ctx: EnvelopeContext<'_>,
) -> Vec<u8> {
    let mut encoder = minicbor::Encoder::new(Vec::with_capacity(
        32 + domain.len() + ctx.tenant_id.len() + ctx.item_id.len() + ctx.field_path.len(),
    ));
    let _ = encoder.array(7);
    let _ = encoder.str(domain);
    let _ = encoder.u8(envelope_version);
    let _ = encoder.u8(cipher_suite_id);
    let _ = encoder.u8(kdf_id);
    let _ = encoder.str(ctx.tenant_id);
    let _ = encoder.str(ctx.item_id);
    let _ = encoder.str(ctx.field_path);
    encoder.into_writer()
}

fn aead_encrypt_xchacha20poly1305(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from(*nonce);
    cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)
}

fn aead_decrypt_xchacha20poly1305(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<SecretVec, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from(*nonce);
    let plaintext = cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(SecretVec::new(plaintext))
}

pub(crate) fn decode_canonical_array_len(
    d: &mut minicbor::Decoder<'_>,
) -> Result<u64, CryptoError> {
    match d.datatype() {
        Ok(Type::Array) => {}
        _ => {
            return Err(CryptoError::MalformedRecord(
                "expected definite-length CBOR array",
            ));
        }
    }
    let start = d.position();
    let array_len = d
        .array()
        .map_err(|_| CryptoError::MalformedRecord("invalid CBOR array header"))?
        .ok_or(CryptoError::MalformedRecord(
            "indefinite-length CBOR array is not allowed",
        ))?;
    verify_canonical_head_len(array_len, d.position() - start)
        .map_err(|_| CryptoError::MalformedRecord("non-canonical CBOR array length"))?;
    Ok(array_len)
}

pub(crate) fn decode_canonical_u8(d: &mut minicbor::Decoder<'_>) -> Result<u8, CryptoError> {
    match d.datatype() {
        Ok(Type::U8) => {}
        _ => {
            return Err(CryptoError::MalformedEnvelope(
                "expected canonical CBOR u8 header field",
            ));
        }
    }
    let start = d.position();
    let value = d
        .u8()
        .map_err(|_| CryptoError::MalformedEnvelope("invalid CBOR u8 header field"))?;
    let consumed = d.position() - start;
    verify_canonical_head_len(u64::from(value), consumed)?;
    Ok(value)
}

pub(crate) fn decode_canonical_u64(d: &mut minicbor::Decoder<'_>) -> Result<u64, CryptoError> {
    match d.datatype() {
        Ok(Type::U8 | Type::U16 | Type::U32 | Type::U64) => {}
        _ => {
            return Err(CryptoError::MalformedRecord(
                "expected canonical CBOR unsigned integer",
            ));
        }
    }
    let start = d.position();
    let value = d
        .u64()
        .map_err(|_| CryptoError::MalformedRecord("invalid CBOR unsigned integer"))?;
    let consumed = d.position() - start;
    verify_canonical_head_len(value, consumed)
        .map_err(|_| CryptoError::MalformedRecord("non-canonical CBOR unsigned integer"))?;
    Ok(value)
}

pub(crate) fn decode_canonical_bytes<'a>(
    d: &mut minicbor::Decoder<'a>,
) -> Result<&'a [u8], CryptoError> {
    match d.datatype() {
        Ok(Type::Bytes) => {}
        _ => {
            return Err(CryptoError::MalformedEnvelope(
                "expected definite-length CBOR byte string",
            ));
        }
    }
    let start = d.position();
    let slice = d
        .bytes()
        .map_err(|_| CryptoError::MalformedEnvelope("invalid CBOR byte string"))?;
    let head_len = (d.position() - start) - slice.len();
    verify_canonical_head_len(slice.len() as u64, head_len)?;
    Ok(slice)
}

pub(crate) fn decode_canonical_str<'a>(
    d: &mut minicbor::Decoder<'a>,
) -> Result<&'a str, CryptoError> {
    match d.datatype() {
        Ok(Type::String) => {}
        _ => {
            return Err(CryptoError::MalformedRecord(
                "expected definite-length CBOR text string",
            ));
        }
    }
    let start = d.position();
    let slice = d
        .str()
        .map_err(|_| CryptoError::MalformedRecord("invalid CBOR text string"))?;
    let head_len = (d.position() - start) - slice.len();
    verify_canonical_head_len(slice.len() as u64, head_len)
        .map_err(|_| CryptoError::MalformedRecord("non-canonical CBOR text string length"))?;
    Ok(slice)
}

fn verify_canonical_head_len(value: u64, actual_head_len: usize) -> Result<(), CryptoError> {
    let expected = if value < 24 {
        1
    } else if value <= u64::from(u8::MAX) {
        2
    } else if value <= u64::from(u16::MAX) {
        3
    } else if value <= u64::from(u32::MAX) {
        5
    } else {
        9
    };
    if actual_head_len != expected {
        return Err(CryptoError::MalformedEnvelope(
            "non-canonical CBOR integer or length encoding",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Official Known-Answer Test vector from IETF `draft-irtf-cfrg-xchacha-03`,
    /// Appendix A.3.1 (`AEAD_XCHACHA20_POLY1305`), verifying the exact
    /// XChaCha20-Poly1305 primitive path used by [`CipherEnvelope`].
    #[test]
    fn xchacha20_poly1305_kat_draft_irtf_cfrg_xchacha_03_a31() {
        let key_vec =
            decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let key: [u8; KEY_LEN] = key_vec.try_into().unwrap();

        let nonce_vec = decode_hex("404142434445464748494a4b4c4d4e4f5051525354555657");
        let nonce: [u8; NONCE_LEN] = nonce_vec.try_into().unwrap();

        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_plaintext_hex = decode_hex(
            "4c616469657320616e642047656e746c656d656e206f662074686520636c6173\
             73206f66202739393a204966204920636f756c64206f6666657220796f75206f\
             6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73\
             637265656e20776f756c642062652069742e",
        );
        assert_eq!(plaintext.as_slice(), expected_plaintext_hex.as_slice());

        let expected_ciphertext = decode_hex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
             731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
             2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
             21f9664c97637da9768812f615c68b13b52e",
        );
        let expected_tag = decode_hex("c0875924c1c7987947deafd8780acf49");
        let mut expected_combined = expected_ciphertext;
        expected_combined.extend_from_slice(&expected_tag);

        let actual = aead_encrypt_xchacha20poly1305(&key, &nonce, &aad, plaintext).unwrap();
        assert_eq!(actual, expected_combined);

        let decrypted = aead_decrypt_xchacha20poly1305(&key, &nonce, &aad, &actual).unwrap();
        assert_eq!(decrypted.expose(), plaintext);
    }

    /// Pins the stored v1 format: field order, CBOR encoding, AAD layout and
    /// domain labels. Existing vaults depend on these exact bytes, so a failure
    /// here means a new `envelope_version` is needed, not a new vector.
    ///
    /// The expected bytes come from a separate Python implementation (HChaCha20
    /// plus `cryptography`'s ChaCha20-Poly1305, hand-written CBOR), itself
    /// checked against the A.3.1 vector above.
    #[test]
    fn v1_wire_format_matches_independent_golden_vector() {
        let seq = |start: u8| core::array::from_fn::<u8, 32, _>(|i| start + i as u8);
        let nonce = |start: u8| Nonce24::from_bytes(core::array::from_fn(|i| start + i as u8));
        let wrapping_key = WrappingKey::from_bytes(seq(0));
        let ctx = EnvelopeContext {
            tenant_id: "tenant-1",
            item_id: "item-1",
            field_path: "item",
        };
        let golden = decode_hex(
            "870101005818404142434445464748494a4b4c4d4e4f50515253545556575818\
             606162636465666768696a6b6c6d6e6f70717273747576775830f4182753f4c5\
             5f31a7ddad9583b14bbda28b9ff7276c65ad5208c77e35391dafef82e01b93c9\
             600444abd6b27da17212581e8f482c42e01fbbb1cb78f96073c5bff5dd1ca3ca\
             1938a26d237fe222a39b",
        );

        let env = CipherEnvelope::seal_with_material(
            &wrapping_key,
            &ItemDek::from_bytes(seq(32)),
            nonce(64),
            nonce(96),
            KdfId::None,
            ctx,
            b"golden payload",
        )
        .unwrap();
        assert_eq!(env.to_bytes(), golden);

        let opened = CipherEnvelope::from_bytes(&golden)
            .unwrap()
            .open(&wrapping_key, ctx)
            .unwrap();
        assert_eq!(opened.expose(), b"golden payload");
    }

    #[test]
    fn dek_and_payload_aads_cover_every_header_and_context_field() {
        let base_ctx = EnvelopeContext {
            tenant_id: "tenant-1",
            item_id: "item-1",
            field_path: "item",
        };
        for domain in [DEK_AAD_DOMAIN, PAYLOAD_AAD_DOMAIN] {
            let base = encode_aad(domain, 1, 1, 0, base_ctx);
            assert_eq!(base, encode_aad(domain, 1, 1, 0, base_ctx));

            // Every single header field alters the AAD
            assert_ne!(base, encode_aad(domain, 2, 1, 0, base_ctx));
            assert_ne!(base, encode_aad(domain, 1, 2, 0, base_ctx));
            assert_ne!(base, encode_aad(domain, 1, 1, 1, base_ctx));

            // Every single context component alters the AAD
            assert_ne!(
                base,
                encode_aad(
                    domain,
                    1,
                    1,
                    0,
                    EnvelopeContext {
                        tenant_id: "tenant-2",
                        ..base_ctx
                    },
                )
            );
            assert_ne!(
                base,
                encode_aad(
                    domain,
                    1,
                    1,
                    0,
                    EnvelopeContext {
                        item_id: "item-2",
                        ..base_ctx
                    },
                )
            );
            assert_ne!(
                base,
                encode_aad(
                    domain,
                    1,
                    1,
                    0,
                    EnvelopeContext {
                        field_path: "attachment/0",
                        ..base_ctx
                    },
                )
            );
        }

        // DEK and payload domains never collide
        assert_ne!(
            encode_aad(DEK_AAD_DOMAIN, 1, 1, 0, base_ctx),
            encode_aad(PAYLOAD_AAD_DOMAIN, 1, 1, 0, base_ctx)
        );
    }

    #[test]
    fn payload_aead_independently_rejects_header_and_context_tamper() {
        let wrap_key = WrappingKey::random().unwrap();
        let dek = ItemDek::random().unwrap();
        let dek_nonce = Nonce24::random().unwrap();
        let payload_nonce = Nonce24::random().unwrap();
        let ctx = EnvelopeContext {
            tenant_id: "t1",
            item_id: "i1",
            field_path: "item",
        };
        let env = CipherEnvelope::seal_with_material(
            &wrap_key,
            &dek,
            dek_nonce,
            payload_nonce,
            KdfId::None,
            ctx,
            b"payload-body",
        )
        .unwrap();

        // Even knowing the raw DEK, decrypting the payload with any altered header
        // field or context component must fail Poly1305 verification.
        let tampered_aads = [
            encode_aad(DEK_AAD_DOMAIN, 1, 1, 0, ctx), // wrong domain label
            encode_aad(PAYLOAD_AAD_DOMAIN, 2, 1, 0, ctx), // wrong version
            encode_aad(PAYLOAD_AAD_DOMAIN, 1, 2, 0, ctx), // wrong suite
            encode_aad(PAYLOAD_AAD_DOMAIN, 1, 1, 1, ctx), // wrong kdf_id
            encode_aad(
                PAYLOAD_AAD_DOMAIN,
                1,
                1,
                0,
                EnvelopeContext {
                    tenant_id: "t2",
                    ..ctx
                },
            ),
            encode_aad(
                PAYLOAD_AAD_DOMAIN,
                1,
                1,
                0,
                EnvelopeContext {
                    item_id: "i2",
                    ..ctx
                },
            ),
            encode_aad(
                PAYLOAD_AAD_DOMAIN,
                1,
                1,
                0,
                EnvelopeContext {
                    field_path: "other",
                    ..ctx
                },
            ),
        ];
        for bad_aad in tampered_aads {
            assert_eq!(
                aead_decrypt_xchacha20poly1305(
                    dek.expose(),
                    &env.payload_nonce,
                    &bad_aad,
                    &env.ciphertext,
                )
                .unwrap_err(),
                CryptoError::DecryptionFailed
            );
        }
    }
}
