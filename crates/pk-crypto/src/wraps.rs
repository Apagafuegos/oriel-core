//! Dual `UserKey` wraps (`AccountWrap`, `DeviceUnlockRecord`) and session
//! custody blobs (`SessionBlob`, `SealedSessionBlob`).
//!
//! # Key Hierarchy & Envelope Separation
//!
//! - [`AccountWrap`]: server-stored online wrap of `UserKey` using
//!   `AccountWrapKey` derived via HKDF-SHA-512 from the 64-byte OPAQUE
//!   [`OpaqueExportKey`] and length-prefixed `account_id`, sealed in a
//!   [`CipherEnvelope`] with `kdf_id = 0` (`KdfId::None`).
//! - [`DeviceUnlockRecord`]: local-only offline wrap of `UserKey` using a
//!   fresh random 32-byte salt and validated [`KdfParams`] via Argon2id v0x13,
//!   sealed in a [`CipherEnvelope`] with `kdf_id = 1` (`KdfId::Argon2id`) and
//!   AAD bound to `(account_id, device_id)`.
//! - [`SessionBlob`]: **secret-equivalent** zeroizing encoding of `UserKey`
//!   plus session metadata (`account_id`, `created_at_unix`,
//!   `expires_at_unix`, `auth_epoch`). Callers MUST wrap it with a platform
//!   store (Android Keystore, Apple Keychain, or non-extractable WebCrypto
//!   `CryptoKey`) before touching storage.
//! - [`SealedSessionBlob`]: separate API sealing a [`SessionBlob`] under a
//!   caller-supplied [`WrappingKey`] via [`CipherEnvelope`] (`kdf_id = 0`),
//!   used for IPC handoffs, Windows Hello / PIN wrappers, and Safari extension
//!   handoffs.

use core::fmt;

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::envelope::{
    CipherEnvelope, EnvelopeContext, KdfId, decode_canonical_array_len, decode_canonical_bytes,
    decode_canonical_str, decode_canonical_u8, decode_canonical_u64,
};
use crate::error::CryptoError;
use crate::keys::{KEY_LEN, SecretBytes, SecretVec, UserKey, WrappingKey, fill_random};
use crate::password::{
    KDF_PARAMS_ENCODED_LEN, KdfParams, MasterPassword, PASSWORD_SALT_LEN,
    derive_password_wrapping_key,
};

/// Exact byte length of an OPAQUE export key (`64` bytes for Ristretto255-SHA512).
pub const OPAQUE_EXPORT_KEY_LEN: usize = 64;

/// Maximum permitted UTF-8 byte length of an `account_id` or `device_id`.
pub const MAX_IDENTIFIER_LEN: usize = 255;

/// HKDF-SHA-512 salt for deriving `AccountWrapKey` from [`OpaqueExportKey`].
pub const ACCOUNT_WRAP_SALT: &str = "pk-account-wrap-salt-v1";

/// HKDF-SHA-512 info domain prefix for deriving `AccountWrapKey`.
pub const ACCOUNT_WRAP_INFO_DOMAIN: &str = "pk-account-wrap-v1";

/// Wire record version for [`AccountWrap`].
pub const ACCOUNT_WRAP_VERSION_V1: u8 = 1;

/// Canonical `EnvelopeContext::item_id` for [`AccountWrap`].
pub const ACCOUNT_WRAP_ITEM_ID: &str = "account-wrap-v1";

/// Canonical `EnvelopeContext::field_path` for [`AccountWrap`].
pub const ACCOUNT_WRAP_FIELD_PATH: &str = "user-key";

/// Wire record version for [`DeviceUnlockRecord`].
pub const DEVICE_UNLOCK_VERSION_V1: u8 = 1;

/// Exact salt length in bytes for [`DeviceUnlockRecord`].
pub const DEVICE_UNLOCK_SALT_LEN: usize = PASSWORD_SALT_LEN;

/// Canonical `EnvelopeContext::field_path` for [`DeviceUnlockRecord`].
pub const DEVICE_UNLOCK_FIELD_PATH: &str = "device-unlock-v1";

/// Wire record version for [`SessionBlob`].
pub const SESSION_BLOB_VERSION_V1: u8 = 1;

/// Largest [`SessionBlob`] encoding overhead on top of the `account_id` bytes:
/// array head (1) + version (1) + `account_id` head (2) + three `u64` fields
/// (3 * 9) + `user_key` head (2) + `user_key` (32).
const SESSION_BLOB_MAX_OVERHEAD: usize = 1 + 1 + 2 + 3 * 9 + 2 + KEY_LEN;

/// Wire record version for [`SealedSessionBlob`].
pub const SEALED_SESSION_BLOB_VERSION_V1: u8 = 1;

/// Canonical `EnvelopeContext::item_id` for [`SealedSessionBlob`].
pub const SEALED_SESSION_BLOB_ITEM_ID: &str = "session-blob-v1";

/// Canonical `EnvelopeContext::field_path` for [`SealedSessionBlob`].
pub const SEALED_SESSION_BLOB_FIELD_PATH: &str = "session-blob";

/// 64-byte OPAQUE `export_key` produced exclusively inside `pk-crypto` by
/// OPAQUE registration or login finish.
///
/// Intentionally has **no** public constructor and **no** public byte
/// accessor, so callers cannot forge an `OpaqueExportKey` from arbitrary bytes
/// or misuse it outside [`AccountWrap`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpaqueExportKey {
    inner: SecretBytes<OPAQUE_EXPORT_KEY_LEN>,
}

impl OpaqueExportKey {
    /// Construct from a zeroizing 64-byte secret buffer (crate-internal only).
    #[allow(dead_code)]
    #[must_use]
    pub(crate) const fn from_secret_bytes(inner: SecretBytes<OPAQUE_EXPORT_KEY_LEN>) -> Self {
        Self { inner }
    }

    /// Construct from a 64-byte slice (crate-internal only).
    #[allow(dead_code)]
    pub(crate) fn try_from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            inner: SecretBytes::try_from_slice(slice)?,
        })
    }

    #[must_use]
    const fn as_bytes(&self) -> &[u8; OPAQUE_EXPORT_KEY_LEN] {
        self.inner.expose()
    }
}

impl fmt::Debug for OpaqueExportKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueExportKey([REDACTED])")
    }
}

impl PartialEq for OpaqueExportKey {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for OpaqueExportKey {}

/// Server-stored online wrap of [`UserKey`] under an `AccountWrapKey` derived
/// from [`OpaqueExportKey`] and `account_id`.
///
/// Wire encoding (deterministic RFC 8949 CBOR):
/// `CBOR([1u8, envelope_cbor_bytes])`, where the inner [`CipherEnvelope`] uses
/// `kdf_id = 0` (`KdfId::None`) and
/// `EnvelopeContext { tenant_id: account_id, item_id: "account-wrap-v1", field_path: "user-key" }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountWrap {
    envelope: CipherEnvelope,
}

impl AccountWrap {
    /// Seal `user_key` for `account_id` under an `AccountWrapKey` derived from
    /// `export_key` via HKDF-SHA-512.
    pub fn seal(
        export_key: &OpaqueExportKey,
        account_id: &str,
        user_key: &UserKey,
    ) -> Result<Self, CryptoError> {
        validate_identifier(account_id, "account_id")?;
        let wrap_key = derive_account_wrap_key(export_key, account_id)?;
        let ctx = account_wrap_context(account_id);
        let envelope = CipherEnvelope::seal(&wrap_key, KdfId::None, ctx, user_key.expose())?;
        Ok(Self { envelope })
    }

    /// Authenticate and unwrap [`UserKey`] using `export_key` and `account_id`.
    ///
    /// Rejects an envelope whose `kdf_id` is not `KdfId::None` (`0`) before
    /// decrypting.
    pub fn open(
        &self,
        export_key: &OpaqueExportKey,
        account_id: &str,
    ) -> Result<UserKey, CryptoError> {
        validate_identifier(account_id, "account_id")?;
        verify_expected_kdf_id(&self.envelope, KdfId::None)?;

        let wrap_key = derive_account_wrap_key(export_key, account_id)?;
        let ctx = account_wrap_context(account_id);
        let raw_key = self.envelope.open(&wrap_key, ctx)?;
        UserKey::try_from_slice(raw_key.expose()).map_err(|_| CryptoError::DecryptionFailed)
    }

    /// Borrow the underlying [`CipherEnvelope`].
    #[must_use]
    pub const fn envelope(&self) -> &CipherEnvelope {
        &self.envelope
    }

    /// Encode this record into deterministic RFC 8949 CBOR wire bytes:
    /// `CBOR([1u8, envelope_bytes])`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let env_bytes = self.envelope.to_bytes();
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(8 + env_bytes.len()));
        let _ = encoder.array(2);
        let _ = encoder.u8(ACCOUNT_WRAP_VERSION_V1);
        let _ = encoder.bytes(&env_bytes);
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR-encoded [`AccountWrap`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let envelope = decode_versioned_envelope_record(bytes, ACCOUNT_WRAP_VERSION_V1)?;
        Ok(Self { envelope })
    }
}

/// Device-local offline unlock record wrapping [`UserKey`] under an Argon2id
/// key derived from [`MasterPassword`], a per-device random 32-byte salt, and
/// validated [`KdfParams`].
///
/// Never uploaded to the server.
///
/// Wire encoding (deterministic RFC 8949 CBOR):
/// `CBOR([1u8, canonical_kdf_params (13 B), salt (32 B), envelope_cbor_bytes])`,
/// where the inner [`CipherEnvelope`] uses `kdf_id = 1` (`KdfId::Argon2id`)
/// and `EnvelopeContext { tenant_id: account_id, item_id: device_id, field_path: "device-unlock-v1" }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceUnlockRecord {
    kdf_params: KdfParams,
    salt: [u8; DEVICE_UNLOCK_SALT_LEN],
    envelope: CipherEnvelope,
}

impl DeviceUnlockRecord {
    /// Seal `user_key` for offline unlock on `(account_id, device_id)` using a
    /// freshly generated 32-byte OS CSPRNG salt and validated `kdf_params`.
    pub fn seal(
        password: &MasterPassword,
        kdf_params: KdfParams,
        account_id: &str,
        device_id: &str,
        user_key: &UserKey,
    ) -> Result<Self, CryptoError> {
        let mut salt = [0u8; DEVICE_UNLOCK_SALT_LEN];
        fill_random(&mut salt)?;
        Self::seal_with_salt(password, kdf_params, salt, account_id, device_id, user_key)
    }

    /// Re-wrap `user_key` (for example after a master password change or KDF
    /// parameter upgrade), always generating a fresh 32-byte salt distinct
    /// from the previous record's salt.
    pub fn rewrap(
        &self,
        new_password: &MasterPassword,
        new_kdf_params: KdfParams,
        account_id: &str,
        device_id: &str,
        user_key: &UserKey,
    ) -> Result<Self, CryptoError> {
        let mut salt = [0u8; DEVICE_UNLOCK_SALT_LEN];
        let mut distinct = false;
        for _ in 0..4 {
            fill_random(&mut salt)?;
            if salt != self.salt {
                distinct = true;
                break;
            }
        }
        if !distinct {
            return Err(CryptoError::RngFailed);
        }
        Self::seal_with_salt(
            new_password,
            new_kdf_params,
            salt,
            account_id,
            device_id,
            user_key,
        )
    }

    fn seal_with_salt(
        password: &MasterPassword,
        kdf_params: KdfParams,
        salt: [u8; DEVICE_UNLOCK_SALT_LEN],
        account_id: &str,
        device_id: &str,
        user_key: &UserKey,
    ) -> Result<Self, CryptoError> {
        validate_identifier(account_id, "account_id")?;
        validate_identifier(device_id, "device_id")?;
        kdf_params.validate()?;

        let local_unlock_key = derive_password_wrapping_key(password, &salt, kdf_params)?;
        let ctx = device_unlock_context(account_id, device_id);
        let envelope =
            CipherEnvelope::seal(&local_unlock_key, KdfId::Argon2id, ctx, user_key.expose())?;
        Ok(Self {
            kdf_params,
            salt,
            envelope,
        })
    }

    /// Authenticate and unwrap [`UserKey`] from this local unlock record.
    ///
    /// - Re-validates [`KdfParams`] before allocating any Argon2id memory
    ///   ([`CryptoError::WeakKdfParameters`]).
    /// - Verifies `envelope.kdf_id == KdfId::Argon2id` (`1`) before running
    ///   Argon2id ([`CryptoError::UnexpectedKdf`] / [`CryptoError::UnsupportedKdf`]).
    /// - Returns the same opaque [`CryptoError::DecryptionFailed`] for a wrong
    ///   password, altered salt, altered in-range KDF parameters, altered
    ///   ciphertext, or mismatched `account_id` / `device_id`.
    pub fn open(
        &self,
        password: &MasterPassword,
        account_id: &str,
        device_id: &str,
    ) -> Result<UserKey, CryptoError> {
        validate_identifier(account_id, "account_id")?;
        validate_identifier(device_id, "device_id")?;
        self.kdf_params.validate()?;
        verify_expected_kdf_id(&self.envelope, KdfId::Argon2id)?;

        let local_unlock_key = derive_password_wrapping_key(password, &self.salt, self.kdf_params)?;
        let ctx = device_unlock_context(account_id, device_id);
        let raw_key = self.envelope.open(&local_unlock_key, ctx)?;
        UserKey::try_from_slice(raw_key.expose()).map_err(|_| CryptoError::DecryptionFailed)
    }

    /// Validated Argon2id parameters stored in this record.
    #[must_use]
    pub const fn kdf_params(&self) -> KdfParams {
        self.kdf_params
    }

    /// 32-byte per-device random salt stored in this record.
    #[must_use]
    pub const fn salt(&self) -> &[u8; DEVICE_UNLOCK_SALT_LEN] {
        &self.salt
    }

    /// Borrow the underlying [`CipherEnvelope`].
    #[must_use]
    pub const fn envelope(&self) -> &CipherEnvelope {
        &self.envelope
    }

    /// Encode this record into deterministic RFC 8949 CBOR wire bytes:
    /// `CBOR([1u8, kdf_params (13 B), salt (32 B), envelope_bytes])`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let kdf_bytes = self.kdf_params.to_bytes();
        let env_bytes = self.envelope.to_bytes();
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(
            8 + KDF_PARAMS_ENCODED_LEN + DEVICE_UNLOCK_SALT_LEN + env_bytes.len(),
        ));
        let _ = encoder.array(4);
        let _ = encoder.u8(DEVICE_UNLOCK_VERSION_V1);
        let _ = encoder.bytes(&kdf_bytes);
        let _ = encoder.bytes(&self.salt);
        let _ = encoder.bytes(&env_bytes);
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR-encoded [`DeviceUnlockRecord`].
    ///
    /// Enforces version, canonical CBOR structure, and [`KdfParams`] floor/cap
    /// bounds immediately without allocating Argon2id memory.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.is_empty() {
            return Err(CryptoError::MalformedRecord("empty device unlock record"));
        }
        let mut d = minicbor::Decoder::new(bytes);
        let array_len = decode_canonical_array_len(&mut d)?;
        if array_len == 0 {
            return Err(CryptoError::MalformedRecord("empty record array"));
        }

        let version = decode_canonical_u8(&mut d)
            .map_err(|_| CryptoError::MalformedRecord("invalid record version"))?;
        if version != DEVICE_UNLOCK_VERSION_V1 {
            return Err(CryptoError::UnsupportedRecordVersion(version));
        }
        if array_len != 4 {
            return Err(CryptoError::MalformedRecord(
                "v1 device unlock record must contain exactly 4 CBOR array elements",
            ));
        }

        let kdf_slice = decode_canonical_bytes(&mut d)
            .map_err(|_| CryptoError::MalformedRecord("invalid kdf_params field"))?;
        if kdf_slice.len() != KDF_PARAMS_ENCODED_LEN {
            return Err(CryptoError::MalformedRecord(
                "kdf_params must be exactly 13 bytes",
            ));
        }
        let kdf_params = KdfParams::from_bytes(kdf_slice)?;

        let salt_slice = decode_canonical_bytes(&mut d)
            .map_err(|_| CryptoError::MalformedRecord("invalid salt field"))?;
        let salt: [u8; DEVICE_UNLOCK_SALT_LEN] = salt_slice
            .try_into()
            .map_err(|_| CryptoError::MalformedRecord("salt must be exactly 32 bytes"))?;

        let env_slice = decode_canonical_bytes(&mut d)
            .map_err(|_| CryptoError::MalformedRecord("invalid envelope field"))?;

        if d.position() != bytes.len() {
            return Err(CryptoError::MalformedRecord(
                "trailing bytes after device unlock record",
            ));
        }

        let envelope = CipherEnvelope::from_bytes(env_slice)?;

        Ok(Self {
            kdf_params,
            salt,
            envelope,
        })
    }
}

/// Non-secret session metadata carried inside [`SessionBlob`] and
/// [`SealedSessionBlob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMetadata {
    /// Owning account identifier (`1..=255` UTF-8 bytes).
    pub account_id: String,
    /// Session creation timestamp in Unix seconds.
    pub created_at_unix: u64,
    /// Absolute session expiry timestamp in Unix seconds (must be strictly
    /// greater than `created_at_unix`).
    pub expires_at_unix: u64,
    /// Server-assigned monotonic authentication epoch (incremented on password
    /// change or session revocation).
    pub auth_epoch: u64,
}

impl SessionMetadata {
    fn validate(&self) -> Result<(), CryptoError> {
        validate_identifier(&self.account_id, "account_id")?;
        if self.expires_at_unix <= self.created_at_unix {
            return Err(CryptoError::InvalidContext(
                "session expires_at_unix must be strictly greater than created_at_unix",
            ));
        }
        Ok(())
    }
}

/// Raw exported session blob containing [`UserKey`] and [`SessionMetadata`].
///
/// # Security Warning — Secret-Equivalent
///
/// **`SessionBlob` is secret-equivalent to [`UserKey`]:** whoever holds its
/// bytes can open the vault without the master password. It **MUST be wrapped
/// by the platform secret store** (Android Keystore AES-GCM `CryptoObject`,
/// Apple Data-Protection Keychain `biometryCurrentSet`, or a non-extractable
/// WebCrypto AES-GCM `CryptoKey` for browser `storage.session`) before
/// touching persistent or session storage.
///
/// For IPC, Windows Hello / PIN wrappers, or Safari extension handoffs where
/// `pk-crypto` itself should seal the blob under a caller-supplied
/// [`WrappingKey`], use [`SealedSessionBlob`] instead.
///
/// Expiry checks on [`Self::open`] / [`Self::open_bytes`] run against a
/// caller-supplied Unix timestamp and prevent accidental stale rehydration;
/// they **do not** stop an attacker who controls the local clock or extracts
/// `UserKey` from an unwrapped blob.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionBlob {
    encoded: SecretVec,
}

impl SessionBlob {
    /// Export `user_key` and `metadata` into a strict deterministic CBOR v1
    /// zeroizing [`SessionBlob`]:
    /// `CBOR([1u8, account_id, created_at_unix, expires_at_unix, auth_epoch, user_key (32 B)])`.
    pub fn export(user_key: &UserKey, metadata: &SessionMetadata) -> Result<Self, CryptoError> {
        metadata.validate()?;

        // Reserve the worst case so the buffer never reallocates and leaves an
        // unwiped copy behind.
        let mut buf = Zeroizing::new(Vec::with_capacity(
            SESSION_BLOB_MAX_OVERHEAD + metadata.account_id.len(),
        ));
        {
            let mut encoder = minicbor::Encoder::new(&mut *buf);
            let _ = encoder.array(6);
            let _ = encoder.u8(SESSION_BLOB_VERSION_V1);
            let _ = encoder.str(&metadata.account_id);
            let _ = encoder.u64(metadata.created_at_unix);
            let _ = encoder.u64(metadata.expires_at_unix);
            let _ = encoder.u64(metadata.auth_epoch);
            let _ = encoder.bytes(user_key.expose());
        }
        let encoded_bytes = core::mem::take(&mut *buf);
        Ok(Self {
            encoded: SecretVec::new(encoded_bytes),
        })
    }

    /// Explicitly borrow the raw secret-equivalent wire bytes so the caller
    /// can immediately pass them to a platform keystore or WebCrypto wrapper.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        self.encoded.expose()
    }

    /// Decode and validate this session blob against `expected_account_id` and
    /// caller-supplied `now_unix`.
    pub fn open(
        &self,
        expected_account_id: &str,
        now_unix: u64,
    ) -> Result<(UserKey, SessionMetadata), CryptoError> {
        Self::open_bytes(self.encoded.expose(), expected_account_id, now_unix)
    }

    /// Strictly decode raw session blob bytes (previously unwrapped from a
    /// platform store) and validate `expected_account_id` and
    /// `created_at_unix <= now_unix < expires_at_unix`.
    pub fn open_bytes(
        bytes: &[u8],
        expected_account_id: &str,
        now_unix: u64,
    ) -> Result<(UserKey, SessionMetadata), CryptoError> {
        validate_identifier(expected_account_id, "expected_account_id")?;
        if bytes.is_empty() {
            return Err(CryptoError::MalformedRecord("empty session blob"));
        }

        let mut d = minicbor::Decoder::new(bytes);
        let array_len = decode_canonical_array_len(&mut d)?;
        if array_len == 0 {
            return Err(CryptoError::MalformedRecord("empty session blob array"));
        }

        let version = decode_canonical_u8(&mut d)
            .map_err(|_| CryptoError::MalformedRecord("invalid session blob version"))?;
        if version != SESSION_BLOB_VERSION_V1 {
            return Err(CryptoError::UnsupportedRecordVersion(version));
        }
        if array_len != 6 {
            return Err(CryptoError::MalformedRecord(
                "v1 session blob must contain exactly 6 CBOR array elements",
            ));
        }

        let account_id = decode_canonical_str(&mut d)?;
        if account_id.is_empty() || account_id.len() > MAX_IDENTIFIER_LEN {
            return Err(CryptoError::MalformedRecord(
                "session blob account_id length out of bounds",
            ));
        }

        let created_at_unix = decode_canonical_u64(&mut d)?;
        let expires_at_unix = decode_canonical_u64(&mut d)?;
        let auth_epoch = decode_canonical_u64(&mut d)?;

        let user_key_slice = decode_canonical_bytes(&mut d)
            .map_err(|_| CryptoError::MalformedRecord("invalid user_key field"))?;
        if user_key_slice.len() != KEY_LEN {
            return Err(CryptoError::MalformedRecord(
                "session blob user_key must be exactly 32 bytes",
            ));
        }

        if d.position() != bytes.len() {
            return Err(CryptoError::MalformedRecord(
                "trailing bytes after session blob",
            ));
        }

        if expires_at_unix <= created_at_unix {
            return Err(CryptoError::MalformedRecord(
                "session blob expires_at_unix must exceed created_at_unix",
            ));
        }

        // Copy directly into a zeroizing `UserKey`; dropped and wiped if any
        // subsequent policy check fails.
        let user_key = UserKey::try_from_slice(user_key_slice)?;

        if account_id != expected_account_id {
            return Err(CryptoError::AccountMismatch);
        }
        if now_unix < created_at_unix {
            return Err(CryptoError::SessionNotYetValid);
        }
        if now_unix >= expires_at_unix {
            return Err(CryptoError::SessionExpired);
        }

        let metadata = SessionMetadata {
            account_id: account_id.to_owned(),
            created_at_unix,
            expires_at_unix,
            auth_epoch,
        };
        Ok((user_key, metadata))
    }
}

impl fmt::Debug for SessionBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionBlob([REDACTED])")
    }
}

impl PartialEq for SessionBlob {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for SessionBlob {}

/// Caller-sealed session blob wrapping a [`SessionBlob`] inside a
/// [`CipherEnvelope`] (`kdf_id = 0`) under a caller-supplied [`WrappingKey`].
///
/// Used for Desktop↔Extension IPC (`pk-nm-host`), Windows `KeyCredentialManager`
/// / Linux PIN / Android PIN wrappers, and Apple `SafariWebExtensionHandler` /
/// iOS URL-scheme handoffs.
///
/// Wire encoding (deterministic RFC 8949 CBOR):
/// `CBOR([1u8, envelope_cbor_bytes])`, where the inner [`CipherEnvelope`] uses
/// `kdf_id = 0` (`KdfId::None`) and
/// `EnvelopeContext { tenant_id: account_id, item_id: "session-blob-v1", field_path: "session-blob" }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSessionBlob {
    envelope: CipherEnvelope,
}

impl SealedSessionBlob {
    /// Export and seal `user_key` + `metadata` under caller-supplied
    /// `wrapping_key` via [`CipherEnvelope`] (`kdf_id = 0`).
    pub fn seal(
        user_key: &UserKey,
        metadata: &SessionMetadata,
        wrapping_key: &WrappingKey,
    ) -> Result<Self, CryptoError> {
        let raw_blob = SessionBlob::export(user_key, metadata)?;
        let ctx = sealed_session_blob_context(&metadata.account_id);
        let envelope =
            CipherEnvelope::seal(wrapping_key, KdfId::None, ctx, raw_blob.expose_bytes())?;
        Ok(Self { envelope })
    }

    /// Authenticate, decrypt, and validate this sealed session blob against
    /// `wrapping_key`, `expected_account_id`, and caller-supplied `now_unix`.
    ///
    /// Rejects an envelope whose `kdf_id` is not `KdfId::None` (`0`) before
    /// decrypting.
    pub fn open(
        &self,
        wrapping_key: &WrappingKey,
        expected_account_id: &str,
        now_unix: u64,
    ) -> Result<(UserKey, SessionMetadata), CryptoError> {
        validate_identifier(expected_account_id, "expected_account_id")?;
        verify_expected_kdf_id(&self.envelope, KdfId::None)?;

        let ctx = sealed_session_blob_context(expected_account_id);
        let plaintext = self.envelope.open(wrapping_key, ctx)?;
        SessionBlob::open_bytes(plaintext.expose(), expected_account_id, now_unix)
    }

    /// Borrow the underlying [`CipherEnvelope`].
    #[must_use]
    pub const fn envelope(&self) -> &CipherEnvelope {
        &self.envelope
    }

    /// Encode this record into deterministic RFC 8949 CBOR wire bytes:
    /// `CBOR([1u8, envelope_bytes])`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let env_bytes = self.envelope.to_bytes();
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(8 + env_bytes.len()));
        let _ = encoder.array(2);
        let _ = encoder.u8(SEALED_SESSION_BLOB_VERSION_V1);
        let _ = encoder.bytes(&env_bytes);
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR-encoded [`SealedSessionBlob`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let envelope = decode_versioned_envelope_record(bytes, SEALED_SESSION_BLOB_VERSION_V1)?;
        Ok(Self { envelope })
    }
}

/// Derive the 256-bit `AccountWrapKey` from [`OpaqueExportKey`] and
/// length-prefixed `account_id`:
/// - `salt = "pk-account-wrap-salt-v1"`
/// - `prk  = HKDF-SHA-512-Extract(salt, ikm = export_key (64 B))`
/// - `info = "pk-account-wrap-v1" || 0x01 || u16_be(account_id.len()) || account_id_utf8 || u16_be(32)`
fn derive_account_wrap_key(
    export_key: &OpaqueExportKey,
    account_id: &str,
) -> Result<WrappingKey, CryptoError> {
    let account_id_len_be = u16::try_from(account_id.len())
        .map_err(|_| CryptoError::InvalidContext("account_id exceeds 255 bytes"))?
        .to_be_bytes();
    let out_len_be = u16::try_from(KEY_LEN)
        .map_err(|_| CryptoError::KeyDerivationFailed)?
        .to_be_bytes();
    let version = [ACCOUNT_WRAP_VERSION_V1];

    let (mut prk, hkdf) =
        Hkdf::<Sha512>::extract(Some(ACCOUNT_WRAP_SALT.as_bytes()), export_key.as_bytes());
    let mut out = SecretBytes::<KEY_LEN>::from_array([0u8; KEY_LEN]);
    let expand_res = hkdf.expand_multi_info(
        &[
            ACCOUNT_WRAP_INFO_DOMAIN.as_bytes(),
            &version,
            &account_id_len_be,
            account_id.as_bytes(),
            &out_len_be,
        ],
        out.expose_mut(),
    );
    prk.zeroize();
    expand_res.map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(WrappingKey::from_secret_bytes(out))
}

fn validate_identifier(id: &str, _name: &'static str) -> Result<(), CryptoError> {
    if id.is_empty() {
        return Err(CryptoError::InvalidContext("identifier must not be empty"));
    }
    if id.len() > MAX_IDENTIFIER_LEN {
        return Err(CryptoError::InvalidContext(
            "identifier exceeds 255 UTF-8 bytes",
        ));
    }
    Ok(())
}

fn verify_expected_kdf_id(envelope: &CipherEnvelope, expected: KdfId) -> Result<(), CryptoError> {
    let actual = KdfId::try_from(envelope.kdf_id)?;
    if actual != expected {
        return Err(CryptoError::UnexpectedKdf {
            expected: expected.id(),
            actual: actual.id(),
        });
    }
    Ok(())
}

const fn account_wrap_context(account_id: &str) -> EnvelopeContext<'_> {
    EnvelopeContext {
        tenant_id: account_id,
        item_id: ACCOUNT_WRAP_ITEM_ID,
        field_path: ACCOUNT_WRAP_FIELD_PATH,
    }
}

const fn device_unlock_context<'a>(account_id: &'a str, device_id: &'a str) -> EnvelopeContext<'a> {
    EnvelopeContext {
        tenant_id: account_id,
        item_id: device_id,
        field_path: DEVICE_UNLOCK_FIELD_PATH,
    }
}

const fn sealed_session_blob_context(account_id: &str) -> EnvelopeContext<'_> {
    EnvelopeContext {
        tenant_id: account_id,
        item_id: SEALED_SESSION_BLOB_ITEM_ID,
        field_path: SEALED_SESSION_BLOB_FIELD_PATH,
    }
}

fn decode_versioned_envelope_record(
    bytes: &[u8],
    expected_version: u8,
) -> Result<CipherEnvelope, CryptoError> {
    if bytes.is_empty() {
        return Err(CryptoError::MalformedRecord("empty record"));
    }
    let mut d = minicbor::Decoder::new(bytes);
    let array_len = decode_canonical_array_len(&mut d)?;
    if array_len == 0 {
        return Err(CryptoError::MalformedRecord("empty record array"));
    }

    let version = decode_canonical_u8(&mut d)
        .map_err(|_| CryptoError::MalformedRecord("invalid record version"))?;
    if version != expected_version {
        return Err(CryptoError::UnsupportedRecordVersion(version));
    }
    if array_len != 2 {
        return Err(CryptoError::MalformedRecord(
            "v1 record must contain exactly 2 CBOR array elements",
        ));
    }

    let env_slice = decode_canonical_bytes(&mut d)
        .map_err(|_| CryptoError::MalformedRecord("invalid envelope field"))?;
    if d.position() != bytes.len() {
        return Err(CryptoError::MalformedRecord("trailing bytes after record"));
    }

    CipherEnvelope::from_bytes(env_slice)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::keys::{ItemDek, Nonce24};
    use serde::Deserialize;

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    fn decode_arr<const N: usize>(hex: &str) -> [u8; N] {
        decode_hex(hex).try_into().unwrap()
    }

    #[derive(Deserialize)]
    struct GoldenFile {
        account_wrap: AccountWrapVec,
        device_unlock_record: DeviceUnlockVec,
        session_blob: SessionBlobVec,
        sealed_session_blob: SealedSessionBlobVec,
    }

    #[derive(Deserialize)]
    struct AccountWrapVec {
        account_id: String,
        export_key_hex: String,
        user_key_hex: String,
        account_wrap_key_hex: String,
        dek_hex: String,
        dek_nonce_hex: String,
        payload_nonce_hex: String,
        wire_hex: String,
    }

    #[derive(Deserialize)]
    struct DeviceUnlockVec {
        account_id: String,
        device_id: String,
        raw_password: String,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        salt_hex: String,
        local_unlock_key_hex: String,
        user_key_hex: String,
        dek_hex: String,
        dek_nonce_hex: String,
        payload_nonce_hex: String,
        wire_hex: String,
    }

    #[derive(Deserialize)]
    struct SessionBlobVec {
        account_id: String,
        created_at_unix: u64,
        expires_at_unix: u64,
        auth_epoch: u64,
        user_key_hex: String,
        wire_hex: String,
    }

    #[derive(Deserialize)]
    struct SealedSessionBlobVec {
        account_id: String,
        wrapping_key_hex: String,
        dek_hex: String,
        dek_nonce_hex: String,
        payload_nonce_hex: String,
        wire_hex: String,
    }

    fn load_golden() -> GoldenFile {
        serde_json::from_str(include_str!(
            "../../../test-vectors/pk_key_hierarchy_v1_golden.json"
        ))
        .unwrap()
    }

    #[test]
    fn account_wrap_matches_independent_golden_vector() {
        let g = load_golden().account_wrap;
        let export_key = OpaqueExportKey::try_from_slice(&decode_hex(&g.export_key_hex)).unwrap();
        let user_key = UserKey::from_bytes(decode_arr(&g.user_key_hex));

        // Pin exact AccountWrapKey HKDF-SHA-512 output
        let wrap_key = derive_account_wrap_key(&export_key, &g.account_id).unwrap();
        assert_eq!(
            wrap_key.expose().as_slice(),
            decode_hex(&g.account_wrap_key_hex).as_slice()
        );

        // Pin exact deterministic wire encoding
        let env = CipherEnvelope::seal_with_material(
            &wrap_key,
            &ItemDek::from_bytes(decode_arr(&g.dek_hex)),
            Nonce24::from_bytes(decode_arr(&g.dek_nonce_hex)),
            Nonce24::from_bytes(decode_arr(&g.payload_nonce_hex)),
            KdfId::None,
            account_wrap_context(&g.account_id),
            user_key.expose(),
        )
        .unwrap();
        let record = AccountWrap { envelope: env };
        let expected_wire = decode_hex(&g.wire_hex);
        assert_eq!(record.to_bytes(), expected_wire);

        // Decode and open golden bytes
        let decoded = AccountWrap::from_bytes(&expected_wire).unwrap();
        let opened = decoded.open(&export_key, &g.account_id).unwrap();
        assert_eq!(opened, user_key);
    }

    #[test]
    fn device_unlock_record_seal_matches_independent_golden_vector() {
        let g = load_golden().device_unlock_record;
        let password = MasterPassword::new(&g.raw_password).unwrap();
        let kdf_params = KdfParams::new(g.memory_kib, g.iterations, g.parallelism).unwrap();
        let salt: [u8; DEVICE_UNLOCK_SALT_LEN] = decode_arr(&g.salt_hex);
        let user_key = UserKey::from_bytes(decode_arr(&g.user_key_hex));

        let local_key = derive_password_wrapping_key(&password, &salt, kdf_params).unwrap();
        assert_eq!(
            local_key.expose().as_slice(),
            decode_hex(&g.local_unlock_key_hex).as_slice()
        );

        let env = CipherEnvelope::seal_with_material(
            &local_key,
            &ItemDek::from_bytes(decode_arr(&g.dek_hex)),
            Nonce24::from_bytes(decode_arr(&g.dek_nonce_hex)),
            Nonce24::from_bytes(decode_arr(&g.payload_nonce_hex)),
            KdfId::Argon2id,
            device_unlock_context(&g.account_id, &g.device_id),
            user_key.expose(),
        )
        .unwrap();
        let record = DeviceUnlockRecord {
            kdf_params,
            salt,
            envelope: env,
        };
        let expected_wire = decode_hex(&g.wire_hex);
        assert_eq!(record.to_bytes(), expected_wire);

        let decoded = DeviceUnlockRecord::from_bytes(&expected_wire).unwrap();
        let opened = decoded
            .open(&password, &g.account_id, &g.device_id)
            .unwrap();
        assert_eq!(opened, user_key);
    }

    #[test]
    fn sealed_session_blob_seal_matches_independent_golden_vector() {
        let golden = load_golden();
        let sb = golden.session_blob;
        let ssb = golden.sealed_session_blob;

        let user_key = UserKey::from_bytes(decode_arr(&sb.user_key_hex));
        let meta = SessionMetadata {
            account_id: sb.account_id.clone(),
            created_at_unix: sb.created_at_unix,
            expires_at_unix: sb.expires_at_unix,
            auth_epoch: sb.auth_epoch,
        };
        let raw_blob = SessionBlob::export(&user_key, &meta).unwrap();
        assert_eq!(raw_blob.expose_bytes(), decode_hex(&sb.wire_hex).as_slice());

        let wrap_key = WrappingKey::from_bytes(decode_arr(&ssb.wrapping_key_hex));
        let env = CipherEnvelope::seal_with_material(
            &wrap_key,
            &ItemDek::from_bytes(decode_arr(&ssb.dek_hex)),
            Nonce24::from_bytes(decode_arr(&ssb.dek_nonce_hex)),
            Nonce24::from_bytes(decode_arr(&ssb.payload_nonce_hex)),
            KdfId::None,
            sealed_session_blob_context(&ssb.account_id),
            raw_blob.expose_bytes(),
        )
        .unwrap();
        let sealed = SealedSessionBlob { envelope: env };
        let expected_wire = decode_hex(&ssb.wire_hex);
        assert_eq!(sealed.to_bytes(), expected_wire);

        let decoded = SealedSessionBlob::from_bytes(&expected_wire).unwrap();
        let (opened_key, opened_meta) = decoded
            .open(&wrap_key, &ssb.account_id, sb.created_at_unix + 10)
            .unwrap();
        assert_eq!(opened_key, user_key);
        assert_eq!(opened_meta, meta);
    }

    #[test]
    fn account_wrap_round_trip_swap_tamper_codec_and_kdf_id_enforcement() {
        let export_key = OpaqueExportKey::from_secret_bytes(SecretBytes::random().unwrap());
        let wrong_export_key = OpaqueExportKey::from_secret_bytes(SecretBytes::random().unwrap());
        let user_key = UserKey::random().unwrap();

        let wrap = AccountWrap::seal(&export_key, "acct-a", &user_key).unwrap();
        assert_eq!(wrap.envelope().kdf_id, KdfId::None.id());
        let wire = wrap.to_bytes();
        let decoded = AccountWrap::from_bytes(&wire).unwrap();
        assert_eq!(decoded, wrap);
        assert_eq!(decoded.open(&export_key, "acct-a").unwrap(), user_key);

        // Wrong export key -> DecryptionFailed
        assert_eq!(
            decoded.open(&wrong_export_key, "acct-a").unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Account swap -> DecryptionFailed (bound in both HKDF info and AAD)
        assert_eq!(
            decoded.open(&export_key, "acct-b").unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Empty / >255 account_id rejected
        assert!(matches!(
            AccountWrap::seal(&export_key, "", &user_key),
            Err(CryptoError::InvalidContext(_))
        ));
        let long_id = "a".repeat(256);
        assert!(matches!(
            AccountWrap::seal(&export_key, &long_id, &user_key),
            Err(CryptoError::InvalidContext(_))
        ));

        // Tampered ciphertext -> DecryptionFailed
        let mut bad_ct = wrap.clone();
        bad_ct.envelope.ciphertext[0] ^= 0x01;
        assert_eq!(
            bad_ct.open(&export_key, "acct-a").unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Envelope sealed with the REAL AccountWrapKey and exact AAD, but
        // kdf_id = 1 (Argon2id) instead of 0 (None): open MUST reject!
        let real_wrap_key = derive_account_wrap_key(&export_key, "acct-a").unwrap();
        let wrong_kdf_env = CipherEnvelope::seal(
            &real_wrap_key,
            KdfId::Argon2id,
            account_wrap_context("acct-a"),
            user_key.expose(),
        )
        .unwrap();
        let wrong_kdf_record = AccountWrap {
            envelope: wrong_kdf_env,
        };
        assert_eq!(
            wrong_kdf_record.open(&export_key, "acct-a").unwrap_err(),
            CryptoError::UnexpectedKdf {
                expected: KdfId::None.id(),
                actual: KdfId::Argon2id.id(),
            }
        );

        // Every prefix truncation rejected
        assert!(matches!(
            AccountWrap::from_bytes(&[]),
            Err(CryptoError::MalformedRecord(_))
        ));
        for cut in 1..wire.len() {
            assert!(
                AccountWrap::from_bytes(&wire[..cut]).is_err(),
                "AccountWrap truncation at {cut} unexpectedly succeeded"
            );
        }

        // Trailing byte rejected
        let mut trailing = wire.clone();
        trailing.push(0x00);
        assert!(matches!(
            AccountWrap::from_bytes(&trailing),
            Err(CryptoError::MalformedRecord(_))
        ));

        // Unknown record versions rejected
        for bad_ver in [0u8, 2u8, 255u8] {
            let mut enc = minicbor::Encoder::new(Vec::new());
            let _ = enc.array(2);
            let _ = enc.u8(bad_ver);
            let _ = enc.bytes(&wrap.envelope.to_bytes());
            assert_eq!(
                AccountWrap::from_bytes(&enc.into_writer()).unwrap_err(),
                CryptoError::UnsupportedRecordVersion(bad_ver)
            );
        }

        // Non-canonical CBOR rejected
        let mut non_canonical = vec![0x82, 0x18, 0x01];
        non_canonical.extend_from_slice(&wire[2..]);
        assert!(matches!(
            AccountWrap::from_bytes(&non_canonical),
            Err(CryptoError::MalformedRecord(_))
        ));

        // Wrong plaintext length inside valid envelope -> DecryptionFailed
        let bad_len_env = CipherEnvelope::seal(
            &real_wrap_key,
            KdfId::None,
            account_wrap_context("acct-a"),
            b"too-short",
        )
        .unwrap();
        let bad_len_record = AccountWrap {
            envelope: bad_len_env,
        };
        assert_eq!(
            bad_len_record.open(&export_key, "acct-a").unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }

    #[test]
    fn device_unlock_record_rejects_wrong_kdf_id_even_with_real_key_without_running_argon2() {
        let password = MasterPassword::new("correct-horse-battery").unwrap();
        let params = KdfParams::new(32 * 1024, 4, 1).unwrap();
        let salt = [0x42u8; DEVICE_UNLOCK_SALT_LEN];
        let user_key = UserKey::random().unwrap();

        let real_key = derive_password_wrapping_key(&password, &salt, params).unwrap();
        let wrong_kdf_env = CipherEnvelope::seal(
            &real_key,
            KdfId::None,
            device_unlock_context("acct-1", "dev-1"),
            user_key.expose(),
        )
        .unwrap();
        let record = DeviceUnlockRecord {
            kdf_params: params,
            salt,
            envelope: wrong_kdf_env,
        };

        // Round-trip through wire format and open -> UnexpectedKdf before Argon2id
        let decoded = DeviceUnlockRecord::from_bytes(&record.to_bytes()).unwrap();
        assert_eq!(
            decoded.open(&password, "acct-1", "dev-1").unwrap_err(),
            CryptoError::UnexpectedKdf {
                expected: KdfId::Argon2id.id(),
                actual: KdfId::None.id(),
            }
        );
    }

    #[test]
    fn sealed_session_blob_rejects_wrong_kdf_id_even_with_real_key() {
        let user_key = UserKey::random().unwrap();
        let wrap_key = WrappingKey::random().unwrap();
        let meta = SessionMetadata {
            account_id: "acct-1".to_owned(),
            created_at_unix: 1000,
            expires_at_unix: 2000,
            auth_epoch: 1,
        };
        let raw = SessionBlob::export(&user_key, &meta).unwrap();
        let wrong_kdf_env = CipherEnvelope::seal(
            &wrap_key,
            KdfId::Argon2id,
            sealed_session_blob_context("acct-1"),
            raw.expose_bytes(),
        )
        .unwrap();
        let record = SealedSessionBlob {
            envelope: wrong_kdf_env,
        };
        let decoded = SealedSessionBlob::from_bytes(&record.to_bytes()).unwrap();
        assert_eq!(
            decoded.open(&wrap_key, "acct-1", 1500).unwrap_err(),
            CryptoError::UnexpectedKdf {
                expected: KdfId::None.id(),
                actual: KdfId::Argon2id.id(),
            }
        );
    }

    #[test]
    fn largest_session_blob_fits_its_reserved_buffer_exactly() {
        let user_key = UserKey::random().unwrap();
        let meta = SessionMetadata {
            account_id: "a".repeat(MAX_IDENTIFIER_LEN),
            created_at_unix: u64::MAX - 2,
            expires_at_unix: u64::MAX,
            auth_epoch: u64::MAX,
        };
        let blob = SessionBlob::export(&user_key, &meta).unwrap();
        let reserved = SESSION_BLOB_MAX_OVERHEAD + MAX_IDENTIFIER_LEN;
        assert_eq!(blob.encoded.len(), reserved);
        assert_eq!(blob.encoded.capacity(), reserved);

        let (opened_key, opened_meta) = blob.open(&meta.account_id, u64::MAX - 1).unwrap();
        assert_eq!(opened_key, user_key);
        assert_eq!(opened_meta, meta);
    }

    #[test]
    fn opaque_export_key_debug_redacted_and_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<OpaqueExportKey>();

        let mut key = OpaqueExportKey::from_secret_bytes(SecretBytes::from_array([0xDE; 64]));
        let dbg = format!("{key:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("222"));
        assert!(!dbg.contains("de"));

        key.zeroize();
        assert_eq!(key.as_bytes(), &[0u8; 64]);
    }
}
