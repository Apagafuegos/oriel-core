//! Hybrid `OPAQUE + ML-KEM-768` zero-knowledge registration and login
//! state machines (`oriel-crypto`).
//!
//! # Cryptographic Suite
//!
//! - **OPAQUE PAKE:** RFC 9807 `ristretto255-SHA512` OPRF, Ristretto255 +
//!   SHA-512 TripleDH key exchange (`opaque-ke` 4.0.1, isolated inside the
//!   private [`backend`] adapter), and a custom `Ksf` invoking
//!   [`crate::password::derive_argon2id_into`] with the account's validated
//!   [`KdfParams`], RFC 9807's 16-byte all-zero salt, and 64-byte (`Nh`)
//!   output length.
//! - **Ephemeral Post-Quantum KEM:** FIPS 203 `ML-KEM-768` (`ml-kem` 0.3.8)
//!   with FIPS 203 §7.2 encapsulation-key validation and randomness supplied
//!   exclusively by [`crate::keys::fill_random`].
//! - **Hybrid Combiner & Mutual Confirmation:**
//!   - `transcript_hash = SHA-512("pk-opaque-pq-transcript-v1" || lp(account_id) || canonical(kdf_params) || lp(ke1) || lp(mlkem_ek) || lp(ke2) || lp(mlkem_ct) || lp(ke3))`
//!     where `lp(x) = u16_be(x.len()) || x`.
//!   - `prk = HKDF-SHA-512-Extract(salt = transcript_hash, ikm = opaque_session_key (64 B) || mlkem_ss (32 B))`
//!   - `combined_session_key (32 B) = HKDF-SHA-512-Expand(prk, "pk-opaque-pq-session-v1" || transcript_hash, 32)`
//!   - `client_confirm_key (64 B)   = HKDF-SHA-512-Expand(prk, "pk-opaque-pq-c2s-confirm-v1" || transcript_hash, 64)`
//!   - `server_confirm_key (64 B)   = HKDF-SHA-512-Expand(prk, "pk-opaque-pq-s2c-confirm-v1" || transcript_hash, 64)`
//!   - `client_confirm (64 B)       = HMAC-SHA-512(client_confirm_key, transcript_hash)`
//!   - `server_confirm (64 B)       = HMAC-SHA-512(server_confirm_key, transcript_hash)`
//!
//! # Identity & Context Binding
//!
//! - `account_id` (`1..=255` UTF-8 bytes) is bound in four places:
//!   1. OPAQUE `credential_identifier` (per-account OPRF key derivation),
//!   2. OPAQUE `Identifiers::client` (Envelope AAD and TripleDH transcript),
//!   3. [`OpaqueServerRecord`] (verified against `HybridLoginStart::account_id`),
//!   4. Outer hybrid `transcript_hash`.
//! - Fixed server identity [`OPAQUE_SERVER_IDENTITY`] (`"pk-server-v1"`) is
//!   bound in OPAQUE `Identifiers::server` during registration and login.
//! - Versioned OPAQUE login context (`37 B`):
//!   `"pk-opaque-pq-context-v1" (23 B) || 0x01 (1 B) || canonical(kdf_params) (13 B)`
//!   is bound into OPAQUE TripleDH on both client and server.
//!
//! # Key-Release Invariant
//!
//! Every protocol state is consumed by value (single-use). Neither party can
//! obtain [`HybridSessionKey`] (nor the client [`OpaqueExportKey`] during
//! login) until the peer's confirmation MAC (`client_confirm` on the server,
//! `server_confirm` on the client) has been verified in constant time.
//!
//! # Server Setup Custody Warning
//!
//! [`OpaqueServerSetup`] holds the server's long-term OPAQUE OPRF seed, static
//! Ristretto255 private key, dummy client public key, and fake-parameter PRF
//! secret. **Losing or rotating [`OpaqueServerSetup`] breaks login for every
//! existing registered account.** Store its serialized bytes strictly in a
//! durable secret manager / KMS.

mod backend;

use core::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac as HmacMac};
use ml_kem::ml_kem_768::{
    Ciphertext as MlKem768Ciphertext, DecapsulationKey as MlKem768DecapsulationKey,
    EncapsulationKey as MlKem768EncapsulationKey,
};
use ml_kem::{Decapsulate as _, KeyExport as _};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use self::backend::{
    BackendClientLogin, BackendClientRegistration, BackendServerLogin, BackendServerRecord,
    BackendServerSetup, FallibleRng, validate_ke1, validate_ke2, validate_ke3,
    validate_registration_request, validate_registration_response, validate_registration_upload,
};
use crate::envelope::{
    decode_canonical_array_len, decode_canonical_bytes, decode_canonical_str, decode_canonical_u8,
};
use crate::error::CryptoError;
use crate::keys::{KEY_LEN, SecretBytes, SecretVec, fill_random};
use crate::password::{KDF_PARAMS_ENCODED_LEN, KdfParams, MasterPassword};
use crate::wraps::{MAX_IDENTIFIER_LEN, OpaqueExportKey};

/// Wire format and protocol version for all v1 hybrid OPAQUE + ML-KEM-768
/// messages and stored records.
pub const OPAQUE_PROTOCOL_VERSION_V1: u8 = 1;

/// Fixed server identity bound into OPAQUE `Identifiers::server` for v1.
pub const OPAQUE_SERVER_IDENTITY: &str = "pk-server-v1";

/// Domain prefix for the OPAQUE TripleDH login `context` string.
pub const OPAQUE_LOGIN_CONTEXT_DOMAIN: &str = "pk-opaque-pq-context-v1";

/// Domain prefix for the outer hybrid login `transcript_hash`.
pub const OPAQUE_TRANSCRIPT_DOMAIN: &str = "pk-opaque-pq-transcript-v1";

/// HKDF-SHA-512 info prefix for deriving [`HybridSessionKey`] (`32` bytes).
pub const OPAQUE_SESSION_KEY_INFO_DOMAIN: &str = "pk-opaque-pq-session-v1";

/// HKDF-SHA-512 info prefix for deriving `client_confirm_key` (`64` bytes).
pub const OPAQUE_C2S_CONFIRM_INFO_DOMAIN: &str = "pk-opaque-pq-c2s-confirm-v1";

/// HKDF-SHA-512 info prefix for deriving `server_confirm_key` (`64` bytes).
pub const OPAQUE_S2C_CONFIRM_INFO_DOMAIN: &str = "pk-opaque-pq-s2c-confirm-v1";

/// Domain prefix for the HMAC-SHA-512 PRF selecting stable fake [`KdfParams`].
pub const OPAQUE_FAKE_KDF_PARAMS_DOMAIN: &str = "pk-opaque-fake-kdf-params-v1";

/// Exact byte length of an ML-KEM-768 encapsulation key (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;

/// Exact byte length of an ML-KEM-768 ciphertext (FIPS 203).
pub const MLKEM768_CT_LEN: usize = 1088;

/// Exact byte length of an ML-KEM-768 shared secret (FIPS 203).
pub const MLKEM768_SS_LEN: usize = 32;

/// Exact byte length of an OPAQUE Ristretto255 `RegistrationRequest`.
pub const OPAQUE_REG_REQUEST_LEN: usize = 32;

/// Exact byte length of an OPAQUE Ristretto255 `RegistrationResponse`.
pub const OPAQUE_REG_RESPONSE_LEN: usize = 64;

/// Exact byte length of an OPAQUE Ristretto255-SHA512 `RegistrationUpload` /
/// `ServerRegistration` password file.
pub const OPAQUE_REG_UPLOAD_LEN: usize = 192;

/// Exact byte length of an OPAQUE Ristretto255-SHA512 `CredentialRequest` (`KE1`).
pub const OPAQUE_KE1_LEN: usize = 96;

/// Exact byte length of an OPAQUE Ristretto255-SHA512 `CredentialResponse` (`KE2`).
pub const OPAQUE_KE2_LEN: usize = 320;

/// Exact byte length of an OPAQUE Ristretto255-SHA512 `CredentialFinalization` (`KE3`).
pub const OPAQUE_KE3_LEN: usize = 64;

/// Exact byte length of serialized `opaque-ke` `ServerSetup` for Ristretto255-SHA512
/// (`oprf_seed (64 B) || server_s_sk (32 B) || dummy_pk (32 B)`).
pub const OPAQUE_SERVER_SETUP_RAW_LEN: usize = 128;

/// Exact byte length of the server-only secret key used to derive stable fake
/// [`KdfParams`] for unknown accounts.
pub const OPAQUE_FAKE_PARAMS_SECRET_LEN: usize = 32;

/// Exact byte length of the combined hybrid session key ([`HybridSessionKey`]).
pub const HYBRID_SESSION_KEY_LEN: usize = KEY_LEN;

/// Exact byte length of `client_confirm_key` and `server_confirm_key`.
pub const HYBRID_CONFIRM_KEY_LEN: usize = 64;

/// Exact byte length of `client_confirm` and `server_confirm` HMAC-SHA-512 tags.
pub const HYBRID_CONFIRM_MAC_LEN: usize = 64;

/// Exact byte length of `transcript_hash` (SHA-512).
pub const HYBRID_TRANSCRIPT_HASH_LEN: usize = 64;

/// Exact byte length of OPAQUE Ristretto255-SHA512 inner `session_key`.
const OPAQUE_SESSION_KEY_LEN: usize = 64;

/// Exact byte length of combined HKDF IKM (`opaque_session_key (64 B) || mlkem_ss (32 B)`).
const HYBRID_COMBINER_IKM_LEN: usize = OPAQUE_SESSION_KEY_LEN + MLKEM768_SS_LEN;

/// Exact byte length of ML-KEM-768 keygen seed (`d (32 B) || z (32 B)`).
const MLKEM768_SEED_LEN: usize = 64;

/// Exact byte length of ML-KEM-768 encapsulation randomness `m`.
const MLKEM768_ENCAPS_RND_LEN: usize = 32;

/// Exact byte length of the OPAQUE login `context`:
/// `"pk-opaque-pq-context-v1" (23 B) || 0x01 (1 B) || canonical(kdf_params) (13 B)`.
const OPAQUE_LOGIN_CONTEXT_LEN: usize =
    OPAQUE_LOGIN_CONTEXT_DOMAIN.len() + 1 + KDF_PARAMS_ENCODED_LEN;

/// Exact encoded byte length of [`OpaqueServerSetup`] CBOR v1:
/// `array(3) [1] + u8(1) [1] + bstr(128) [2+128] + bstr(32) [2+32] = 166`.
const OPAQUE_SERVER_SETUP_WIRE_LEN: usize =
    1 + 1 + 2 + OPAQUE_SERVER_SETUP_RAW_LEN + 2 + OPAQUE_FAKE_PARAMS_SECRET_LEN;

/// Maximum encoded CBOR overhead for [`OpaqueServerRecord`] and
/// [`HybridRegistrationFinish`] on top of `account_id.len()`:
/// `array(4) [1] + u8(1) [1] + tstr_head [<=2] + bstr(13) [1+13] + bstr(192) [2+192] = 212`.
const OPAQUE_RECORD_MAX_OVERHEAD: usize =
    1 + 1 + 2 + 1 + KDF_PARAMS_ENCODED_LEN + 2 + OPAQUE_REG_UPLOAD_LEN;

/// Threshold (`64 / 256 = 25%`) below which [`OpaqueServerSetup::fake_kdf_params`]
/// selects [`KdfParams::CONSTRAINED`] instead of [`KdfParams::DEFAULT`].
const FAKE_CONSTRAINED_THRESHOLD: u8 = 64;

// ---------------------------------------------------------------------------
// Combined session key & transcript/HKDF/MAC helpers
// ---------------------------------------------------------------------------

/// 256-bit combined post-quantum + classical login session key released ONLY
/// after mutual key confirmation succeeds.
///
/// Zeroizes on drop, omits `Clone` and `Display`, redacts `Debug`, compares in
/// constant time, and has no public constructor from arbitrary bytes.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridSessionKey {
    inner: SecretBytes<HYBRID_SESSION_KEY_LEN>,
}

impl HybridSessionKey {
    const fn from_secret_bytes(inner: SecretBytes<HYBRID_SESSION_KEY_LEN>) -> Self {
        Self { inner }
    }

    /// Borrow the underlying 32-byte combined session key explicitly.
    #[must_use]
    pub const fn expose(&self) -> &[u8; HYBRID_SESSION_KEY_LEN] {
        self.inner.expose()
    }
}

impl fmt::Debug for HybridSessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridSessionKey([REDACTED])")
    }
}

impl PartialEq for HybridSessionKey {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for HybridSessionKey {}

/// Streaming SHA-512 transcript hasher shared identically by client and server.
struct TranscriptHasher {
    hasher: Sha512,
}

impl TranscriptHasher {
    fn new(
        account_id: &str,
        kdf_params: KdfParams,
        ke1: &[u8; OPAQUE_KE1_LEN],
        mlkem_ek: &[u8; MLKEM768_EK_LEN],
    ) -> Result<Self, CryptoError> {
        let mut hasher = Sha512::new();
        hasher.update(OPAQUE_TRANSCRIPT_DOMAIN.as_bytes());
        update_len_prefixed(&mut hasher, account_id.as_bytes())?;
        hasher.update(kdf_params.to_bytes());
        update_len_prefixed(&mut hasher, ke1)?;
        update_len_prefixed(&mut hasher, mlkem_ek)?;
        Ok(Self { hasher })
    }

    fn update_server_response(
        &mut self,
        ke2: &[u8; OPAQUE_KE2_LEN],
        mlkem_ct: &[u8; MLKEM768_CT_LEN],
    ) -> Result<(), CryptoError> {
        update_len_prefixed(&mut self.hasher, ke2)?;
        update_len_prefixed(&mut self.hasher, mlkem_ct)?;
        Ok(())
    }

    fn finalize_with_ke3(
        &mut self,
        ke3: &[u8; OPAQUE_KE3_LEN],
    ) -> Result<[u8; HYBRID_TRANSCRIPT_HASH_LEN], CryptoError> {
        update_len_prefixed(&mut self.hasher, ke3)?;
        let digest = self.hasher.finalize_reset();
        let mut out = [0u8; HYBRID_TRANSCRIPT_HASH_LEN];
        out.copy_from_slice(digest.as_slice());
        Ok(out)
    }
}

impl Drop for TranscriptHasher {
    fn drop(&mut self) {
        self.hasher.reset();
    }
}

impl ZeroizeOnDrop for TranscriptHasher {}

struct HybridDerivedKeys {
    session_key: HybridSessionKey,
    client_confirm_key: SecretBytes<HYBRID_CONFIRM_KEY_LEN>,
    server_confirm_key: SecretBytes<HYBRID_CONFIRM_KEY_LEN>,
}

fn derive_hybrid_keys(
    opaque_session_key: &SecretBytes<OPAQUE_SESSION_KEY_LEN>,
    mlkem_ss: &SecretBytes<MLKEM768_SS_LEN>,
    transcript_hash: &[u8; HYBRID_TRANSCRIPT_HASH_LEN],
) -> Result<HybridDerivedKeys, CryptoError> {
    let mut ikm =
        SecretBytes::<HYBRID_COMBINER_IKM_LEN>::from_array([0u8; HYBRID_COMBINER_IKM_LEN]);
    ikm.expose_mut()[..OPAQUE_SESSION_KEY_LEN].copy_from_slice(opaque_session_key.expose());
    ikm.expose_mut()[OPAQUE_SESSION_KEY_LEN..].copy_from_slice(mlkem_ss.expose());

    let (mut prk, hkdf) = Hkdf::<Sha512>::extract(Some(transcript_hash.as_slice()), ikm.expose());

    let mut session_raw =
        SecretBytes::<HYBRID_SESSION_KEY_LEN>::from_array([0u8; HYBRID_SESSION_KEY_LEN]);
    let mut client_confirm_key =
        SecretBytes::<HYBRID_CONFIRM_KEY_LEN>::from_array([0u8; HYBRID_CONFIRM_KEY_LEN]);
    let mut server_confirm_key =
        SecretBytes::<HYBRID_CONFIRM_KEY_LEN>::from_array([0u8; HYBRID_CONFIRM_KEY_LEN]);

    let expand_res = (|| {
        hkdf.expand_multi_info(
            &[
                OPAQUE_SESSION_KEY_INFO_DOMAIN.as_bytes(),
                transcript_hash.as_slice(),
            ],
            session_raw.expose_mut(),
        )?;
        hkdf.expand_multi_info(
            &[
                OPAQUE_C2S_CONFIRM_INFO_DOMAIN.as_bytes(),
                transcript_hash.as_slice(),
            ],
            client_confirm_key.expose_mut(),
        )?;
        hkdf.expand_multi_info(
            &[
                OPAQUE_S2C_CONFIRM_INFO_DOMAIN.as_bytes(),
                transcript_hash.as_slice(),
            ],
            server_confirm_key.expose_mut(),
        )?;
        Ok::<(), hkdf::InvalidLength>(())
    })();

    prk.zeroize();
    expand_res.map_err(|_| CryptoError::KeyDerivationFailed)?;

    Ok(HybridDerivedKeys {
        session_key: HybridSessionKey::from_secret_bytes(session_raw),
        client_confirm_key,
        server_confirm_key,
    })
}

fn compute_confirm_mac(
    key: &SecretBytes<HYBRID_CONFIRM_KEY_LEN>,
    transcript_hash: &[u8; HYBRID_TRANSCRIPT_HASH_LEN],
) -> Result<[u8; HYBRID_CONFIRM_MAC_LEN], CryptoError> {
    let mut mac = <Hmac<Sha512> as HmacKeyInit>::new_from_slice(key.expose())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(transcript_hash);
    let tag = mac.finalize().into_bytes();
    let mut out = [0u8; HYBRID_CONFIRM_MAC_LEN];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

fn build_opaque_login_context(kdf_params: KdfParams) -> [u8; OPAQUE_LOGIN_CONTEXT_LEN] {
    let mut ctx = [0u8; OPAQUE_LOGIN_CONTEXT_LEN];
    let domain = OPAQUE_LOGIN_CONTEXT_DOMAIN.as_bytes();
    ctx[..domain.len()].copy_from_slice(domain);
    ctx[domain.len()] = OPAQUE_PROTOCOL_VERSION_V1;
    ctx[domain.len() + 1..].copy_from_slice(&kdf_params.to_bytes());
    ctx
}

fn validate_account_id(account_id: &str) -> Result<(), CryptoError> {
    if account_id.is_empty() {
        return Err(CryptoError::InvalidContext("account_id must not be empty"));
    }
    if account_id.len() > MAX_IDENTIFIER_LEN {
        return Err(CryptoError::InvalidContext(
            "account_id exceeds 255 UTF-8 bytes",
        ));
    }
    Ok(())
}

fn update_len_prefixed(hasher: &mut Sha512, bytes: &[u8]) -> Result<(), CryptoError> {
    let len = u16::try_from(bytes.len()).map_err(|_| CryptoError::KeyDerivationFailed)?;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

// ---------------------------------------------------------------------------
// Long-term server setup & stored per-account server record
// ---------------------------------------------------------------------------

/// Long-term server setup for hybrid OPAQUE + ML-KEM-768 authentication.
///
/// # Security Warning — Secret-Equivalent & Irreplaceable
///
/// `OpaqueServerSetup` holds the server's OPAQUE `oprf_seed`, static
/// Ristretto255 private key, dummy client public key, and the 32-byte
/// `fake_params_secret` used to derive stable fake [`KdfParams`] for unknown
/// accounts. **Losing or changing `OpaqueServerSetup` breaks login for every
/// registered account.** Persist its serialized bytes ([`Self::to_bytes`])
/// inside an encrypted secret store / KMS with strict access controls.
///
/// Zeroizes on drop, omits `Clone` and `Display`, and redacts `Debug`.
pub struct OpaqueServerSetup {
    inner: BackendServerSetup,
    fake_params_secret: SecretBytes<OPAQUE_FAKE_PARAMS_SECRET_LEN>,
}

impl ZeroizeOnDrop for OpaqueServerSetup {}

impl OpaqueServerSetup {
    /// Generate a fresh long-term server setup using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        Self::generate_with_rng(fill_random)
    }

    fn generate_with_rng<F>(fill: F) -> Result<Self, CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        let mut rng = FallibleRng::new(fill);
        let mut fake_params_secret = SecretBytes::<OPAQUE_FAKE_PARAMS_SECRET_LEN>::from_array(
            [0u8; OPAQUE_FAKE_PARAMS_SECRET_LEN],
        );
        rng.fill_checked(fake_params_secret.expose_mut())?;
        let inner = BackendServerSetup::generate(&mut rng)?;
        Ok(Self {
            inner,
            fake_params_secret,
        })
    }

    /// Encode this long-term server setup into a versioned, zeroizing,
    /// deterministic RFC 8949 CBOR v1 secret buffer:
    /// `CBOR([1u8, opaque_server_setup (128 B), fake_params_secret (32 B)])`.
    ///
    /// The buffer is pre-reserved at exact capacity (`166` bytes) so it never
    /// reallocates and leaves an unwiped copy behind.
    #[must_use]
    pub fn to_bytes(&self) -> SecretVec {
        let raw_setup = self.inner.serialize();
        let mut buf = Zeroizing::new(Vec::with_capacity(OPAQUE_SERVER_SETUP_WIRE_LEN));
        {
            let mut encoder = minicbor::Encoder::new(&mut *buf);
            let _ = encoder.array(3);
            let _ = encoder.u8(OPAQUE_PROTOCOL_VERSION_V1);
            let _ = encoder.bytes(raw_setup.expose());
            let _ = encoder.bytes(self.fake_params_secret.expose());
        }
        let bytes = core::mem::take(&mut *buf);
        SecretVec::new(bytes)
    }

    /// Strictly decode a deterministic CBOR v1 [`OpaqueServerSetup`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut d = begin_versioned_record(bytes, 3, "server setup")?;

        let raw_setup_slice = decode_record_bytes(&mut d)?;
        let raw_setup = SecretBytes::<OPAQUE_SERVER_SETUP_RAW_LEN>::try_from_slice(raw_setup_slice)
            .map_err(|_| {
                CryptoError::MalformedRecord("opaque server setup must be exactly 128 bytes")
            })?;

        let fake_secret_slice = decode_record_bytes(&mut d)?;
        let fake_params_secret =
            SecretBytes::<OPAQUE_FAKE_PARAMS_SECRET_LEN>::try_from_slice(fake_secret_slice)
                .map_err(|_| {
                    CryptoError::MalformedRecord("fake params secret must be exactly 32 bytes")
                })?;

        ensure_no_trailing_bytes(&d, bytes.len())?;

        let inner = BackendServerSetup::deserialize(raw_setup.expose())?;
        Ok(Self {
            inner,
            fake_params_secret,
        })
    }

    /// Deterministically derive stable, plausible fake [`KdfParams`] for an
    /// unknown `account_id` from this setup's `fake_params_secret`.
    ///
    /// Selects [`KdfParams::CONSTRAINED`] with probability `25%` (`tag[0] < 64`)
    /// and [`KdfParams::DEFAULT`] with probability `75%` (`tag[0] >= 64`),
    /// using `HMAC-SHA-512(fake_params_secret, "pk-opaque-fake-kdf-params-v1" || 0x01 || u16_be(|account_id|) || account_id)`.
    ///
    /// Returning both standard profiles prevents observing the constrained
    /// profile from acting as a 100%-certain account-existence oracle. Residual
    /// leaks remain if real accounts use custom non-profile KDF parameters or
    /// if the deployment's real constrained-profile share differs from 25%.
    pub fn fake_kdf_params(&self, account_id: &str) -> Result<KdfParams, CryptoError> {
        validate_account_id(account_id)?;
        let id_len = u16::try_from(account_id.len())
            .map_err(|_| CryptoError::InvalidContext("account_id exceeds 255 UTF-8 bytes"))?;
        let mut mac =
            <Hmac<Sha512> as HmacKeyInit>::new_from_slice(self.fake_params_secret.expose())
                .map_err(|_| CryptoError::KeyDerivationFailed)?;
        mac.update(OPAQUE_FAKE_KDF_PARAMS_DOMAIN.as_bytes());
        mac.update(&[OPAQUE_PROTOCOL_VERSION_V1]);
        mac.update(&id_len.to_be_bytes());
        mac.update(account_id.as_bytes());
        let mut tag = mac.finalize().into_bytes();
        let selector = tag[0];
        tag.zeroize();

        if selector < FAKE_CONSTRAINED_THRESHOLD {
            Ok(KdfParams::CONSTRAINED)
        } else {
            Ok(KdfParams::DEFAULT)
        }
    }

    /// Resolve the [`KdfParams`] to advertise before login for `account_id`,
    /// running [`Self::fake_kdf_params`] unconditionally on both real and
    /// unknown-account paths so neither branch skips the PRF work.
    pub fn login_kdf_params(
        &self,
        record: Option<&OpaqueServerRecord>,
        account_id: &str,
    ) -> Result<KdfParams, CryptoError> {
        let fake = self.fake_kdf_params(account_id)?;
        match record {
            Some(rec) => {
                let matches = bool::from(rec.account_id.as_bytes().ct_eq(account_id.as_bytes()));
                if !matches {
                    return Err(CryptoError::AuthenticationFailed);
                }
                Ok(rec.kdf_params)
            }
            None => Ok(fake),
        }
    }

    /// Server step 1 of OPAQUE registration: evaluate the client's blinded
    /// registration request under the per-account OPRF key derived from
    /// `request.account_id`.
    pub fn register_start(
        &self,
        request: &HybridRegistrationStart,
    ) -> Result<HybridRegistrationResponse, CryptoError> {
        validate_account_id(&request.account_id)?;
        request.kdf_params.validate()?;

        let registration_response = self
            .inner
            .register_start(&request.account_id, &request.registration_request)?;

        Ok(HybridRegistrationResponse {
            registration_response,
        })
    }

    /// Server step 1 of hybrid `OPAQUE + ML-KEM-768` login.
    ///
    /// Pass `Some(record)` for a registered account or `None` for an unknown
    /// account. Both paths execute the same fake-parameter PRF, verify
    /// `request.kdf_params` against the expected parameters (failing identically
    /// with [`CryptoError::AuthenticationFailed`] on mismatch), run OPAQUE
    /// `ServerLogin::start`, and encapsulate a fresh `ML-KEM-768` shared secret
    /// to `request.mlkem_ek`.
    pub fn login_start(
        &self,
        record: Option<&OpaqueServerRecord>,
        request: &HybridLoginStart,
    ) -> Result<(ServerLoginStarted, HybridLoginResponse), CryptoError> {
        self.login_start_with_rng(record, request, fill_random)
    }

    fn login_start_with_rng<F>(
        &self,
        record: Option<&OpaqueServerRecord>,
        request: &HybridLoginStart,
        fill: F,
    ) -> Result<(ServerLoginStarted, HybridLoginResponse), CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        validate_account_id(&request.account_id)?;
        request.kdf_params.validate()?;

        // Compute fake_kdf unconditionally so both real and unknown paths do
        // the same PRF work and check `kdf_params` at the exact same point.
        let fake_kdf = self.fake_kdf_params(&request.account_id)?;
        let (expected_kdf, backend_record, account_matches) = match record {
            Some(rec) => (
                rec.kdf_params,
                Some(&rec.registration),
                bool::from(
                    rec.account_id
                        .as_bytes()
                        .ct_eq(request.account_id.as_bytes()),
                ),
            ),
            None => (fake_kdf, None, true),
        };
        let kdf_matches = bool::from(
            request
                .kdf_params
                .to_bytes()
                .ct_eq(&expected_kdf.to_bytes()),
        );
        if !(account_matches && kdf_matches) {
            return Err(CryptoError::AuthenticationFailed);
        }

        // Validate the ML-KEM-768 encapsulation key (FIPS 203 §7.2 modulus check).
        let mlkem_ek =
            MlKem768EncapsulationKey::new(&(*request.mlkem_ek).into()).map_err(|_| {
                CryptoError::InvalidPublicKey(
                    "ML-KEM-768 encapsulation key failed FIPS 203 modulus check",
                )
            })?;

        let login_ctx = build_opaque_login_context(request.kdf_params);
        let mut rng = FallibleRng::new(fill);
        let (opaque_state, ke2) = self.inner.login_start(
            &mut rng,
            backend_record,
            &request.account_id,
            &login_ctx,
            &request.ke1,
        )?;

        let mut encaps_rnd =
            SecretBytes::<MLKEM768_ENCAPS_RND_LEN>::from_array([0u8; MLKEM768_ENCAPS_RND_LEN]);
        rng.fill_checked(encaps_rnd.expose_mut())?;
        let (ct_raw, mut ss_raw) = mlkem_ek.encapsulate_deterministic(encaps_rnd.expose().into());

        let mut mlkem_ct = Box::new([0u8; MLKEM768_CT_LEN]);
        mlkem_ct.copy_from_slice(ct_raw.as_slice());

        let mut mlkem_ss = SecretBytes::<MLKEM768_SS_LEN>::from_array([0u8; MLKEM768_SS_LEN]);
        mlkem_ss.expose_mut().copy_from_slice(ss_raw.as_slice());
        ss_raw.zeroize();

        let mut transcript = TranscriptHasher::new(
            &request.account_id,
            request.kdf_params,
            &request.ke1,
            &request.mlkem_ek,
        )?;
        transcript.update_server_response(&ke2, &mlkem_ct)?;

        let state = ServerLoginStarted {
            opaque_state,
            mlkem_ss,
            account_id: request.account_id.clone(),
            kdf_params: request.kdf_params,
            transcript,
        };
        let response = HybridLoginResponse { ke2, mlkem_ct };
        Ok((state, response))
    }
}

impl fmt::Debug for OpaqueServerSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueServerSetup([REDACTED])")
    }
}

impl PartialEq for OpaqueServerSetup {
    fn eq(&self, other: &Self) -> bool {
        self.inner.ct_eq(&other.inner) && (self.fake_params_secret == other.fake_params_secret)
    }
}

impl Eq for OpaqueServerSetup {}

/// Versioned per-account server registration record carrying `account_id`,
/// registered [`KdfParams`], and the OPAQUE password file (`ServerRegistration`).
///
/// Contains password-hash-equivalent cryptographic material (`masking_key` and
/// sealed OPAQUE envelope). Zeroizes on drop, omits `Clone` and `Display`, and
/// redacts `Debug`.
pub struct OpaqueServerRecord {
    account_id: String,
    kdf_params: KdfParams,
    registration: BackendServerRecord,
}

impl ZeroizeOnDrop for OpaqueServerRecord {}

impl OpaqueServerRecord {
    /// Server step 2 of registration: validate and finalize the client's
    /// [`HybridRegistrationFinish`] into a storable [`OpaqueServerRecord`].
    pub fn finish_registration(finish: &HybridRegistrationFinish) -> Result<Self, CryptoError> {
        validate_account_id(&finish.account_id)?;
        finish.kdf_params.validate()?;

        let registration =
            BackendServerRecord::finish_registration(finish.registration_upload.expose())?;

        Ok(Self {
            account_id: finish.account_id.clone(),
            kdf_params: finish.kdf_params,
            registration,
        })
    }

    /// Account identifier bound to this record.
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Registered Argon2id [`KdfParams`] for this account.
    #[must_use]
    pub const fn kdf_params(&self) -> KdfParams {
        self.kdf_params
    }

    /// Encode this record into a versioned, zeroizing, deterministic RFC 8949
    /// CBOR v1 buffer:
    /// `CBOR([1u8, account_id, canonical_kdf_params (13 B), password_file (192 B)])`.
    ///
    /// Pre-reserved at full size so it never reallocates.
    #[must_use]
    pub fn to_bytes(&self) -> SecretVec {
        let pw_file = self.registration.serialize();
        encode_account_kdf_upload_record(&self.account_id, self.kdf_params, pw_file.expose())
    }

    /// Strictly decode a deterministic CBOR v1 [`OpaqueServerRecord`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (account_id, kdf_params, upload_bytes) =
            decode_account_kdf_upload_record(bytes, "opaque server record")?;
        let registration = BackendServerRecord::deserialize(upload_bytes.expose())?;

        Ok(Self {
            account_id,
            kdf_params,
            registration,
        })
    }
}

impl fmt::Debug for OpaqueServerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueServerRecord([REDACTED])")
    }
}

impl PartialEq for OpaqueServerRecord {
    fn eq(&self, other: &Self) -> bool {
        self.account_id == other.account_id
            && self.kdf_params == other.kdf_params
            && self.registration.ct_eq(&other.registration)
    }
}

impl Eq for OpaqueServerRecord {}

// ---------------------------------------------------------------------------
// Registration state machine & wire messages
// ---------------------------------------------------------------------------

/// Client registration request (Msg R1, Client -> Server).
///
/// Deterministic RFC 8949 CBOR v1 wire format:
/// `CBOR([1u8, account_id, canonical_kdf_params (13 B), registration_request (32 B)])`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridRegistrationStart {
    account_id: String,
    kdf_params: KdfParams,
    registration_request: [u8; OPAQUE_REG_REQUEST_LEN],
}

impl HybridRegistrationStart {
    /// Account identifier (`1..=255` UTF-8 bytes).
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Validated Argon2id [`KdfParams`] requested for this account.
    #[must_use]
    pub const fn kdf_params(&self) -> KdfParams {
        self.kdf_params
    }

    /// Encode into deterministic RFC 8949 CBOR v1 wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let kdf_bytes = self.kdf_params.to_bytes();
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(
            8 + self.account_id.len() + KDF_PARAMS_ENCODED_LEN + OPAQUE_REG_REQUEST_LEN,
        ));
        let _ = encoder.array(4);
        let _ = encoder.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = encoder.str(&self.account_id);
        let _ = encoder.bytes(&kdf_bytes);
        let _ = encoder.bytes(&self.registration_request);
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR v1 [`HybridRegistrationStart`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut d = begin_versioned_record(bytes, 4, "registration start")?;

        let account_id = decode_account_id_field(&mut d)?;
        let kdf_params = decode_kdf_params_field(&mut d)?;
        let req_slice = decode_record_bytes(&mut d)?;
        let registration_request: [u8; OPAQUE_REG_REQUEST_LEN] =
            req_slice.try_into().map_err(|_| {
                CryptoError::MalformedRecord("registration_request must be exactly 32 bytes")
            })?;

        ensure_no_trailing_bytes(&d, bytes.len())?;
        validate_registration_request(&registration_request)?;

        Ok(Self {
            account_id: account_id.to_owned(),
            kdf_params,
            registration_request,
        })
    }
}

/// Server registration response (Msg R2, Server -> Client).
///
/// Deterministic RFC 8949 CBOR v1 wire format:
/// `CBOR([1u8, registration_response (64 B)])`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridRegistrationResponse {
    registration_response: [u8; OPAQUE_REG_RESPONSE_LEN],
}

impl HybridRegistrationResponse {
    /// Encode into deterministic RFC 8949 CBOR v1 wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(4 + OPAQUE_REG_RESPONSE_LEN));
        let _ = encoder.array(2);
        let _ = encoder.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = encoder.bytes(&self.registration_response);
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR v1 [`HybridRegistrationResponse`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut d = begin_versioned_record(bytes, 2, "registration response")?;
        let resp_slice = decode_record_bytes(&mut d)?;
        let registration_response: [u8; OPAQUE_REG_RESPONSE_LEN] =
            resp_slice.try_into().map_err(|_| {
                CryptoError::MalformedRecord("registration_response must be exactly 64 bytes")
            })?;

        ensure_no_trailing_bytes(&d, bytes.len())?;
        validate_registration_response(&registration_response)?;

        Ok(Self {
            registration_response,
        })
    }
}

/// Client registration upload (Msg R3, Client -> Server).
///
/// Carries password-hash-equivalent OPAQUE `RegistrationUpload` bytes.
/// Zeroizes on drop, omits `Clone` and `Display`, and redacts `Debug`.
///
/// Deterministic RFC 8949 CBOR v1 wire format:
/// `CBOR([1u8, account_id, canonical_kdf_params (13 B), registration_upload (192 B)])`.
pub struct HybridRegistrationFinish {
    account_id: String,
    kdf_params: KdfParams,
    registration_upload: SecretBytes<OPAQUE_REG_UPLOAD_LEN>,
}

impl ZeroizeOnDrop for HybridRegistrationFinish {}

impl HybridRegistrationFinish {
    /// Account identifier bound to this registration upload.
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Validated Argon2id [`KdfParams`] used during registration.
    #[must_use]
    pub const fn kdf_params(&self) -> KdfParams {
        self.kdf_params
    }

    /// Encode into a zeroizing, deterministic RFC 8949 CBOR v1 buffer
    /// pre-reserved at full size so it never reallocates.
    #[must_use]
    pub fn to_bytes(&self) -> SecretVec {
        encode_account_kdf_upload_record(
            &self.account_id,
            self.kdf_params,
            self.registration_upload.expose(),
        )
    }

    /// Strictly decode a deterministic CBOR v1 [`HybridRegistrationFinish`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (account_id, kdf_params, registration_upload) =
            decode_account_kdf_upload_record(bytes, "registration finish")?;
        validate_registration_upload(registration_upload.expose())?;

        Ok(Self {
            account_id,
            kdf_params,
            registration_upload,
        })
    }
}

impl fmt::Debug for HybridRegistrationFinish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridRegistrationFinish([REDACTED])")
    }
}

impl PartialEq for HybridRegistrationFinish {
    fn eq(&self, other: &Self) -> bool {
        self.account_id == other.account_id
            && self.kdf_params == other.kdf_params
            && self.registration_upload == other.registration_upload
    }
}

impl Eq for HybridRegistrationFinish {}

/// Single-use client registration state created by [`Self::start`] and consumed
/// by value in [`Self::finish`].
///
/// Zeroizes on drop, omits `Clone` and `Display`, and redacts `Debug`.
pub struct ClientRegistrationStarted {
    opaque_state: BackendClientRegistration,
    account_id: String,
    kdf_params: KdfParams,
}

impl ZeroizeOnDrop for ClientRegistrationStarted {}

impl ClientRegistrationStarted {
    /// Client step 1 of registration: validate `account_id` and `kdf_params`
    /// and blind `password` into a [`HybridRegistrationStart`].
    ///
    /// The caller MUST supply the same [`MasterPassword`] to [`Self::finish`].
    pub fn start(
        account_id: &str,
        password: &MasterPassword,
        kdf_params: KdfParams,
    ) -> Result<(Self, HybridRegistrationStart), CryptoError> {
        Self::start_with_rng(account_id, password, kdf_params, fill_random)
    }

    fn start_with_rng<F>(
        account_id: &str,
        password: &MasterPassword,
        kdf_params: KdfParams,
        fill: F,
    ) -> Result<(Self, HybridRegistrationStart), CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        validate_account_id(account_id)?;
        kdf_params.validate()?;

        let mut rng = FallibleRng::new(fill);
        let (opaque_state, registration_request) =
            BackendClientRegistration::start(&mut rng, password.as_bytes())?;

        let state = Self {
            opaque_state,
            account_id: account_id.to_owned(),
            kdf_params,
        };
        let message = HybridRegistrationStart {
            account_id: account_id.to_owned(),
            kdf_params,
            registration_request,
        };
        Ok((state, message))
    }

    /// Client step 2 of registration (consumes `self`): unblind the server's
    /// response, run Argon2id KSF with `kdf_params`, and produce
    /// [`ClientRegistrationComplete`] carrying [`HybridRegistrationFinish`]
    /// and [`OpaqueExportKey`].
    pub fn finish(
        self,
        password: &MasterPassword,
        response: &HybridRegistrationResponse,
    ) -> Result<ClientRegistrationComplete, CryptoError> {
        self.finish_with_rng(password, response, fill_random)
    }

    fn finish_with_rng<F>(
        self,
        password: &MasterPassword,
        response: &HybridRegistrationResponse,
        fill: F,
    ) -> Result<ClientRegistrationComplete, CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        self.kdf_params.validate()?;
        let mut rng = FallibleRng::new(fill);
        let (registration_upload, export_raw) = self.opaque_state.finish(
            &mut rng,
            password.as_bytes(),
            &self.account_id,
            self.kdf_params,
            &response.registration_response,
        )?;

        Ok(ClientRegistrationComplete {
            finish: HybridRegistrationFinish {
                account_id: self.account_id,
                kdf_params: self.kdf_params,
                registration_upload,
            },
            export_key: OpaqueExportKey::from_secret_bytes(export_raw),
        })
    }
}

impl fmt::Debug for ClientRegistrationStarted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientRegistrationStarted([REDACTED])")
    }
}

/// Completed client registration output containing the upload message for the
/// server and the 64-byte [`OpaqueExportKey`] for sealing [`crate::AccountWrap`].
///
/// Zeroizes on drop, omits `Clone` and `Display`, and redacts `Debug`.
pub struct ClientRegistrationComplete {
    finish: HybridRegistrationFinish,
    export_key: OpaqueExportKey,
}

impl ZeroizeOnDrop for ClientRegistrationComplete {}

impl ClientRegistrationComplete {
    /// Borrow the [`HybridRegistrationFinish`] upload message to send to the server.
    #[must_use]
    pub const fn finish_message(&self) -> &HybridRegistrationFinish {
        &self.finish
    }

    /// Borrow the derived [`OpaqueExportKey`] to seal [`crate::AccountWrap`].
    #[must_use]
    pub const fn export_key(&self) -> &OpaqueExportKey {
        &self.export_key
    }

    /// Consume and return `(HybridRegistrationFinish, OpaqueExportKey)`.
    #[must_use]
    pub fn into_parts(self) -> (HybridRegistrationFinish, OpaqueExportKey) {
        (self.finish, self.export_key)
    }
}

impl fmt::Debug for ClientRegistrationComplete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientRegistrationComplete([REDACTED])")
    }
}

// ---------------------------------------------------------------------------
// Login state machine & wire messages
// ---------------------------------------------------------------------------

/// Hybrid login start message (Msg 1, Client -> Server).
///
/// Deterministic RFC 8949 CBOR v1 wire format:
/// `CBOR([1u8, account_id, canonical_kdf_params (13 B), ke1 (96 B), mlkem_ek (1,184 B)])`.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridLoginStart {
    account_id: String,
    kdf_params: KdfParams,
    ke1: [u8; OPAQUE_KE1_LEN],
    mlkem_ek: Box<[u8; MLKEM768_EK_LEN]>,
}

impl HybridLoginStart {
    /// Account identifier (`1..=255` UTF-8 bytes).
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Validated Argon2id [`KdfParams`] enforced by the client.
    #[must_use]
    pub const fn kdf_params(&self) -> KdfParams {
        self.kdf_params
    }

    /// Encode into deterministic RFC 8949 CBOR v1 wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let kdf_bytes = self.kdf_params.to_bytes();
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(
            16 + self.account_id.len() + KDF_PARAMS_ENCODED_LEN + OPAQUE_KE1_LEN + MLKEM768_EK_LEN,
        ));
        let _ = encoder.array(5);
        let _ = encoder.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = encoder.str(&self.account_id);
        let _ = encoder.bytes(&kdf_bytes);
        let _ = encoder.bytes(&self.ke1);
        let _ = encoder.bytes(self.mlkem_ek.as_slice());
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR v1 [`HybridLoginStart`].
    ///
    /// Enforces [`KdfParams`] floor/cap bounds, validates OPAQUE `ke1`, and
    /// runs the FIPS 203 §7.2 modulus check on `mlkem_ek`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut d = begin_versioned_record(bytes, 5, "login start")?;

        let account_id = decode_account_id_field(&mut d)?;
        let kdf_params = decode_kdf_params_field(&mut d)?;

        let ke1_slice = decode_record_bytes(&mut d)?;
        let ke1: [u8; OPAQUE_KE1_LEN] = ke1_slice
            .try_into()
            .map_err(|_| CryptoError::MalformedRecord("ke1 must be exactly 96 bytes"))?;

        let ek_slice = decode_record_bytes(&mut d)?;
        if ek_slice.len() != MLKEM768_EK_LEN {
            return Err(CryptoError::MalformedRecord(
                "mlkem_ek must be exactly 1184 bytes",
            ));
        }

        ensure_no_trailing_bytes(&d, bytes.len())?;
        validate_ke1(&ke1)?;

        let mut mlkem_ek = Box::new([0u8; MLKEM768_EK_LEN]);
        mlkem_ek.copy_from_slice(ek_slice);
        let _ = MlKem768EncapsulationKey::new(&(*mlkem_ek).into()).map_err(|_| {
            CryptoError::InvalidPublicKey(
                "ML-KEM-768 encapsulation key failed FIPS 203 modulus check",
            )
        })?;

        Ok(Self {
            account_id: account_id.to_owned(),
            kdf_params,
            ke1,
            mlkem_ek,
        })
    }
}

impl fmt::Debug for HybridLoginStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridLoginStart")
            .field("account_id", &self.account_id)
            .field("kdf_params", &self.kdf_params)
            .field("ke1_len", &OPAQUE_KE1_LEN)
            .field("mlkem_ek_len", &MLKEM768_EK_LEN)
            .finish()
    }
}

/// Hybrid login response message (Msg 2, Server -> Client).
///
/// Deterministic RFC 8949 CBOR v1 wire format:
/// `CBOR([1u8, ke2 (320 B), mlkem_ct (1,088 B)])`.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridLoginResponse {
    ke2: Box<[u8; OPAQUE_KE2_LEN]>,
    mlkem_ct: Box<[u8; MLKEM768_CT_LEN]>,
}

impl HybridLoginResponse {
    /// Encode into deterministic RFC 8949 CBOR v1 wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder =
            minicbor::Encoder::new(Vec::with_capacity(12 + OPAQUE_KE2_LEN + MLKEM768_CT_LEN));
        let _ = encoder.array(3);
        let _ = encoder.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = encoder.bytes(self.ke2.as_slice());
        let _ = encoder.bytes(self.mlkem_ct.as_slice());
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR v1 [`HybridLoginResponse`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut d = begin_versioned_record(bytes, 3, "login response")?;

        let ke2_slice = decode_record_bytes(&mut d)?;
        if ke2_slice.len() != OPAQUE_KE2_LEN {
            return Err(CryptoError::MalformedRecord(
                "ke2 must be exactly 320 bytes",
            ));
        }

        let ct_slice = decode_record_bytes(&mut d)?;
        if ct_slice.len() != MLKEM768_CT_LEN {
            return Err(CryptoError::MalformedRecord(
                "mlkem_ct must be exactly 1088 bytes",
            ));
        }

        ensure_no_trailing_bytes(&d, bytes.len())?;

        let mut ke2 = Box::new([0u8; OPAQUE_KE2_LEN]);
        ke2.copy_from_slice(ke2_slice);
        validate_ke2(&ke2)?;

        let mut mlkem_ct = Box::new([0u8; MLKEM768_CT_LEN]);
        mlkem_ct.copy_from_slice(ct_slice);

        Ok(Self { ke2, mlkem_ct })
    }
}

impl fmt::Debug for HybridLoginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridLoginResponse")
            .field("ke2_len", &OPAQUE_KE2_LEN)
            .field("mlkem_ct_len", &MLKEM768_CT_LEN)
            .finish()
    }
}

/// Hybrid login finish message (Msg 3, Client -> Server).
///
/// Deterministic RFC 8949 CBOR v1 wire format:
/// `CBOR([1u8, ke3 (64 B), client_confirm (64 B)])`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridLoginFinish {
    ke3: [u8; OPAQUE_KE3_LEN],
    client_confirm: [u8; HYBRID_CONFIRM_MAC_LEN],
}

impl HybridLoginFinish {
    /// Encode into deterministic RFC 8949 CBOR v1 wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(
            8 + OPAQUE_KE3_LEN + HYBRID_CONFIRM_MAC_LEN,
        ));
        let _ = encoder.array(3);
        let _ = encoder.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = encoder.bytes(&self.ke3);
        let _ = encoder.bytes(&self.client_confirm);
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR v1 [`HybridLoginFinish`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut d = begin_versioned_record(bytes, 3, "login finish")?;

        let ke3_slice = decode_record_bytes(&mut d)?;
        let ke3: [u8; OPAQUE_KE3_LEN] = ke3_slice
            .try_into()
            .map_err(|_| CryptoError::MalformedRecord("ke3 must be exactly 64 bytes"))?;

        let confirm_slice = decode_record_bytes(&mut d)?;
        let client_confirm: [u8; HYBRID_CONFIRM_MAC_LEN] = confirm_slice
            .try_into()
            .map_err(|_| CryptoError::MalformedRecord("client_confirm must be exactly 64 bytes"))?;

        ensure_no_trailing_bytes(&d, bytes.len())?;
        validate_ke3(&ke3)?;

        Ok(Self {
            ke3,
            client_confirm,
        })
    }
}

/// Server key-confirmation message (Msg 4, Server -> Client).
///
/// Deterministic RFC 8949 CBOR v1 wire format:
/// `CBOR([1u8, server_confirm (64 B)])`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridLoginConfirmed {
    server_confirm: [u8; HYBRID_CONFIRM_MAC_LEN],
}

impl HybridLoginConfirmed {
    /// Encode into deterministic RFC 8949 CBOR v1 wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = minicbor::Encoder::new(Vec::with_capacity(4 + HYBRID_CONFIRM_MAC_LEN));
        let _ = encoder.array(2);
        let _ = encoder.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = encoder.bytes(&self.server_confirm);
        encoder.into_writer()
    }

    /// Strictly decode a deterministic CBOR v1 [`HybridLoginConfirmed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut d = begin_versioned_record(bytes, 2, "login confirmed")?;

        let confirm_slice = decode_record_bytes(&mut d)?;
        let server_confirm: [u8; HYBRID_CONFIRM_MAC_LEN] = confirm_slice
            .try_into()
            .map_err(|_| CryptoError::MalformedRecord("server_confirm must be exactly 64 bytes"))?;

        ensure_no_trailing_bytes(&d, bytes.len())?;

        Ok(Self { server_confirm })
    }
}

/// Single-use client login state created by [`Self::start`] and consumed by
/// value in [`Self::finish`].
///
/// Zeroizes on drop, omits `Clone` and `Display`, and redacts `Debug`.
pub struct ClientLoginStarted {
    opaque_state: BackendClientLogin,
    mlkem_seed: SecretBytes<MLKEM768_SEED_LEN>,
    account_id: String,
    kdf_params: KdfParams,
    transcript: TranscriptHasher,
}

impl ZeroizeOnDrop for ClientLoginStarted {}

impl ClientLoginStarted {
    /// Client step 1 of hybrid login: enforce `account_id` and `kdf_params`
    /// bounds before doing any work, generate an ephemeral `ML-KEM-768`
    /// keypair and OPAQUE `KE1`, and return `(ClientLoginStarted, HybridLoginStart)`.
    ///
    /// The caller MUST supply the same [`MasterPassword`] to [`Self::finish`].
    pub fn start(
        account_id: &str,
        password: &MasterPassword,
        kdf_params: KdfParams,
    ) -> Result<(Self, HybridLoginStart), CryptoError> {
        Self::start_with_rng(account_id, password, kdf_params, fill_random)
    }

    fn start_with_rng<F>(
        account_id: &str,
        password: &MasterPassword,
        kdf_params: KdfParams,
        fill: F,
    ) -> Result<(Self, HybridLoginStart), CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        validate_account_id(account_id)?;
        kdf_params.validate()?;

        let mut rng = FallibleRng::new(fill);

        let mut mlkem_seed = SecretBytes::<MLKEM768_SEED_LEN>::from_array([0u8; MLKEM768_SEED_LEN]);
        rng.fill_checked(mlkem_seed.expose_mut())?;
        let mlkem_dk = MlKem768DecapsulationKey::from_seed((*mlkem_seed.expose()).into());
        let ek_raw = mlkem_dk.encapsulation_key().to_bytes();
        let mut mlkem_ek = Box::new([0u8; MLKEM768_EK_LEN]);
        mlkem_ek.copy_from_slice(ek_raw.as_slice());

        let (opaque_state, ke1) = BackendClientLogin::start(&mut rng, password.as_bytes())?;
        let transcript = TranscriptHasher::new(account_id, kdf_params, &ke1, &mlkem_ek)?;

        let state = Self {
            opaque_state,
            mlkem_seed,
            account_id: account_id.to_owned(),
            kdf_params,
            transcript,
        };
        let message = HybridLoginStart {
            account_id: account_id.to_owned(),
            kdf_params,
            ke1,
            mlkem_ek,
        };
        Ok((state, message))
    }

    /// Client step 2 of hybrid login (consumes `self`): complete OPAQUE,
    /// decapsulate `response.mlkem_ct` (with FIPS 203 implicit rejection),
    /// derive the hybrid keys and `client_confirm`, and return
    /// `(ClientLoginAwaitingConfirm, HybridLoginFinish)`.
    ///
    /// Neither [`HybridSessionKey`] nor [`OpaqueExportKey`] is accessible
    /// until [`ClientLoginAwaitingConfirm::confirm`] verifies `server_confirm`.
    pub fn finish(
        self,
        password: &MasterPassword,
        response: &HybridLoginResponse,
    ) -> Result<(ClientLoginAwaitingConfirm, HybridLoginFinish), CryptoError> {
        self.finish_with_rng(password, response, fill_random)
    }

    fn finish_with_rng<F>(
        self,
        password: &MasterPassword,
        response: &HybridLoginResponse,
        fill: F,
    ) -> Result<(ClientLoginAwaitingConfirm, HybridLoginFinish), CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        self.kdf_params.validate()?;
        let login_ctx = build_opaque_login_context(self.kdf_params);

        let mut rng = FallibleRng::new(fill);
        let (ke3, opaque_session_key, export_raw) = self.opaque_state.finish(
            &mut rng,
            password.as_bytes(),
            &self.account_id,
            self.kdf_params,
            &login_ctx,
            &response.ke2,
        )?;

        // Decapsulate ML-KEM-768 ciphertext (FIPS 203 implicit rejection).
        let mlkem_dk = MlKem768DecapsulationKey::from_seed((*self.mlkem_seed.expose()).into());
        let ct_arr: MlKem768Ciphertext = (*response.mlkem_ct).into();
        let mut ss_raw = mlkem_dk.decapsulate(&ct_arr);
        let mut mlkem_ss = SecretBytes::<MLKEM768_SS_LEN>::from_array([0u8; MLKEM768_SS_LEN]);
        mlkem_ss.expose_mut().copy_from_slice(ss_raw.as_slice());
        ss_raw.zeroize();

        let mut transcript = self.transcript;
        transcript.update_server_response(&response.ke2, &response.mlkem_ct)?;
        let transcript_hash = transcript.finalize_with_ke3(&ke3)?;

        let derived = derive_hybrid_keys(&opaque_session_key, &mlkem_ss, &transcript_hash)?;
        let client_confirm = compute_confirm_mac(&derived.client_confirm_key, &transcript_hash)?;
        let expected_server_confirm = SecretBytes::from_array(compute_confirm_mac(
            &derived.server_confirm_key,
            &transcript_hash,
        )?);

        let awaiting = ClientLoginAwaitingConfirm {
            session_key: derived.session_key,
            export_key: OpaqueExportKey::from_secret_bytes(export_raw),
            expected_server_confirm,
        };
        let finish_msg = HybridLoginFinish {
            ke3,
            client_confirm,
        };
        Ok((awaiting, finish_msg))
    }
}

impl fmt::Debug for ClientLoginStarted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientLoginStarted([REDACTED])")
    }
}

/// Single-use client login state waiting for the server's confirmation MAC
/// ([`HybridLoginConfirmed`]).
///
/// Intentionally exposes **no** accessor for [`HybridSessionKey`] or
/// [`OpaqueExportKey`]. Call [`Self::confirm`] (consuming `self`) to verify
/// `server_confirm` in constant time and release the keys.
///
/// Zeroizes on drop, omits `Clone` and `Display`, and redacts `Debug`.
pub struct ClientLoginAwaitingConfirm {
    session_key: HybridSessionKey,
    export_key: OpaqueExportKey,
    expected_server_confirm: SecretBytes<HYBRID_CONFIRM_MAC_LEN>,
}

impl ZeroizeOnDrop for ClientLoginAwaitingConfirm {}

impl ClientLoginAwaitingConfirm {
    /// Client step 3 of hybrid login (consumes `self`): verify
    /// `confirmation.server_confirm` in constant time and release
    /// [`ClientLoginComplete`].
    ///
    /// On mismatch, drops and zeroizes all pending keys and returns
    /// [`CryptoError::AuthenticationFailed`].
    pub fn confirm(
        self,
        confirmation: &HybridLoginConfirmed,
    ) -> Result<ClientLoginComplete, CryptoError> {
        let matches = bool::from(
            self.expected_server_confirm
                .expose()
                .ct_eq(&confirmation.server_confirm),
        );
        if !matches {
            return Err(CryptoError::AuthenticationFailed);
        }

        Ok(ClientLoginComplete {
            session_key: self.session_key,
            export_key: self.export_key,
        })
    }
}

impl fmt::Debug for ClientLoginAwaitingConfirm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientLoginAwaitingConfirm([REDACTED])")
    }
}

/// Completed, mutually-confirmed client login output releasing both
/// [`HybridSessionKey`] and [`OpaqueExportKey`].
///
/// Zeroizes on drop, omits `Clone` and `Display`, and redacts `Debug`.
pub struct ClientLoginComplete {
    session_key: HybridSessionKey,
    export_key: OpaqueExportKey,
}

impl ZeroizeOnDrop for ClientLoginComplete {}

impl ClientLoginComplete {
    /// Borrow the mutually-confirmed 256-bit [`HybridSessionKey`].
    #[must_use]
    pub const fn session_key(&self) -> &HybridSessionKey {
        &self.session_key
    }

    /// Borrow the 64-byte [`OpaqueExportKey`] for opening [`crate::AccountWrap`].
    #[must_use]
    pub const fn export_key(&self) -> &OpaqueExportKey {
        &self.export_key
    }

    /// Consume and return `(HybridSessionKey, OpaqueExportKey)`.
    #[must_use]
    pub fn into_parts(self) -> (HybridSessionKey, OpaqueExportKey) {
        (self.session_key, self.export_key)
    }
}

impl fmt::Debug for ClientLoginComplete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientLoginComplete([REDACTED])")
    }
}

/// In-memory, single-use server login state held briefly between Msg 1/2 and
/// Msg 3/4.
///
/// Intentionally non-`Clone`, non-serializable, redacted in `Debug`, and
/// zeroizing on drop.
pub struct ServerLoginStarted {
    opaque_state: BackendServerLogin,
    mlkem_ss: SecretBytes<MLKEM768_SS_LEN>,
    account_id: String,
    kdf_params: KdfParams,
    transcript: TranscriptHasher,
}

impl ZeroizeOnDrop for ServerLoginStarted {}

impl ServerLoginStarted {
    /// Server step 2 of hybrid login (consumes `self`): verify OPAQUE `ke3`
    /// and `finish.client_confirm` in constant time, and only then release
    /// `(HybridSessionKey, HybridLoginConfirmed)`.
    pub fn finish(
        mut self,
        finish: &HybridLoginFinish,
    ) -> Result<(HybridSessionKey, HybridLoginConfirmed), CryptoError> {
        let login_ctx = build_opaque_login_context(self.kdf_params);
        let opaque_session_key =
            self.opaque_state
                .finish(&self.account_id, &login_ctx, &finish.ke3)?;

        let transcript_hash = self.transcript.finalize_with_ke3(&finish.ke3)?;
        let derived = derive_hybrid_keys(&opaque_session_key, &self.mlkem_ss, &transcript_hash)?;

        let expected_client_confirm = SecretBytes::from_array(compute_confirm_mac(
            &derived.client_confirm_key,
            &transcript_hash,
        )?);
        let matches = bool::from(
            expected_client_confirm
                .expose()
                .ct_eq(&finish.client_confirm),
        );
        if !matches {
            return Err(CryptoError::AuthenticationFailed);
        }

        let server_confirm = compute_confirm_mac(&derived.server_confirm_key, &transcript_hash)?;
        Ok((derived.session_key, HybridLoginConfirmed { server_confirm }))
    }
}

impl fmt::Debug for ServerLoginStarted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServerLoginStarted([REDACTED])")
    }
}

// ---------------------------------------------------------------------------
// Strict deterministic CBOR v1 helpers
// ---------------------------------------------------------------------------

fn begin_versioned_record<'a>(
    bytes: &'a [u8],
    expected_len: u64,
    label: &'static str,
) -> Result<minicbor::Decoder<'a>, CryptoError> {
    if bytes.is_empty() {
        return Err(CryptoError::MalformedRecord(label));
    }
    let mut d = minicbor::Decoder::new(bytes);
    let array_len = decode_canonical_array_len(&mut d)?;
    if array_len == 0 {
        return Err(CryptoError::MalformedRecord("empty CBOR array"));
    }
    let version = decode_canonical_u8(&mut d)
        .map_err(|_| CryptoError::MalformedRecord("invalid record version"))?;
    if version != OPAQUE_PROTOCOL_VERSION_V1 {
        return Err(CryptoError::UnsupportedRecordVersion(version));
    }
    if array_len != expected_len {
        return Err(CryptoError::MalformedRecord(
            "unexpected CBOR array element count",
        ));
    }
    Ok(d)
}

fn decode_record_bytes<'a>(d: &mut minicbor::Decoder<'a>) -> Result<&'a [u8], CryptoError> {
    decode_canonical_bytes(d).map_err(|_| CryptoError::MalformedRecord("invalid CBOR byte string"))
}

fn decode_account_id_field<'a>(d: &mut minicbor::Decoder<'a>) -> Result<&'a str, CryptoError> {
    let account_id = decode_canonical_str(d)?;
    if account_id.is_empty() || account_id.len() > MAX_IDENTIFIER_LEN {
        return Err(CryptoError::MalformedRecord(
            "account_id length out of bounds",
        ));
    }
    Ok(account_id)
}

fn decode_kdf_params_field(d: &mut minicbor::Decoder<'_>) -> Result<KdfParams, CryptoError> {
    let kdf_slice = decode_record_bytes(d)?;
    if kdf_slice.len() != KDF_PARAMS_ENCODED_LEN {
        return Err(CryptoError::MalformedRecord(
            "kdf_params must be exactly 13 bytes",
        ));
    }
    KdfParams::from_bytes(kdf_slice)
}

fn ensure_no_trailing_bytes(
    d: &minicbor::Decoder<'_>,
    total_len: usize,
) -> Result<(), CryptoError> {
    if d.position() != total_len {
        return Err(CryptoError::MalformedRecord("trailing bytes after record"));
    }
    Ok(())
}

fn encode_account_kdf_upload_record(
    account_id: &str,
    kdf_params: KdfParams,
    upload: &[u8],
) -> SecretVec {
    let kdf_bytes = kdf_params.to_bytes();
    // Reserve the maximum encoded length so the secret buffer never reallocates.
    let mut buf = Zeroizing::new(Vec::with_capacity(
        OPAQUE_RECORD_MAX_OVERHEAD + account_id.len(),
    ));
    {
        let mut encoder = minicbor::Encoder::new(&mut *buf);
        let _ = encoder.array(4);
        let _ = encoder.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = encoder.str(account_id);
        let _ = encoder.bytes(&kdf_bytes);
        let _ = encoder.bytes(upload);
    }
    let bytes = core::mem::take(&mut *buf);
    SecretVec::new(bytes)
}

fn decode_account_kdf_upload_record(
    bytes: &[u8],
    label: &'static str,
) -> Result<(String, KdfParams, SecretBytes<OPAQUE_REG_UPLOAD_LEN>), CryptoError> {
    let mut d = begin_versioned_record(bytes, 4, label)?;
    let account_id = decode_account_id_field(&mut d)?;
    let kdf_params = decode_kdf_params_field(&mut d)?;
    let upload_slice = decode_record_bytes(&mut d)?;
    if upload_slice.len() != OPAQUE_REG_UPLOAD_LEN {
        return Err(CryptoError::MalformedRecord(
            "registration_upload must be exactly 192 bytes",
        ));
    }
    ensure_no_trailing_bytes(&d, bytes.len())?;
    let upload = SecretBytes::try_from_slice(upload_slice)?;
    Ok((account_id.to_owned(), kdf_params, upload))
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

    fn decode_arr<const N: usize>(hex: &str) -> [u8; N] {
        decode_hex(hex).try_into().unwrap()
    }

    fn floor_kdf() -> KdfParams {
        KdfParams::new(32 * 1024, 4, 1).unwrap()
    }

    #[derive(Deserialize)]
    struct GoldenFile {
        inputs: GoldenInputs,
        combiner: GoldenCombiner,
        fake_kdf_params_examples: Vec<FakeParamsExample>,
        wire: GoldenWire,
    }

    #[derive(Deserialize)]
    struct GoldenInputs {
        account_id: String,
        server_identity: String,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        canonical_kdf_params_hex: String,
        opaque_login_context_hex: String,
        opaque_server_setup_raw_hex: String,
        fake_params_secret_hex: String,
        registration_request_hex: String,
        registration_response_hex: String,
        registration_upload_hex: String,
        ke1_hex: String,
        ke2_hex: String,
        ke3_hex: String,
        opaque_session_key_hex: String,
        mlkem_ek_hex: String,
        mlkem_m_hex: String,
        mlkem_ct_hex: String,
        mlkem_ss_hex: String,
    }

    #[derive(Deserialize)]
    struct GoldenCombiner {
        transcript_hash_hex: String,
        prk_hex: String,
        combined_session_key_hex: String,
        client_confirm_key_hex: String,
        server_confirm_key_hex: String,
        client_confirm_hex: String,
        server_confirm_hex: String,
    }

    #[derive(Deserialize)]
    struct FakeParamsExample {
        account_id: String,
        profile: String,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        canonical_params_hex: String,
    }

    #[derive(Deserialize)]
    struct GoldenWire {
        opaque_server_setup_hex: String,
        opaque_server_record_hex: String,
        hybrid_registration_start_hex: String,
        hybrid_registration_response_hex: String,
        hybrid_registration_finish_hex: String,
        hybrid_login_start_hex: String,
        hybrid_login_response_hex: String,
        hybrid_login_finish_hex: String,
        hybrid_login_confirmed_hex: String,
    }

    fn load_golden() -> GoldenFile {
        serde_json::from_str(include_str!(
            "../../../../test-vectors/pk_opaque_hybrid_v1_golden.json"
        ))
        .unwrap()
    }

    #[test]
    fn opaque_hybrid_v1_golden_vector_combiner_and_wire_encodings() {
        let g = load_golden();
        let inp = &g.inputs;
        assert_eq!(inp.server_identity, OPAQUE_SERVER_IDENTITY);

        let kdf_params = KdfParams::new(inp.memory_kib, inp.iterations, inp.parallelism).unwrap();
        assert_eq!(
            kdf_params.to_bytes().as_slice(),
            decode_hex(&inp.canonical_kdf_params_hex).as_slice()
        );
        assert_eq!(
            build_opaque_login_context(kdf_params).as_slice(),
            decode_hex(&inp.opaque_login_context_hex).as_slice()
        );

        // Verify published NIST ACVP ML-KEM-768 encapsulation tuple reproduces ct and ss
        let mlkem_ek_arr: [u8; MLKEM768_EK_LEN] = decode_arr(&inp.mlkem_ek_hex);
        let mlkem_m: [u8; MLKEM768_ENCAPS_RND_LEN] = decode_arr(&inp.mlkem_m_hex);
        let mlkem_ek = MlKem768EncapsulationKey::new(&mlkem_ek_arr.into()).unwrap();
        let (ct_raw, ss_raw) = mlkem_ek.encapsulate_deterministic(&mlkem_m.into());
        assert_eq!(ct_raw.as_slice(), decode_hex(&inp.mlkem_ct_hex).as_slice());
        assert_eq!(ss_raw.as_slice(), decode_hex(&inp.mlkem_ss_hex).as_slice());

        // 1. Transcript hash
        let ke1: [u8; OPAQUE_KE1_LEN] = decode_arr(&inp.ke1_hex);
        let ke2: [u8; OPAQUE_KE2_LEN] = decode_arr(&inp.ke2_hex);
        let ke3: [u8; OPAQUE_KE3_LEN] = decode_arr(&inp.ke3_hex);
        let mlkem_ct: [u8; MLKEM768_CT_LEN] = decode_arr(&inp.mlkem_ct_hex);

        let mut th =
            TranscriptHasher::new(&inp.account_id, kdf_params, &ke1, &mlkem_ek_arr).unwrap();
        th.update_server_response(&ke2, &mlkem_ct).unwrap();
        let transcript_hash = th.finalize_with_ke3(&ke3).unwrap();
        assert_eq!(
            transcript_hash.as_slice(),
            decode_hex(&g.combiner.transcript_hash_hex).as_slice()
        );

        // 2. HKDF-SHA-512 PRK + 3 derived keys + both confirmation MACs
        let opaque_sk = SecretBytes::<OPAQUE_SESSION_KEY_LEN>::from_array(decode_arr(
            &inp.opaque_session_key_hex,
        ));
        let mlkem_ss = SecretBytes::<MLKEM768_SS_LEN>::from_array(decode_arr(&inp.mlkem_ss_hex));

        // Verify PRK directly
        let mut ikm = [0u8; HYBRID_COMBINER_IKM_LEN];
        ikm[..OPAQUE_SESSION_KEY_LEN].copy_from_slice(opaque_sk.expose());
        ikm[OPAQUE_SESSION_KEY_LEN..].copy_from_slice(mlkem_ss.expose());
        let (prk, _) = Hkdf::<Sha512>::extract(Some(&transcript_hash), &ikm);
        assert_eq!(prk.as_slice(), decode_hex(&g.combiner.prk_hex).as_slice());

        let derived = derive_hybrid_keys(&opaque_sk, &mlkem_ss, &transcript_hash).unwrap();
        assert_eq!(
            derived.session_key.expose().as_slice(),
            decode_hex(&g.combiner.combined_session_key_hex).as_slice()
        );
        assert_eq!(
            derived.client_confirm_key.expose().as_slice(),
            decode_hex(&g.combiner.client_confirm_key_hex).as_slice()
        );
        assert_eq!(
            derived.server_confirm_key.expose().as_slice(),
            decode_hex(&g.combiner.server_confirm_key_hex).as_slice()
        );

        let c_confirm = compute_confirm_mac(&derived.client_confirm_key, &transcript_hash).unwrap();
        let s_confirm = compute_confirm_mac(&derived.server_confirm_key, &transcript_hash).unwrap();
        assert_eq!(
            c_confirm.as_slice(),
            decode_hex(&g.combiner.client_confirm_hex).as_slice()
        );
        assert_eq!(
            s_confirm.as_slice(),
            decode_hex(&g.combiner.server_confirm_hex).as_slice()
        );

        // 3. All 9 deterministic CBOR wire encodings round-trip byte-for-byte
        let setup_wire = decode_hex(&g.wire.opaque_server_setup_hex);
        let setup = OpaqueServerSetup::from_bytes(&setup_wire).unwrap();
        assert_eq!(setup.to_bytes().expose(), setup_wire.as_slice());
        assert_eq!(
            setup.inner.serialize().expose().as_slice(),
            decode_hex(&inp.opaque_server_setup_raw_hex).as_slice()
        );
        assert_eq!(
            setup.fake_params_secret.expose().as_slice(),
            decode_hex(&inp.fake_params_secret_hex).as_slice()
        );

        // Verify deterministic fake_kdf_params golden examples (both default & constrained)
        assert_eq!(g.fake_kdf_params_examples.len(), 2);
        for ex in &g.fake_kdf_params_examples {
            let derived_fake = setup.fake_kdf_params(&ex.account_id).unwrap();
            let expected = KdfParams::new(ex.memory_kib, ex.iterations, ex.parallelism).unwrap();
            assert_eq!(
                derived_fake, expected,
                "fake_kdf_params mismatch for {}",
                ex.profile
            );
            assert_eq!(
                derived_fake.to_bytes().as_slice(),
                decode_hex(&ex.canonical_params_hex).as_slice()
            );
        }

        let record_wire = decode_hex(&g.wire.opaque_server_record_hex);
        let record = OpaqueServerRecord::from_bytes(&record_wire).unwrap();
        assert_eq!(record.to_bytes().expose(), record_wire.as_slice());
        assert_eq!(record.account_id(), inp.account_id);
        assert_eq!(record.kdf_params(), kdf_params);

        let r1_wire = decode_hex(&g.wire.hybrid_registration_start_hex);
        let r1 = HybridRegistrationStart::from_bytes(&r1_wire).unwrap();
        assert_eq!(r1.to_bytes(), r1_wire);
        assert_eq!(
            r1.registration_request.as_slice(),
            decode_hex(&inp.registration_request_hex).as_slice()
        );

        let r2_wire = decode_hex(&g.wire.hybrid_registration_response_hex);
        let r2 = HybridRegistrationResponse::from_bytes(&r2_wire).unwrap();
        assert_eq!(r2.to_bytes(), r2_wire);
        assert_eq!(
            r2.registration_response.as_slice(),
            decode_hex(&inp.registration_response_hex).as_slice()
        );

        let r3_wire = decode_hex(&g.wire.hybrid_registration_finish_hex);
        let r3 = HybridRegistrationFinish::from_bytes(&r3_wire).unwrap();
        assert_eq!(r3.to_bytes().expose(), r3_wire.as_slice());
        assert_eq!(
            r3.registration_upload.expose().as_slice(),
            decode_hex(&inp.registration_upload_hex).as_slice()
        );

        let l1_wire = decode_hex(&g.wire.hybrid_login_start_hex);
        let l1 = HybridLoginStart::from_bytes(&l1_wire).unwrap();
        assert_eq!(l1.to_bytes(), l1_wire);

        let l2_wire = decode_hex(&g.wire.hybrid_login_response_hex);
        let l2 = HybridLoginResponse::from_bytes(&l2_wire).unwrap();
        assert_eq!(l2.to_bytes(), l2_wire);

        let l3_wire = decode_hex(&g.wire.hybrid_login_finish_hex);
        let l3 = HybridLoginFinish::from_bytes(&l3_wire).unwrap();
        assert_eq!(l3.to_bytes(), l3_wire);

        let l4_wire = decode_hex(&g.wire.hybrid_login_confirmed_hex);
        let l4 = HybridLoginConfirmed::from_bytes(&l4_wire).unwrap();
        assert_eq!(l4.to_bytes(), l4_wire);
    }

    #[test]
    fn opaque_secret_buffers_never_reallocate_during_serialization() {
        let setup = OpaqueServerSetup::generate().unwrap();
        let setup_buf = setup.to_bytes();
        assert_eq!(setup_buf.len(), OPAQUE_SERVER_SETUP_WIRE_LEN);
        assert_eq!(setup_buf.capacity(), OPAQUE_SERVER_SETUP_WIRE_LEN);

        let pw = MasterPassword::new("correct-horse-battery").unwrap();
        for id_len in [1usize, 23, 24, MAX_IDENTIFIER_LEN] {
            let aid = "a".repeat(id_len);
            let (c_reg, r1) = ClientRegistrationStarted::start(&aid, &pw, floor_kdf()).unwrap();
            let r2 = setup.register_start(&r1).unwrap();
            let done = c_reg.finish(&pw, &r2).unwrap();
            let r3_buf = done.finish_message().to_bytes();
            let expected_cap = OPAQUE_RECORD_MAX_OVERHEAD + id_len;
            assert_eq!(r3_buf.capacity(), expected_cap);
            assert!(r3_buf.len() <= expected_cap);

            let rec = OpaqueServerRecord::finish_registration(done.finish_message()).unwrap();
            let rec_buf = rec.to_bytes();
            assert_eq!(rec_buf.capacity(), expected_cap);
            assert!(rec_buf.len() <= expected_cap);
        }
    }

    #[derive(Deserialize)]
    struct EndToEndFile {
        account_id: String,
        password: String,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        inputs: std::collections::BTreeMap<String, String>,
        expected: std::collections::BTreeMap<String, String>,
    }

    /// Hands out `values` one per RNG call, zero-padding a value shorter than
    /// the request. Every OPRF blind is below the group order, so padding keeps
    /// it unchanged under wide reduction.
    fn scripted(values: Vec<Vec<u8>>) -> impl FnMut(&mut [u8]) -> Result<(), CryptoError> {
        let mut values = values.into_iter();
        move |dest: &mut [u8]| {
            let value = values.next().expect("more RNG calls than scripted");
            assert!(value.len() <= dest.len());
            dest.fill(0);
            dest[..value.len()].copy_from_slice(&value);
            Ok(())
        }
    }

    /// Pins what oriel-crypto feeds into OPAQUE: Argon2id and its parameters, the
    /// KSF salt, the credential identifier, both identities and the context.
    /// Client and server share this code, so a mistake in any of them would
    /// still log in successfully and only shows up against an independent
    /// implementation.
    #[test]
    fn opaque_end_to_end_messages_match_independent_implementation() {
        let g: EndToEndFile = serde_json::from_str(include_str!(
            "../../../../test-vectors/pk_opaque_end_to_end_v1_golden.json"
        ))
        .unwrap();
        let input = |name: &str| decode_hex(&g.inputs[name]);
        let expected = |name: &str| decode_hex(&g.expected[name]);

        let kdf = KdfParams::new(g.memory_kib, g.iterations, g.parallelism).unwrap();
        let pw = MasterPassword::new(&g.password).unwrap();

        let server_pk = expected("server_public_key");
        let raw_setup = [
            input("oprf_seed"),
            input("server_private_key"),
            server_pk.clone(),
        ]
        .concat();
        let setup = OpaqueServerSetup {
            inner: BackendServerSetup::deserialize(&raw_setup.try_into().unwrap()).unwrap(),
            fake_params_secret: SecretBytes::from_array([0x5A; OPAQUE_FAKE_PARAMS_SECRET_LEN]),
        };

        // Registration
        let (client, r1) = ClientRegistrationStarted::start_with_rng(
            &g.account_id,
            &pw,
            kdf,
            scripted(vec![input("blind_registration")]),
        )
        .unwrap();
        assert_eq!(
            r1.registration_request.as_slice(),
            expected("registration_request")
        );
        let r2 = setup.register_start(&r1).unwrap();
        assert_eq!(
            r2.registration_response.as_slice(),
            expected("registration_response")
        );
        let registered = client
            .finish_with_rng(&pw, &r2, scripted(vec![input("envelope_nonce")]))
            .unwrap();
        assert_eq!(
            registered.finish.registration_upload.expose().as_slice(),
            expected("registration_upload")
        );
        let export_key = OpaqueExportKey::from_secret_bytes(
            SecretBytes::try_from_slice(&expected("export_key")).unwrap(),
        );
        assert_eq!(registered.export_key(), &export_key);
        let record = OpaqueServerRecord::finish_registration(registered.finish_message()).unwrap();

        // Login
        let (client, l1) = ClientLoginStarted::start_with_rng(
            &g.account_id,
            &pw,
            kdf,
            scripted(vec![
                vec![0x31; MLKEM768_SEED_LEN],
                input("blind_login"),
                input("client_keyshare_seed"),
                input("client_nonce"),
            ]),
        )
        .unwrap();
        assert_eq!(l1.ke1.as_slice(), expected("ke1"));
        let (server, l2) = setup
            .login_start_with_rng(
                Some(&record),
                &l1,
                scripted(vec![
                    vec![0x00; 64], // masking key of the unused dummy record
                    input("masking_nonce"),
                    input("server_keyshare_seed"),
                    input("server_nonce"),
                    vec![0x32; MLKEM768_ENCAPS_RND_LEN],
                ]),
            )
            .unwrap();
        assert_eq!(l2.ke2.as_slice(), expected("ke2"));
        let (awaiting, l3) = client
            .finish_with_rng(&pw, &l2, scripted(Vec::new()))
            .unwrap();
        assert_eq!(l3.ke3.as_slice(), expected("ke3"));

        // The combined key must be built from OPAQUE's own session key.
        let mut transcript =
            TranscriptHasher::new(&g.account_id, kdf, &l1.ke1, &l1.mlkem_ek).unwrap();
        transcript
            .update_server_response(&l2.ke2, &l2.mlkem_ct)
            .unwrap();
        let expected_keys = derive_hybrid_keys(
            &SecretBytes::try_from_slice(&expected("session_key")).unwrap(),
            &server.mlkem_ss,
            &transcript.finalize_with_ke3(&l3.ke3).unwrap(),
        )
        .unwrap();

        let (server_key, l4) = server.finish(&l3).unwrap();
        let complete = awaiting.confirm(&l4).unwrap();
        assert_eq!(server_key, expected_keys.session_key);
        assert_eq!(complete.session_key(), &expected_keys.session_key);
        assert_eq!(complete.export_key(), &export_key);
    }

    #[test]
    fn opaque_decoders_reject_invalid_group_elements() {
        let g = load_golden().wire;
        // Overwrite the first group element of each message with 0xFF bytes,
        // which is not a canonical ristretto255 encoding.
        let corrupt = |hex: &str, element_hex: &str| {
            let mut wire = decode_hex(hex);
            let element = decode_hex(element_hex);
            let at = wire.windows(32).position(|w| w == &element[..32]).unwrap();
            wire[at..at + 32].fill(0xFF);
            wire
        };
        let inp = load_golden().inputs;
        let malformed = |res: Result<(), CryptoError>| {
            assert!(
                matches!(res, Err(CryptoError::MalformedRecord(_))),
                "{res:?}"
            );
        };

        malformed(
            HybridRegistrationStart::from_bytes(&corrupt(
                &g.hybrid_registration_start_hex,
                &inp.registration_request_hex,
            ))
            .map(|_| ()),
        );
        malformed(
            HybridRegistrationResponse::from_bytes(&corrupt(
                &g.hybrid_registration_response_hex,
                &inp.registration_response_hex,
            ))
            .map(|_| ()),
        );
        malformed(
            HybridRegistrationFinish::from_bytes(&corrupt(
                &g.hybrid_registration_finish_hex,
                &inp.registration_upload_hex,
            ))
            .map(|_| ()),
        );
        malformed(
            HybridLoginStart::from_bytes(&corrupt(&g.hybrid_login_start_hex, &inp.ke1_hex))
                .map(|_| ()),
        );
        malformed(
            HybridLoginResponse::from_bytes(&corrupt(&g.hybrid_login_response_hex, &inp.ke2_hex))
                .map(|_| ()),
        );
    }

    #[test]
    fn opaque_rng_failure_propagates_as_rng_failed_everywhere_without_panic_or_hang() {
        let pw = MasterPassword::new("rng-failure-test-password").unwrap();
        let kdf = floor_kdf();

        // Failing closure that fails on the `fail_on`-th call (0-indexed)
        let make_failing = |fail_on: usize| {
            let mut count = 0usize;
            move |dest: &mut [u8]| {
                if count == fail_on {
                    return Err(CryptoError::RngFailed);
                }
                count += 1;
                fill_random(dest)
            }
        };

        // 1. OpaqueServerSetup::generate — test failing at call 0, 1, 2, 3
        for fail_on in 0..4 {
            assert_eq!(
                OpaqueServerSetup::generate_with_rng(make_failing(fail_on)).unwrap_err(),
                CryptoError::RngFailed,
                "ServerSetup::generate did not fail on RNG call {fail_on}"
            );
        }

        // 2. ClientRegistrationStarted::start — call 0
        assert_eq!(
            ClientRegistrationStarted::start_with_rng("acct-rng", &pw, kdf, make_failing(0))
                .unwrap_err(),
            CryptoError::RngFailed
        );

        // 3. ClientRegistrationStarted::finish — call 0 (envelope nonce)
        let setup = OpaqueServerSetup::generate().unwrap();
        let (c_reg, r1) = ClientRegistrationStarted::start("acct-rng", &pw, kdf).unwrap();
        let r2 = setup.register_start(&r1).unwrap();
        assert_eq!(
            c_reg
                .finish_with_rng(&pw, &r2, make_failing(0))
                .unwrap_err(),
            CryptoError::RngFailed
        );

        // Register cleanly to test login RNG failures
        let (c_reg, r1) = ClientRegistrationStarted::start("acct-rng", &pw, kdf).unwrap();
        let r2 = setup.register_start(&r1).unwrap();
        let done = c_reg.finish(&pw, &r2).unwrap();
        let rec = OpaqueServerRecord::finish_registration(done.finish_message()).unwrap();

        // 4. ClientLoginStarted::start — call 0 (ML-KEM seed), 1 (OPRF blind), 2 (ke1 sk), 3 (ke1 nonce)
        for fail_on in 0..4 {
            assert_eq!(
                ClientLoginStarted::start_with_rng("acct-rng", &pw, kdf, make_failing(fail_on))
                    .unwrap_err(),
                CryptoError::RngFailed,
                "ClientLoginStarted::start did not fail on RNG call {fail_on}"
            );
        }

        // 5. OpaqueServerSetup::login_start — test BOTH real and fake paths across every RNG call
        //    (dummy masking_key, masking_nonce, server_e_sk, server_nonce, ML-KEM encaps rnd)
        let (_c_login, l1_real) = ClientLoginStarted::start("acct-rng", &pw, kdf).unwrap();
        for fail_on in 0..5 {
            assert_eq!(
                setup
                    .login_start_with_rng(Some(&rec), &l1_real, make_failing(fail_on))
                    .unwrap_err(),
                CryptoError::RngFailed,
                "server login_start(real) did not fail on RNG call {fail_on}"
            );
        }

        let fake_kdf = setup.fake_kdf_params("unknown-rng").unwrap();
        let (_c_login_fake, l1_fake) =
            ClientLoginStarted::start("unknown-rng", &pw, fake_kdf).unwrap();
        for fail_on in 0..5 {
            assert_eq!(
                setup
                    .login_start_with_rng(None, &l1_fake, make_failing(fail_on))
                    .unwrap_err(),
                CryptoError::RngFailed,
                "server login_start(fake) did not fail on RNG call {fail_on}"
            );
        }
    }

    #[test]
    fn opaque_real_and_fake_response_stability_and_freshness_match() {
        let setup = OpaqueServerSetup::generate().unwrap();
        let pw = MasterPassword::new("stability-test-password").unwrap();
        let real_kdf = floor_kdf();

        let (c_reg, r1) = ClientRegistrationStarted::start("real-user", &pw, real_kdf).unwrap();
        let r2 = setup.register_start(&r1).unwrap();
        let reg_done = c_reg.finish(&pw, &r2).unwrap();
        let rec = OpaqueServerRecord::finish_registration(reg_done.finish_message()).unwrap();

        // Replay the EXACT same HybridLoginStart twice for the real account
        let (_c_real, l1_real) = ClientLoginStarted::start("real-user", &pw, real_kdf).unwrap();
        let (_s1, resp_real_a) = setup.login_start(Some(&rec), &l1_real).unwrap();
        let (_s2, resp_real_b) = setup.login_start(Some(&rec), &l1_real).unwrap();

        // Replay the EXACT same HybridLoginStart twice for an unknown account
        let fake_kdf = setup.fake_kdf_params("ghost-user").unwrap();
        let (_c_fake, l1_fake) = ClientLoginStarted::start("ghost-user", &pw, fake_kdf).unwrap();
        let (_sf1, resp_fake_a) = setup.login_start(None, &l1_fake).unwrap();
        let (_sf2, resp_fake_b) = setup.login_start(None, &l1_fake).unwrap();

        // Exact same wire length for real and fake responses
        assert_eq!(resp_real_a.to_bytes().len(), resp_fake_a.to_bytes().len());
        assert_eq!(resp_real_b.to_bytes().len(), resp_fake_b.to_bytes().len());

        // For BOTH real and fake accounts:
        // - ke2[0..32] (OPRF evaluation_element) is STABLE for the same blinded_element
        assert_eq!(&resp_real_a.ke2[0..32], &resp_real_b.ke2[0..32]);
        assert_eq!(&resp_fake_a.ke2[0..32], &resp_fake_b.ke2[0..32]);

        // - ke2[32..64] (masking_nonce), ke2[64..192] (masked_response),
        //   ke2[192..224] (server_nonce), ke2[224..256] (server_e_pk),
        //   ke2[256..320] (server mac), and mlkem_ct ALL change freshly on every request!
        for (label, range) in [
            ("masking_nonce", 32..64),
            ("masked_response", 64..192),
            ("server_nonce", 192..224),
            ("server_e_pk", 224..256),
            ("server_mac", 256..320),
        ] {
            assert_ne!(
                &resp_real_a.ke2[range.clone()],
                &resp_real_b.ke2[range.clone()],
                "real {label} unexpectedly repeated"
            );
            assert_ne!(
                &resp_fake_a.ke2[range.clone()],
                &resp_fake_b.ke2[range.clone()],
                "fake {label} unexpectedly repeated"
            );
        }
        assert_ne!(resp_real_a.mlkem_ct, resp_real_b.mlkem_ct);
        assert_ne!(resp_fake_a.mlkem_ct, resp_fake_b.mlkem_ct);
    }

    #[test]
    fn opaque_reflected_oprf_element_is_rejected_with_authentication_failed() {
        let setup = OpaqueServerSetup::generate().unwrap();
        let pw = MasterPassword::new("reflection-test-password").unwrap();
        let kdf = floor_kdf();

        // 1. Registration reflection: server echoes blinded_element as evaluation_element
        let (c_reg, r1) = ClientRegistrationStarted::start("refl-user", &pw, kdf).unwrap();
        let mut r2 = setup.register_start(&r1).unwrap();
        r2.registration_response[0..32].copy_from_slice(&r1.registration_request);
        assert_eq!(
            c_reg.finish(&pw, &r2).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // 2. Login reflection: server echoes ke1.blinded_element as ke2.evaluation_element
        let (c_reg, r1) = ClientRegistrationStarted::start("refl-user", &pw, kdf).unwrap();
        let r2 = setup.register_start(&r1).unwrap();
        let reg_done = c_reg.finish(&pw, &r2).unwrap();
        let rec = OpaqueServerRecord::finish_registration(reg_done.finish_message()).unwrap();

        let (c_login, l1) = ClientLoginStarted::start("refl-user", &pw, kdf).unwrap();
        let (_s_login, mut l2) = setup.login_start(Some(&rec), &l1).unwrap();
        l2.ke2[0..32].copy_from_slice(&l1.ke1[0..32]);
        assert_eq!(
            c_login.finish(&pw, &l2).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn opaque_reflected_client_confirm_returned_as_server_confirm_is_rejected() {
        let setup = OpaqueServerSetup::generate().unwrap();
        let pw = MasterPassword::new("mac-reflect-password").unwrap();
        let kdf = floor_kdf();

        let (c_reg, r1) = ClientRegistrationStarted::start("mac-refl-user", &pw, kdf).unwrap();
        let r2 = setup.register_start(&r1).unwrap();
        let reg_done = c_reg.finish(&pw, &r2).unwrap();
        let rec = OpaqueServerRecord::finish_registration(reg_done.finish_message()).unwrap();

        let (c_login, l1) = ClientLoginStarted::start("mac-refl-user", &pw, kdf).unwrap();
        let (_s_login, l2) = setup.login_start(Some(&rec), &l1).unwrap();
        let (awaiting, l3) = c_login.finish(&pw, &l2).unwrap();

        // Attacker reflects client_confirm directly back as server_confirm
        let reflected = HybridLoginConfirmed {
            server_confirm: l3.client_confirm,
        };
        assert_eq!(
            awaiting.confirm(&reflected).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn opaque_tampering_every_transcript_field_individually_fails_verification() {
        let setup = OpaqueServerSetup::generate().unwrap();
        let pw = MasterPassword::new("tamper-fields-password").unwrap();
        let kdf = floor_kdf();

        let (c_reg, r1) = ClientRegistrationStarted::start("tamper-user", &pw, kdf).unwrap();
        let r2 = setup.register_start(&r1).unwrap();
        let reg_done = c_reg.finish(&pw, &r2).unwrap();
        let rec = OpaqueServerRecord::finish_registration(reg_done.finish_message()).unwrap();

        // 1. Tamper mlkem_ek in Msg 1 (swap with another valid ML-KEM-768 ek)
        let (c_login, mut l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
        let (_other_c, other_l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
        l1.mlkem_ek = other_l1.mlkem_ek.clone();
        let (s_login, l2) = setup.login_start(Some(&rec), &l1).unwrap();
        let (_awaiting, l3) = c_login.finish(&pw, &l2).unwrap();
        // Server sees different mlkem_ek + mlkem_ss -> client_confirm MUST fail!
        assert_eq!(
            s_login.finish(&l3).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // 2. Tamper mlkem_ct in Msg 2 -> FIPS 203 implicit rejection surfaces as confirmation failure!
        let (c_login, l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
        let (s_login, mut l2) = setup.login_start(Some(&rec), &l1).unwrap();
        l2.mlkem_ct[0] ^= 0x01;
        let (_awaiting, l3) = c_login.finish(&pw, &l2).unwrap();
        assert_eq!(
            s_login.finish(&l3).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // Also test tampering the last byte of mlkem_ct
        let (c_login, l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
        let (s_login, mut l2) = setup.login_start(Some(&rec), &l1).unwrap();
        l2.mlkem_ct[MLKEM768_CT_LEN - 1] ^= 0x80;
        let (_awaiting, l3) = c_login.finish(&pw, &l2).unwrap();
        assert_eq!(
            s_login.finish(&l3).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // 3. Tamper ke2 (masking_nonce, masked_response, server_nonce, server_mac) -> client fails
        for offset in [32usize, 64, 191, 192, 256, 319] {
            let (c_login, l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
            let (_s_login, mut l2) = setup.login_start(Some(&rec), &l1).unwrap();
            l2.ke2[offset] ^= 0x01;
            assert_eq!(
                c_login.finish(&pw, &l2).unwrap_err(),
                CryptoError::AuthenticationFailed,
                "tampered ke2 at offset {offset} unexpectedly succeeded"
            );
        }

        // 4. Tamper ke3 -> server fails
        let (c_login, l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
        let (s_login, l2) = setup.login_start(Some(&rec), &l1).unwrap();
        let (_awaiting, mut l3) = c_login.finish(&pw, &l2).unwrap();
        l3.ke3[0] ^= 0x01;
        assert_eq!(
            s_login.finish(&l3).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // 5. Tamper client_confirm -> server fails
        let (c_login, l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
        let (s_login, l2) = setup.login_start(Some(&rec), &l1).unwrap();
        let (_awaiting, mut l3) = c_login.finish(&pw, &l2).unwrap();
        l3.client_confirm[63] ^= 0x01;
        assert_eq!(
            s_login.finish(&l3).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // 6. Tamper server_confirm -> client fails
        let (c_login, l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
        let (s_login, l2) = setup.login_start(Some(&rec), &l1).unwrap();
        let (awaiting, l3) = c_login.finish(&pw, &l2).unwrap();
        let (_srv_key, mut l4) = s_login.finish(&l3).unwrap();
        l4.server_confirm[0] ^= 0x01;
        assert_eq!(
            awaiting.confirm(&l4).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // 7. Tamper ke1 in Msg 1 (swap client_nonce) -> client fails at ke2 MAC verification
        let (c_login, mut l1) = ClientLoginStarted::start("tamper-user", &pw, kdf).unwrap();
        l1.ke1[32] ^= 0x01;
        let (_s_login, l2) = setup.login_start(Some(&rec), &l1).unwrap();
        assert_eq!(
            c_login.finish(&pw, &l2).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        // 8. Tamper registration message fields (R1, R2, R3):
        //    - Tampering R1's account_id or kdf_params causes subsequent login under
        //      the client's intended account_id / kdf_params to fail.
        let (c_reg_a, mut r1_bad_aid) =
            ClientRegistrationStarted::start("reg-tamper-a", &pw, kdf).unwrap();
        r1_bad_aid.account_id = "reg-tamper-b".to_owned();
        let r2_bad_aid = setup.register_start(&r1_bad_aid).unwrap();
        let reg_done_a = c_reg_a.finish(&pw, &r2_bad_aid).unwrap();
        let rec_a = OpaqueServerRecord::finish_registration(reg_done_a.finish_message()).unwrap();
        let (c_la, l1_a) = ClientLoginStarted::start("reg-tamper-a", &pw, kdf).unwrap();
        let (_s_la, l2_a) = setup.login_start(Some(&rec_a), &l1_a).unwrap();
        assert_eq!(
            c_la.finish(&pw, &l2_a).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        //    - Tampering R2's server_s_pk (swap with another server's public key) ->
        //      subsequent login with the genuine server fails.
        let other_setup = OpaqueServerSetup::generate().unwrap();
        let (c_reg_b, r1_b) = ClientRegistrationStarted::start("reg-tamper-b", &pw, kdf).unwrap();
        let mut r2_b = setup.register_start(&r1_b).unwrap();
        let r2_other = other_setup.register_start(&r1_b).unwrap();
        r2_b.registration_response[32..64].copy_from_slice(&r2_other.registration_response[32..64]);
        let reg_done_b = c_reg_b.finish(&pw, &r2_b).unwrap();
        let rec_b = OpaqueServerRecord::finish_registration(reg_done_b.finish_message()).unwrap();
        let (c_lb, l1_b) = ClientLoginStarted::start("reg-tamper-b", &pw, kdf).unwrap();
        let (_s_lb, l2_b) = setup.login_start(Some(&rec_b), &l1_b).unwrap();
        assert_eq!(
            c_lb.finish(&pw, &l2_b).unwrap_err(),
            CryptoError::AuthenticationFailed
        );

        //    - Tampering R3's registration_upload (masking_key / envelope bytes) ->
        //      subsequent login fails.
        let (c_reg_c, r1_c) = ClientRegistrationStarted::start("reg-tamper-c", &pw, kdf).unwrap();
        let r2_c = setup.register_start(&r1_c).unwrap();
        let (mut r3_c, _ek) = c_reg_c.finish(&pw, &r2_c).unwrap().into_parts();
        r3_c.registration_upload.expose_mut()[64] ^= 0x01; // flip bit in masking_key
        let rec_c = OpaqueServerRecord::finish_registration(&r3_c).unwrap();
        let (c_lc, l1_c) = ClientLoginStarted::start("reg-tamper-c", &pw, kdf).unwrap();
        let (_s_lc, l2_c) = setup.login_start(Some(&rec_c), &l1_c).unwrap();
        assert_eq!(
            c_lc.finish(&pw, &l2_c).unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }
}
