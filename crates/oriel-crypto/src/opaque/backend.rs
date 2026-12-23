//! Private adapter isolating `opaque-ke` 4.0.1 (`digest` 0.10, `rand` 0.8,
//! `generic-array` 0.14, `sha2` 0.10) behind a pure byte-array interface.
//!
//! Nothing outside this file imports `opaque_ke`, `sha2_0_10`, `generic_array`,
//! or `rand 0.8`, so upgrading to `opaque-ke` 5.x later is confined to this
//! single module.

use core::num::NonZeroU32;

use opaque_ke::errors::InternalError as OpaqueInternalError;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::ksf::Ksf;
use opaque_ke::rand::{
    CryptoRng as Rand08CryptoRng, Error as Rand08Error, RngCore as Rand08RngCore,
};
use opaque_ke::{
    CipherSuite as OpaqueCipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, TripleDh,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    OPAQUE_KE1_LEN, OPAQUE_KE2_LEN, OPAQUE_KE3_LEN, OPAQUE_REG_REQUEST_LEN,
    OPAQUE_REG_RESPONSE_LEN, OPAQUE_REG_UPLOAD_LEN, OPAQUE_SERVER_IDENTITY,
    OPAQUE_SERVER_SETUP_RAW_LEN, OPAQUE_SESSION_KEY_LEN,
};
use crate::error::CryptoError;
use crate::keys::SecretBytes;
use crate::password::{KdfParams, derive_argon2id_into};
use crate::wraps::OPAQUE_EXPORT_KEY_LEN;

/// RFC 9807 Argon2id KSF fixed all-zero salt length (`16` bytes).
const RFC9807_KSF_SALT_LEN: usize = 16;

struct OrielOpaqueSuite;

impl OpaqueCipherSuite for OrielOpaqueSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2_0_10::Sha512>;
    type Ksf = Argon2idKsf;
}

/// Custom OPAQUE Key Stretching Function delegating directly to `oriel-crypto`'s
/// memory-zeroizing Argon2id implementation with validated [`KdfParams`],
/// RFC 9807's 16-byte all-zero salt, and `L`-byte (`64` B) output length.
#[derive(Clone, Copy)]
struct Argon2idKsf(KdfParams);

impl Default for Argon2idKsf {
    fn default() -> Self {
        Self(KdfParams::DEFAULT)
    }
}

impl Ksf for Argon2idKsf {
    fn hash<L: ArrayLength<u8>>(
        &self,
        mut input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, OpaqueInternalError> {
        let mut output = GenericArray::<u8, L>::default();
        let salt = [0u8; RFC9807_KSF_SALT_LEN];
        let res = derive_argon2id_into(input.as_slice(), &salt, self.0, output.as_mut_slice());
        // Always wipe the KSF input copy we received by value.
        input.zeroize();
        if res.is_err() {
            output.zeroize();
            return Err(OpaqueInternalError::KsfError);
        }
        Ok(output)
    }
}

/// Bridges our fallible RNG closure to `opaque-ke`'s infallible `rand 0.8`
/// `RngCore + CryptoRng` traits without pulling `getrandom 0.2`.
///
/// On failure, records `failed = true` and fills `dest` with a non-zero
/// sentinel (`0x01`) so rejection-sampling loops (such as Ristretto255
/// canonical non-zero scalar generation) terminate immediately instead of
/// spinning forever on zeros or non-canonical bytes. Callers MUST invoke
/// [`Self::finish`] and discard/wipe all outputs before returning from any
/// function.
pub(super) struct FallibleRng<F> {
    fill: F,
    failed: bool,
}

impl<F> FallibleRng<F>
where
    F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
{
    pub(super) const fn new(fill: F) -> Self {
        Self {
            fill,
            failed: false,
        }
    }

    pub(super) const fn finish(&self) -> Result<(), CryptoError> {
        if self.failed {
            Err(CryptoError::RngFailed)
        } else {
            Ok(())
        }
    }

    pub(super) fn fill_checked(&mut self, dest: &mut [u8]) -> Result<(), CryptoError> {
        if self.failed {
            return Err(CryptoError::RngFailed);
        }
        if (self.fill)(dest).is_err() {
            self.failed = true;
            dest.zeroize();
            return Err(CryptoError::RngFailed);
        }
        Ok(())
    }
}

impl<F> Rand08RngCore for FallibleRng<F>
where
    F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
{
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        let value = u32::from_le_bytes(buf);
        buf.zeroize();
        value
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        let value = u64::from_le_bytes(buf);
        buf.zeroize();
        value
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if self.failed {
            dest.fill(0x01);
            return;
        }
        if (self.fill)(dest).is_err() {
            self.failed = true;
            dest.fill(0x01);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Rand08Error> {
        if self.failed {
            dest.fill(0x01);
            return Err(Rand08Error::from(NonZeroU32::MIN));
        }
        if (self.fill)(dest).is_err() {
            self.failed = true;
            dest.fill(0x01);
            return Err(Rand08Error::from(NonZeroU32::MIN));
        }
        Ok(())
    }
}

impl<F> Rand08CryptoRng for FallibleRng<F> where F: FnMut(&mut [u8]) -> Result<(), CryptoError> {}

const fn opaque_identifiers(account_id: &str) -> Identifiers<'_> {
    Identifiers {
        client: Some(account_id.as_bytes()),
        server: Some(OPAQUE_SERVER_IDENTITY.as_bytes()),
    }
}

// ---------------------------------------------------------------------------
// Backend wrapper types (all opaque-ke types confined here)
// ---------------------------------------------------------------------------

pub(super) struct BackendServerSetup {
    inner: ServerSetup<OrielOpaqueSuite>,
}

// `ServerSetup`'s secret fields (`OprfSeed` and `PrivateKey`) both implement
// `ZeroizeOnDrop`.
impl ZeroizeOnDrop for BackendServerSetup {}

impl BackendServerSetup {
    pub(super) fn generate<F>(rng: &mut FallibleRng<F>) -> Result<Self, CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        let inner = ServerSetup::<OrielOpaqueSuite>::new(rng);
        rng.finish()?;
        Ok(Self { inner })
    }

    pub(super) fn serialize(&self) -> SecretBytes<OPAQUE_SERVER_SETUP_RAW_LEN> {
        let mut raw = self.inner.serialize();
        let mut out = SecretBytes::<OPAQUE_SERVER_SETUP_RAW_LEN>::from_array(
            [0u8; OPAQUE_SERVER_SETUP_RAW_LEN],
        );
        out.expose_mut().copy_from_slice(raw.as_slice());
        raw.zeroize();
        out
    }

    pub(super) fn deserialize(
        raw: &[u8; OPAQUE_SERVER_SETUP_RAW_LEN],
    ) -> Result<Self, CryptoError> {
        let inner = ServerSetup::<OrielOpaqueSuite>::deserialize(raw).map_err(|_| {
            CryptoError::MalformedRecord("invalid opaque server setup key material")
        })?;
        Ok(Self { inner })
    }

    pub(super) fn ct_eq(&self, other: &Self) -> bool {
        let a = self.serialize();
        let b = other.serialize();
        a == b
    }

    pub(super) fn register_start(
        &self,
        account_id: &str,
        request_bytes: &[u8; OPAQUE_REG_REQUEST_LEN],
    ) -> Result<[u8; OPAQUE_REG_RESPONSE_LEN], CryptoError> {
        let reg_req = RegistrationRequest::<OrielOpaqueSuite>::deserialize(request_bytes)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let started = ServerRegistration::<OrielOpaqueSuite>::start(
            &self.inner,
            reg_req,
            account_id.as_bytes(),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

        let resp_raw = started.message.serialize();
        let mut out = [0u8; OPAQUE_REG_RESPONSE_LEN];
        out.copy_from_slice(resp_raw.as_slice());
        Ok(out)
    }

    pub(super) fn login_start<F>(
        &self,
        rng: &mut FallibleRng<F>,
        record: Option<&BackendServerRecord>,
        account_id: &str,
        login_ctx: &[u8],
        ke1: &[u8; OPAQUE_KE1_LEN],
    ) -> Result<(BackendServerLogin, Box<[u8; OPAQUE_KE2_LEN]>), CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        let cred_req = CredentialRequest::<OrielOpaqueSuite>::deserialize(ke1)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let password_file = record.map(|r| r.inner.clone());
        let params = ServerLoginParameters {
            context: Some(login_ctx),
            identifiers: opaque_identifiers(account_id),
        };

        let opaque_res = ServerLogin::<OrielOpaqueSuite>::start(
            rng,
            &self.inner,
            password_file,
            cred_req,
            account_id.as_bytes(),
            params,
        );
        // Check RNG failure BEFORE inspecting or returning any OPAQUE output.
        rng.finish()?;
        let started = opaque_res.map_err(|_| CryptoError::AuthenticationFailed)?;

        let ke2_raw = started.message.serialize();
        let mut ke2 = Box::new([0u8; OPAQUE_KE2_LEN]);
        ke2.copy_from_slice(ke2_raw.as_slice());

        Ok((
            BackendServerLogin {
                inner: started.state,
            },
            ke2,
        ))
    }
}

pub(super) struct BackendServerRecord {
    inner: ServerRegistration<OrielOpaqueSuite>,
}

impl ZeroizeOnDrop for BackendServerRecord {}

impl BackendServerRecord {
    pub(super) fn finish_registration(
        upload_bytes: &[u8; OPAQUE_REG_UPLOAD_LEN],
    ) -> Result<Self, CryptoError> {
        let upload = RegistrationUpload::<OrielOpaqueSuite>::deserialize(upload_bytes)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(Self {
            inner: ServerRegistration::<OrielOpaqueSuite>::finish(upload),
        })
    }

    pub(super) fn serialize(&self) -> SecretBytes<OPAQUE_REG_UPLOAD_LEN> {
        let mut raw = self.inner.serialize();
        let mut out =
            SecretBytes::<OPAQUE_REG_UPLOAD_LEN>::from_array([0u8; OPAQUE_REG_UPLOAD_LEN]);
        out.expose_mut().copy_from_slice(raw.as_slice());
        raw.zeroize();
        out
    }

    pub(super) fn deserialize(raw: &[u8; OPAQUE_REG_UPLOAD_LEN]) -> Result<Self, CryptoError> {
        let inner = ServerRegistration::<OrielOpaqueSuite>::deserialize(raw)
            .map_err(|_| CryptoError::MalformedRecord("invalid opaque password file"))?;
        Ok(Self { inner })
    }

    pub(super) fn ct_eq(&self, other: &Self) -> bool {
        let a = self.serialize();
        let b = other.serialize();
        bool::from(a.expose().ct_eq(b.expose()))
    }
}

pub(super) struct BackendClientRegistration {
    inner: ClientRegistration<OrielOpaqueSuite>,
}

impl ZeroizeOnDrop for BackendClientRegistration {}

impl BackendClientRegistration {
    pub(super) fn start<F>(
        rng: &mut FallibleRng<F>,
        password: &[u8],
    ) -> Result<(Self, [u8; OPAQUE_REG_REQUEST_LEN]), CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        let res = ClientRegistration::<OrielOpaqueSuite>::start(rng, password);
        rng.finish()?;
        let started = res.map_err(|_| CryptoError::AuthenticationFailed)?;

        let req_raw = started.message.serialize();
        let mut out = [0u8; OPAQUE_REG_REQUEST_LEN];
        out.copy_from_slice(req_raw.as_slice());
        Ok((
            Self {
                inner: started.state,
            },
            out,
        ))
    }

    pub(super) fn finish<F>(
        self,
        rng: &mut FallibleRng<F>,
        password: &[u8],
        account_id: &str,
        kdf_params: KdfParams,
        response_bytes: &[u8; OPAQUE_REG_RESPONSE_LEN],
    ) -> Result<
        (
            SecretBytes<OPAQUE_REG_UPLOAD_LEN>,
            SecretBytes<OPAQUE_EXPORT_KEY_LEN>,
        ),
        CryptoError,
    >
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        let reg_resp = RegistrationResponse::<OrielOpaqueSuite>::deserialize(response_bytes)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let ksf = Argon2idKsf(kdf_params);
        let params =
            ClientRegistrationFinishParameters::new(opaque_identifiers(account_id), Some(&ksf));

        let res = self.inner.finish(rng, password, reg_resp, params);
        if rng.finish().is_err() {
            if let Ok(mut f) = res {
                f.export_key.zeroize();
            }
            return Err(CryptoError::RngFailed);
        }
        let mut finished = res.map_err(|_| CryptoError::AuthenticationFailed)?;

        let mut export_key =
            SecretBytes::<OPAQUE_EXPORT_KEY_LEN>::from_array([0u8; OPAQUE_EXPORT_KEY_LEN]);
        export_key
            .expose_mut()
            .copy_from_slice(finished.export_key.as_slice());
        finished.export_key.zeroize();

        let mut upload_raw = finished.message.serialize();
        let mut upload =
            SecretBytes::<OPAQUE_REG_UPLOAD_LEN>::from_array([0u8; OPAQUE_REG_UPLOAD_LEN]);
        upload.expose_mut().copy_from_slice(upload_raw.as_slice());
        upload_raw.zeroize();

        Ok((upload, export_key))
    }
}

pub(super) struct BackendClientLogin {
    inner: ClientLogin<OrielOpaqueSuite>,
}

impl ZeroizeOnDrop for BackendClientLogin {}

impl BackendClientLogin {
    pub(super) fn start<F>(
        rng: &mut FallibleRng<F>,
        password: &[u8],
    ) -> Result<(Self, [u8; OPAQUE_KE1_LEN]), CryptoError>
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        let res = ClientLogin::<OrielOpaqueSuite>::start(rng, password);
        rng.finish()?;
        let started = res.map_err(|_| CryptoError::AuthenticationFailed)?;

        let ke1_raw = started.message.serialize();
        let mut ke1 = [0u8; OPAQUE_KE1_LEN];
        ke1.copy_from_slice(ke1_raw.as_slice());
        Ok((
            Self {
                inner: started.state,
            },
            ke1,
        ))
    }

    pub(super) fn finish<F>(
        self,
        rng: &mut FallibleRng<F>,
        password: &[u8],
        account_id: &str,
        kdf_params: KdfParams,
        login_ctx: &[u8],
        ke2: &[u8; OPAQUE_KE2_LEN],
    ) -> Result<
        (
            [u8; OPAQUE_KE3_LEN],
            SecretBytes<OPAQUE_SESSION_KEY_LEN>,
            SecretBytes<OPAQUE_EXPORT_KEY_LEN>,
        ),
        CryptoError,
    >
    where
        F: FnMut(&mut [u8]) -> Result<(), CryptoError>,
    {
        let cred_resp = CredentialResponse::<OrielOpaqueSuite>::deserialize(ke2)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let ksf = Argon2idKsf(kdf_params);
        let params = ClientLoginFinishParameters::new(
            Some(login_ctx),
            opaque_identifiers(account_id),
            Some(&ksf),
        );

        let res = self.inner.finish(rng, password, cred_resp, params);
        if rng.finish().is_err() {
            if let Ok(mut f) = res {
                f.session_key.zeroize();
                f.export_key.zeroize();
            }
            return Err(CryptoError::RngFailed);
        }
        let mut finished = res.map_err(|_| CryptoError::AuthenticationFailed)?;

        let mut session_key =
            SecretBytes::<OPAQUE_SESSION_KEY_LEN>::from_array([0u8; OPAQUE_SESSION_KEY_LEN]);
        session_key
            .expose_mut()
            .copy_from_slice(finished.session_key.as_slice());
        finished.session_key.zeroize();

        let mut export_key =
            SecretBytes::<OPAQUE_EXPORT_KEY_LEN>::from_array([0u8; OPAQUE_EXPORT_KEY_LEN]);
        export_key
            .expose_mut()
            .copy_from_slice(finished.export_key.as_slice());
        finished.export_key.zeroize();

        let ke3_raw = finished.message.serialize();
        let mut ke3 = [0u8; OPAQUE_KE3_LEN];
        ke3.copy_from_slice(ke3_raw.as_slice());

        Ok((ke3, session_key, export_key))
    }
}

pub(super) struct BackendServerLogin {
    inner: ServerLogin<OrielOpaqueSuite>,
}

impl ZeroizeOnDrop for BackendServerLogin {}

impl BackendServerLogin {
    pub(super) fn finish(
        self,
        account_id: &str,
        login_ctx: &[u8],
        ke3: &[u8; OPAQUE_KE3_LEN],
    ) -> Result<SecretBytes<OPAQUE_SESSION_KEY_LEN>, CryptoError> {
        let cred_fin = CredentialFinalization::<OrielOpaqueSuite>::deserialize(ke3)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        let params = ServerLoginParameters {
            context: Some(login_ctx),
            identifiers: opaque_identifiers(account_id),
        };

        let mut finished = self
            .inner
            .finish(cred_fin, params)
            .map_err(|_| CryptoError::AuthenticationFailed)?;

        let mut session_key =
            SecretBytes::<OPAQUE_SESSION_KEY_LEN>::from_array([0u8; OPAQUE_SESSION_KEY_LEN]);
        session_key
            .expose_mut()
            .copy_from_slice(finished.session_key.as_slice());
        finished.session_key.zeroize();

        Ok(session_key)
    }
}

// ---------------------------------------------------------------------------
// Strict structural validators for wire messages
// ---------------------------------------------------------------------------

pub(super) fn validate_registration_request(
    bytes: &[u8; OPAQUE_REG_REQUEST_LEN],
) -> Result<(), CryptoError> {
    RegistrationRequest::<OrielOpaqueSuite>::deserialize(bytes)
        .map(|_| ())
        .map_err(|_| CryptoError::MalformedRecord("invalid OPAQUE registration_request"))
}

pub(super) fn validate_registration_response(
    bytes: &[u8; OPAQUE_REG_RESPONSE_LEN],
) -> Result<(), CryptoError> {
    RegistrationResponse::<OrielOpaqueSuite>::deserialize(bytes)
        .map(|_| ())
        .map_err(|_| CryptoError::MalformedRecord("invalid OPAQUE registration_response"))
}

pub(super) fn validate_registration_upload(
    bytes: &[u8; OPAQUE_REG_UPLOAD_LEN],
) -> Result<(), CryptoError> {
    RegistrationUpload::<OrielOpaqueSuite>::deserialize(bytes)
        .map(|_| ())
        .map_err(|_| CryptoError::MalformedRecord("invalid OPAQUE registration_upload"))
}

pub(super) fn validate_ke1(bytes: &[u8; OPAQUE_KE1_LEN]) -> Result<(), CryptoError> {
    CredentialRequest::<OrielOpaqueSuite>::deserialize(bytes)
        .map(|_| ())
        .map_err(|_| CryptoError::MalformedRecord("invalid OPAQUE ke1"))
}

pub(super) fn validate_ke2(bytes: &[u8; OPAQUE_KE2_LEN]) -> Result<(), CryptoError> {
    CredentialResponse::<OrielOpaqueSuite>::deserialize(bytes)
        .map(|_| ())
        .map_err(|_| CryptoError::MalformedRecord("invalid OPAQUE ke2"))
}

pub(super) fn validate_ke3(bytes: &[u8; OPAQUE_KE3_LEN]) -> Result<(), CryptoError> {
    CredentialFinalization::<OrielOpaqueSuite>::deserialize(bytes)
        .map(|_| ())
        .map_err(|_| CryptoError::MalformedRecord("invalid OPAQUE ke3"))
}

// ---------------------------------------------------------------------------
// Test-only RFC 9807 Identity-KSF vector verification through the same
// opaque-ke version (Identity KSF is NEVER available outside #[cfg(test)]).
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(super) mod rfc9807_tests {
    use super::*;
    use opaque_ke::ksf::Identity;
    use serde::Deserialize;

    struct Rfc9807RistrettoSuite;

    impl OpaqueCipherSuite for Rfc9807RistrettoSuite {
        type OprfCs = Ristretto255;
        type KeyExchange = TripleDh<Ristretto255, sha2_0_10::Sha512>;
        type Ksf = Identity;
    }

    struct DeterministicTestRng {
        bytes: Vec<u8>,
        pos: usize,
    }

    impl DeterministicTestRng {
        fn new(bytes: Vec<u8>) -> Self {
            Self { bytes, pos: 0 }
        }
    }

    impl Rand08RngCore for DeterministicTestRng {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }

        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let end = self.pos + dest.len();
            dest.copy_from_slice(&self.bytes[self.pos..end]);
            self.pos = end;
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Rand08Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl Rand08CryptoRng for DeterministicTestRng {}

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[derive(Deserialize)]
    struct Rfc9807VectorsFile {
        real: Vec<Rfc9807RealVector>,
        fake: Vec<Rfc9807FakeVector>,
    }

    #[derive(Deserialize)]
    struct Rfc9807RealVector {
        section: String,
        context: String,
        client_identity: Option<String>,
        server_identity: Option<String>,
        oprf_seed: String,
        credential_identifier: String,
        password: String,
        envelope_nonce: String,
        masking_nonce: String,
        server_private_key: String,
        server_public_key: String,
        server_nonce: String,
        client_nonce: String,
        client_keyshare_seed: String,
        server_keyshare_seed: String,
        blind_registration: String,
        blind_login: String,
        registration_request: String,
        registration_response: String,
        registration_upload: String,
        ke1: String,
        ke2: String,
        ke3: String,
        export_key: String,
        session_key: String,
    }

    #[derive(Deserialize)]
    struct Rfc9807FakeVector {
        section: String,
        context: String,
        client_identity: Option<String>,
        server_identity: Option<String>,
        oprf_seed: String,
        credential_identifier: String,
        masking_nonce: String,
        client_public_key: String,
        server_private_key: String,
        server_public_key: String,
        server_nonce: String,
        server_keyshare_seed: String,
        masking_key: String,
        ke1: String,
        ke2: String,
    }

    #[test]
    fn opaque_rfc9807_ristretto255_sha512_real_and_fake_vectors() {
        let data: Rfc9807VectorsFile = serde_json::from_str(include_str!(
            "../../../../test-vectors/opaque_rfc9807_ristretto255.json"
        ))
        .unwrap();
        assert_eq!(data.real.len(), 2);
        assert_eq!(data.fake.len(), 1);

        // 1. RFC 9807 Appendix C.1.1 and C.1.2 (Real Test Vectors 1 & 2)
        for v in &data.real {
            let context = decode_hex(&v.context);
            let client_id = v.client_identity.as_deref().map(decode_hex);
            let server_id = v.server_identity.as_deref().map(decode_hex);
            let identifiers = Identifiers {
                client: client_id.as_deref(),
                server: server_id.as_deref(),
            };

            let oprf_seed = decode_hex(&v.oprf_seed);
            let cred_id = decode_hex(&v.credential_identifier);
            let password = decode_hex(&v.password);
            let server_sk = decode_hex(&v.server_private_key);
            let server_pk = decode_hex(&v.server_public_key);

            // ServerSetup: oprf_seed (64 B) || server_sk (32 B) || dummy_pk (32 B)
            let mut setup_bytes = Vec::with_capacity(128);
            setup_bytes.extend_from_slice(&oprf_seed);
            setup_bytes.extend_from_slice(&server_sk);
            setup_bytes.extend_from_slice(&server_pk);
            let server_setup =
                ServerSetup::<Rfc9807RistrettoSuite>::deserialize(&setup_bytes).unwrap();
            assert_eq!(
                server_setup.keypair().public().serialize().as_slice(),
                server_pk.as_slice(),
                "{}: server_public_key mismatch",
                v.section
            );

            // Registration: construct ClientRegistration state with RFC 9807's
            // exact blind_registration and registration_request, then run
            // ServerRegistration::start -> ClientRegistration::finish -> ServerRegistration::finish.
            let reg_req_bytes = decode_hex(&v.registration_request);
            let mut client_reg_state_bytes = Vec::with_capacity(64);
            client_reg_state_bytes.extend_from_slice(&decode_hex(&v.blind_registration));
            client_reg_state_bytes.extend_from_slice(&reg_req_bytes);
            let client_reg_state =
                ClientRegistration::<Rfc9807RistrettoSuite>::deserialize(&client_reg_state_bytes)
                    .unwrap();

            let reg_req =
                RegistrationRequest::<Rfc9807RistrettoSuite>::deserialize(&reg_req_bytes).unwrap();
            let srv_reg_start = ServerRegistration::<Rfc9807RistrettoSuite>::start(
                &server_setup,
                reg_req,
                &cred_id,
            )
            .unwrap();
            assert_eq!(
                srv_reg_start.message.serialize().as_slice(),
                decode_hex(&v.registration_response).as_slice(),
                "{}: registration_response mismatch",
                v.section
            );

            let mut env_rng = DeterministicTestRng::new(decode_hex(&v.envelope_nonce));
            let cli_reg_fin = client_reg_state
                .finish(
                    &mut env_rng,
                    &password,
                    srv_reg_start.message,
                    ClientRegistrationFinishParameters::new(identifiers, Some(&Identity)),
                )
                .unwrap();
            assert_eq!(
                cli_reg_fin.message.serialize().as_slice(),
                decode_hex(&v.registration_upload).as_slice(),
                "{}: registration_upload mismatch",
                v.section
            );
            assert_eq!(
                cli_reg_fin.export_key.as_slice(),
                decode_hex(&v.export_key).as_slice(),
                "{}: registration export_key mismatch",
                v.section
            );

            let pw_file = ServerRegistration::<Rfc9807RistrettoSuite>::finish(cli_reg_fin.message);

            // Login step 1: derive client_e_sk from client_keyshare_seed via
            // ClientLogin::start, verify client_nonce + client_e_pk match KE1,
            // and inject RFC 9807's exact blind_login + blinded_element.
            let ke1_bytes = decode_hex(&v.ke1);
            let mut cli_start_seed = Vec::with_capacity(64 + 32 + 32);
            cli_start_seed.extend_from_slice(&[0x11u8; 64]); // consumed by voprf::OprfClient::blind
            cli_start_seed.extend_from_slice(&decode_hex(&v.client_keyshare_seed));
            cli_start_seed.extend_from_slice(&decode_hex(&v.client_nonce));
            let mut cli_start_rng = DeterministicTestRng::new(cli_start_seed);
            let probe_start =
                ClientLogin::<Rfc9807RistrettoSuite>::start(&mut cli_start_rng, &password).unwrap();
            let probe_ke1 = probe_start.message.serialize();
            assert_eq!(
                &probe_ke1[32..],
                &ke1_bytes[32..],
                "{}: client_nonce || client_e_pk mismatch",
                v.section
            );
            let mut client_login_state_bytes = probe_start.state.serialize().to_vec();
            client_login_state_bytes[0..32].copy_from_slice(&decode_hex(&v.blind_login));
            client_login_state_bytes[32..64].copy_from_slice(&ke1_bytes[0..32]);
            let client_login_state =
                ClientLogin::<Rfc9807RistrettoSuite>::deserialize(&client_login_state_bytes)
                    .unwrap();

            // Login step 2 (Server): ServerLogin::start consumes dummy masking_key (64 B),
            // masking_nonce (32 B), server_keyshare_seed (32 B), server_nonce (32 B).
            let mut srv_login_seed = Vec::with_capacity(64 + 32 + 32 + 32);
            srv_login_seed.extend_from_slice(&[0u8; 64]); // dummy masking_key (unused on Some)
            srv_login_seed.extend_from_slice(&decode_hex(&v.masking_nonce));
            srv_login_seed.extend_from_slice(&decode_hex(&v.server_keyshare_seed));
            srv_login_seed.extend_from_slice(&decode_hex(&v.server_nonce));
            let mut srv_login_rng = DeterministicTestRng::new(srv_login_seed);
            let cred_req =
                CredentialRequest::<Rfc9807RistrettoSuite>::deserialize(&ke1_bytes).unwrap();
            let srv_login_start = ServerLogin::<Rfc9807RistrettoSuite>::start(
                &mut srv_login_rng,
                &server_setup,
                Some(pw_file),
                cred_req,
                &cred_id,
                ServerLoginParameters {
                    context: Some(&context),
                    identifiers,
                },
            )
            .unwrap();
            assert_eq!(
                srv_login_start.message.serialize().as_slice(),
                decode_hex(&v.ke2).as_slice(),
                "{}: KE2 mismatch",
                v.section
            );

            // Login step 3 (Client finish)
            let mut unused_rng = DeterministicTestRng::new(Vec::new());
            let cli_login_fin = client_login_state
                .finish(
                    &mut unused_rng,
                    &password,
                    srv_login_start.message,
                    ClientLoginFinishParameters::new(Some(&context), identifiers, Some(&Identity)),
                )
                .unwrap();
            assert_eq!(
                cli_login_fin.message.serialize().as_slice(),
                decode_hex(&v.ke3).as_slice(),
                "{}: KE3 mismatch",
                v.section
            );
            assert_eq!(
                cli_login_fin.export_key.as_slice(),
                decode_hex(&v.export_key).as_slice(),
                "{}: login export_key mismatch",
                v.section
            );
            assert_eq!(
                cli_login_fin.session_key.as_slice(),
                decode_hex(&v.session_key).as_slice(),
                "{}: client session_key mismatch",
                v.section
            );

            // Login step 4 (Server finish)
            let srv_login_fin = srv_login_start
                .state
                .finish(
                    cli_login_fin.message,
                    ServerLoginParameters {
                        context: Some(&context),
                        identifiers,
                    },
                )
                .unwrap();
            assert_eq!(
                srv_login_fin.session_key.as_slice(),
                decode_hex(&v.session_key).as_slice(),
                "{}: server session_key mismatch",
                v.section
            );
        }

        // 2. RFC 9807 Appendix C.2.1 (Fake Test Vector 1)
        for v in &data.fake {
            let context = decode_hex(&v.context);
            let client_id = v.client_identity.as_deref().map(decode_hex);
            let server_id = v.server_identity.as_deref().map(decode_hex);
            let identifiers = Identifiers {
                client: client_id.as_deref(),
                server: server_id.as_deref(),
            };

            let mut setup_bytes = Vec::with_capacity(128);
            setup_bytes.extend_from_slice(&decode_hex(&v.oprf_seed));
            setup_bytes.extend_from_slice(&decode_hex(&v.server_private_key));
            setup_bytes.extend_from_slice(&decode_hex(&v.client_public_key));
            let server_setup =
                ServerSetup::<Rfc9807RistrettoSuite>::deserialize(&setup_bytes).unwrap();
            assert_eq!(
                server_setup.keypair().public().serialize().as_slice(),
                decode_hex(&v.server_public_key).as_slice(),
                "{}: server_public_key mismatch",
                v.section
            );

            let mut srv_rng_bytes = Vec::with_capacity(64 + 32 + 32 + 32);
            srv_rng_bytes.extend_from_slice(&decode_hex(&v.masking_key));
            srv_rng_bytes.extend_from_slice(&decode_hex(&v.masking_nonce));
            srv_rng_bytes.extend_from_slice(&decode_hex(&v.server_keyshare_seed));
            srv_rng_bytes.extend_from_slice(&decode_hex(&v.server_nonce));
            let mut srv_rng = DeterministicTestRng::new(srv_rng_bytes);

            let cred_req =
                CredentialRequest::<Rfc9807RistrettoSuite>::deserialize(&decode_hex(&v.ke1))
                    .unwrap();
            let srv_login_start = ServerLogin::<Rfc9807RistrettoSuite>::start(
                &mut srv_rng,
                &server_setup,
                None,
                cred_req,
                &decode_hex(&v.credential_identifier),
                ServerLoginParameters {
                    context: Some(&context),
                    identifiers,
                },
            )
            .unwrap();
            assert_eq!(
                srv_login_start.message.serialize().as_slice(),
                decode_hex(&v.ke2).as_slice(),
                "{}: fake KE2 mismatch",
                v.section
            );
        }
    }
}
