//! End-to-end Noise-XX-style hybrid (`X25519 + ML-KEM-768` via X-Wing +
//! `Ed25519 + ML-DSA-65` mutual authentication) handshake, 5-word pairing
//! fingerprint derivation, and directional `XChaCha20-Poly1305` transport.
//!
//! Compiles identically on native targets and `wasm32-unknown-unknown` so
//! `pk-desktop`, `pk-extension` (WASM), and `pk-agent` terminate the channel
//! end-to-end while `pk-nm-host` relays opaque ciphertext frames blindly.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use pk_crypto::{
    HYBRID_KEYPAIR_ENCODED_LEN, HybridSignature, HybridSigningKey, HybridVerifyingKey, SecretBytes,
    UserHybridKeypair, XWingCiphertext, XWingPublicKey, XWingSecretKey, keys::fill_random,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{IpcError, MAX_IPC_FRAME_BYTES};

const HANDSHAKE_SIG_CONTEXT: &str = "pk-noise-xx-hybrid-v1";
const TRANSCRIPT_DOMAIN: &[u8] = b"pk-noise-xx-hybrid-transcript-v1";
const FINGERPRINT_DOMAIN: &[u8] = b"pk-bridge-fingerprint-v1:";

/// 64 distinct, phonetic-safe words used for 5-word pairing fingerprints (30 bits
/// per 5 words; Wait: 256 words below would give 40 bits — we use 64 here or 256).
const FINGERPRINT_WORDS: [&str; 64] = [
    "acorn", "amber", "anchor", "apple", "aspen", "atlas", "badge", "basil", "beacon", "birch",
    "bison", "bloom", "breeze", "brook", "canyon", "cedar", "chalk", "cider", "cliff", "cloud",
    "clover", "cobalt", "comet", "coral", "crane", "creek", "crown", "cypress", "delta", "dune",
    "eagle", "ember", "falcon", "fern", "finch", "fjord", "flint", "forest", "frost", "garden",
    "glacier", "granite", "harbor", "hazel", "heron", "horizon", "ivory", "jasper", "juniper",
    "kestrel", "lagoon", "lantern", "laurel", "linen", "lotus", "maple", "marble", "meadow",
    "meteor", "nebula", "nectar", "oak", "obsidian", "olive",
];

/// Public identity bundle of a bridge endpoint (pinned after pairing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerIdentityPublic {
    pub kem_pk: Vec<u8>,
    pub sig_pk: Vec<u8>,
}

impl PeerIdentityPublic {
    /// Encode for storage next to a pairing.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IpcError> {
        postcard::to_allocvec(self).map_err(|_| IpcError::Codec)
    }

    /// Decode a stored identity. Refuses trailing bytes and malformed keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IpcError> {
        let (identity, rest): (Self, _) =
            postcard::take_from_bytes(bytes).map_err(|_| IpcError::Codec)?;
        if !rest.is_empty() {
            return Err(IpcError::Codec);
        }
        XWingPublicKey::from_bytes(&identity.kem_pk).map_err(|_| IpcError::Codec)?;
        HybridVerifyingKey::from_bytes(&identity.sig_pk).map_err(|_| IpcError::Codec)?;
        Ok(identity)
    }
}

/// Long-term hybrid identity of a bridge endpoint (`pk-desktop`,
/// `pk-extension`, or `pk-agent`).
pub struct BridgeIdentity {
    kem_sk: XWingSecretKey,
    kem_pk: XWingPublicKey,
    sig_sk: HybridSigningKey,
    sig_pk: HybridVerifyingKey,
}

impl std::fmt::Debug for BridgeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeIdentity").finish_non_exhaustive()
    }
}

impl BridgeIdentity {
    /// Generate a fresh hybrid bridge identity (`X-Wing` KEM + `Ed25519 + ML-DSA-65`).
    pub fn generate() -> Result<Self, IpcError> {
        UserHybridKeypair::generate()
            .map(Self::from_keypair)
            .map_err(|_| IpcError::Crypto)
    }

    fn from_keypair(pair: UserHybridKeypair) -> Self {
        let (kem_sk, sig_sk) = pair.into_parts();
        Self {
            kem_pk: kem_sk.public_key(),
            sig_pk: sig_sk.verifying_key(),
            kem_sk,
            sig_sk,
        }
    }

    /// Secret seeds of this identity. The caller MUST wrap them before storage.
    #[must_use]
    pub fn to_seed_bytes(&self) -> SecretBytes<HYBRID_KEYPAIR_ENCODED_LEN> {
        UserHybridKeypair::encode_seeds(&self.kem_sk, &self.sig_sk)
    }

    /// Restore an identity from [`Self::to_seed_bytes`].
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, IpcError> {
        UserHybridKeypair::from_seed_bytes(bytes)
            .map(Self::from_keypair)
            .map_err(|_| IpcError::Crypto)
    }

    /// Export the public identity bundle for peer pinning.
    #[must_use]
    pub fn public(&self) -> PeerIdentityPublic {
        PeerIdentityPublic {
            kem_pk: self.kem_pk.to_bytes().to_vec(),
            sig_pk: self.sig_pk.to_bytes().to_vec(),
        }
    }
}

/// Handshake message 1: Initiator -> Responder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeMsg1 {
    pub e_i_pk: Vec<u8>,
    pub nonce: [u8; 32],
}

/// Handshake message 2: Responder -> Initiator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeMsg2 {
    pub ct_e: Vec<u8>,
    pub e_r_pk: Vec<u8>,
    pub responder_id: PeerIdentityPublic,
    pub sig_r: Vec<u8>,
}

/// Handshake message 3: Initiator -> Responder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeMsg3 {
    pub ct_r: Vec<u8>,
    pub ct_s: Vec<u8>,
    pub initiator_id: PeerIdentityPublic,
    pub sig_i: Vec<u8>,
}

/// Initiator state between Msg 1 and Msg 2.
pub struct InitiatorState {
    e_i_sk: XWingSecretKey,
    msg1_bytes: Vec<u8>,
}

/// Responder state between Msg 2 and Msg 3.
pub struct ResponderState {
    e_r_sk: XWingSecretKey,
    e_r_pk: XWingPublicKey,
    k_e: pk_crypto::SecretBytes<32>,
    transcript_after_m2: [u8; 64],
}

/// Authenticated directional `XChaCha20-Poly1305` transport established after
/// completing the 3-message Noise-XX hybrid handshake.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NoiseTransport {
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: u64,
    recv_counter: u64,
    #[zeroize(skip)]
    handshake_hash: [u8; 32],
    #[zeroize(skip)]
    peer_id: PeerIdentityPublic,
}

impl std::fmt::Debug for NoiseTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseTransport")
            .field("send_counter", &self.send_counter)
            .field("recv_counter", &self.recv_counter)
            .finish_non_exhaustive()
    }
}

impl NoiseTransport {
    /// 5-word pairing fingerprint bound to the completed handshake transcript
    /// and both peers' static identities.
    #[must_use]
    pub fn fingerprint(&self) -> [&'static str; 5] {
        pairing_fingerprint(&self.handshake_hash)
    }

    /// Verified static public identity of the remote peer.
    #[must_use]
    pub const fn peer_id(&self) -> &PeerIdentityPublic {
        &self.peer_id
    }

    /// Seal `plaintext` into a directional AEAD ciphertext frame with monotonic
    /// counter nonce.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, IpcError> {
        if plaintext.len() > MAX_IPC_FRAME_BYTES {
            return Err(IpcError::FrameTooLarge);
        }
        let counter = self.send_counter;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(IpcError::NonceExhausted)?;
        let nonce = counter_nonce(counter);
        let cipher = XChaCha20Poly1305::new((&self.send_key).into());
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &self.handshake_hash,
                },
            )
            .map_err(|_| IpcError::Crypto)?;
        Ok(ct)
    }

    /// Open a directional AEAD ciphertext frame, enforcing strict monotonic
    /// counter order (rejecting replays, reorders, and tampering).
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, IpcError> {
        if ciphertext.len() > MAX_IPC_FRAME_BYTES + 16 {
            return Err(IpcError::FrameTooLarge);
        }
        let counter = self.recv_counter;
        let nonce = counter_nonce(counter);
        let cipher = XChaCha20Poly1305::new((&self.recv_key).into());
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &self.handshake_hash,
                },
            )
            .map_err(|_| IpcError::DecryptionFailed)?;
        self.recv_counter = self
            .recv_counter
            .checked_add(1)
            .ok_or(IpcError::NonceExhausted)?;
        Ok(pt)
    }
}

/// Derive a deterministic 5-word pairing fingerprint from `handshake_hash`.
#[must_use]
pub fn pairing_fingerprint(handshake_hash: &[u8; 32]) -> [&'static str; 5] {
    let mut hasher = Sha512::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(handshake_hash);
    let digest = hasher.finalize();
    [
        FINGERPRINT_WORDS[usize::from(digest[0]) % FINGERPRINT_WORDS.len()],
        FINGERPRINT_WORDS[usize::from(digest[1]) % FINGERPRINT_WORDS.len()],
        FINGERPRINT_WORDS[usize::from(digest[2]) % FINGERPRINT_WORDS.len()],
        FINGERPRINT_WORDS[usize::from(digest[3]) % FINGERPRINT_WORDS.len()],
        FINGERPRINT_WORDS[usize::from(digest[4]) % FINGERPRINT_WORDS.len()],
    ]
}

/// Step 1 (Initiator): generate ephemeral X-Wing keypair and produce Msg 1.
pub fn initiator_start() -> Result<(InitiatorState, Vec<u8>), IpcError> {
    let e_i_sk = XWingSecretKey::generate().map_err(|_| IpcError::Crypto)?;
    let e_i_pk = e_i_sk.public_key();
    let mut nonce = [0u8; 32];
    fill_random(&mut nonce).map_err(|_| IpcError::Crypto)?;
    let msg1 = HandshakeMsg1 {
        e_i_pk: e_i_pk.to_bytes(),
        nonce,
    };
    let msg1_bytes = postcard::to_allocvec(&msg1).map_err(|_| IpcError::Codec)?;
    Ok((
        InitiatorState {
            e_i_sk,
            msg1_bytes: msg1_bytes.clone(),
        },
        msg1_bytes,
    ))
}

/// Step 2 (Responder): process Msg 1, encapsulate to `e_i`, sign transcript
/// with `responder_id`, and emit Msg 2.
pub fn responder_step(
    responder_id: &BridgeIdentity,
    msg1_bytes: &[u8],
) -> Result<(ResponderState, Vec<u8>), IpcError> {
    let msg1: HandshakeMsg1 = postcard::from_bytes(msg1_bytes).map_err(|_| IpcError::Codec)?;
    let e_i_pk = XWingPublicKey::from_bytes(&msg1.e_i_pk).map_err(|_| IpcError::HandshakeFailed)?;
    let (ct_e, ss_e) = e_i_pk.encapsulate().map_err(|_| IpcError::Crypto)?;
    let k_e = ss_e
        .derive_subkey::<32>("pk-noise-e", &e_i_pk, &ct_e)
        .map_err(|_| IpcError::Crypto)?;
    let e_r_sk = XWingSecretKey::generate().map_err(|_| IpcError::Crypto)?;
    let e_r_pk = e_r_sk.public_key();

    let r_pub = responder_id.public();
    let h2 = transcript_h2(msg1_bytes, &ct_e, &e_r_pk, &r_pub);
    let sig_r = responder_id
        .sig_sk
        .sign(HANDSHAKE_SIG_CONTEXT, &h2)
        .map_err(|_| IpcError::Crypto)?;

    let msg2 = HandshakeMsg2 {
        ct_e: ct_e.to_bytes(),
        e_r_pk: e_r_pk.to_bytes(),
        responder_id: r_pub,
        sig_r: sig_r.to_bytes().to_vec(),
    };
    let msg2_bytes = postcard::to_allocvec(&msg2).map_err(|_| IpcError::Codec)?;

    Ok((
        ResponderState {
            e_r_sk,
            e_r_pk,
            k_e,
            transcript_after_m2: h2,
        },
        msg2_bytes,
    ))
}

/// Step 3 (Initiator): verify Msg 2 (and optional `pinned_responder`),
/// encapsulate to `e_r` and `s_r`, sign transcript with `initiator_id`, and
/// return `(NoiseTransport, msg3_bytes)`.
pub fn initiator_finish(
    state: InitiatorState,
    initiator_id: &BridgeIdentity,
    msg2_bytes: &[u8],
    pinned_responder: Option<&PeerIdentityPublic>,
) -> Result<(NoiseTransport, Vec<u8>), IpcError> {
    let msg2: HandshakeMsg2 = postcard::from_bytes(msg2_bytes).map_err(|_| IpcError::Codec)?;
    if let Some(pinned) = pinned_responder
        && pinned != &msg2.responder_id
    {
        return Err(IpcError::UntrustedPeer);
    }

    let ct_e = XWingCiphertext::from_bytes(&msg2.ct_e).map_err(|_| IpcError::HandshakeFailed)?;
    let e_r_pk = XWingPublicKey::from_bytes(&msg2.e_r_pk).map_err(|_| IpcError::HandshakeFailed)?;
    let r_sig_pk = HybridVerifyingKey::from_bytes(&msg2.responder_id.sig_pk)
        .map_err(|_| IpcError::HandshakeFailed)?;
    let r_kem_pk = XWingPublicKey::from_bytes(&msg2.responder_id.kem_pk)
        .map_err(|_| IpcError::HandshakeFailed)?;
    let sig_r = HybridSignature::from_bytes(&msg2.sig_r).map_err(|_| IpcError::HandshakeFailed)?;

    let h2 = transcript_h2(&state.msg1_bytes, &ct_e, &e_r_pk, &msg2.responder_id);
    r_sig_pk
        .verify(HANDSHAKE_SIG_CONTEXT, &h2, &sig_r)
        .map_err(|_| IpcError::HandshakeFailed)?;

    let e_i_pk = state.e_i_sk.public_key();
    let ss_e = state.e_i_sk.decapsulate(&ct_e);
    let k_e = ss_e
        .derive_subkey::<32>("pk-noise-e", &e_i_pk, &ct_e)
        .map_err(|_| IpcError::Crypto)?;
    let (ct_r, ss_r) = e_r_pk.encapsulate().map_err(|_| IpcError::Crypto)?;
    let k_r = ss_r
        .derive_subkey::<32>("pk-noise-r", &e_r_pk, &ct_r)
        .map_err(|_| IpcError::Crypto)?;
    let (ct_s, ss_s) = r_kem_pk.encapsulate().map_err(|_| IpcError::Crypto)?;
    let k_s = ss_s
        .derive_subkey::<32>("pk-noise-s", &r_kem_pk, &ct_s)
        .map_err(|_| IpcError::Crypto)?;

    let i_pub = initiator_id.public();
    let h3 = transcript_h3(&h2, &ct_r, &ct_s, &i_pub);
    let sig_i = initiator_id
        .sig_sk
        .sign(HANDSHAKE_SIG_CONTEXT, &h3)
        .map_err(|_| IpcError::Crypto)?;

    let msg3 = HandshakeMsg3 {
        ct_r: ct_r.to_bytes(),
        ct_s: ct_s.to_bytes(),
        initiator_id: i_pub,
        sig_i: sig_i.to_bytes().to_vec(),
    };
    let msg3_bytes = postcard::to_allocvec(&msg3).map_err(|_| IpcError::Codec)?;

    let keys = derive_session_keys(&h3, k_e.expose(), k_r.expose(), k_s.expose())?;
    Ok((
        NoiseTransport {
            send_key: keys.i2r,
            recv_key: keys.r2i,
            send_counter: 0,
            recv_counter: 0,
            handshake_hash: keys.hhash,
            peer_id: msg2.responder_id,
        },
        msg3_bytes,
    ))
}

/// Step 4 (Responder): verify Msg 3 (enforcing `pinned_initiator` when
/// supplied, rejecting unpaired peers with [`IpcError::UntrustedPeer`]) and
/// establish [`NoiseTransport`].
pub fn responder_finish(
    state: ResponderState,
    responder_id: &BridgeIdentity,
    msg3_bytes: &[u8],
    pinned_initiator: Option<&PeerIdentityPublic>,
) -> Result<NoiseTransport, IpcError> {
    let msg3: HandshakeMsg3 = postcard::from_bytes(msg3_bytes).map_err(|_| IpcError::Codec)?;
    if let Some(pinned) = pinned_initiator
        && pinned != &msg3.initiator_id
    {
        return Err(IpcError::UntrustedPeer);
    }

    let ct_r = XWingCiphertext::from_bytes(&msg3.ct_r).map_err(|_| IpcError::HandshakeFailed)?;
    let ct_s = XWingCiphertext::from_bytes(&msg3.ct_s).map_err(|_| IpcError::HandshakeFailed)?;
    let i_sig_pk = HybridVerifyingKey::from_bytes(&msg3.initiator_id.sig_pk)
        .map_err(|_| IpcError::HandshakeFailed)?;
    let sig_i = HybridSignature::from_bytes(&msg3.sig_i).map_err(|_| IpcError::HandshakeFailed)?;

    let h3 = transcript_h3(&state.transcript_after_m2, &ct_r, &ct_s, &msg3.initiator_id);
    i_sig_pk
        .verify(HANDSHAKE_SIG_CONTEXT, &h3, &sig_i)
        .map_err(|_| IpcError::HandshakeFailed)?;

    let ss_r = state.e_r_sk.decapsulate(&ct_r);
    let k_r = ss_r
        .derive_subkey::<32>("pk-noise-r", &state.e_r_pk, &ct_r)
        .map_err(|_| IpcError::Crypto)?;
    let ss_s = responder_id.kem_sk.decapsulate(&ct_s);
    let k_s = ss_s
        .derive_subkey::<32>("pk-noise-s", &responder_id.kem_pk, &ct_s)
        .map_err(|_| IpcError::Crypto)?;

    let keys = derive_session_keys(&h3, state.k_e.expose(), k_r.expose(), k_s.expose())?;
    Ok(NoiseTransport {
        send_key: keys.r2i,
        recv_key: keys.i2r,
        send_counter: 0,
        recv_counter: 0,
        handshake_hash: keys.hhash,
        peer_id: msg3.initiator_id,
    })
}

fn transcript_h2(
    msg1_bytes: &[u8],
    ct_e: &XWingCiphertext,
    e_r_pk: &XWingPublicKey,
    r_pub: &PeerIdentityPublic,
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(TRANSCRIPT_DOMAIN);
    h.update(b":m2:");
    h.update((msg1_bytes.len() as u64).to_be_bytes());
    h.update(msg1_bytes);
    h.update(ct_e.to_bytes());
    h.update(e_r_pk.to_bytes());
    h.update(&r_pub.kem_pk);
    h.update(&r_pub.sig_pk);
    h.finalize().into()
}

fn transcript_h3(
    h2: &[u8; 64],
    ct_r: &XWingCiphertext,
    ct_s: &XWingCiphertext,
    i_pub: &PeerIdentityPublic,
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(TRANSCRIPT_DOMAIN);
    h.update(b":m3:");
    h.update(h2);
    h.update(ct_r.to_bytes());
    h.update(ct_s.to_bytes());
    h.update(&i_pub.kem_pk);
    h.update(&i_pub.sig_pk);
    h.finalize().into()
}

struct SessionKeys {
    i2r: [u8; 32],
    r2i: [u8; 32],
    hhash: [u8; 32],
}

fn derive_session_keys(
    transcript_hash: &[u8; 64],
    ss_e: &[u8; 32],
    ss_r: &[u8; 32],
    ss_s: &[u8; 32],
) -> Result<SessionKeys, IpcError> {
    let mut ikm = [0u8; 96];
    ikm[0..32].copy_from_slice(ss_e);
    ikm[32..64].copy_from_slice(ss_r);
    ikm[64..96].copy_from_slice(ss_s);

    let hk = Hkdf::<Sha512>::new(Some(transcript_hash), &ikm);
    ikm.zeroize();

    let mut i2r = [0u8; 32];
    let mut r2i = [0u8; 32];
    let mut hhash = [0u8; 32];
    hk.expand(b"pk-noise-i2r-v1", &mut i2r)
        .map_err(|_| IpcError::Crypto)?;
    hk.expand(b"pk-noise-r2i-v1", &mut r2i)
        .map_err(|_| IpcError::Crypto)?;
    hk.expand(b"pk-noise-hhash-v1", &mut hhash)
        .map_err(|_| IpcError::Crypto)?;
    Ok(SessionKeys { i2r, r2i, hhash })
}

fn counter_nonce(counter: u64) -> XNonce {
    let mut bytes = [0u8; 24];
    bytes[16..24].copy_from_slice(&counter.to_be_bytes());
    XNonce::from(bytes)
}
