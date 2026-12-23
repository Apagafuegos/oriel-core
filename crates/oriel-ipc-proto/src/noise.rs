//! End-to-end Noise-XX-style hybrid (`X25519 + ML-KEM-768` via X-Wing +
//! `Ed25519 + ML-DSA-65` mutual authentication) handshake, 5-word pairing
//! fingerprint derivation, and directional `XChaCha20-Poly1305` transport.
//!
//! Compiles identically on native targets and `wasm32-unknown-unknown` so
//! `oriel-desktop`, `oriel-extension` (WASM), and `oriel-agent` terminate the channel
//! end-to-end while `oriel-nm-host` relays opaque ciphertext frames blindly.
//!
//! The fingerprint has only 30 bits, so nobody may be able to choose a value
//! that it depends on after seeing the others (CR-9). The initiator commits to
//! its identity and a random nonce in message 1, the responder adds fresh keys
//! in message 2, and message 3 opens the commitment. The fingerprint covers
//! exactly these. An attacker in the middle therefore gets one guess for each
//! handshake, and **both sides MUST allow only one handshake per pairing**: if
//! it fails, only the user may start another. Otherwise the attacker repeats
//! the handshake with one side until its words match those of the other.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use oriel_crypto::{
    HYBRID_KEYPAIR_ENCODED_LEN, HybridSignature, HybridSigningKey, HybridVerifyingKey, SecretBytes,
    UserHybridKeypair, XWingCiphertext, XWingPublicKey, XWingSecretKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{IpcError, MAX_IPC_FRAME_BYTES, envelope::decode_exact};

const HANDSHAKE_SIG_CONTEXT: &str = "pk-noise-xx-hybrid-v2";
const TRANSCRIPT_DOMAIN: &[u8] = b"pk-noise-xx-hybrid-transcript-v2";
const COMMITMENT_DOMAIN: &[u8] = b"pk-bridge-commitment-v2:";
const FINGERPRINT_DOMAIN: &[u8] = b"pk-bridge-fingerprint-v2:";

/// 64 distinct, phonetic-safe words. Five of them are 30 bits.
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
        let identity: Self = decode_exact(bytes)?;
        XWingPublicKey::from_bytes(&identity.kem_pk).map_err(|_| IpcError::Codec)?;
        HybridVerifyingKey::from_bytes(&identity.sig_pk).map_err(|_| IpcError::Codec)?;
        Ok(identity)
    }
}

/// Long-term hybrid identity of a bridge endpoint (`oriel-desktop`,
/// `oriel-extension`, or `oriel-agent`).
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
    /// Binds the initiator to `initiator_id` and `nonce` of message 3.
    pub commitment: [u8; 32],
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
    /// Secret until now. Opens the commitment of message 1.
    pub nonce: [u8; 32],
    pub sig_i: Vec<u8>,
}

/// Initiator state between Msg 1 and Msg 2.
pub struct InitiatorState {
    e_i_sk: XWingSecretKey,
    initiator_id: PeerIdentityPublic,
    nonce: SecretBytes<32>,
    msg1_bytes: Vec<u8>,
}

/// Responder state between Msg 2 and Msg 3.
pub struct ResponderState {
    e_r_sk: XWingSecretKey,
    e_r_pk: XWingPublicKey,
    k_e: oriel_crypto::SecretBytes<32>,
    commitment: [u8; 32],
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
    fingerprint: [&'static str; 5],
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
    /// 5-word pairing fingerprint bound to the ephemeral keys and static
    /// identities of both peers.
    #[must_use]
    pub const fn fingerprint(&self) -> [&'static str; 5] {
        self.fingerprint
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

fn commit(initiator_id: &PeerIdentityPublic, nonce: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(COMMITMENT_DOMAIN);
    h.update(nonce);
    h.update(&initiator_id.kem_pk);
    h.update(&initiator_id.sig_pk);
    let digest = h.finalize();
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&digest[..32]);
    commitment
}

/// Derive the 5-word pairing fingerprint. It MUST NOT depend on anything that
/// the initiator can still choose in message 3, such as the ciphertexts there.
/// `h2` contains the commitment, and with it the identity of the initiator.
fn pairing_fingerprint(h2: &[u8; 64], nonce: &[u8; 32]) -> [&'static str; 5] {
    let mut hasher = Sha512::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(h2);
    hasher.update(nonce);
    let digest = hasher.finalize();
    [
        FINGERPRINT_WORDS[usize::from(digest[0]) % FINGERPRINT_WORDS.len()],
        FINGERPRINT_WORDS[usize::from(digest[1]) % FINGERPRINT_WORDS.len()],
        FINGERPRINT_WORDS[usize::from(digest[2]) % FINGERPRINT_WORDS.len()],
        FINGERPRINT_WORDS[usize::from(digest[3]) % FINGERPRINT_WORDS.len()],
        FINGERPRINT_WORDS[usize::from(digest[4]) % FINGERPRINT_WORDS.len()],
    ]
}

/// Step 1 (Initiator): generate ephemeral X-Wing keypair, commit to
/// `initiator_id` and a random nonce, and produce Msg 1.
///
/// While pairing, call this once per pairing that the user has started, and
/// never again on your own after a failure.
pub fn initiator_start(
    initiator_id: &BridgeIdentity,
) -> Result<(InitiatorState, Vec<u8>), IpcError> {
    let e_i_sk = XWingSecretKey::generate().map_err(|_| IpcError::Crypto)?;
    let e_i_pk = e_i_sk.public_key();
    let nonce = SecretBytes::random().map_err(|_| IpcError::Crypto)?;
    let initiator_id = initiator_id.public();
    let msg1 = HandshakeMsg1 {
        e_i_pk: e_i_pk.to_bytes(),
        commitment: commit(&initiator_id, nonce.expose()),
    };
    let msg1_bytes = postcard::to_allocvec(&msg1).map_err(|_| IpcError::Codec)?;
    Ok((
        InitiatorState {
            e_i_sk,
            initiator_id,
            nonce,
            msg1_bytes: msg1_bytes.clone(),
        },
        msg1_bytes,
    ))
}

/// Step 2 (Responder): process Msg 1, encapsulate to `e_i`, sign transcript
/// with `responder_id`, and emit Msg 2.
///
/// While pairing, call this once per pairing that the user has started, and end
/// the pairing if the handshake fails. Whoever sent Msg 1 can compute the
/// fingerprint from Msg 2 and could otherwise repeat this until it suits them.
pub fn responder_step(
    responder_id: &BridgeIdentity,
    msg1_bytes: &[u8],
) -> Result<(ResponderState, Vec<u8>), IpcError> {
    let msg1: HandshakeMsg1 = decode_exact(msg1_bytes)?;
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
            commitment: msg1.commitment,
            transcript_after_m2: h2,
        },
        msg2_bytes,
    ))
}

/// Step 3 (Initiator): verify Msg 2 (and optional `pinned_responder`),
/// encapsulate to `e_r` and `s_r`, sign transcript with `initiator_id`, and
/// return `(NoiseTransport, msg3_bytes)`. `initiator_id` MUST be the identity
/// of step 1.
pub fn initiator_finish(
    state: InitiatorState,
    initiator_id: &BridgeIdentity,
    msg2_bytes: &[u8],
    pinned_responder: Option<&PeerIdentityPublic>,
) -> Result<(NoiseTransport, Vec<u8>), IpcError> {
    let i_pub = initiator_id.public();
    if i_pub != state.initiator_id {
        return Err(IpcError::HandshakeFailed);
    }
    let msg2: HandshakeMsg2 = decode_exact(msg2_bytes)?;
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

    let h3 = transcript_h3(&h2, &ct_r, &ct_s, &i_pub, state.nonce.expose());
    let sig_i = initiator_id
        .sig_sk
        .sign(HANDSHAKE_SIG_CONTEXT, &h3)
        .map_err(|_| IpcError::Crypto)?;

    let msg3 = HandshakeMsg3 {
        ct_r: ct_r.to_bytes(),
        ct_s: ct_s.to_bytes(),
        initiator_id: i_pub,
        nonce: *state.nonce.expose(),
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
            fingerprint: pairing_fingerprint(&h2, state.nonce.expose()),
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
    let msg3: HandshakeMsg3 = decode_exact(msg3_bytes)?;
    if let Some(pinned) = pinned_initiator
        && pinned != &msg3.initiator_id
    {
        return Err(IpcError::UntrustedPeer);
    }
    // Whoever pairs stores this key, although the handshake does not use it.
    XWingPublicKey::from_bytes(&msg3.initiator_id.kem_pk).map_err(|_| IpcError::HandshakeFailed)?;
    if commit(&msg3.initiator_id, &msg3.nonce) != state.commitment {
        return Err(IpcError::HandshakeFailed);
    }

    let ct_r = XWingCiphertext::from_bytes(&msg3.ct_r).map_err(|_| IpcError::HandshakeFailed)?;
    let ct_s = XWingCiphertext::from_bytes(&msg3.ct_s).map_err(|_| IpcError::HandshakeFailed)?;
    let i_sig_pk = HybridVerifyingKey::from_bytes(&msg3.initiator_id.sig_pk)
        .map_err(|_| IpcError::HandshakeFailed)?;
    let sig_i = HybridSignature::from_bytes(&msg3.sig_i).map_err(|_| IpcError::HandshakeFailed)?;

    let h2 = &state.transcript_after_m2;
    let h3 = transcript_h3(h2, &ct_r, &ct_s, &msg3.initiator_id, &msg3.nonce);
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
        fingerprint: pairing_fingerprint(h2, &msg3.nonce),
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
    nonce: &[u8; 32],
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(TRANSCRIPT_DOMAIN);
    h.update(b":m3:");
    h.update(h2);
    h.update(ct_r.to_bytes());
    h.update(ct_s.to_bytes());
    h.update(&i_pub.kem_pk);
    h.update(&i_pub.sig_pk);
    h.update(nonce);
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// What an attacker does who wants other words: finish the same handshake
    /// again, with everything signed correctly, but with another state.
    fn finish_with(
        change: impl FnOnce(&mut InitiatorState, &mut BridgeIdentity),
    ) -> Result<NoiseTransport, IpcError> {
        let mut initiator = BridgeIdentity::generate().unwrap();
        let responder = BridgeIdentity::generate().unwrap();
        let (mut state, m1) = initiator_start(&initiator).unwrap();
        let (pending, m2) = responder_step(&responder, &m1).unwrap();
        change(&mut state, &mut initiator);
        let (_, m3) = initiator_finish(state, &initiator, &m2, None).unwrap();
        responder_finish(pending, &responder, &m3, None)
    }

    #[test]
    fn message_3_cannot_replace_what_message_1_committed_to() {
        assert!(finish_with(|_, _| {}).is_ok());
        assert_eq!(
            finish_with(|state, _| state.nonce.expose_mut()[0] ^= 1).unwrap_err(),
            IpcError::HandshakeFailed
        );
        assert_eq!(
            finish_with(|state, identity| {
                *identity = BridgeIdentity::generate().unwrap();
                state.initiator_id = identity.public();
            })
            .unwrap_err(),
            IpcError::HandshakeFailed
        );
    }

    #[test]
    fn a_malformed_identity_is_refused_even_if_it_was_committed_to() {
        let initiator = BridgeIdentity::generate().unwrap();
        let responder = BridgeIdentity::generate().unwrap();
        let (state, m1) = initiator_start(&initiator).unwrap();
        let mut broken = initiator.public();
        broken.kem_pk.clear();
        let mut m1: HandshakeMsg1 = decode_exact(&m1).unwrap();
        m1.commitment = commit(&broken, state.nonce.expose());
        let m1 = postcard::to_allocvec(&m1).unwrap();
        let (pending, m2) = responder_step(&responder, &m1).unwrap();
        let state = InitiatorState {
            msg1_bytes: m1,
            ..state
        };
        let h2 = pending.transcript_after_m2;
        let (_, m3) = initiator_finish(state, &initiator, &m2, None).unwrap();
        let mut m3: HandshakeMsg3 = decode_exact(&m3).unwrap();
        let [ct_r, ct_s] = [&m3.ct_r, &m3.ct_s].map(|it| XWingCiphertext::from_bytes(it).unwrap());
        let h3 = transcript_h3(&h2, &ct_r, &ct_s, &broken, &m3.nonce);
        let signature = initiator.sig_sk.sign(HANDSHAKE_SIG_CONTEXT, &h3).unwrap();
        m3.initiator_id = broken;
        m3.sig_i = signature.to_bytes().to_vec();
        let m3 = postcard::to_allocvec(&m3).unwrap();
        assert_eq!(
            responder_finish(pending, &responder, &m3, None).unwrap_err(),
            IpcError::HandshakeFailed
        );
    }

    #[test]
    fn nothing_may_follow_a_handshake_message() {
        let initiator = BridgeIdentity::generate().unwrap();
        let responder = BridgeIdentity::generate().unwrap();
        let longer = |message: &[u8]| [message, &[0]].concat();

        let (state, m1) = initiator_start(&initiator).unwrap();
        assert_eq!(
            responder_step(&responder, &longer(&m1)).err(),
            Some(IpcError::Codec)
        );
        let (_, m2) = responder_step(&responder, &m1).unwrap();
        assert_eq!(
            initiator_finish(state, &initiator, &longer(&m2), None).err(),
            Some(IpcError::Codec)
        );
        let (state, m1) = initiator_start(&initiator).unwrap();
        let (pending, m2) = responder_step(&responder, &m1).unwrap();
        let (_, m3) = initiator_finish(state, &initiator, &m2, None).unwrap();
        assert_eq!(
            responder_finish(pending, &responder, &longer(&m3), None).err(),
            Some(IpcError::Codec)
        );
    }

    #[test]
    fn a_commitment_changed_on_the_way_ends_the_handshake() {
        let initiator = BridgeIdentity::generate().unwrap();
        let responder = BridgeIdentity::generate().unwrap();
        let (state, m1) = initiator_start(&initiator).unwrap();
        let mut changed: HandshakeMsg1 = decode_exact(&m1).unwrap();
        changed.commitment[0] ^= 1;
        let changed = postcard::to_allocvec(&changed).unwrap();
        let (_, m2) = responder_step(&responder, &changed).unwrap();
        assert_eq!(
            initiator_finish(state, &initiator, &m2, None).err(),
            Some(IpcError::HandshakeFailed)
        );
    }

    #[test]
    fn the_words_depend_on_both_sides() {
        let words = pairing_fingerprint(&[1; 64], &[2; 32]);
        assert_ne!(words, pairing_fingerprint(&[3; 64], &[2; 32]));
        assert_ne!(words, pairing_fingerprint(&[1; 64], &[3; 32]));
    }

    #[test]
    fn varying_message_3_does_not_change_the_words() {
        let initiator = BridgeIdentity::generate().unwrap();
        let responder = BridgeIdentity::generate().unwrap();
        let (state, m1) = initiator_start(&initiator).unwrap();
        let (_, m2) = responder_step(&responder, &m1).unwrap();
        let again = InitiatorState {
            e_i_sk: XWingSecretKey::from_seed_bytes(state.e_i_sk.expose_seed()).unwrap(),
            initiator_id: state.initiator_id.clone(),
            nonce: SecretBytes::from_array(*state.nonce.expose()),
            msg1_bytes: state.msg1_bytes.clone(),
        };
        let (first, first_m3) = initiator_finish(state, &initiator, &m2, None).unwrap();
        let (second, second_m3) = initiator_finish(again, &initiator, &m2, None).unwrap();
        assert_ne!(first_m3, second_m3);
        assert_ne!(first.handshake_hash, second.handshake_hash);
        assert_eq!(first.fingerprint(), second.fingerprint());
    }

    #[test]
    fn the_identity_must_be_the_same_in_both_steps() {
        let identity = BridgeIdentity::generate().unwrap();
        let other = BridgeIdentity::generate().unwrap();
        let (state, m1) = initiator_start(&identity).unwrap();
        let (_, m2) = responder_step(&other, &m1).unwrap();
        assert_eq!(
            initiator_finish(state, &other, &m2, None).unwrap_err(),
            IpcError::HandshakeFailed
        );
    }
}
