//! The extension's end of the channel to the desktop app (CR-3, CR-8, CR-9).

use oriel_ipc_proto::{
    BridgeIdentity, InitiatorState, IpcEnvelope, IpcError, IpcMessage, NoiseTransport,
    PeerIdentityPublic, UnlockKey, decode_envelope, encode_envelope, initiator_finish,
    initiator_start,
};

use super::{handles::Handles, insert_user_key};

thread_local! {
    static IDENTITIES: Handles<BridgeIdentity> = Handles::new();
    static HANDSHAKES: Handles<InitiatorState> = Handles::new();
    static TRANSPORTS: Handles<NoiseTransport> = Handles::new();
    static UNLOCK_KEYS: Handles<UnlockKey> = Handles::new();
}

fn with_identity<R>(handle: u32, run: impl FnOnce(&BridgeIdentity) -> R) -> Result<R, String> {
    IDENTITIES
        .with(|identities| identities.read(handle, run))
        .ok_or_else(|| "invalid identity handle".to_owned())
}

fn with_transport<R>(
    handle: u32,
    run: impl FnOnce(&mut NoiseTransport) -> Result<R, String>,
) -> Result<R, String> {
    TRANSPORTS
        .with(|transports| transports.change(handle, run))
        .ok_or_else(|| "invalid transport handle".to_owned())?
}

/// Create a new bridge identity and return its handle.
pub fn bridge_identity_create() -> Result<u32, String> {
    let identity =
        BridgeIdentity::generate().map_err(|_| "identity generation failed".to_owned())?;
    Ok(IDENTITIES.with(|identities| identities.insert(identity)))
}

/// Secret seeds of an identity (caller MUST wrap via WebCrypto before storage).
/// The bridge works before the vault is unlocked, so no vault key can protect
/// them.
pub fn bridge_identity_export(handle: u32) -> Result<Vec<u8>, String> {
    with_identity(handle, |it| it.to_seed_bytes().expose().to_vec())
}

/// Restore an identity from [`bridge_identity_export`].
pub fn bridge_identity_import(seeds: &[u8]) -> Result<u32, String> {
    let identity =
        BridgeIdentity::from_seed_bytes(seeds).map_err(|_| "invalid identity".to_owned())?;
    Ok(IDENTITIES.with(|identities| identities.insert(identity)))
}

/// Public keys of an identity, for the other side to pin.
pub fn bridge_identity_public(handle: u32) -> Result<Vec<u8>, String> {
    with_identity(handle, BridgeIdentity::public)?
        .to_bytes()
        .map_err(|_| "serialization failed".to_owned())
}

/// Start a handshake, returning `(state, message 1)`. Finish it with the same
/// identity.
pub fn bridge_handshake_start(identity: u32) -> Result<(u32, Vec<u8>), String> {
    let (state, message) = with_identity(identity, initiator_start)?
        .map_err(|_| "handshake start failed".to_owned())?;
    Ok((HANDSHAKES.with(|states| states.insert(state)), message))
}

/// Finish a handshake, returning `(transport, message 3)`. `pinned_peer` is
/// missing only while pairing, when the user compares the fingerprint.
pub fn bridge_handshake_finish(
    state: u32,
    identity: u32,
    message: &[u8],
    pinned_peer: Option<&[u8]>,
) -> Result<(u32, Vec<u8>), String> {
    let state = HANDSHAKES
        .with(|states| states.take(state))
        .ok_or_else(|| "invalid handshake state".to_owned())?;
    let pinned = pinned_peer
        .map(PeerIdentityPublic::from_bytes)
        .transpose()
        .map_err(|_| "invalid pinned peer".to_owned())?;
    let (transport, reply) = with_identity(identity, |it| {
        initiator_finish(state, it, message, pinned.as_ref())
    })?
    .map_err(|error| match error {
        IpcError::UntrustedPeer => "untrusted peer".to_owned(),
        _ => "handshake failed".to_owned(),
    })?;
    Ok((TRANSPORTS.with(|it| it.insert(transport)), reply))
}

/// Seal a frame over an established transport.
pub fn bridge_seal(transport: u32, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    with_transport(transport, |it| {
        it.seal(plaintext).map_err(|_| "seal failed".to_owned())
    })
}

/// Open a frame from an established transport.
pub fn bridge_open(transport: u32, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    with_transport(transport, |it| {
        it.open(ciphertext).map_err(|_| "open failed".to_owned())
    })
}

/// The five words that both applications show while pairing.
pub fn bridge_fingerprint(transport: u32) -> Result<[&'static str; 5], String> {
    with_transport(transport, |it| Ok(it.fingerprint()))
}

/// Public keys that the other side has proved to own, to pin after pairing.
pub fn bridge_peer_identity(transport: u32) -> Result<Vec<u8>, String> {
    with_transport(transport, |it| {
        it.peer_id()
            .to_bytes()
            .map_err(|_| "serialization failed".to_owned())
    })
}

/// Create the key of one `unlock/request`, returning `(key, response_key)`.
pub fn bridge_unlock_start() -> Result<(u32, Vec<u8>), String> {
    let key = UnlockKey::generate().map_err(|_| "key generation failed".to_owned())?;
    let public = key.public_key();
    Ok((UNLOCK_KEYS.with(|keys| keys.insert(key)), public))
}

/// Open `sealed_session_blob` of the `unlock/response`, returning a session
/// handle. The key works once, also if this fails.
pub fn bridge_unlock_finish(
    key: u32,
    account_id: &str,
    sealed: &[u8],
    now_unix: u64,
) -> Result<u32, String> {
    let key = UNLOCK_KEYS
        .with(|keys| keys.take(key))
        .ok_or_else(|| "invalid unlock key".to_owned())?;
    let (user_key, _) = key
        .open(sealed, account_id, now_unix)
        .map_err(|_| "session blob invalid or expired".to_owned())?;
    insert_user_key(user_key)
}

/// Drop an identity, handshake, transport or unlock key. Returns whether there was one.
pub fn bridge_close(handle: u32) -> bool {
    IDENTITIES.with(|it| it.take(handle)).is_some()
        || HANDSHAKES.with(|it| it.take(handle)).is_some()
        || TRANSPORTS.with(|it| it.take(handle)).is_some()
        || UNLOCK_KEYS.with(|it| it.take(handle)).is_some()
}

/// Encode a message such as `{"lock/broadcast":{"reason":"idle"}}`.
pub fn bridge_encode(message_json: &str) -> Result<Vec<u8>, String> {
    let message: IpcMessage =
        serde_json::from_str(message_json).map_err(|_| "invalid message".to_owned())?;
    encode_envelope(&IpcEnvelope::v1(message)).map_err(|error| error.to_string())
}

/// Decode a message into the JSON form that [`bridge_encode`] takes.
pub fn bridge_decode(bytes: &[u8]) -> Result<String, String> {
    let envelope = decode_envelope(bytes).map_err(|error| error.to_string())?;
    serde_json::to_string(&envelope.message).map_err(|_| "serialization failed".to_owned())
}
