//! Authenticated IPC protocol (`postcard` versioned envelopes + Noise-XX
//! hybrid `X25519 + ML-KEM-768` handshake with 5-word pairing fingerprint) for
//! Password Keeper (`pk`). Usable on both native and `wasm32` targets.

pub mod envelope;
pub mod noise;
pub mod unlock;

use thiserror::Error;

pub use envelope::{
    AgentFillErrorCode, AgentFillOutcome, FieldKind, FillPolicy, IPC_PROTOCOL_VERSION, IpcEnvelope,
    IpcMessage, MAX_IPC_FRAME_BYTES, TargetTabSelector, decode_envelope, encode_envelope,
};
pub use noise::{
    BridgeIdentity, InitiatorState, NoiseTransport, PeerIdentityPublic, ResponderState,
    initiator_finish, initiator_start, responder_finish, responder_step,
};
pub use unlock::{UnlockKey, seal_unlock_session};

/// Errors returned by `pk-ipc-proto` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IpcError {
    /// Envelope version is unsupported by this build.
    #[error("unsupported ipc protocol version: {0}")]
    UnsupportedVersion(u16),
    /// Frame exceeds [`MAX_IPC_FRAME_BYTES`].
    #[error("ipc frame exceeds maximum size")]
    FrameTooLarge,
    /// `postcard` serialization or deserialization failed.
    #[error("ipc codec error")]
    Codec,
    /// Peer static identity did not match the pinned key.
    #[error("untrusted ipc peer")]
    UntrustedPeer,
    /// Handshake message or signature verification failed.
    #[error("ipc handshake failed")]
    HandshakeFailed,
    /// AEAD transport decryption failed (tampered, replayed, or out-of-order).
    #[error("ipc transport decryption failed")]
    DecryptionFailed,
    /// Transport nonce counter reached `u64::MAX`.
    #[error("ipc nonce counter exhausted")]
    NonceExhausted,
    /// Underlying cryptographic operation failed.
    #[error("ipc cryptographic error")]
    Crypto,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn postcard_envelopes_round_trip_and_reject_bad_version() {
        let messages = vec![
            IpcMessage::BridgeHello {
                client_name: "pk-extension".into(),
                client_version: "0.1.0".into(),
            },
            IpcMessage::UnlockRequest {
                request_id: "req-1".into(),
                reason: "autofill".into(),
                response_key: vec![7, 8, 9],
            },
            IpcMessage::UnlockResponse {
                request_id: "req-1".into(),
                account_id: Some("jane".into()),
                sealed_session_blob: Some(vec![1, 2, 3]),
            },
            IpcMessage::UnlockResponse {
                request_id: "req-1".into(),
                account_id: None,
                sealed_session_blob: None,
            },
            IpcMessage::LockBroadcast {
                reason: "idle".into(),
            },
            IpcMessage::VaultChanged { revision_id: 42 },
            IpcMessage::FillOpen {
                request_id: "req-2".into(),
                item_id: "item-1".into(),
                uri: "https://example.com".into(),
                expires_at: 1_700_000_030,
            },
            IpcMessage::AgentFillRequest {
                request_id: "req-3".into(),
                pk_ref: "pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                item_id: "item-1".into(),
                fields: vec![FieldKind::Username, FieldKind::Password],
                target_tab_selector: TargetTabSelector::Active,
                policy: FillPolicy::FillOnly,
                grant_cbor: vec![1, 2, 3],
                grant_signature: vec![4, 5, 6],
            },
            IpcMessage::AgentFillResult(AgentFillOutcome::Ok {
                origin: "https://example.com".into(),
                title: Some("Example".into()),
                filled_field_kinds: vec![FieldKind::Username, FieldKind::Password],
                submitted: false,
                exposure: "dom-readable".into(),
            }),
        ];

        for msg in messages {
            let env = IpcEnvelope::v1(msg);
            let encoded = encode_envelope(&env).unwrap();
            let decoded = decode_envelope(&encoded).unwrap();
            assert_eq!(decoded, env);
        }

        let bad = IpcEnvelope {
            v: 99,
            message: IpcMessage::VaultChanged { revision_id: 1 },
        };
        assert_eq!(
            encode_envelope(&bad).unwrap_err(),
            IpcError::UnsupportedVersion(99)
        );
    }

    #[test]
    fn nothing_may_follow_an_envelope() {
        let envelope = IpcEnvelope::v1(IpcMessage::VaultChanged { revision_id: 7 });
        let mut bytes = encode_envelope(&envelope).unwrap();
        bytes.push(0);
        assert_eq!(decode_envelope(&bytes).unwrap_err(), IpcError::Codec);
    }

    #[test]
    fn wire_positions_of_messages_never_change() {
        let message = |message| encode_envelope(&IpcEnvelope::v1(message)).unwrap();
        // Version, position of the variant, content.
        assert_eq!(
            message(IpcMessage::LockBroadcast { reason: "a".into() }),
            [1, 3, 1, b'a']
        );
        assert_eq!(
            message(IpcMessage::UnlockRequest {
                request_id: "a".into(),
                reason: "b".into(),
                response_key: vec![9],
            }),
            [1, 1, 1, b'a', 1, b'b', 1, 9]
        );
        assert_eq!(
            message(IpcMessage::VaultChanged { revision_id: 7 }),
            [1, 4, 7]
        );
        assert_eq!(
            message(IpcMessage::AgentFillResult(AgentFillOutcome::Err {
                code: AgentFillErrorCode::GrantExpired
            })),
            [1, 7, 1, 5]
        );
    }

    #[test]
    fn identities_survive_storage() {
        let identity = BridgeIdentity::generate().unwrap();
        let restored = BridgeIdentity::from_seed_bytes(identity.to_seed_bytes().expose()).unwrap();
        assert_eq!(restored.public(), identity.public());
        assert!(BridgeIdentity::from_seed_bytes(&[1; 97]).is_err());

        let mut stored = identity.public().to_bytes().unwrap();
        assert_eq!(
            PeerIdentityPublic::from_bytes(&stored).unwrap(),
            identity.public()
        );
        stored.push(0);
        assert_eq!(
            PeerIdentityPublic::from_bytes(&stored).unwrap_err(),
            IpcError::Codec
        );
    }

    #[test]
    fn noise_xx_hybrid_handshake_fingerprint_and_transport() {
        let initiator = BridgeIdentity::generate().unwrap();
        let responder = BridgeIdentity::generate().unwrap();

        let (i_state, m1) = initiator_start(&initiator).unwrap();
        let (r_state, m2) = responder_step(&responder, &m1).unwrap();
        let (mut i_tx, m3) =
            initiator_finish(i_state, &initiator, &m2, Some(&responder.public())).unwrap();
        let mut r_tx =
            responder_finish(r_state, &responder, &m3, Some(&initiator.public())).unwrap();

        // Both sides derive the exact same 5-word pairing fingerprint.
        assert_eq!(i_tx.fingerprint(), r_tx.fingerprint());

        // Bidirectional AEAD transport works and rejects replay/tampering.
        let env = IpcEnvelope::v1(IpcMessage::UnlockRequest {
            request_id: "r1".into(),
            reason: "biometric".into(),
            response_key: vec![1],
        });
        let plain = encode_envelope(&env).unwrap();
        let ct = i_tx.seal(&plain).unwrap();
        assert_eq!(r_tx.open(&ct).unwrap(), plain);
        // Replay of the exact same frame is rejected.
        assert_eq!(r_tx.open(&ct).unwrap_err(), IpcError::DecryptionFailed);

        let reply = b"sealed-session-blob";
        let ct2 = r_tx.seal(reply).unwrap();
        assert_eq!(i_tx.open(&ct2).unwrap(), reply);
    }

    #[test]
    fn unpaired_peer_is_rejected_with_untrusted_peer() {
        let initiator = BridgeIdentity::generate().unwrap();
        let stranger = BridgeIdentity::generate().unwrap();
        let responder = BridgeIdentity::generate().unwrap();

        let (i_state, m1) = initiator_start(&stranger).unwrap();
        let (r_state, m2) = responder_step(&responder, &m1).unwrap();
        let (_, m3) = initiator_finish(i_state, &stranger, &m2, None).unwrap();

        assert_eq!(
            responder_finish(r_state, &responder, &m3, Some(&initiator.public())).unwrap_err(),
            IpcError::UntrustedPeer
        );
    }
}
