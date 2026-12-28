//! Length-prefixed `postcard` framing sealed per frame over [`NoiseTransport`].

use oriel_ipc_proto::NoiseTransport;
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    AgentProtoError,
    messages::{MAX_DATA_CHUNK_BYTES, MAX_FRAME_BYTES, ToAgent, ToHolder},
};

/// A length-prefixed wire frame (`u32` big-endian length || sealed payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameEnvelope {
    pub ciphertext: Vec<u8>,
}

/// Encode a sealed payload into a 4-byte length-prefixed wire frame.
pub fn encode_framed_payload(ciphertext: &[u8]) -> Result<Vec<u8>, AgentProtoError> {
    if ciphertext.len() > MAX_FRAME_BYTES {
        return Err(AgentProtoError::FrameTooLarge);
    }
    let len = u32::try_from(ciphertext.len()).map_err(|_| AgentProtoError::FrameTooLarge)?;
    let mut out = Vec::with_capacity(4 + ciphertext.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

/// Parse one length-prefixed frame from the front of `buf`, returning the
/// ciphertext slice and total bytes consumed.
pub fn decode_framed_payload(buf: &[u8]) -> Result<(&[u8], usize), AgentProtoError> {
    if buf.len() < 4 {
        return Err(AgentProtoError::MalformedFrame);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(AgentProtoError::FrameTooLarge);
    }
    let total = 4usize
        .checked_add(len)
        .ok_or(AgentProtoError::FrameTooLarge)?;
    if buf.len() < total {
        return Err(AgentProtoError::MalformedFrame);
    }
    Ok((&buf[4..total], total))
}

fn encode_exact<T: Serialize>(msg: &T) -> Result<Vec<u8>, AgentProtoError> {
    let bytes = postcard::to_allocvec(msg).map_err(|_| AgentProtoError::Codec)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(AgentProtoError::FrameTooLarge);
    }
    Ok(bytes)
}

fn decode_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, AgentProtoError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(AgentProtoError::FrameTooLarge);
    }
    match postcard::take_from_bytes(bytes) {
        Ok((value, [])) => Ok(value),
        _ => Err(AgentProtoError::Codec),
    }
}

/// Serialize a [`ToHolder`] message with strict chunk-size validation.
pub fn encode_to_holder(msg: &ToHolder) -> Result<Vec<u8>, AgentProtoError> {
    if let ToHolder::Data { bytes, .. } = msg
        && bytes.len() > MAX_DATA_CHUNK_BYTES
    {
        return Err(AgentProtoError::ChunkTooLarge);
    }
    encode_exact(msg)
}

/// Deserialize a [`ToHolder`] message rejecting trailing bytes and oversized chunks.
pub fn decode_to_holder(bytes: &[u8]) -> Result<ToHolder, AgentProtoError> {
    let msg: ToHolder = decode_exact(bytes)?;
    if let ToHolder::Data { bytes, .. } = &msg
        && bytes.len() > MAX_DATA_CHUNK_BYTES
    {
        return Err(AgentProtoError::ChunkTooLarge);
    }
    Ok(msg)
}

/// Serialize a [`ToAgent`] message with strict chunk-size validation.
pub fn encode_to_agent(msg: &ToAgent) -> Result<Vec<u8>, AgentProtoError> {
    if let ToAgent::Data { bytes, .. } = msg
        && bytes.len() > MAX_DATA_CHUNK_BYTES
    {
        return Err(AgentProtoError::ChunkTooLarge);
    }
    encode_exact(msg)
}

/// Deserialize a [`ToAgent`] message rejecting trailing bytes and oversized chunks.
pub fn decode_to_agent(bytes: &[u8]) -> Result<ToAgent, AgentProtoError> {
    let msg: ToAgent = decode_exact(bytes)?;
    if let ToAgent::Data { bytes, .. } = &msg
        && bytes.len() > MAX_DATA_CHUNK_BYTES
    {
        return Err(AgentProtoError::ChunkTooLarge);
    }
    Ok(msg)
}

/// Encrypted, length-prefixed framing channel over [`NoiseTransport`].
pub struct AgentChannel {
    transport: NoiseTransport,
}

impl AgentChannel {
    /// Wrap an authenticated [`NoiseTransport`] after a Noise-XX hybrid handshake.
    #[must_use]
    pub fn new(transport: NoiseTransport) -> Self {
        Self { transport }
    }

    /// Borrow the 5-word pairing fingerprint derived from the Noise handshake.
    #[must_use]
    pub fn fingerprint(&self) -> [&'static str; 5] {
        self.transport.fingerprint()
    }

    /// Seal a [`ToHolder`] message into a length-prefixed wire frame.
    pub fn seal_to_holder(&mut self, msg: &ToHolder) -> Result<Vec<u8>, AgentProtoError> {
        let plain = encode_to_holder(msg)?;
        let ct = self.transport.seal(&plain)?;
        encode_framed_payload(&ct)
    }

    /// Open a length-prefixed wire frame into a [`ToHolder`] message.
    pub fn open_to_holder(&mut self, frame: &[u8]) -> Result<(ToHolder, usize), AgentProtoError> {
        let (ct, consumed) = decode_framed_payload(frame)?;
        let plain = self.transport.open(ct)?;
        let msg = decode_to_holder(&plain)?;
        Ok((msg, consumed))
    }

    /// Seal a [`ToAgent`] message into a length-prefixed wire frame.
    pub fn seal_to_agent(&mut self, msg: &ToAgent) -> Result<Vec<u8>, AgentProtoError> {
        let plain = encode_to_agent(msg)?;
        let ct = self.transport.seal(&plain)?;
        encode_framed_payload(&ct)
    }

    /// Open a length-prefixed wire frame into a [`ToAgent`] message.
    pub fn open_to_agent(&mut self, frame: &[u8]) -> Result<(ToAgent, usize), AgentProtoError> {
        let (ct, consumed) = decode_framed_payload(frame)?;
        let plain = self.transport.open(ct)?;
        let msg = decode_to_agent(&plain)?;
        Ok((msg, consumed))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use oriel_domain::agent::{AccessLevel, SecretHandle, SecretPlace};
    use oriel_ipc_proto::{
        BridgeIdentity, IpcError, initiator_finish, initiator_start, responder_finish,
        responder_step,
    };

    use super::*;
    use crate::{
        flow::StreamFlowControl,
        messages::{
            AGENT_PROTO_VERSION, BrowserTarget, GrantInfo, LoginName, MintedGrant, Refusal,
            RequestHead, ResponseHead, SshBinding, Want,
        },
    };

    fn paired_channels() -> (AgentChannel, AgentChannel) {
        let agent = BridgeIdentity::generate().unwrap();
        let holder = BridgeIdentity::generate().unwrap();
        let (i_state, m1) = initiator_start(&agent).unwrap();
        let (r_state, m2) = responder_step(&holder, &m1).unwrap();
        let (i_tx, m3) = initiator_finish(i_state, &agent, &m2, Some(&holder.public())).unwrap();
        let r_tx = responder_finish(r_state, &holder, &m3, Some(&agent.public())).unwrap();
        assert_eq!(i_tx.fingerprint(), r_tx.fingerprint());
        (AgentChannel::new(i_tx), AgentChannel::new(r_tx))
    }

    #[test]
    fn wire_positions_are_stable() {
        let handle = SecretHandle::parse("pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();

        let h0 = encode_to_holder(&ToHolder::Hello {
            version: AGENT_PROTO_VERSION,
        })
        .unwrap();
        assert_eq!(h0[0], 0);
        assert_eq!(
            encode_to_holder(&ToHolder::Find {
                id: 1,
                query: "gh".into()
            })
            .unwrap()[0],
            1
        );
        assert_eq!(
            encode_to_holder(&ToHolder::Ask {
                id: 2,
                run: Some([1; 16]),
                wants: vec![Want {
                    handle: handle.clone(),
                    access: AccessLevel::Read,
                    host_hint: None,
                }],
                reason: "list prs".into(),
            })
            .unwrap()[0],
            2
        );
        assert_eq!(
            encode_to_holder(&ToHolder::Begin {
                id: 3,
                run: [1; 16],
                label: "run".into(),
            })
            .unwrap()[0],
            3
        );
        assert_eq!(
            encode_to_holder(&ToHolder::End {
                id: 4,
                run: [1; 16]
            })
            .unwrap()[0],
            4
        );
        assert_eq!(
            encode_to_holder(&ToHolder::Request {
                stream: 1,
                run: [1; 16],
                head: RequestHead {
                    method: "GET".into(),
                    host: "api.github.com".into(),
                    port: 443,
                    path: "/user".into(),
                    headers: vec![],
                    has_body: false,
                },
            })
            .unwrap()[0],
            5
        );
        assert_eq!(
            encode_to_holder(&ToHolder::Sign {
                id: 5,
                key: handle.clone(),
                session: SshBinding {
                    host: "github.com".into(),
                    host_key_fingerprint_sha256: "SHA256:abc".into(),
                    session_id: vec![1, 2, 3],
                },
                data: vec![4, 5],
            })
            .unwrap()[0],
            6
        );
        assert_eq!(
            encode_to_holder(&ToHolder::Mint {
                id: 6,
                run: [1; 16],
                key: handle.clone(),
                scope: Some("repo:read".into()),
            })
            .unwrap()[0],
            7
        );
        assert_eq!(
            encode_to_holder(&ToHolder::BrowserFill {
                id: 7,
                run: [1; 16],
                key: handle.clone(),
                target: BrowserTarget {
                    origin: "https://github.com".into(),
                    fields: vec!["password".into()],
                    submit: true,
                    cdp_mode: false,
                },
            })
            .unwrap()[0],
            8
        );
        assert_eq!(
            encode_to_holder(&ToHolder::Data {
                stream: 1,
                bytes: vec![9],
                last: true,
            })
            .unwrap()[0],
            9
        );
        assert_eq!(
            encode_to_holder(&ToHolder::Credit {
                stream: 1,
                bytes: 1024
            })
            .unwrap()[0],
            10
        );
        assert_eq!(
            encode_to_holder(&ToHolder::Reset { stream: 1 }).unwrap()[0],
            11
        );

        // ToAgent positions 0..=10
        assert_eq!(
            encode_to_agent(&ToAgent::Hello {
                version: AGENT_PROTO_VERSION
            })
            .unwrap()[0],
            0
        );
        assert_eq!(
            encode_to_agent(&ToAgent::Found {
                id: 1,
                logins: vec![LoginName {
                    handle: handle.clone(),
                    name: "GitHub".into(),
                    hosts: vec!["api.github.com".into()],
                    service_id: Some("github".into()),
                    username: None,
                }],
            })
            .unwrap()[0],
            1
        );
        assert_eq!(
            encode_to_agent(&ToAgent::Answered {
                id: 2,
                granted: vec![GrantInfo {
                    handle: handle.clone(),
                    placeholder: "ghp_0123".into(),
                    hosts: vec!["api.github.com".into()],
                    place: SecretPlace::Bearer,
                    access: AccessLevel::Read,
                    expires_at_unix: 100,
                    env_vars: vec!["GH_TOKEN".into()],
                    base_url_env_vars: vec![],
                }],
            })
            .unwrap()[0],
            2
        );
        assert_eq!(
            encode_to_agent(&ToAgent::Minted {
                id: 3,
                grant: MintedGrant {
                    handle,
                    placeholder: "ghp_minted".into(),
                    hosts: vec!["api.github.com".into()],
                    place: SecretPlace::Bearer,
                    expires_at_unix: 200,
                    scope: None,
                },
            })
            .unwrap()[0],
            3
        );
        assert_eq!(
            encode_to_agent(&ToAgent::BrowserFilled {
                id: 4,
                origin: "https://github.com".into(),
                fields: vec!["password".into()],
                submitted: true,
            })
            .unwrap()[0],
            4
        );
        assert_eq!(
            encode_to_agent(&ToAgent::Response {
                stream: 1,
                head: ResponseHead {
                    status: 200,
                    headers: vec![],
                    has_body: true,
                },
            })
            .unwrap()[0],
            5
        );
        assert_eq!(
            encode_to_agent(&ToAgent::Signed {
                id: 5,
                signature: vec![1, 2, 3],
            })
            .unwrap()[0],
            6
        );
        assert_eq!(
            encode_to_agent(&ToAgent::Data {
                stream: 1,
                bytes: vec![1],
                last: false,
            })
            .unwrap()[0],
            7
        );
        assert_eq!(
            encode_to_agent(&ToAgent::Credit {
                stream: 1,
                bytes: 512
            })
            .unwrap()[0],
            8
        );
        assert_eq!(
            encode_to_agent(&ToAgent::Reset {
                stream: 1,
                why: Refusal::Unapproved,
            })
            .unwrap()[0],
            9
        );
        assert_eq!(encode_to_agent(&ToAgent::Stopped).unwrap()[0], 10);
    }

    #[test]
    fn noise_channel_rejects_altered_repeated_and_reordered_frames() {
        let (mut agent, mut holder) = paired_channels();

        let f1 = agent
            .seal_to_holder(&ToHolder::Hello {
                version: AGENT_PROTO_VERSION,
            })
            .unwrap();
        let f2 = agent
            .seal_to_holder(&ToHolder::Find {
                id: 1,
                query: "github".into(),
            })
            .unwrap();

        // Reordered: f2 before f1 fails AEAD nonce check.
        assert_eq!(
            holder.open_to_holder(&f2).unwrap_err(),
            AgentProtoError::Transport(IpcError::DecryptionFailed)
        );

        // Altered ciphertext byte fails AEAD tag check.
        let mut tampered = f1.clone();
        let last_idx = tampered.len() - 1;
        tampered[last_idx] ^= 0x01;
        assert_eq!(
            holder.open_to_holder(&tampered).unwrap_err(),
            AgentProtoError::Transport(IpcError::DecryptionFailed)
        );

        // In-order succeeds.
        let (m1, n1) = holder.open_to_holder(&f1).unwrap();
        assert_eq!(n1, f1.len());
        assert_eq!(
            m1,
            ToHolder::Hello {
                version: AGENT_PROTO_VERSION
            }
        );

        // Repeated frame f1 fails immediately.
        assert_eq!(
            holder.open_to_holder(&f1).unwrap_err(),
            AgentProtoError::Transport(IpcError::DecryptionFailed)
        );

        // Next frame f2 succeeds.
        let (m2, _) = holder.open_to_holder(&f2).unwrap();
        assert_eq!(
            m2,
            ToHolder::Find {
                id: 1,
                query: "github".into()
            }
        );

        // Holder -> Agent direction also works.
        let reply = holder.seal_to_agent(&ToAgent::Stopped).unwrap();
        assert_eq!(agent.open_to_agent(&reply).unwrap().0, ToAgent::Stopped);
    }

    #[test]
    fn oversized_data_chunk_and_trailing_bytes_rejected() {
        let too_big = ToHolder::Data {
            stream: 1,
            bytes: vec![0u8; MAX_DATA_CHUNK_BYTES + 1],
            last: false,
        };
        assert_eq!(
            encode_to_holder(&too_big).unwrap_err(),
            AgentProtoError::ChunkTooLarge
        );

        let mut encoded = encode_to_holder(&ToHolder::Reset { stream: 1 }).unwrap();
        encoded.push(0);
        assert_eq!(
            decode_to_holder(&encoded).unwrap_err(),
            AgentProtoError::Codec
        );
    }

    #[test]
    fn flow_control_isolates_slow_reader_from_other_streams() {
        let mut fc = StreamFlowControl::new(1024);
        fc.open_stream(1).unwrap();
        fc.open_stream(2).unwrap();

        // Stream 1 drains its full window (slow reader).
        fc.consume_send(1, 1024).unwrap();
        assert_eq!(
            fc.consume_send(1, 1).unwrap_err(),
            AgentProtoError::FlowControl { stream: 1 }
        );

        // Stream 2 is completely unaffected and can keep streaming.
        fc.consume_send(2, 512).unwrap();
        assert_eq!(fc.send_credit(2), Some(512));

        // Once stream 1's reader sends Credit, stream 1 resumes.
        fc.add_send_credit(1, 512).unwrap();
        fc.consume_send(1, 512).unwrap();
        assert_eq!(fc.send_credit(1), Some(0));

        // Receiver window checks prevent peer flooding.
        fc.consume_recv(1, 1024).unwrap();
        assert_eq!(
            fc.consume_recv(1, 1).unwrap_err(),
            AgentProtoError::FlowControl { stream: 1 }
        );
        assert_eq!(fc.release_recv(1, 512).unwrap(), 512);
        fc.consume_recv(1, 512).unwrap();
    }
}
