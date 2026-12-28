//! Wire protocol, framing, and credit-based stream multiplexing between
//! `oriel-agent` and `oriel-holder` over [`oriel_ipc_proto::NoiseTransport`].
//!
//! Structurally separate from `IpcMessage` (used by paired browser extensions):
//! this protocol contains **zero** messages that return a stored secret or
//! unlock the vault.

pub mod channel;
pub mod flow;
pub mod messages;

use thiserror::Error;

pub use channel::{
    AgentChannel, FrameEnvelope, decode_framed_payload, decode_to_agent, decode_to_holder,
    encode_framed_payload, encode_to_agent, encode_to_holder,
};
pub use flow::{DEFAULT_STREAM_WINDOW_BYTES, MAX_ACTIVE_STREAMS, StreamFlowControl};
pub use messages::{
    AGENT_PROTO_VERSION, BrowserTarget, GrantInfo, LoginName, MAX_DATA_CHUNK_BYTES,
    MAX_FRAME_BYTES, MintedGrant, Refusal, RequestHead, ResponseHead, RunId, SshBinding, ToAgent,
    ToHolder, Want,
};

/// Errors returned by `oriel-agent-proto` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AgentProtoError {
    /// Protocol version mismatch.
    #[error("unsupported agent protocol version: {0}")]
    UnsupportedVersion(u16),
    /// Data chunk exceeds [`MAX_DATA_CHUNK_BYTES`] (64 KiB).
    #[error("data chunk exceeds 64 KiB limit")]
    ChunkTooLarge,
    /// Encoded frame exceeds [`MAX_FRAME_BYTES`].
    #[error("frame exceeds maximum size")]
    FrameTooLarge,
    /// Length prefix or truncated frame buffer.
    #[error("incomplete or malformed frame")]
    MalformedFrame,
    /// `postcard` serialization or deserialization failed (including trailing bytes).
    #[error("agent protocol codec error")]
    Codec,
    /// Flow-control credit violated or stream window exhausted.
    #[error("stream flow control violation on stream {stream}")]
    FlowControl { stream: u32 },
    /// Too many concurrent streams open on a single connection.
    #[error("too many concurrent streams")]
    TooManyStreams,
    /// Underlying `NoiseTransport` encryption/decryption or nonce error.
    #[error("encrypted transport error: {0}")]
    Transport(#[from] oriel_ipc_proto::IpcError),
}
