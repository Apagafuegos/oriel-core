//! Versioned `postcard` IPC envelopes for Desktop <-> Native Messaging Host <->
//! Extension / Agent communication (CR-3 & CR-5).

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::IpcError;

/// Current IPC envelope wire version (`v = 1`).
pub const IPC_PROTOCOL_VERSION: u16 = 1;

/// Maximum serialized IPC frame size in bytes (1 MiB, per CR-3).
pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

/// Versioned top-level IPC envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcEnvelope {
    pub v: u16,
    pub message: IpcMessage,
}

impl IpcEnvelope {
    /// Wrap `message` in a v1 [`IpcEnvelope`].
    #[must_use]
    pub const fn v1(message: IpcMessage) -> Self {
        Self {
            v: IPC_PROTOCOL_VERSION,
            message,
        }
    }
}

/// Canonical IPC message variants.
///
/// The names appear only in self-describing formats such as the JSON that the
/// extension sees. `postcard` writes the position, so variants MUST NOT move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcMessage {
    /// `bridge/hello`
    #[serde(rename = "bridge/hello")]
    BridgeHello {
        client_name: String,
        client_version: String,
    },
    /// `unlock/request`
    #[serde(rename = "unlock/request")]
    UnlockRequest {
        request_id: String,
        reason: String,
        /// [`crate::UnlockKey::public_key`], new for every request (CR-8).
        response_key: Vec<u8>,
    },
    /// Response to `unlock/request`.
    #[serde(rename = "unlock/response")]
    UnlockResponse {
        request_id: String,
        /// Account of the session, or `None` if the user said no. It lets the
        /// other side tell a different account from a damaged answer. Only the
        /// seal proves the account, so opening checks it again.
        account_id: Option<String>,
        /// [`crate::seal_unlock_session`], or `None` if the user said no.
        sealed_session_blob: Option<Vec<u8>>,
    },
    /// `lock/broadcast`
    #[serde(rename = "lock/broadcast")]
    LockBroadcast { reason: String },
    /// `vault/changed`
    #[serde(rename = "vault/changed")]
    VaultChanged { revision_id: u64 },
    /// `fill/open` — carries no secret, only item/URI reference for launcher handoff.
    #[serde(rename = "fill/open")]
    FillOpen {
        request_id: String,
        item_id: String,
        uri: String,
        expires_at: u64,
    },
    /// Canonical `agent/fill` request (CR-5).
    #[serde(rename = "agent/fill")]
    AgentFillRequest {
        request_id: String,
        pk_ref: String,
        item_id: String,
        fields: Vec<FieldKind>,
        target_tab_selector: TargetTabSelector,
        policy: FillPolicy,
        grant_cbor: Vec<u8>,
        grant_signature: Vec<u8>,
    },
    /// Canonical `agent/fill` result using `filled_field_kinds` (CR-5).
    #[serde(rename = "agent/fill-result")]
    AgentFillResult(AgentFillOutcome),
}

/// Autofill field kinds referenced in `agent/fill`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Username,
    Password,
    Totp,
    ApiKey,
    CustomField,
}

/// Target browser tab selector for `agent/fill`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetTabSelector {
    Active,
    Origin(String),
    TabId(u32),
}

/// Submission policy for `agent/fill`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FillPolicy {
    #[serde(rename = "fill-only")]
    FillOnly,
    #[serde(rename = "fill-and-submit")]
    FillAndSubmit,
}

/// Outcome of an `agent/fill` request (CR-5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentFillOutcome {
    Ok {
        origin: String,
        title: Option<String>,
        filled_field_kinds: Vec<FieldKind>,
        submitted: bool,
        exposure: String,
    },
    Err {
        code: AgentFillErrorCode,
    },
}

/// Canonical error codes for `agent/fill` (CR-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentFillErrorCode {
    OriginMismatch,
    PolicyDenied,
    VaultLocked,
    TargetNotFound,
    TargetAmbiguous,
    GrantExpired,
    UntrustedPeer,
    NoticeBlocked,
    AutomationControlled,
    FieldsNotFound,
}

/// Serialize `envelope` with `postcard`, enforcing [`MAX_IPC_FRAME_BYTES`].
pub fn encode_envelope(envelope: &IpcEnvelope) -> Result<Vec<u8>, IpcError> {
    if envelope.v != IPC_PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(envelope.v));
    }
    let bytes = postcard::to_allocvec(envelope).map_err(|_| IpcError::Codec)?;
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }
    Ok(bytes)
}

/// Deserialize what an untrusted peer has sent. `postcard` itself ignores
/// whatever follows the value.
pub(crate) fn decode_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, IpcError> {
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge);
    }
    match postcard::take_from_bytes(bytes) {
        Ok((value, [])) => Ok(value),
        _ => Err(IpcError::Codec),
    }
}

/// Deserialize a `postcard` [`IpcEnvelope`], enforcing [`MAX_IPC_FRAME_BYTES`]
/// and [`IPC_PROTOCOL_VERSION`].
pub fn decode_envelope(bytes: &[u8]) -> Result<IpcEnvelope, IpcError> {
    let envelope: IpcEnvelope = decode_exact(bytes)?;
    if envelope.v != IPC_PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(envelope.v));
    }
    Ok(envelope)
}
