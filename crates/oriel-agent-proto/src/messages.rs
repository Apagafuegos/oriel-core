//! Canonical `ToHolder` and `ToAgent` wire messages for `oriel-agent-proto`.
//!
//! `postcard` encodes enum discriminants by variant position: existing variants
//! MUST NOT be reordered or removed.

use oriel_domain::agent::{AccessLevel, SecretHandle, SecretPlace};
use serde::{Deserialize, Serialize};

/// Current agent protocol wire version.
pub const AGENT_PROTO_VERSION: u16 = 1;

/// Maximum bytes in a single [`ToHolder::Data`] or [`ToAgent::Data`] frame (64 KiB).
pub const MAX_DATA_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum serialized plaintext/ciphertext frame size (128 KiB).
pub const MAX_FRAME_BYTES: usize = 128 * 1024;

/// Random 128-bit identifier for a single `oriel run` invocation.
pub type RunId = [u8; 16];

/// A login capability requested by an agent in [`ToHolder::Ask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Want {
    pub handle: SecretHandle,
    pub access: AccessLevel,
    pub host_hint: Option<String>,
}

/// Non-secret metadata returned by [`ToAgent::Found`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginName {
    pub handle: SecretHandle,
    pub name: String,
    pub hosts: Vec<String>,
    pub service_id: Option<String>,
    /// Populated ONLY when the user explicitly opted to share the username.
    pub username: Option<String>,
}

/// Active placeholder grant returned by [`ToAgent::Answered`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantInfo {
    pub handle: SecretHandle,
    pub placeholder: String,
    pub hosts: Vec<String>,
    pub place: SecretPlace,
    pub access: AccessLevel,
    pub expires_at_unix: u64,
    pub env_vars: Vec<String>,
    pub base_url_env_vars: Vec<String>,
}

/// Short-lived burn-after-use minted token handle returned by [`ToAgent::Minted`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedGrant {
    pub handle: SecretHandle,
    pub placeholder: String,
    pub hosts: Vec<String>,
    pub place: SecretPlace,
    pub expires_at_unix: u64,
    pub scope: Option<String>,
}

/// Structured HTTP request head sent from agent proxy to holder (never raw wire bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestHead {
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub has_body: bool,
}

/// Structured HTTP response head returned from holder to agent proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub has_body: bool,
}

/// OpenSSH `session-bind@openssh.com` binding sent with [`ToHolder::Sign`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshBinding {
    pub host: String,
    pub host_key_fingerprint_sha256: String,
    pub session_id: Vec<u8>,
}

/// Target browser page metadata sent with [`ToHolder::BrowserFill`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserTarget {
    pub origin: String,
    pub fields: Vec<String>,
    pub submit: bool,
    pub cdp_mode: bool,
}

/// Structured refusal reasons returned on [`ToAgent::Reset`].
///
/// Variant positions are wire-stable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    Unapproved,
    WaitingForUser,
    DeniedByUser,
    AccessLevelInsufficient { required: AccessLevel },
    HostNotAllowed { host: String },
    PortNotAllowed { port: u16 },
    PrivateAddressBlocked,
    InvalidPlaceholder,
    RunEnded,
    RateLimited,
    HolderLocked,
    HolderStopped,
    UnsupportedEncoding,
    ProtocolViolation { detail: String },
    UpstreamFailed { detail: String },
    Internal { detail: String },
}

/// Messages sent from `oriel-agent` to `oriel-holder`.
///
/// Variant order is wire-stable:
/// 0=Hello, 1=Find, 2=Ask, 3=Begin, 4=End, 5=Request, 6=Sign,
/// 7=Mint, 8=BrowserFill, 9=Data, 10=Credit, 11=Reset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToHolder {
    Hello {
        version: u16,
    },
    Find {
        id: u64,
        query: String,
    },
    Ask {
        id: u64,
        run: Option<RunId>,
        wants: Vec<Want>,
        reason: String,
    },
    Begin {
        id: u64,
        run: RunId,
        label: String,
    },
    End {
        id: u64,
        run: RunId,
    },
    Request {
        stream: u32,
        run: RunId,
        head: RequestHead,
    },
    Sign {
        id: u64,
        key: SecretHandle,
        session: SshBinding,
        data: Vec<u8>,
    },
    Mint {
        id: u64,
        run: RunId,
        key: SecretHandle,
        scope: Option<String>,
    },
    BrowserFill {
        id: u64,
        run: RunId,
        key: SecretHandle,
        target: BrowserTarget,
    },
    Data {
        stream: u32,
        bytes: Vec<u8>,
        last: bool,
    },
    Credit {
        stream: u32,
        bytes: u32,
    },
    Reset {
        stream: u32,
    },
}

/// Messages sent from `oriel-holder` to `oriel-agent`.
///
/// Structurally contains ZERO secret-retrieval or vault-unlock messages.
/// Variant order is wire-stable:
/// 0=Hello, 1=Found, 2=Answered, 3=Minted, 4=BrowserFilled, 5=Response,
/// 6=Signed, 7=Data, 8=Credit, 9=Reset, 10=Stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToAgent {
    Hello {
        version: u16,
    },
    Found {
        id: u64,
        logins: Vec<LoginName>,
    },
    Answered {
        id: u64,
        granted: Vec<GrantInfo>,
    },
    Minted {
        id: u64,
        grant: MintedGrant,
    },
    BrowserFilled {
        id: u64,
        origin: String,
        fields: Vec<String>,
        submitted: bool,
    },
    Response {
        stream: u32,
        head: ResponseHead,
    },
    Signed {
        id: u64,
        signature: Vec<u8>,
    },
    Data {
        stream: u32,
        bytes: Vec<u8>,
        last: bool,
    },
    Credit {
        stream: u32,
        bytes: u32,
    },
    Reset {
        stream: u32,
        why: Refusal,
    },
    Stopped,
}
