//! UniFFI bindings for Oriel mobile fallback holders (`oriel-mobile-android` and
//! `oriel-apple`): Noise-XX hybrid agent pairing/transport, wire codec,
//! known-services catalog, placeholder registry, SSRF DNS pinning, strict HTTP
//! secret substitution + multi-encoding response redaction, and SSH signing.
//!
//! Secrets are pulled directly from [`crate::Vault`] inside Rust and wiped
//! synchronously on [`AgentHolderCore::forget_all`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use oriel_agent_proto::{
    AGENT_PROTO_VERSION, GrantInfo, LoginName, Refusal, RequestHead, ResponseHead, RunId,
    SshBinding, ToAgent, ToHolder, decode_to_holder, encode_to_agent,
};
use oriel_domain::{
    agent::{AccessLevel, SecretHandle, SecretPlace},
    services::{KNOWN_SERVICES, KnownService, find_service_by_host, find_service_by_id},
};
use oriel_holder::{
    ApprovedSshHost, AuditRecord, BoundSecret, HolderError, HolderSshSigner, PlaceholderRegistry,
    SsrfError, finalize_http_response, prepare_http_request, resolve_and_pin_blocking,
};
use oriel_ipc_proto::{
    BridgeIdentity, IpcMessage, NoiseTransport, PeerIdentityPublic, ResponderState,
    decode_envelope, responder_finish, responder_step,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{OrielError, Vault, locked};

// ---------------------------------------------------------------------------
// Known Services Catalog
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct KnownServiceInfo {
    pub id: String,
    pub display_name: String,
    pub hosts: Vec<String>,
    pub auth_header_name: Option<String>,
    pub use_basic_auth: bool,
    pub env_vars: Vec<String>,
    pub base_url_env_vars: Vec<String>,
    pub graphql_path: Option<String>,
}

impl From<&KnownService> for KnownServiceInfo {
    fn from(svc: &KnownService) -> Self {
        Self {
            id: svc.id.to_owned(),
            display_name: svc.display_name.to_owned(),
            hosts: svc.hosts.iter().map(|s| (*s).to_owned()).collect(),
            auth_header_name: svc.auth_header_name.map(str::to_owned),
            use_basic_auth: svc.use_basic_auth,
            env_vars: svc.env_vars.iter().map(|s| (*s).to_owned()).collect(),
            base_url_env_vars: svc
                .base_url_env_vars
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            graphql_path: svc.graphql_path.map(str::to_owned),
        }
    }
}

#[uniffi::export]
pub fn known_services() -> Vec<KnownServiceInfo> {
    KNOWN_SERVICES.iter().map(KnownServiceInfo::from).collect()
}

#[uniffi::export]
pub fn find_known_service_by_host(host: String) -> Option<KnownServiceInfo> {
    find_service_by_host(&host).map(KnownServiceInfo::from)
}

// ---------------------------------------------------------------------------
// Noise-XX Hybrid Identity, Pairing & Transport
// ---------------------------------------------------------------------------

fn peer_id_hex(peer: &PeerIdentityPublic) -> Result<String, OrielError> {
    let bytes = peer.to_bytes().map_err(|_| OrielError::Malformed)?;
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// Long-term hybrid bridge identity (`X-Wing` + `Ed25519 + ML-DSA-65`) for this phone holder.
#[derive(uniffi::Object)]
pub struct AgentIdentity(BridgeIdentity);

#[uniffi::export]
impl AgentIdentity {
    #[uniffi::constructor]
    pub fn generate() -> Result<Self, OrielError> {
        BridgeIdentity::generate()
            .map(Self)
            .map_err(|_| OrielError::Malformed)
    }

    #[uniffi::constructor]
    pub fn from_seed_bytes(bytes: Vec<u8>) -> Result<Self, OrielError> {
        let bytes = Zeroizing::new(bytes);
        BridgeIdentity::from_seed_bytes(&bytes)
            .map(Self)
            .map_err(|_| OrielError::Malformed)
    }

    /// Export raw seed bytes; the caller MUST seal them with Android Keystore /
    /// Apple Keychain immediately and wipe the returned array.
    pub fn to_seed_bytes(&self) -> Vec<u8> {
        self.0.to_seed_bytes().expose().to_vec()
    }

    /// Encoded public identity bundle for peer pinning.
    pub fn public_bytes(&self) -> Result<Vec<u8>, OrielError> {
        self.0
            .public()
            .to_bytes()
            .map_err(|_| OrielError::Malformed)
    }

    /// Stable 32-hex-char identifier derived from the public identity bundle.
    pub fn peer_id(&self) -> Result<String, OrielError> {
        peer_id_hex(&self.0.public())
    }
}

/// Ephemeral responder handshake state between Msg 1/2 and Msg 3.
#[derive(uniffi::Object)]
pub struct AgentHandshakeState(Mutex<Option<ResponderState>>);

#[derive(uniffi::Record)]
pub struct AgentHandshakeStep2 {
    pub msg2: Vec<u8>,
    pub state: Arc<AgentHandshakeState>,
}

/// Authenticated directional AEAD transport (`XChaCha20-Poly1305`) for one agent connection.
#[derive(uniffi::Object)]
pub struct AgentNoiseChannel(Mutex<NoiseTransport>);

#[uniffi::export]
impl AgentNoiseChannel {
    pub fn seal(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, OrielError> {
        locked(&self.0)?
            .seal(&plaintext)
            .map_err(|_| OrielError::Malformed)
    }

    pub fn open(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, OrielError> {
        locked(&self.0)?
            .open(&ciphertext)
            .map_err(|_| OrielError::Malformed)
    }
}

#[derive(uniffi::Record)]
pub struct AgentEstablishedChannel {
    pub peer_id: String,
    pub peer_public_bytes: Vec<u8>,
    /// Five phonetic-safe words for SAS comparison during pairing.
    pub pairing_words: Vec<String>,
    pub channel: Arc<AgentNoiseChannel>,
}

/// Step 2 (Responder): accept Msg 1 from an agent and return Msg 2 + one-shot state.
#[uniffi::export]
pub fn agent_handshake_accept(
    identity: &AgentIdentity,
    msg1: Vec<u8>,
) -> Result<AgentHandshakeStep2, OrielError> {
    let (state, msg2) = responder_step(&identity.0, &msg1).map_err(|_| OrielError::Malformed)?;
    Ok(AgentHandshakeStep2 {
        msg2,
        state: Arc::new(AgentHandshakeState(Mutex::new(Some(state)))),
    })
}

/// Step 4 (Responder): verify Msg 3 against optional pinned peer public keys.
///
/// When `allow_unpaired` is `false`, the peer MUST match one of `pinned_peer_public_keys`
/// or the handshake fails with `OrielError::ConfirmationNeeded`.
#[uniffi::export]
pub fn agent_handshake_finish(
    identity: &AgentIdentity,
    state: &AgentHandshakeState,
    msg3: Vec<u8>,
    pinned_peer_public_keys: Vec<Vec<u8>>,
    allow_unpaired: bool,
) -> Result<AgentEstablishedChannel, OrielError> {
    let responder_state = locked(&state.0)?.take().ok_or(OrielError::Used)?;
    let transport = responder_finish(responder_state, &identity.0, &msg3, None)
        .map_err(|_| OrielError::Malformed)?;
    let peer_pub = transport.peer_id().clone();
    let peer_public_bytes = peer_pub.to_bytes().map_err(|_| OrielError::Malformed)?;

    if !allow_unpaired {
        let mut matched = false;
        for raw in &pinned_peer_public_keys {
            if let Ok(pinned) = PeerIdentityPublic::from_bytes(raw)
                && pinned == peer_pub
            {
                matched = true;
                break;
            }
        }
        if !matched {
            return Err(OrielError::ConfirmationNeeded);
        }
    }

    let peer_id = peer_id_hex(&peer_pub)?;
    let pairing_words = transport
        .fingerprint()
        .iter()
        .map(|w| (*w).to_owned())
        .collect();

    Ok(AgentEstablishedChannel {
        peer_id,
        peer_public_bytes,
        pairing_words,
        channel: Arc::new(AgentNoiseChannel(Mutex::new(transport))),
    })
}

// ---------------------------------------------------------------------------
// Wire Protocol Types (UniFFI-friendly mirrors of `oriel-agent-proto`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AgentAccessLevel {
    Read,
    ReadWrite,
}

impl From<AgentAccessLevel> for AccessLevel {
    fn from(v: AgentAccessLevel) -> Self {
        match v {
            AgentAccessLevel::Read => Self::Read,
            AgentAccessLevel::ReadWrite => Self::ReadWrite,
        }
    }
}

impl From<AccessLevel> for AgentAccessLevel {
    fn from(v: AccessLevel) -> Self {
        match v {
            AccessLevel::Read => Self::Read,
            AccessLevel::ReadWrite => Self::ReadWrite,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AgentSecretPlace {
    Bearer,
    Basic,
    Header { name: String },
}

impl From<AgentSecretPlace> for SecretPlace {
    fn from(v: AgentSecretPlace) -> Self {
        match v {
            AgentSecretPlace::Bearer => Self::Bearer,
            AgentSecretPlace::Basic => Self::Basic,
            AgentSecretPlace::Header { name } => Self::Header(name),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentHttpHeader {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentRequestHead {
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub headers: Vec<AgentHttpHeader>,
    pub has_body: bool,
}

impl From<RequestHead> for AgentRequestHead {
    fn from(h: RequestHead) -> Self {
        Self {
            method: h.method,
            host: h.host,
            port: h.port,
            path: h.path,
            headers: h
                .headers
                .into_iter()
                .map(|(name, value)| AgentHttpHeader { name, value })
                .collect(),
            has_body: h.has_body,
        }
    }
}

impl From<&AgentRequestHead> for RequestHead {
    fn from(h: &AgentRequestHead) -> Self {
        Self {
            method: h.method.clone(),
            host: h.host.clone(),
            port: h.port,
            path: h.path.clone(),
            headers: h
                .headers
                .iter()
                .map(|hdr| (hdr.name.clone(), hdr.value.clone()))
                .collect(),
            has_body: h.has_body,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentResponseHead {
    pub status: u16,
    pub headers: Vec<AgentHttpHeader>,
    pub has_body: bool,
}

impl From<ResponseHead> for AgentResponseHead {
    fn from(h: ResponseHead) -> Self {
        Self {
            status: h.status,
            headers: h
                .headers
                .into_iter()
                .map(|(name, value)| AgentHttpHeader { name, value })
                .collect(),
            has_body: h.has_body,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentWant {
    pub handle: String,
    pub access: AgentAccessLevel,
    pub host_hint: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentLoginName {
    pub handle: String,
    pub name: String,
    pub service_id: Option<String>,
    pub hosts: Vec<String>,
    pub username: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentGrantInfo {
    pub handle: String,
    pub placeholder: String,
    pub hosts: Vec<String>,
    pub place: AgentSecretPlace,
    pub access: AgentAccessLevel,
    pub expires_at_unix: u64,
    pub env_vars: Vec<String>,
    pub base_url_env_vars: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentSshBinding {
    pub host: String,
    pub host_key_fingerprint_sha256: String,
    pub session_id: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum AgentRefusal {
    Unapproved,
    WaitingForUser,
    DeniedByUser,
    AccessLevelInsufficient { required: AgentAccessLevel },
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

impl From<Refusal> for AgentRefusal {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::Unapproved => Self::Unapproved,
            Refusal::WaitingForUser => Self::WaitingForUser,
            Refusal::DeniedByUser => Self::DeniedByUser,
            Refusal::AccessLevelInsufficient { required } => Self::AccessLevelInsufficient {
                required: required.into(),
            },
            Refusal::HostNotAllowed { host } => Self::HostNotAllowed { host },
            Refusal::PortNotAllowed { port } => Self::PortNotAllowed { port },
            Refusal::PrivateAddressBlocked => Self::PrivateAddressBlocked,
            Refusal::InvalidPlaceholder => Self::InvalidPlaceholder,
            Refusal::RunEnded => Self::RunEnded,
            Refusal::RateLimited => Self::RateLimited,
            Refusal::HolderLocked => Self::HolderLocked,
            Refusal::HolderStopped => Self::HolderStopped,
            Refusal::UnsupportedEncoding => Self::UnsupportedEncoding,
            Refusal::ProtocolViolation { detail } => Self::ProtocolViolation { detail },
            Refusal::UpstreamFailed { detail } => Self::UpstreamFailed { detail },
            Refusal::Internal { detail } => Self::Internal { detail },
        }
    }
}

impl From<AgentRefusal> for Refusal {
    fn from(r: AgentRefusal) -> Self {
        match r {
            AgentRefusal::Unapproved => Self::Unapproved,
            AgentRefusal::WaitingForUser => Self::WaitingForUser,
            AgentRefusal::DeniedByUser => Self::DeniedByUser,
            AgentRefusal::AccessLevelInsufficient { required } => Self::AccessLevelInsufficient {
                required: required.into(),
            },
            AgentRefusal::HostNotAllowed { host } => Self::HostNotAllowed { host },
            AgentRefusal::PortNotAllowed { port } => Self::PortNotAllowed { port },
            AgentRefusal::PrivateAddressBlocked => Self::PrivateAddressBlocked,
            AgentRefusal::InvalidPlaceholder => Self::InvalidPlaceholder,
            AgentRefusal::RunEnded => Self::RunEnded,
            AgentRefusal::RateLimited => Self::RateLimited,
            AgentRefusal::HolderLocked => Self::HolderLocked,
            AgentRefusal::HolderStopped => Self::HolderStopped,
            AgentRefusal::UnsupportedEncoding => Self::UnsupportedEncoding,
            AgentRefusal::ProtocolViolation { detail } => Self::ProtocolViolation { detail },
            AgentRefusal::UpstreamFailed { detail } => Self::UpstreamFailed { detail },
            AgentRefusal::Internal { detail } => Self::Internal { detail },
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum AgentIncomingMessage {
    Hello {
        version: u16,
    },
    Find {
        id: u64,
        query: String,
    },
    Ask {
        id: u64,
        run: Option<Vec<u8>>,
        wants: Vec<AgentWant>,
        reason: String,
    },
    Begin {
        id: u64,
        run: Vec<u8>,
        label: String,
    },
    End {
        id: u64,
        run: Vec<u8>,
    },
    Request {
        stream: u32,
        run: Vec<u8>,
        head: AgentRequestHead,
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
    Sign {
        id: u64,
        key: String,
        session: AgentSshBinding,
        data: Vec<u8>,
    },
    Unsupported,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum AgentOutgoingMessage {
    Hello {
        version: u16,
    },
    Found {
        id: u64,
        logins: Vec<AgentLoginName>,
    },
    Answered {
        id: u64,
        granted: Vec<AgentGrantInfo>,
    },
    Response {
        stream: u32,
        head: AgentResponseHead,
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
    Signed {
        id: u64,
        signature: Vec<u8>,
    },
    Reset {
        stream: u32,
        why: AgentRefusal,
    },
    Stopped,
}

/// Returns `true` if `payload` decodes as a browser-only `oriel-ipc-proto` message
/// that an agent must NEVER be allowed to invoke.
fn is_forbidden_browser_message(payload: &[u8]) -> bool {
    let Ok(env) = decode_envelope(payload) else {
        return false;
    };
    matches!(
        env.message,
        IpcMessage::BridgeHello { .. }
            | IpcMessage::UnlockRequest { .. }
            | IpcMessage::UnlockResponse { .. }
            | IpcMessage::FillOpen { .. }
            | IpcMessage::AgentFillRequest { .. }
    )
}

#[uniffi::export]
pub fn agent_protocol_version() -> u16 {
    AGENT_PROTO_VERSION
}

#[uniffi::export]
pub fn decode_agent_message(payload: Vec<u8>) -> Result<AgentIncomingMessage, OrielError> {
    if is_forbidden_browser_message(&payload) {
        return Err(OrielError::ConfirmationNeeded);
    }
    let msg = decode_to_holder(&payload).map_err(|_| OrielError::Malformed)?;
    Ok(match msg {
        ToHolder::Hello { version } => AgentIncomingMessage::Hello { version },
        ToHolder::Find { id, query } => AgentIncomingMessage::Find { id, query },
        ToHolder::Ask {
            id,
            run,
            wants,
            reason,
        } => AgentIncomingMessage::Ask {
            id,
            run: run.map(|r| r.to_vec()),
            wants: wants
                .into_iter()
                .map(|w| AgentWant {
                    handle: w.handle.as_str().to_owned(),
                    access: w.access.into(),
                    host_hint: w.host_hint,
                })
                .collect(),
            reason,
        },
        ToHolder::Begin { id, run, label } => AgentIncomingMessage::Begin {
            id,
            run: run.to_vec(),
            label,
        },
        ToHolder::End { id, run } => AgentIncomingMessage::End {
            id,
            run: run.to_vec(),
        },
        ToHolder::Request { stream, run, head } => AgentIncomingMessage::Request {
            stream,
            run: run.to_vec(),
            head: head.into(),
        },
        ToHolder::Data {
            stream,
            bytes,
            last,
        } => AgentIncomingMessage::Data {
            stream,
            bytes,
            last,
        },
        ToHolder::Credit { stream, bytes } => AgentIncomingMessage::Credit { stream, bytes },
        ToHolder::Reset { stream } => AgentIncomingMessage::Reset { stream },
        ToHolder::Sign {
            id,
            key,
            session,
            data,
        } => AgentIncomingMessage::Sign {
            id,
            key: key.as_str().to_owned(),
            session: AgentSshBinding {
                host: session.host,
                host_key_fingerprint_sha256: session.host_key_fingerprint_sha256,
                session_id: session.session_id,
            },
            data,
        },
        ToHolder::Mint { .. } | ToHolder::BrowserFill { .. } => AgentIncomingMessage::Unsupported,
    })
}

#[uniffi::export]
pub fn encode_holder_message(message: AgentOutgoingMessage) -> Result<Vec<u8>, OrielError> {
    let wire = match message {
        AgentOutgoingMessage::Hello { version } => ToAgent::Hello { version },
        AgentOutgoingMessage::Found { id, logins } => {
            let mut parsed = Vec::with_capacity(logins.len());
            for login in logins {
                let handle =
                    SecretHandle::parse(&login.handle).map_err(|_| OrielError::Malformed)?;
                parsed.push(LoginName {
                    handle,
                    name: login.name,
                    hosts: login.hosts,
                    service_id: login.service_id,
                    username: login.username,
                });
            }
            ToAgent::Found { id, logins: parsed }
        }
        AgentOutgoingMessage::Answered { id, granted } => {
            let mut parsed = Vec::with_capacity(granted.len());
            for g in granted {
                let handle = SecretHandle::parse(&g.handle).map_err(|_| OrielError::Malformed)?;
                parsed.push(GrantInfo {
                    handle,
                    placeholder: g.placeholder,
                    hosts: g.hosts,
                    place: g.place.into(),
                    access: g.access.into(),
                    expires_at_unix: g.expires_at_unix,
                    env_vars: g.env_vars,
                    base_url_env_vars: g.base_url_env_vars,
                });
            }
            ToAgent::Answered {
                id,
                granted: parsed,
            }
        }
        AgentOutgoingMessage::Response { stream, head } => ToAgent::Response {
            stream,
            head: ResponseHead {
                status: head.status,
                headers: head
                    .headers
                    .into_iter()
                    .map(|h| (h.name, h.value))
                    .collect(),
                has_body: head.has_body,
            },
        },
        AgentOutgoingMessage::Data {
            stream,
            bytes,
            last,
        } => ToAgent::Data {
            stream,
            bytes,
            last,
        },
        AgentOutgoingMessage::Credit { stream, bytes } => ToAgent::Credit { stream, bytes },
        AgentOutgoingMessage::Signed { id, signature } => ToAgent::Signed { id, signature },
        AgentOutgoingMessage::Reset { stream, why } => ToAgent::Reset {
            stream,
            why: why.into(),
        },
        AgentOutgoingMessage::Stopped => ToAgent::Stopped,
    };
    encode_to_agent(&wire).map_err(|_| OrielError::Malformed)
}

// ---------------------------------------------------------------------------
// Foreign HTTP Transport Callback & Holder Core
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentHttpWireRequest {
    pub method: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    /// Pre-validated IP addresses from Rust's SSRF guard; the platform HTTP
    /// client MUST connect only to one of these IPs and MUST NOT follow redirects.
    pub pinned_ips: Vec<String>,
    pub headers: Vec<AgentHttpHeader>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentHttpWireResponse {
    pub status: u16,
    pub headers: Vec<AgentHttpHeader>,
    pub body: Vec<u8>,
}

/// Platform HTTP transport (implemented on Android via OkHttp with
/// `followRedirects(false)`, `followSslRedirects(false)`, and `Dns` pinned to
/// `request.pinned_ips`).
#[uniffi::export(callback_interface)]
pub trait AgentHttpTransport: Send + Sync {
    fn send(&self, request: AgentHttpWireRequest) -> Result<AgentHttpWireResponse, OrielError>;
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentApprovedSshHost {
    pub host: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentBoundGrant {
    pub item_id: String,
    pub handle: String,
    pub login_name: String,
    pub service_id: Option<String>,
    pub hosts: Vec<String>,
    pub allowed_port: u16,
    pub place: AgentSecretPlace,
    pub access: AgentAccessLevel,
    pub allow_private_addrs: bool,
    pub expires_at_unix: u64,
    pub ssh_hosts: Vec<AgentApprovedSshHost>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AgentAuditEntry {
    pub timestamp_unix: u64,
    pub machine_id: String,
    pub handle: Option<String>,
    pub host: String,
    pub method: String,
    pub path_no_query: String,
    pub result: String,
    pub redactions: u64,
}

impl From<AuditRecord> for AgentAuditEntry {
    fn from(a: AuditRecord) -> Self {
        Self {
            timestamp_unix: a.timestamp_unix,
            machine_id: a.machine_id,
            handle: a.handle.map(|h| h.as_str().to_owned()),
            host: a.host,
            method: a.method,
            path_no_query: a.path_no_query,
            result: a.result,
            redactions: a.redactions as u64,
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum AgentHttpOutcome {
    Ok {
        head: AgentResponseHead,
        body: Vec<u8>,
        audit: AgentAuditEntry,
    },
    Refused {
        refusal: AgentRefusal,
        audit: AgentAuditEntry,
    },
}

struct HolderCoreState {
    approved: HashMap<String, BoundSecret>,
    registry: PlaceholderRegistry,
    ssh: HolderSshSigner,
}

/// In-memory zeroized holder state for mobile fallback holders.
///
/// Secrets are loaded directly from [`Vault`] inside Rust and wiped immediately
/// on [`AgentHolderCore::forget_all`].
#[derive(uniffi::Object)]
pub struct AgentHolderCore {
    state: Mutex<HolderCoreState>,
}

fn parse_run_id(bytes: &[u8]) -> Result<RunId, OrielError> {
    bytes.try_into().map_err(|_| OrielError::Malformed)
}

#[uniffi::export]
impl AgentHolderCore {
    #[uniffi::constructor]
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(HolderCoreState {
                approved: HashMap::new(),
                registry: PlaceholderRegistry::new(),
                ssh: HolderSshSigner::new(),
            }),
        }
    }

    /// Load the real secrets for the exact list of approved grants directly from
    /// `vault`, forgetting every previously loaded login not in `grants`.
    pub fn keep_approved(
        &self,
        vault: &Vault,
        grants: Vec<AgentBoundGrant>,
    ) -> Result<(), OrielError> {
        let mut next = HashMap::with_capacity(grants.len());
        let mut next_ssh = HolderSshSigner::new();

        for g in grants {
            let handle = SecretHandle::parse(&g.handle).map_err(|_| OrielError::Malformed)?;
            let mat = vault.read_agent_secret_material(&g.item_id)?;
            let (username, secret, ssh_key) = (mat.username, mat.secret, mat.ssh_private_key);
            let graphql_path = g
                .service_id
                .as_deref()
                .and_then(find_service_by_id)
                .and_then(|s| s.graphql_path)
                .map(str::to_owned);

            let bound = BoundSecret {
                handle: handle.clone(),
                login_name: g.login_name,
                service_id: g.service_id,
                hosts: g.hosts,
                allowed_port: if g.allowed_port == 0 {
                    443
                } else {
                    g.allowed_port
                },
                place: g.place.into(),
                access_level: g.access.into(),
                graphql_path,
                allow_private_addrs: g.allow_private_addrs,
                username,
                secret,
                expires_at_unix: g.expires_at_unix,
            };

            if let Some(seed_str) = ssh_key
                && seed_str.len() == 32
                && !g.ssh_hosts.is_empty()
            {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(seed_str.as_bytes());
                next_ssh.register_ed25519(
                    handle.clone(),
                    seed,
                    g.ssh_hosts
                        .into_iter()
                        .map(|h| ApprovedSshHost {
                            host: h.host,
                            fingerprint_sha256: h.fingerprint_sha256,
                        })
                        .collect(),
                );
            }

            next.insert(g.handle, bound);
        }

        let mut guard = locked(&self.state)?;
        guard.approved = next;
        guard.ssh = next_ssh;
        Ok(())
    }

    /// Issue a fresh 128-bit placeholder for `(machine_id, run_id, handle)`.
    pub fn issue_placeholder(
        &self,
        machine_id: String,
        run_id: Vec<u8>,
        handle: String,
    ) -> Result<String, OrielError> {
        let run = parse_run_id(&run_id)?;
        let mut guard = locked(&self.state)?;
        let bound = guard
            .approved
            .get(&handle)
            .cloned()
            .ok_or(OrielError::NotFound)?;
        guard
            .registry
            .issue(machine_id, run, bound)
            .map_err(|_| OrielError::Malformed)
    }

    /// Drop every placeholder bound to `(machine_id, run_id)`.
    pub fn end_run(&self, machine_id: String, run_id: Vec<u8>) -> Result<(), OrielError> {
        let run = parse_run_id(&run_id)?;
        let mut guard = locked(&self.state)?;
        guard.registry.end_run(&machine_id, run);
        Ok(())
    }

    /// Synchronously wipe every cached secret, placeholder, and SSH key.
    pub fn forget_all(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|it| it.into_inner());
        guard.approved.clear();
        guard.registry.stop_all();
        guard.ssh.clear();
    }

    /// Validate, substitute, SSRF-pin, send via `transport`, decompress, and
    /// multi-encoding-redact one HTTP request from an agent.
    pub fn execute_http(
        &self,
        machine_id: String,
        run_id: Vec<u8>,
        head: AgentRequestHead,
        body: Vec<u8>,
        now_unix: u64,
        transport: Box<dyn AgentHttpTransport>,
    ) -> Result<AgentHttpOutcome, OrielError> {
        let run = parse_run_id(&run_id)?;
        let req_head = RequestHead::from(&head);

        let prepared = {
            let guard = locked(&self.state)?;
            match prepare_http_request(
                &guard.registry,
                &machine_id,
                run,
                &req_head,
                &body,
                now_unix,
            ) {
                Ok(p) => p,
                Err(HolderError::Refused { refusal, audit }) => {
                    return Ok(AgentHttpOutcome::Refused {
                        refusal: refusal.into(),
                        audit: (*audit).into(),
                    });
                }
            }
        };

        let pinned_addrs = match resolve_and_pin_blocking(
            &prepared.host,
            prepared.port,
            prepared.allow_private_addrs,
        ) {
            Ok((_, addrs)) => addrs,
            Err(SsrfError::BlockedHost { .. } | SsrfError::BlockedIp { .. }) => {
                return Ok(AgentHttpOutcome::Refused {
                    refusal: AgentRefusal::PrivateAddressBlocked,
                    audit: (*prepared.make_audit("private_address_blocked", 0)).into(),
                });
            }
            Err(err) => {
                return Ok(AgentHttpOutcome::Refused {
                    refusal: AgentRefusal::UpstreamFailed {
                        detail: err.to_string(),
                    },
                    audit: (*prepared.make_audit("dns_failed", 0)).into(),
                });
            }
        };

        let wire_req = AgentHttpWireRequest {
            method: prepared.method.clone(),
            url: prepared.url.clone(),
            host: prepared.host.clone(),
            port: prepared.port,
            pinned_ips: pinned_addrs.iter().map(|a| a.ip().to_string()).collect(),
            headers: prepared
                .headers
                .iter()
                .map(|(k, v)| AgentHttpHeader {
                    name: k.clone(),
                    value: v.as_str().to_owned(),
                })
                .collect(),
            body,
        };

        let wire_resp = match transport.send(wire_req) {
            Ok(resp) => resp,
            Err(err) => {
                return Ok(AgentHttpOutcome::Refused {
                    refusal: AgentRefusal::UpstreamFailed {
                        detail: err.to_string(),
                    },
                    audit: (*prepared.make_audit("upstream_failed", 0)).into(),
                });
            }
        };

        let raw_headers: Vec<(String, String)> = wire_resp
            .headers
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect();

        match finalize_http_response(&prepared, wire_resp.status, &raw_headers, &wire_resp.body) {
            Ok(executed) => Ok(AgentHttpOutcome::Ok {
                head: executed.head.into(),
                body: executed.body,
                audit: executed.audit.into(),
            }),
            Err(HolderError::Refused { refusal, audit }) => Ok(AgentHttpOutcome::Refused {
                refusal: refusal.into(),
                audit: (*audit).into(),
            }),
        }
    }

    /// Sign an SSH `userauth` request bound to an OpenSSH `session-bind@openssh.com`
    /// session inside Rust without exposing the key.
    pub fn sign_ssh(
        &self,
        handle: String,
        binding: AgentSshBinding,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, OrielError> {
        let handle = SecretHandle::parse(&handle).map_err(|_| OrielError::Malformed)?;
        let guard = locked(&self.state)?;
        let wire_binding = SshBinding {
            host: binding.host,
            host_key_fingerprint_sha256: binding.host_key_fingerprint_sha256,
            session_id: binding.session_id,
        };
        guard
            .ssh
            .sign_userauth(&handle, &wire_binding, &data)
            .map_err(|_| OrielError::ConfirmationNeeded)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use oriel_ipc_proto::{initiator_finish, initiator_start};

    #[test]
    fn noise_handshake_and_pinning_roundtrip() {
        let phone = AgentIdentity::generate().unwrap();
        let agent = BridgeIdentity::generate().unwrap();
        let agent_pub = agent.public().to_bytes().unwrap();

        let (init_state, msg1) = initiator_start(&agent).unwrap();
        let step2 = agent_handshake_accept(&phone, msg1).unwrap();
        let (mut agent_chan, msg3) =
            initiator_finish(init_state, &agent, &step2.msg2, None).unwrap();

        // Unpaired rejected when allow_unpaired == false
        let (init_state2, msg1_b) = initiator_start(&agent).unwrap();
        let step2_b = agent_handshake_accept(&phone, msg1_b).unwrap();
        let (_, msg3_b) = initiator_finish(init_state2, &agent, &step2_b.msg2, None).unwrap();
        assert!(matches!(
            agent_handshake_finish(&phone, &step2_b.state, msg3_b, vec![], false),
            Err(OrielError::ConfirmationNeeded)
        ));

        let established =
            agent_handshake_finish(&phone, &step2.state, msg3, vec![agent_pub], false).unwrap();
        assert_eq!(established.pairing_words.len(), 5);
        assert_eq!(
            established.pairing_words,
            agent_chan
                .fingerprint()
                .iter()
                .map(|w| (*w).to_owned())
                .collect::<Vec<_>>()
        );

        let sealed = agent_chan.seal(b"hello-phone").unwrap();
        let opened = established.channel.open(sealed).unwrap();
        assert_eq!(opened, b"hello-phone");
    }

    #[test]
    fn browser_ipc_messages_rejected_on_agent_channel() {
        let env = oriel_ipc_proto::IpcEnvelope::v1(IpcMessage::UnlockRequest {
            request_id: "1".into(),
            reason: "bad".into(),
            response_key: vec![1; 32],
        });
        let raw = oriel_ipc_proto::encode_envelope(&env).unwrap();
        assert!(matches!(
            decode_agent_message(raw),
            Err(OrielError::ConfirmationNeeded)
        ));
    }

    #[test]
    fn known_services_exported() {
        let all = known_services();
        assert!(all.len() >= 8);
        assert_eq!(
            find_known_service_by_host("api.github.com".into())
                .unwrap()
                .id,
            "github"
        );
    }
}
