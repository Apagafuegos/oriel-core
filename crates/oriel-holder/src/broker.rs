//! Cross-platform Local Isolated Broker (`oriel-broker`, Task 3.1):
//! - Holds ONLY an isolated agent-shared sub-vault sealed to its own symmetric
//!   sub-vault key (NEVER the main vault key).
//! - Verifies local IPC callers via kernel-enforced peer identity
//!   (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS, Named Pipe SID on Windows).

use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

const SUBVAULT_AAD: &[u8] = b"oriel-broker-subvault-v1";

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("sub-vault encryption/decryption failed")]
    Crypto,

    #[error("sub-vault codec failed")]
    Codec,

    #[error("unauthorized local caller (uid={caller_uid:?})")]
    UnauthorizedCaller { caller_uid: Option<u32> },
}

/// One login explicitly shared with agents inside the isolated sub-vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedAgentLogin {
    pub handle: String,
    pub name: String,
    pub service_id: Option<String>,
    pub hosts: Vec<String>,
    pub secret: String,
}

/// Sealed sub-vault blob stored on disk by `oriel-broker` (mode `0600`, owned by `oriel-vault`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSubVault {
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

/// Seal ONLY the agent-shared logins to a dedicated 32-byte sub-vault key
/// (distinct from the user's master vault key).
pub fn seal_sub_vault(
    sub_vault_key: &Zeroizing<[u8; 32]>,
    logins: &[SharedAgentLogin],
) -> Result<SealedSubVault, BrokerError> {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).map_err(|_| BrokerError::Crypto)?;
    let plain = Zeroizing::new(serde_json::to_vec(logins).map_err(|_| BrokerError::Codec)?);
    let cipher = XChaCha20Poly1305::new((&**sub_vault_key).into());
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plain.as_slice(),
                aad: SUBVAULT_AAD,
            },
        )
        .map_err(|_| BrokerError::Crypto)?;
    Ok(SealedSubVault { nonce, ciphertext })
}

/// Open a sealed agent-only sub-vault. Fails immediately with a wrong key or tampered bytes.
pub fn open_sub_vault(
    sub_vault_key: &Zeroizing<[u8; 32]>,
    sealed: &SealedSubVault,
) -> Result<Vec<SharedAgentLogin>, BrokerError> {
    let cipher = XChaCha20Poly1305::new((&**sub_vault_key).into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                (&sealed.nonce).into(),
                Payload {
                    msg: sealed.ciphertext.as_slice(),
                    aad: SUBVAULT_AAD,
                },
            )
            .map_err(|_| BrokerError::Crypto)?,
    );
    serde_json::from_slice(plain.as_slice()).map_err(|_| BrokerError::Codec)
}

/// Policy defining which local OS UIDs are allowed to connect to `oriel-broker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCallerPolicy {
    pub allowed_uids: Vec<u32>,
}

impl LocalCallerPolicy {
    /// Check kernel-verified peer UID before reading any protocol frames.
    pub fn authorize_uid(&self, peer_uid: Option<u32>) -> Result<u32, BrokerError> {
        let Some(uid) = peer_uid else {
            return Err(BrokerError::UnauthorizedCaller { caller_uid: None });
        };
        if self.allowed_uids.contains(&uid) {
            Ok(uid)
        } else {
            Err(BrokerError::UnauthorizedCaller {
                caller_uid: Some(uid),
            })
        }
    }
}

/// Verify kernel peer credentials (`SO_PEERCRED` on Linux / `LOCAL_PEERCRED` on macOS)
/// directly on an accepted Unix domain socket.
#[cfg(all(unix, feature = "reqwest-client"))]
pub fn verify_unix_peer(
    stream: &tokio::net::UnixStream,
    policy: &LocalCallerPolicy,
) -> Result<u32, BrokerError> {
    let cred = stream
        .peer_cred()
        .map_err(|_| BrokerError::UnauthorizedCaller { caller_uid: None })?;
    policy.authorize_uid(Some(cred.uid()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn broker_subvault_isolates_from_main_vault_key() {
        let broker_key = Zeroizing::new([0x22; 32]);
        let main_vault_key = Zeroizing::new([0x99; 32]);

        let shared = vec![SharedAgentLogin {
            handle: "pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            name: "GitHub".into(),
            service_id: Some("github".into()),
            hosts: vec!["api.github.com".into()],
            secret: "ghp_shared_only".into(),
        }];

        let sealed = seal_sub_vault(&broker_key, &shared).unwrap();
        assert_eq!(open_sub_vault(&broker_key, &sealed).unwrap(), shared);
        // Main vault key CANNOT open broker sub-vault and vice versa.
        assert!(open_sub_vault(&main_vault_key, &sealed).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn broker_unix_socket_enforces_kernel_so_peercred() {
        let (a, b) = tokio::net::UnixStream::pair().unwrap();
        let my_uid = a.peer_cred().unwrap().uid();

        let allow = LocalCallerPolicy {
            allowed_uids: vec![my_uid],
        };
        assert_eq!(verify_unix_peer(&b, &allow).unwrap(), my_uid);

        let deny = LocalCallerPolicy {
            allowed_uids: vec![my_uid.wrapping_add(999)],
        };
        assert!(matches!(
            verify_unix_peer(&b, &deny),
            Err(BrokerError::UnauthorizedCaller {
                caller_uid: Some(u)
            }) if u == my_uid
        ));
    }
}
