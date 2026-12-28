//! Holder-side SSH authentication signing with strict `session-bind@openssh.com`
//! host-key enforcement (Task 2.1).
//!
//! Private keys NEVER leave the holder. Arbitrary non-SSH sign requests and
//! connections without a valid session binding to an approved host key are refused.

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use oriel_agent_proto::SshBinding;
use oriel_domain::agent::SecretHandle;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// SSH userauth message code (`SSH_MSG_USERAUTH_REQUEST = 50`).
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SshSignError {
    #[error("SSH key not found or not shared with agents")]
    KeyNotFound,

    #[error("client did not provide an OpenSSH session binding (requires OpenSSH >= 8.9)")]
    MissingSessionBinding,

    #[error("host '{host}' ({fingerprint}) is not approved for this SSH key")]
    HostNotApproved { host: String, fingerprint: String },

    #[error("data to sign is not a valid SSH userauth publickey request bound to the session")]
    InvalidSshSignData,
}

/// An approved host entry (`hostname` + pinned `SHA256:...` host key fingerprint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedSshHost {
    pub host: String,
    pub fingerprint_sha256: String,
}

struct StoredSshKey {
    seed: Zeroizing<[u8; 32]>,
    approved_hosts: Vec<ApprovedSshHost>,
}

/// Holder-side SSH signer keeping Ed25519 private keys exclusively in zeroized memory.
#[derive(Default)]
pub struct HolderSshSigner {
    keys: HashMap<SecretHandle, StoredSshKey>,
}

impl HolderSshSigner {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an Ed25519 SSH key (32-byte seed) with its approved host key fingerprints.
    pub fn register_ed25519(
        &mut self,
        handle: SecretHandle,
        seed: Zeroizing<[u8; 32]>,
        approved_hosts: Vec<ApprovedSshHost>,
    ) {
        self.keys.insert(
            handle,
            StoredSshKey {
                seed,
                approved_hosts,
            },
        );
    }

    /// Return the OpenSSH public key line (`ssh-ed25519 AAAA...`) and `SHA256:...` fingerprint.
    #[must_use]
    pub fn public_key_info(&self, handle: &SecretHandle) -> Option<(String, String)> {
        let entry = self.keys.get(handle)?;
        let sk = SigningKey::from_bytes(&entry.seed);
        let blob = encode_openssh_ed25519_pubkey(sk.verifying_key().as_bytes());
        let pub_line = format!(
            "ssh-ed25519 {}",
            base64::engine::general_purpose::STANDARD.encode(&blob)
        );
        let fp = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob)));
        Some((pub_line, fp))
    }

    /// Sign an SSH `userauth` request bound to `binding`, enforcing:
    /// 1. Non-empty `session_id` and `host_key_fingerprint_sha256` (OpenSSH >= 8.9 session binding).
    /// 2. Target `(host, host_key_fingerprint_sha256)` is explicitly approved for `handle`.
    /// 3. `data` begins with length-prefixed `session_id` followed by `SSH_MSG_USERAUTH_REQUEST` (50)
    ///    and `"publickey"` method (refuses signing arbitrary git commits or non-SSH blobs).
    pub fn sign_userauth(
        &self,
        handle: &SecretHandle,
        binding: &SshBinding,
        data: &[u8],
    ) -> Result<Vec<u8>, SshSignError> {
        let entry = self.keys.get(handle).ok_or(SshSignError::KeyNotFound)?;

        if binding.session_id.is_empty() || binding.host_key_fingerprint_sha256.is_empty() {
            return Err(SshSignError::MissingSessionBinding);
        }

        let norm_host = binding
            .host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let host_ok = entry.approved_hosts.iter().any(|allowed| {
            allowed
                .host
                .trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&norm_host)
                && allowed.fingerprint_sha256 == binding.host_key_fingerprint_sha256
        });
        if !host_ok {
            return Err(SshSignError::HostNotApproved {
                host: binding.host.clone(),
                fingerprint: binding.host_key_fingerprint_sha256.clone(),
            });
        }

        if !verify_ssh_userauth_payload(data, &binding.session_id) {
            return Err(SshSignError::InvalidSshSignData);
        }

        let sk = SigningKey::from_bytes(&entry.seed);
        let sig = sk.sign(data);
        Ok(encode_openssh_ed25519_sig(&sig.to_bytes()))
    }

    /// Clear and zeroize all held SSH keys ("Stop agents").
    pub fn clear(&mut self) {
        self.keys.clear();
    }
}

/// Verify RFC 4252 Section 7 publickey userauth signature payload structure:
/// `string session_id || byte 50 || string user || string "ssh-connection" || string "publickey" || bool TRUE || ...`
fn verify_ssh_userauth_payload(data: &[u8], expected_session_id: &[u8]) -> bool {
    let mut pos = 0usize;
    let Some(sess) = read_ssh_string(data, &mut pos) else {
        return false;
    };
    if sess != expected_session_id {
        return false;
    }
    if data.get(pos) != Some(&SSH_MSG_USERAUTH_REQUEST) {
        return false;
    }
    pos += 1;
    let Some(_user) = read_ssh_string(data, &mut pos) else {
        return false;
    };
    let Some(service) = read_ssh_string(data, &mut pos) else {
        return false;
    };
    if service != b"ssh-connection" {
        return false;
    }
    let Some(method) = read_ssh_string(data, &mut pos) else {
        return false;
    };
    if method != b"publickey" {
        return false;
    }
    data.get(pos) == Some(&1u8)
}

fn read_ssh_string<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len_bytes: [u8; 4] = data.get(*pos..*pos + 4)?.try_into().ok()?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    *pos += 4;
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn write_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn encode_openssh_ed25519_pubkey(pk: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(51);
    write_ssh_string(&mut out, b"ssh-ed25519");
    write_ssh_string(&mut out, pk);
    out
}

fn encode_openssh_ed25519_sig(sig: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(83);
    write_ssh_string(&mut out, b"ssh-ed25519");
    write_ssh_string(&mut out, sig);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn build_userauth_data(session_id: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_ssh_string(&mut out, session_id);
        out.push(SSH_MSG_USERAUTH_REQUEST);
        write_ssh_string(&mut out, b"git");
        write_ssh_string(&mut out, b"ssh-connection");
        write_ssh_string(&mut out, b"publickey");
        out.push(1);
        write_ssh_string(&mut out, b"ssh-ed25519");
        out
    }

    #[test]
    fn ssh_signer_enforces_host_key_and_session_binding() {
        let handle = SecretHandle::parse("pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        let mut signer = HolderSshSigner::new();
        signer.register_ed25519(
            handle.clone(),
            Zeroizing::new([0x11; 32]),
            vec![ApprovedSshHost {
                host: "github.com".into(),
                fingerprint_sha256: "SHA256:githubfp".into(),
            }],
        );
        let (pub_line, fp) = signer.public_key_info(&handle).unwrap();
        assert!(pub_line.starts_with("ssh-ed25519 "));
        assert!(fp.starts_with("SHA256:"));

        let session_id = b"session-hash-32-bytes-0123456789".to_vec();
        let binding = SshBinding {
            host: "github.com".into(),
            host_key_fingerprint_sha256: "SHA256:githubfp".into(),
            session_id: session_id.clone(),
        };
        let valid_data = build_userauth_data(&session_id);

        // Approved host + valid SSH userauth succeeds.
        let sig = signer
            .sign_userauth(&handle, &binding, &valid_data)
            .unwrap();
        assert!(sig.len() > 64);

        // Missing session binding refused.
        let no_bind = SshBinding {
            session_id: vec![],
            ..binding.clone()
        };
        assert_eq!(
            signer
                .sign_userauth(&handle, &no_bind, &valid_data)
                .unwrap_err(),
            SshSignError::MissingSessionBinding
        );

        // Unapproved server refused.
        let evil_host = SshBinding {
            host: "evil.example".into(),
            ..binding.clone()
        };
        assert!(matches!(
            signer.sign_userauth(&handle, &evil_host, &valid_data),
            Err(SshSignError::HostNotApproved { .. })
        ));

        // Non-SSH data (arbitrary blob / forged commit) refused!
        assert_eq!(
            signer
                .sign_userauth(&handle, &binding, b"arbitrary non-ssh data")
                .unwrap_err(),
            SshSignError::InvalidSshSignData
        );
    }
}
