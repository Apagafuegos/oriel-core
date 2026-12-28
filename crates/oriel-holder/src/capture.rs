//! Blind login creation at the holder and response token capture (Tasks 4.1 & 4.2).
//!
//! - Created passwords, API tokens, and Ed25519 SSH keys are generated inside the holder;
//!   the agent receives ONLY the `SecretHandle` (plus OpenSSH public key & fingerprint for SSH).
//! - For known services, newly issued tokens inside JSON API responses are captured, stored
//!   into the holder, and replaced with a run placeholder; if the expected field is absent or
//!   malformed, the response is withheld so a raw token cannot slip through.

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use ed25519_dalek::SigningKey;
use oriel_agent_proto::RunId;
use oriel_domain::agent::{AccessLevel, SecretHandle, SecretPlace};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::placeholders::{BoundSecret, PlaceholderRegistry};

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CaptureError {
    #[error("random number generation failed")]
    Rng,

    #[error("response body is not valid JSON; answer withheld to prevent raw token leak")]
    InvalidJson,

    #[error("expected token path '{path}' missing or non-string; answer withheld")]
    TokenNotFound { path: String },
}

/// Specification for blind credential creation inside the holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateSpec {
    Password { length: usize },
    ApiToken { bytes: usize },
    SshEd25519,
}

/// Non-secret metadata returned to the agent after blind creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedLoginMeta {
    pub handle: SecretHandle,
    pub ssh_public_key: Option<String>,
    pub ssh_fingerprint_sha256: Option<String>,
}

/// Secret material retained strictly on the holder.
pub enum CreatedSecretMaterial {
    Text(Zeroizing<String>),
    Ed25519Seed(Zeroizing<[u8; 32]>),
}

const PASSWORD_ALPHABET: &[u8] =
    b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_+=";

/// Generate a password, API token, or Ed25519 SSH keypair inside the holder.
/// Returns `(holder_secret_material, agent_safe_metadata)`.
pub fn create_at_holder(
    spec: &CreateSpec,
    now_ms: u64,
) -> Result<(CreatedSecretMaterial, CreatedLoginMeta), CaptureError> {
    let handle = SecretHandle::generate(now_ms).map_err(|_| CaptureError::Rng)?;

    match spec {
        CreateSpec::Password { length } => {
            let len = (*length).clamp(16, 128);
            let mut rnd = vec![0u8; len];
            getrandom::fill(&mut rnd).map_err(|_| CaptureError::Rng)?;
            let mut pw = String::with_capacity(len);
            for b in rnd {
                pw.push(PASSWORD_ALPHABET[(b as usize) % PASSWORD_ALPHABET.len()] as char);
            }
            Ok((
                CreatedSecretMaterial::Text(Zeroizing::new(pw)),
                CreatedLoginMeta {
                    handle,
                    ssh_public_key: None,
                    ssh_fingerprint_sha256: None,
                },
            ))
        }
        CreateSpec::ApiToken { bytes } => {
            let n = (*bytes).clamp(16, 64);
            let mut rnd = vec![0u8; n];
            getrandom::fill(&mut rnd).map_err(|_| CaptureError::Rng)?;
            let tok = format!("orl_{}", STANDARD_NO_PAD.encode(&rnd));
            Ok((
                CreatedSecretMaterial::Text(Zeroizing::new(tok)),
                CreatedLoginMeta {
                    handle,
                    ssh_public_key: None,
                    ssh_fingerprint_sha256: None,
                },
            ))
        }
        CreateSpec::SshEd25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut()).map_err(|_| CaptureError::Rng)?;
            let sk = SigningKey::from_bytes(&seed);
            let mut blob = Vec::with_capacity(51);
            let write_str = |buf: &mut Vec<u8>, s: &[u8]| {
                buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
                buf.extend_from_slice(s);
            };
            write_str(&mut blob, b"ssh-ed25519");
            write_str(&mut blob, sk.verifying_key().as_bytes());
            let pub_line = format!(
                "ssh-ed25519 {}",
                base64::engine::general_purpose::STANDARD.encode(&blob)
            );
            let fp = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&blob)));
            Ok((
                CreatedSecretMaterial::Ed25519Seed(seed),
                CreatedLoginMeta {
                    handle,
                    ssh_public_key: Some(pub_line),
                    ssh_fingerprint_sha256: Some(fp),
                },
            ))
        }
    }
}

/// Metadata required to capture a newly created token from a JSON response.
#[derive(Debug, Clone)]
pub struct TokenCaptureRule {
    /// Dot-separated JSON field path (e.g. `"token"` or `"result.value"`).
    pub json_path: String,
    pub machine_id: String,
    pub run_id: RunId,
    pub login_name: String,
    pub service_id: Option<String>,
    pub hosts: Vec<String>,
    pub place: SecretPlace,
    pub access_level: AccessLevel,
    pub now_ms: u64,
    pub expires_at_unix: u64,
}

/// Capture a token at `rule.json_path` from `response_body`, store it in `registry`
/// under a fresh placeholder, and return `(rewritten_json_bytes, new_handle, placeholder, captured_secret)`.
///
/// If the response is not valid JSON or `rule.json_path` does not resolve to a non-empty
/// string, returns `Err` so the caller withholds the entire answer.
pub fn capture_token_from_response(
    registry: &mut PlaceholderRegistry,
    rule: &TokenCaptureRule,
    response_body: &[u8],
) -> Result<(Vec<u8>, SecretHandle, String, Zeroizing<String>), CaptureError> {
    let mut doc: Value =
        serde_json::from_slice(response_body).map_err(|_| CaptureError::InvalidJson)?;
    let segments: Vec<&str> = rule
        .json_path
        .split('.')
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return Err(CaptureError::TokenNotFound {
            path: rule.json_path.clone(),
        });
    }

    let mut cur = &mut doc;
    for seg in &segments {
        let Some(next) = cur.get_mut(*seg) else {
            return Err(CaptureError::TokenNotFound {
                path: rule.json_path.clone(),
            });
        };
        cur = next;
    }

    let Some(raw_token) = cur.as_str().filter(|s| !s.is_empty()) else {
        return Err(CaptureError::TokenNotFound {
            path: rule.json_path.clone(),
        });
    };
    let captured = Zeroizing::new(raw_token.to_owned());

    let handle = SecretHandle::generate(rule.now_ms).map_err(|_| CaptureError::Rng)?;
    let placeholder = registry
        .issue(
            rule.machine_id.clone(),
            rule.run_id,
            BoundSecret {
                handle: handle.clone(),
                login_name: rule.login_name.clone(),
                service_id: rule.service_id.clone(),
                hosts: rule.hosts.clone(),
                allowed_port: 443,
                place: rule.place.clone(),
                access_level: rule.access_level,
                graphql_path: None,
                allow_private_addrs: false,
                username: None,
                secret: captured.clone(),
                expires_at_unix: rule.expires_at_unix,
            },
        )
        .map_err(|_| CaptureError::Rng)?;

    *cur = Value::String(placeholder.clone());
    let rewritten = serde_json::to_vec(&doc).map_err(|_| CaptureError::InvalidJson)?;
    Ok((rewritten, handle, placeholder, captured))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn create_at_holder_returns_public_key_only_for_ssh_and_never_leaks_secret() {
        let (mat, meta) = create_at_holder(&CreateSpec::SshEd25519, 1_700_000_000_000).unwrap();
        assert!(matches!(mat, CreatedSecretMaterial::Ed25519Seed(_)));
        assert!(
            meta.ssh_public_key
                .as_deref()
                .is_some_and(|k| k.starts_with("ssh-ed25519 AAAA"))
        );
        assert!(
            meta.ssh_fingerprint_sha256
                .as_deref()
                .is_some_and(|f| f.starts_with("SHA256:"))
        );

        let (pw_mat, pw_meta) =
            create_at_holder(&CreateSpec::Password { length: 32 }, 1_700_000_000_000).unwrap();
        let CreatedSecretMaterial::Text(pw) = pw_mat else {
            panic!("expected text");
        };
        assert_eq!(pw.len(), 32);
        assert!(pw_meta.ssh_public_key.is_none());
    }

    #[test]
    fn capture_replaces_known_token_and_withholds_unknown_shape() {
        let mut reg = PlaceholderRegistry::new();
        let rule = TokenCaptureRule {
            json_path: "result.value".into(),
            machine_id: "vps-1".into(),
            run_id: [0x33; 16],
            login_name: "Cloudflare".into(),
            service_id: Some("cloudflare".into()),
            hosts: vec!["api.cloudflare.com".into()],
            place: SecretPlace::Bearer,
            access_level: AccessLevel::ReadWrite,
            now_ms: 1_700_000_000_000,
            expires_at_unix: 2_000_000_000,
        };

        let raw = br#"{"success":true,"result":{"id":"1","value":"cf_real_secret_token_999"}}"#;
        let (rewritten, _handle, ph, secret) =
            capture_token_from_response(&mut reg, &rule, raw).unwrap();
        assert_eq!(secret.as_str(), "cf_real_secret_token_999");
        let rewritten_str = String::from_utf8(rewritten).unwrap();
        assert!(!rewritten_str.contains("cf_real_secret_token_999"));
        assert!(rewritten_str.contains(&ph));
        assert!(
            reg.lookup(&ph, "vps-1", [0x33; 16], 1_700_000_010)
                .is_some()
        );

        // Unknown response shape MUST withhold the answer.
        let unknown = br#"{"unexpected_field":"cf_real_secret_token_999"}"#;
        assert!(matches!(
            capture_token_from_response(&mut reg, &rule, unknown),
            Err(CaptureError::TokenNotFound { .. })
        ));
    }
}
