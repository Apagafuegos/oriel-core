//! Burn-after-use short-lived token minting (`ToHolder::Mint` / `ToHolder::End`, Task 4.3).
//!
//! Keeps long-lived refresh tokens / app signing keys strictly on the holder,
//! mints narrow-scope short-TTL tokens (5–60 min) bound to a run placeholder,
//! and revokes every minted token at the provider API when the run ends or
//! when "Stop agents" is pressed.

use std::collections::HashMap;

use oriel_agent_proto::RunId;
use oriel_domain::agent::{AccessLevel, SecretHandle, SecretPlace};
use serde::Deserialize;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::placeholders::{BoundSecret, PlaceholderRegistry};

/// Minimum and maximum permitted TTL for minted tokens (5 min ..= 60 min).
pub const MIN_MINT_TTL_SECS: u64 = 300;
pub const MAX_MINT_TTL_SECS: u64 = 3600;

#[derive(Debug, Error)]
pub enum MintError {
    #[error("provider returned HTTP {status} during token minting")]
    ProviderRejected { status: u16 },

    #[error("mint HTTP request failed: {0}")]
    Transport(String),

    #[error("invalid mint response payload: {0}")]
    InvalidPayload(String),

    #[error("random number generation failed")]
    Rng,
}

/// Provider configuration stored on the holder for minting & revoking short-lived tokens.
#[derive(Clone)]
pub enum MintProviderConfig {
    /// GitHub App installation token endpoint (`POST /app/installations/{id}/access_tokens`)
    /// + revocation (`DELETE /installation/token`).
    GitHubInstallation {
        api_base: String,
        installation_id: String,
        app_jwt: Zeroizing<String>,
        allowed_hosts: Vec<String>,
    },
    /// OAuth2 refresh_token exchange (`POST token_endpoint`) + optional RFC 7009 revocation.
    OAuth2Refresh {
        token_endpoint: String,
        revoke_endpoint: Option<String>,
        client_id: String,
        refresh_token: Zeroizing<String>,
        allowed_hosts: Vec<String>,
        service_id: Option<String>,
    },
}

struct ActiveMintedToken {
    machine_id: String,
    run_id: RunId,
    revoke_url: Option<String>,
    token: Zeroizing<String>,
    use_delete_bearer: bool,
}

/// Parameters for minting a burn-after-use short-lived token bound to a run.
#[derive(Debug, Clone)]
pub struct MintRequest {
    pub machine_id: String,
    pub run_id: RunId,
    pub handle: SecretHandle,
    pub login_name: String,
    pub access_level: AccessLevel,
    pub now_unix: u64,
}

/// Tracks active burn-after-use tokens so `end_run` and `stop_all` revoke them immediately.
pub struct TokenMinter {
    client: reqwest::Client,
    active: HashMap<String, ActiveMintedToken>,
}

impl Default for TokenMinter {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenMinter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
            active: HashMap::new(),
        }
    }

    /// Mint a short-lived token from `provider`, register a run-scoped placeholder in
    /// `registry`, and return `(placeholder, expires_at_unix)`.
    pub async fn mint_for_run(
        &mut self,
        registry: &mut PlaceholderRegistry,
        provider: &MintProviderConfig,
        req: MintRequest,
    ) -> Result<(String, u64), MintError> {
        let (minted_token, ttl_secs, revoke_url, use_delete_bearer, hosts, service_id) =
            match provider {
                MintProviderConfig::GitHubInstallation {
                    api_base,
                    installation_id,
                    app_jwt,
                    allowed_hosts,
                } => {
                    #[derive(Deserialize)]
                    struct GhTokenResp {
                        token: String,
                    }
                    let url = format!(
                        "{}/app/installations/{}/access_tokens",
                        api_base.trim_end_matches('/'),
                        installation_id
                    );
                    let resp = self
                        .client
                        .post(&url)
                        .header("Authorization", format!("Bearer {}", app_jwt.as_str()))
                        .header("User-Agent", "oriel-holder")
                        .send()
                        .await
                        .map_err(|e| MintError::Transport(e.to_string()))?;
                    if !resp.status().is_success() {
                        return Err(MintError::ProviderRejected {
                            status: resp.status().as_u16(),
                        });
                    }
                    let raw = resp
                        .bytes()
                        .await
                        .map_err(|e| MintError::Transport(e.to_string()))?;
                    let parsed: GhTokenResp = serde_json::from_slice(&raw)
                        .map_err(|e| MintError::InvalidPayload(e.to_string()))?;
                    let revoke = format!("{}/installation/token", api_base.trim_end_matches('/'));
                    (
                        Zeroizing::new(parsed.token),
                        MAX_MINT_TTL_SECS,
                        Some(revoke),
                        true,
                        allowed_hosts.clone(),
                        Some("github".to_owned()),
                    )
                }
                MintProviderConfig::OAuth2Refresh {
                    token_endpoint,
                    revoke_endpoint,
                    client_id,
                    refresh_token,
                    allowed_hosts,
                    service_id,
                } => {
                    #[derive(Deserialize)]
                    struct OAuthResp {
                        access_token: String,
                        #[serde(default = "default_oauth_ttl")]
                        expires_in: u64,
                    }
                    fn default_oauth_ttl() -> u64 {
                        1800
                    }
                    let resp = self
                        .client
                        .post(token_endpoint)
                        .form(&[
                            ("grant_type", "refresh_token"),
                            ("client_id", client_id.as_str()),
                            ("refresh_token", refresh_token.as_str()),
                        ])
                        .send()
                        .await
                        .map_err(|e| MintError::Transport(e.to_string()))?;
                    if !resp.status().is_success() {
                        return Err(MintError::ProviderRejected {
                            status: resp.status().as_u16(),
                        });
                    }
                    let raw = resp
                        .bytes()
                        .await
                        .map_err(|e| MintError::Transport(e.to_string()))?;
                    let parsed: OAuthResp = serde_json::from_slice(&raw)
                        .map_err(|e| MintError::InvalidPayload(e.to_string()))?;
                    let ttl = parsed
                        .expires_in
                        .clamp(MIN_MINT_TTL_SECS, MAX_MINT_TTL_SECS);
                    (
                        Zeroizing::new(parsed.access_token),
                        ttl,
                        revoke_endpoint.clone(),
                        false,
                        allowed_hosts.clone(),
                        service_id.clone(),
                    )
                }
            };

        let expires_at_unix = req.now_unix.saturating_add(ttl_secs);
        let machine_id_for_mint = req.machine_id.clone();
        let placeholder = registry
            .issue(
                req.machine_id,
                req.run_id,
                BoundSecret {
                    handle: req.handle,
                    login_name: req.login_name,
                    service_id,
                    hosts,
                    allowed_port: 443,
                    place: SecretPlace::Bearer,
                    access_level: req.access_level,
                    graphql_path: Some("/graphql".to_owned()),
                    allow_private_addrs: false,
                    username: None,
                    secret: minted_token.clone(),
                    expires_at_unix,
                },
            )
            .map_err(|_| MintError::Rng)?;

        self.active.insert(
            placeholder.clone(),
            ActiveMintedToken {
                machine_id: machine_id_for_mint,
                run_id: req.run_id,
                revoke_url,
                token: minted_token,
                use_delete_bearer,
            },
        );

        Ok((placeholder, expires_at_unix))
    }

    /// Revoke all minted tokens for `(machine_id, run_id)` at their providers and wipe them from memory.
    pub async fn revoke_run(
        &mut self,
        registry: &mut PlaceholderRegistry,
        machine_id: &str,
        run_id: RunId,
    ) -> usize {
        registry.end_run(machine_id, run_id);
        let to_revoke: Vec<String> = self
            .active
            .iter()
            .filter(|(_, t)| t.machine_id == machine_id && t.run_id == run_id)
            .map(|(k, _)| k.clone())
            .collect();

        let mut revoked = 0;
        for key in to_revoke {
            if let Some(tok) = self.active.remove(&key) {
                self.send_revoke(&tok).await;
                revoked += 1;
            }
        }
        revoked
    }

    /// Revoke ALL active minted tokens immediately ("Stop agents").
    pub async fn revoke_all(&mut self, registry: &mut PlaceholderRegistry) -> usize {
        registry.stop_all();
        let all: Vec<ActiveMintedToken> = self.active.drain().map(|(_, v)| v).collect();
        let count = all.len();
        for tok in all {
            self.send_revoke(&tok).await;
        }
        count
    }

    async fn send_revoke(&self, tok: &ActiveMintedToken) {
        let Some(url) = &tok.revoke_url else {
            return;
        };
        if tok.use_delete_bearer {
            let _ = self
                .client
                .delete(url)
                .header("Authorization", format!("Bearer {}", tok.token.as_str()))
                .header("User-Agent", "oriel-holder")
                .send()
                .await;
        } else {
            let _ = self
                .client
                .post(url)
                .form(&[("token", tok.token.as_str())])
                .send()
                .await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        Router,
        http::StatusCode,
        routing::{delete, post},
    };
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn mint_github_token_and_auto_revoke_on_run_end() {
        let revocations = Arc::new(AtomicUsize::new(0));
        let rev_clone = Arc::clone(&revocations);

        let app = Router::new()
            .route(
                "/app/installations/42/access_tokens",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        r#"{"token":"ghs_EphemeralBurnAfterUse12345"}"#,
                    )
                }),
            )
            .route(
                "/installation/token",
                delete(move || {
                    let c = Arc::clone(&rev_clone);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut reg = PlaceholderRegistry::new();
        let mut minter = TokenMinter::new();
        let run = [0x55; 16];
        let cfg = MintProviderConfig::GitHubInstallation {
            api_base: format!("http://{addr}"),
            installation_id: "42".into(),
            app_jwt: Zeroizing::new("jwt_holder_only".into()),
            allowed_hosts: vec!["api.github.com".into()],
        };

        let (ph, exp) = minter
            .mint_for_run(
                &mut reg,
                &cfg,
                MintRequest {
                    machine_id: "vps-1".into(),
                    run_id: run,
                    handle: SecretHandle::parse("pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap(),
                    login_name: "GitHub".into(),
                    access_level: AccessLevel::ReadWrite,
                    now_unix: 1_700_000_000,
                },
            )
            .await
            .unwrap();

        assert!(ph.starts_with("ghp_"));
        assert!(!ph.contains("ghs_EphemeralBurnAfterUse12345"));
        assert_eq!(exp, 1_700_000_000 + MAX_MINT_TTL_SECS);
        assert!(reg.lookup(&ph, "vps-1", run, 1_700_000_010).is_some());

        // Ending the run revokes the token at GitHub and wipes the placeholder!
        let count = minter.revoke_run(&mut reg, "vps-1", run).await;
        assert_eq!(count, 1);
        assert_eq!(revocations.load(Ordering::SeqCst), 1);
        assert!(reg.lookup(&ph, "vps-1", run, 1_700_000_010).is_none());
    }
}
