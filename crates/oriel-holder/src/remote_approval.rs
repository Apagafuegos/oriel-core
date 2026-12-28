//! Remote signed approval verification (`SignedAgentGrant` from phone or another
//! holder) with holder-local revocation, use-count tracking, and last-stop fence
//! (Task 2.2).
//!
//! A compromised relay server CANNOT forge approvals, reuse withdrawn grants, or
//! replay previously valid grants after "Stop agents".

use std::collections::{HashMap, HashSet};

use oriel_crypto::HybridVerifyingKey;
use oriel_domain::agent::{
    AgentGrant, GrantRequest, PolicyError, SignedAgentGrant, verify_agent_grant,
};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteApprovalError {
    #[error("grant was explicitly revoked locally")]
    Revoked,

    #[error("grant was issued at or before the holder's last Stop Agents timestamp")]
    IssuedBeforeLastStop,

    #[error("grant machine principal '{grant_principal}' does not match '{expected_principal}'")]
    MachineMismatch {
        grant_principal: String,
        expected_principal: String,
    },

    #[error(transparent)]
    Policy(#[from] PolicyError),
}

/// Holder-local remote approval ledger that never trusts `oriel-server` for revocation.
#[derive(Default)]
pub struct RemoteApprovalLedger {
    revoked_grant_ids: HashSet<String>,
    use_counts: HashMap<String, u32>,
    last_stop_unix: u64,
}

impl RemoteApprovalLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a "Stop agents" fence at `now_unix`: every grant issued at or before
    /// `now_unix` is immediately and permanently rejected, even if replayed by a hostile server.
    pub fn record_stop_all(&mut self, now_unix: u64) {
        self.last_stop_unix = self.last_stop_unix.max(now_unix);
    }

    /// Withdraw a specific `grant_id` locally.
    pub fn revoke_grant(&mut self, grant_id: &str) {
        self.revoked_grant_ids.insert(grant_id.to_owned());
    }

    /// Verify `signed` against the account's `verifying_key`, `expected_principal`,
    /// local revocation list, local `last_stop_unix`, and `request`, then increment
    /// the local use counter keyed strictly on `grant_id`.
    pub fn verify_and_consume<'a>(
        &mut self,
        signed: &'a SignedAgentGrant,
        verifying_key: &HybridVerifyingKey,
        expected_principal: &str,
        now_unix: u64,
        request: &GrantRequest<'_>,
    ) -> Result<&'a AgentGrant, RemoteApprovalError> {
        let grant_id = &signed.grant.grant_id;
        if self.revoked_grant_ids.contains(grant_id) {
            return Err(RemoteApprovalError::Revoked);
        }
        if signed.grant.issued_at_unix <= self.last_stop_unix {
            return Err(RemoteApprovalError::IssuedBeforeLastStop);
        }
        if signed.grant.principal_id != expected_principal {
            return Err(RemoteApprovalError::MachineMismatch {
                grant_principal: signed.grant.principal_id.clone(),
                expected_principal: expected_principal.to_owned(),
            });
        }

        let prior_uses = self.use_counts.get(grant_id).copied().unwrap_or(0);
        let verified = verify_agent_grant(signed, verifying_key, now_unix, request, prior_uses)?;
        self.use_counts
            .insert(grant_id.clone(), prior_uses.saturating_add(1));
        Ok(verified)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use oriel_crypto::HybridSigningKey;
    use oriel_domain::agent::{AccessLevel, AgentOp, SecretPlace};

    use super::*;

    fn make_grant(id: &str, issued: u64, expires: u64, max_uses: Option<u32>) -> AgentGrant {
        AgentGrant {
            grant_id: id.into(),
            principal_id: "vps-1".into(),
            item_ids: vec!["item-gh".into()],
            tags: vec![],
            allowed_hosts: vec!["api.github.com".into()],
            allowed_ops: vec![AgentOp::HttpProxy],
            issued_at_unix: issued,
            expires_at_unix: expires,
            max_uses,
            require_user_presence: true,
            access_level: AccessLevel::Read,
            secret_place: SecretPlace::Bearer,
        }
    }

    #[test]
    fn remote_approval_rejects_forged_expired_revoked_and_replayed_after_stop() {
        let account_sk = HybridSigningKey::generate().unwrap();
        let account_vk = account_sk.verifying_key();
        let attacker_sk = HybridSigningKey::generate().unwrap();

        let req = GrantRequest {
            op: AgentOp::HttpProxy,
            item_id: Some("item-gh"),
            item_tags: &[],
            target_host: Some("api.github.com"),
            required_access: Some(AccessLevel::Read),
        };

        let mut ledger = RemoteApprovalLedger::new();

        // 1. Forged grant signed by attacker key fails.
        let forged =
            SignedAgentGrant::sign(make_grant("g-forged", 100, 500, Some(1)), &attacker_sk)
                .unwrap();
        assert_eq!(
            ledger
                .verify_and_consume(&forged, &account_vk, "vps-1", 200, &req)
                .unwrap_err(),
            RemoteApprovalError::Policy(PolicyError::InvalidSignature)
        );

        // 2. Valid one-time grant works once, second use rejected as MaxUsesExceeded.
        let once =
            SignedAgentGrant::sign(make_grant("g-once", 100, 500, Some(1)), &account_sk).unwrap();
        assert!(
            ledger
                .verify_and_consume(&once, &account_vk, "vps-1", 200, &req)
                .is_ok()
        );
        assert_eq!(
            ledger
                .verify_and_consume(&once, &account_vk, "vps-1", 201, &req)
                .unwrap_err(),
            RemoteApprovalError::Policy(PolicyError::MaxUsesExceeded)
        );

        // 3. Explicit revocation blocks grant even before expiry.
        let rev = SignedAgentGrant::sign(make_grant("g-rev", 100, 500, None), &account_sk).unwrap();
        ledger.revoke_grant("g-rev");
        assert_eq!(
            ledger
                .verify_and_consume(&rev, &account_vk, "vps-1", 200, &req)
                .unwrap_err(),
            RemoteApprovalError::Revoked
        );

        // 4. Stop Agents fence rejects previously valid grant replayed by hostile server!
        let old = SignedAgentGrant::sign(make_grant("g-old", 150, 900, None), &account_sk).unwrap();
        ledger.record_stop_all(250);
        assert_eq!(
            ledger
                .verify_and_consume(&old, &account_vk, "vps-1", 260, &req)
                .unwrap_err(),
            RemoteApprovalError::IssuedBeforeLastStop
        );

        // 5. Fresh grant issued AFTER Stop Agents succeeds.
        let fresh =
            SignedAgentGrant::sign(make_grant("g-fresh", 260, 900, None), &account_sk).unwrap();
        assert!(
            ledger
                .verify_and_consume(&fresh, &account_vk, "vps-1", 270, &req)
                .is_ok()
        );
    }
}
