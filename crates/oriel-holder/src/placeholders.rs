//! Per-machine, per-run, per-login placeholder registry backed by zeroized secret storage.

use std::collections::HashMap;

use oriel_agent_proto::RunId;
use oriel_domain::{
    agent::{AccessLevel, SecretHandle, SecretPlace},
    services::{find_service_by_id, format_placeholder},
};
use zeroize::Zeroizing;

/// Real secret bound to an approved login inside the holder's memory.
#[derive(Clone)]
pub struct BoundSecret {
    pub handle: SecretHandle,
    pub login_name: String,
    pub service_id: Option<String>,
    pub hosts: Vec<String>,
    /// Permitted port (defaults to 443).
    pub allowed_port: u16,
    pub place: SecretPlace,
    pub access_level: AccessLevel,
    pub graphql_path: Option<String>,
    pub allow_private_addrs: bool,
    pub username: Option<Zeroizing<String>>,
    pub secret: Zeroizing<String>,
    pub expires_at_unix: u64,
}

/// Active placeholder record stored in [`PlaceholderRegistry`].
#[derive(Clone)]
pub struct RegisteredPlaceholder {
    pub placeholder: String,
    pub machine_id: String,
    pub run_id: RunId,
    pub bound: BoundSecret,
}

/// Manages active random 128-bit placeholders and ensures zeroized instant teardown
/// when a run ends, a machine is revoked, or "Stop agents" is triggered.
#[derive(Default)]
pub struct PlaceholderRegistry {
    by_placeholder: HashMap<String, RegisteredPlaceholder>,
}

impl PlaceholderRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue a fresh 128-bit random placeholder bound to `(machine_id, run_id, bound)`.
    pub fn issue(
        &mut self,
        machine_id: String,
        run_id: RunId,
        bound: BoundSecret,
    ) -> Result<String, getrandom::Error> {
        let mut entropy = [0u8; 16];
        getrandom::fill(&mut entropy)?;
        let svc = bound.service_id.as_deref().and_then(find_service_by_id);
        let placeholder = format_placeholder(svc, entropy);
        self.by_placeholder.insert(
            placeholder.clone(),
            RegisteredPlaceholder {
                placeholder: placeholder.clone(),
                machine_id,
                run_id,
                bound,
            },
        );
        Ok(placeholder)
    }

    /// Look up an active placeholder strictly verifying `machine_id`, `run_id`, and `now_unix`.
    #[must_use]
    pub fn lookup(
        &self,
        placeholder: &str,
        machine_id: &str,
        run_id: RunId,
        now_unix: u64,
    ) -> Option<&RegisteredPlaceholder> {
        let entry = self.by_placeholder.get(placeholder)?;
        if entry.machine_id != machine_id || entry.run_id != run_id {
            return None;
        }
        if now_unix >= entry.bound.expires_at_unix {
            return None;
        }
        Some(entry)
    }

    /// Return all active placeholders belonging to `(machine_id, run_id)` at `now_unix`.
    #[must_use]
    pub fn active_for_run(
        &self,
        machine_id: &str,
        run_id: RunId,
        now_unix: u64,
    ) -> Vec<&RegisteredPlaceholder> {
        self.by_placeholder
            .values()
            .filter(|p| {
                p.machine_id == machine_id
                    && p.run_id == run_id
                    && now_unix < p.bound.expires_at_unix
            })
            .collect()
    }

    /// Immediately drop & zeroize every placeholder bound to `(machine_id, run_id)`.
    /// Scoped strictly to `machine_id` so one paired machine can never terminate another's run.
    pub fn end_run(&mut self, machine_id: &str, run_id: RunId) -> usize {
        let before = self.by_placeholder.len();
        self.by_placeholder
            .retain(|_, v| !(v.machine_id == machine_id && v.run_id == run_id));
        before - self.by_placeholder.len()
    }

    /// Immediately drop & zeroize every placeholder bound to `machine_id`.
    pub fn revoke_machine(&mut self, machine_id: &str) -> usize {
        let before = self.by_placeholder.len();
        self.by_placeholder
            .retain(|_, v| v.machine_id != machine_id);
        before - self.by_placeholder.len()
    }

    /// Immediately drop & zeroize ALL held placeholders and secret values ("Stop agents").
    pub fn stop_all(&mut self) -> usize {
        let count = self.by_placeholder.len();
        self.by_placeholder.clear();
        count
    }

    /// Count of active placeholders currently held in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_placeholder.len()
    }

    /// Whether the registry holds zero placeholders.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_placeholder.is_empty()
    }
}
