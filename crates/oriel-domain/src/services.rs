//! Read-only catalog of known developer/API services.

use serde::{Deserialize, Serialize};

/// Where a secret is placed in an outbound HTTPS request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPlace {
    Bearer,
    Basic,
    Header(String),
}

/// Static metadata for a known developer/API service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownService {
    pub id: &'static str,
    pub display_name: &'static str,
    pub hosts: &'static [&'static str],
    pub auth_header_name: Option<&'static str>,
    pub use_basic_auth: bool,
    pub env_vars: &'static [&'static str],
    pub base_url_env_vars: &'static [&'static str],
    pub placeholder_prefix: &'static str,
    pub placeholder_total_len: usize,
    pub graphql_path: Option<&'static str>,
}

impl KnownService {
    /// How this service expects its secret in an outbound request.
    pub fn secret_place(&self) -> SecretPlace {
        if let Some(header) = self.auth_header_name {
            SecretPlace::Header(header.to_string())
        } else if self.use_basic_auth {
            SecretPlace::Basic
        } else {
            SecretPlace::Bearer
        }
    }
}

/// All known services in the catalog.
pub const KNOWN_SERVICES: &[KnownService] = &[
    KnownService {
        id: "github",
        display_name: "GitHub",
        hosts: &["api.github.com", "github.com", "uploads.github.com"],
        auth_header_name: None,
        use_basic_auth: false,
        env_vars: &["GH_TOKEN", "GITHUB_TOKEN"],
        base_url_env_vars: &[],
        placeholder_prefix: "ghp_",
        placeholder_total_len: 40,
        graphql_path: Some("/graphql"),
    },
    KnownService {
        id: "gitlab",
        display_name: "GitLab",
        hosts: &["gitlab.com"],
        auth_header_name: Some("PRIVATE-TOKEN"),
        use_basic_auth: false,
        env_vars: &["GITLAB_TOKEN", "GL_TOKEN"],
        base_url_env_vars: &[],
        placeholder_prefix: "glpat-",
        placeholder_total_len: 26,
        graphql_path: Some("/api/graphql"),
    },
    KnownService {
        id: "cloudflare",
        display_name: "Cloudflare",
        hosts: &["api.cloudflare.com"],
        auth_header_name: None,
        use_basic_auth: false,
        env_vars: &["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"],
        base_url_env_vars: &[],
        placeholder_prefix: "cf_oriel_",
        placeholder_total_len: 41,
        graphql_path: Some("/client/v4/graphql"),
    },
    KnownService {
        id: "npm",
        display_name: "npm",
        hosts: &["registry.npmjs.org"],
        auth_header_name: None,
        use_basic_auth: false,
        env_vars: &["NPM_TOKEN", "NODE_AUTH_TOKEN"],
        base_url_env_vars: &[],
        placeholder_prefix: "npm_",
        placeholder_total_len: 40,
        graphql_path: None,
    },
    KnownService {
        id: "openai",
        display_name: "OpenAI",
        hosts: &["api.openai.com"],
        auth_header_name: None,
        use_basic_auth: false,
        env_vars: &["OPENAI_API_KEY"],
        base_url_env_vars: &["OPENAI_BASE_URL"],
        placeholder_prefix: "sk-proj-",
        placeholder_total_len: 48,
        graphql_path: None,
    },
    KnownService {
        id: "anthropic",
        display_name: "Anthropic",
        hosts: &["api.anthropic.com"],
        auth_header_name: Some("x-api-key"),
        use_basic_auth: false,
        env_vars: &["ANTHROPIC_API_KEY"],
        base_url_env_vars: &["ANTHROPIC_BASE_URL"],
        placeholder_prefix: "sk-ant-",
        placeholder_total_len: 48,
        graphql_path: None,
    },
    KnownService {
        id: "fireworks",
        display_name: "Fireworks",
        hosts: &["api.fireworks.ai"],
        auth_header_name: None,
        use_basic_auth: false,
        env_vars: &["FIREWORKS_API_KEY"],
        base_url_env_vars: &["FIREWORKS_BASE_URL"],
        placeholder_prefix: "fw_",
        placeholder_total_len: 35,
        graphql_path: None,
    },
    KnownService {
        id: "huggingface",
        display_name: "Hugging Face",
        hosts: &["huggingface.co", "api-inference.huggingface.co"],
        auth_header_name: None,
        use_basic_auth: false,
        env_vars: &["HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"],
        base_url_env_vars: &["HF_ENDPOINT"],
        placeholder_prefix: "hf_",
        placeholder_total_len: 37,
        graphql_path: None,
    },
];

/// Find a service by id (case-insensitive ASCII).
pub fn find_service_by_id(id: &str) -> Option<&'static KnownService> {
    let id = id.trim();
    KNOWN_SERVICES
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(id))
}

/// Find a service by host (case-insensitive ASCII, ignoring trailing dot and port).
pub fn find_service_by_host(host: &str) -> Option<&'static KnownService> {
    let mut host = host.trim().trim_end_matches('.');
    if let Some((h, port)) = host.rsplit_once(':') {
        // Only strip a numeric port (avoid mangling bare IPv6 literals).
        if !h.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            host = h.trim_end_matches('.');
        }
    }
    KNOWN_SERVICES
        .iter()
        .find(|s| s.hosts.iter().any(|h| h.eq_ignore_ascii_case(host)))
}

/// Find a service by environment variable name (exact match).
pub fn find_service_by_env_var(var: &str) -> Option<&'static KnownService> {
    KNOWN_SERVICES.iter().find(|s| s.env_vars.contains(&var))
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Format a deterministic placeholder carrying all 128 bits of `random_128bit`.
pub fn format_placeholder(service: Option<&KnownService>, random_128bit: [u8; 16]) -> String {
    let (prefix, min_len) = match service {
        Some(s) => (s.placeholder_prefix, s.placeholder_total_len),
        None => ("oriel_ph_", 0),
    };
    let mut out = String::with_capacity(min_len.max(prefix.len() + 32));
    out.push_str(prefix);
    for b in random_128bit {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    while out.len() < min_len {
        out.push('0');
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_expected_services() {
        assert!(KNOWN_SERVICES.len() >= 8);
        for svc in KNOWN_SERVICES {
            assert!(find_service_by_id(svc.id).is_some());
        }
    }

    #[test]
    fn secret_place_resolution() {
        let gh = find_service_by_id("GITHUB").unwrap();
        assert_eq!(gh.secret_place(), SecretPlace::Bearer);
        let gl = find_service_by_id("gitlab").unwrap();
        assert_eq!(
            gl.secret_place(),
            SecretPlace::Header("PRIVATE-TOKEN".into())
        );
        let an = find_service_by_id("Anthropic").unwrap();
        assert_eq!(an.secret_place(), SecretPlace::Header("x-api-key".into()));
    }

    #[test]
    fn host_lookup_normalizes() {
        assert_eq!(
            find_service_by_host("API.GitHub.com:443.").unwrap().id,
            "github"
        );
        assert_eq!(
            find_service_by_host("api.github.com.").unwrap().id,
            "github"
        );
        assert_eq!(
            find_service_by_host("api-inference.huggingface.co")
                .unwrap()
                .id,
            "huggingface"
        );
        assert!(find_service_by_host("example.com").is_none());
    }

    #[test]
    fn env_var_lookup() {
        assert_eq!(find_service_by_env_var("GH_TOKEN").unwrap().id, "github");
        assert_eq!(
            find_service_by_env_var("OPENAI_API_KEY").unwrap().id,
            "openai"
        );
        assert!(find_service_by_env_var("gh_token").is_none());
    }

    #[test]
    fn placeholder_preserves_entropy_and_length() {
        let gh = find_service_by_id("github").unwrap();
        let p = format_placeholder(Some(gh), [0xab; 16]);
        assert!(p.starts_with("ghp_"));
        assert_eq!(p.len(), 40);
        assert!(
            p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        );
        // 128 bits of entropy encoded as 32 hex chars after the prefix.
        assert_eq!(
            &p[gh.placeholder_prefix.len()..gh.placeholder_prefix.len() + 32],
            "ab".repeat(16)
        );
        let generic = format_placeholder(None, [1; 16]);
        assert!(generic.starts_with("oriel_ph_"));
        assert_eq!(generic.len(), "oriel_ph_".len() + 32);
    }
}
