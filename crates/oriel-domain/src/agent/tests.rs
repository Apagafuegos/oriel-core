#![allow(clippy::unwrap_used)]

//! Tests for `hmac_domain_index`, `SecretHandle`, and hybrid-signed
//! `AgentGrant` policy evaluation.

use oriel_crypto::{HybridSigningKey, UserKey};

use super::*;

fn sample_grant() -> AgentGrant {
    AgentGrant {
        grant_id: "grant-01JABCDE".to_owned(),
        principal_id: "agent-ci-runner".to_owned(),
        item_ids: vec!["item-1".to_owned()],
        tags: vec!["staging".to_owned()],
        allowed_hosts: vec![
            "api.example.com".to_owned(),
            "*.internal.example.org".to_owned(),
        ],
        allowed_ops: vec![AgentOp::HttpProxy, AgentOp::BrowserFill],
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        max_uses: Some(3),
        require_user_presence: false,
    }
}

#[test]
fn hmac_domain_index_normalizes_etld1_and_isolates_private_psl() {
    let user_key = UserKey::random().unwrap();
    let domain_key = user_key.derive_domain_index_key().unwrap();
    let key = &domain_key;

    let a = hmac_domain_index(key, "https://auth.example.com/login").unwrap();
    let b = hmac_domain_index(key, "https://app.example.com:8443/").unwrap();
    let c = hmac_domain_index(key, "example.com").unwrap();
    assert_eq!(a, b);
    assert_eq!(b, c);

    // Private PSL domains (`github.io`) must not collide across tenants.
    let alice = hmac_domain_index(key, "https://alice.github.io").unwrap();
    let bob = hmac_domain_index(key, "https://bob.github.io").unwrap();
    assert_ne!(alice, bob);

    // Public suffixes and IP literals return None.
    assert!(hmac_domain_index(key, "https://co.uk").is_none());
    assert!(hmac_domain_index(key, "https://127.0.0.1").is_none());
    assert!(hmac_domain_index(key, "http://localhost:8080").is_some());
}

#[test]
fn secret_handle_generate_parse_and_reject_invalid() {
    let h1 = SecretHandle::generate(1_700_000_000_000).unwrap();
    let h2 = SecretHandle::generate(1_700_000_000_000).unwrap();
    assert_ne!(h1, h2);
    assert!(h1.as_str().starts_with("pk_ref:"));
    assert_eq!(h1.as_str().len(), "pk_ref:".len() + 26);
    assert_eq!(SecretHandle::parse(h1.as_str()).unwrap(), h1);

    for bad in [
        "",
        "pk_ref:",
        "pk_ref:short",
        "other:01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "pk_ref:81ARZ3NDEKTSV4RRFFQ69G5FAV", // first char > '7'
        "pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FIL", // 'I' and 'L' excluded from Crockford Base32
    ] {
        assert_eq!(
            SecretHandle::parse(bad).unwrap_err(),
            HandleError::InvalidHandle,
            "{bad}"
        );
    }
}

#[test]
fn signed_agent_grant_verifies_and_enforces_all_policy_checks() {
    let sk = HybridSigningKey::generate().unwrap();
    let vk = sk.verifying_key();
    let grant = sample_grant();
    let signed = SignedAgentGrant::sign(grant, &sk).unwrap();

    let ok_req = GrantRequest {
        op: AgentOp::HttpProxy,
        item_id: Some("item-1"),
        item_tags: &[],
        target_host: Some("https://api.example.com/v1/items"),
    };
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_001_000, &ok_req, 0)
            .unwrap()
            .grant_id,
        "grant-01JABCDE"
    );

    // Tag-scoped item and wildcard subdomain host.
    let tag_req = GrantRequest {
        op: AgentOp::BrowserFill,
        item_id: Some("item-99"),
        item_tags: &["staging"],
        target_host: Some("db.internal.example.org"),
    };
    assert!(verify_agent_grant(&signed, &vk, 1_700_001_000, &tag_req, 2).is_ok());

    // Expired & not-yet-valid.
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_003_600, &ok_req, 0).unwrap_err(),
        PolicyError::GrantExpired
    );
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_699_999_999, &ok_req, 0).unwrap_err(),
        PolicyError::GrantNotYetValid
    );

    // Max uses exceeded (keyed on grant_id, not signature bytes).
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_001_000, &ok_req, 3).unwrap_err(),
        PolicyError::MaxUsesExceeded
    );

    // Operation, item, and domain denials.
    let bad_op = GrantRequest {
        op: AgentOp::BlindExec,
        ..ok_req.clone()
    };
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_001_000, &bad_op, 0).unwrap_err(),
        PolicyError::OperationNotAllowed
    );

    let bad_item = GrantRequest {
        item_id: Some("item-99"),
        item_tags: &["prod"],
        ..ok_req.clone()
    };
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_001_000, &bad_item, 0).unwrap_err(),
        PolicyError::ItemNotAllowed
    );

    let bad_host = GrantRequest {
        target_host: Some("evil.example.com"),
        ..ok_req.clone()
    };
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_001_000, &bad_host, 0).unwrap_err(),
        PolicyError::DomainNotAllowed
    );

    // Tampered grant fails hybrid signature verification.
    let mut tampered = signed.clone();
    tampered.grant.expires_at_unix += 60;
    assert_eq!(
        verify_agent_grant(&tampered, &vk, 1_700_001_000, &ok_req, 0).unwrap_err(),
        PolicyError::InvalidSignature
    );
}

#[test]
fn public_suffix_wildcard_in_grant_is_never_honored() {
    let sk = HybridSigningKey::generate().unwrap();
    let vk = sk.verifying_key();
    let mut grant = sample_grant();
    grant.allowed_hosts = vec!["*.co.uk".to_owned(), "*.github.io".to_owned()];
    let signed = SignedAgentGrant::sign(grant, &sk).unwrap();

    for host in ["example.co.uk", "alice.github.io"] {
        let req = GrantRequest {
            op: AgentOp::HttpProxy,
            item_id: Some("item-1"),
            item_tags: &[],
            target_host: Some(host),
        };
        assert_eq!(
            verify_agent_grant(&signed, &vk, 1_700_001_000, &req, 0).unwrap_err(),
            PolicyError::DomainNotAllowed,
            "{host}"
        );
    }
}

#[test]
fn grants_are_decoded_only_from_their_one_encoding() {
    let mut grant = sample_grant();
    for max_uses in [None, Some(3)] {
        grant.max_uses = max_uses;
        let bytes = grant.canonical_bytes().unwrap();
        assert_eq!(AgentGrant::from_canonical_bytes(&bytes).unwrap(), grant);
        let trailing = [bytes.as_slice(), &[0]].concat();
        assert!(AgentGrant::from_canonical_bytes(&trailing).is_err());
        for length in 0..bytes.len() {
            assert!(AgentGrant::from_canonical_bytes(&bytes[..length]).is_err());
        }
        // The version as two bytes means the same, but was not signed.
        let mut wide = bytes.clone();
        wide.splice(1..2, [0x18, 0x01]);
        assert!(AgentGrant::from_canonical_bytes(&wide).is_err());
    }
}
