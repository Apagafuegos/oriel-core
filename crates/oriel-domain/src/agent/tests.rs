#![allow(clippy::unwrap_used)]

//! Tests for `hmac_domain_index`, `SecretHandle`, hybrid-signed v2
//! `AgentGrant` policy evaluation, and strict HTTP/Git/GraphQL classification.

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
        access_level: AccessLevel::Read,
        secret_place: SecretPlace::Bearer,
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

    let alice = hmac_domain_index(key, "https://alice.github.io").unwrap();
    let bob = hmac_domain_index(key, "https://bob.github.io").unwrap();
    assert_ne!(alice, bob);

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
        "pk_ref:81ARZ3NDEKTSV4RRFFQ69G5FAV",
        "pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FIL",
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
        required_access: Some(AccessLevel::Read),
    };
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_001_000, &ok_req, 0)
            .unwrap()
            .grant_id,
        "grant-01JABCDE"
    );

    // Read-only grant refuses ReadWrite request.
    let write_req = GrantRequest {
        required_access: Some(AccessLevel::ReadWrite),
        ..ok_req.clone()
    };
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_001_000, &write_req, 0).unwrap_err(),
        PolicyError::AccessLevelInsufficient
    );

    // Tag-scoped item and wildcard subdomain host.
    let tag_req = GrantRequest {
        op: AgentOp::BrowserFill,
        item_id: Some("item-99"),
        item_tags: &["staging"],
        target_host: Some("db.internal.example.org"),
        required_access: None,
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

    // Max uses exceeded.
    assert_eq!(
        verify_agent_grant(&signed, &vk, 1_700_001_000, &ok_req, 3).unwrap_err(),
        PolicyError::MaxUsesExceeded
    );

    // Operation, item, and domain denials.
    let bad_op = GrantRequest {
        op: AgentOp::SshSign,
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
            required_access: Some(AccessLevel::Read),
        };
        assert_eq!(
            verify_agent_grant(&signed, &vk, 1_700_001_000, &req, 0).unwrap_err(),
            PolicyError::DomainNotAllowed,
            "{host}"
        );
    }
}

#[test]
fn grants_v2_are_decoded_only_from_their_one_encoding() {
    let mut grant = sample_grant();
    for (max_uses, access, place) in [
        (None, AccessLevel::Read, SecretPlace::Bearer),
        (Some(3), AccessLevel::ReadWrite, SecretPlace::Basic),
        (
            Some(1),
            AccessLevel::Read,
            SecretPlace::Header("x-api-key".to_owned()),
        ),
    ] {
        grant.max_uses = max_uses;
        grant.access_level = access;
        grant.secret_place = place;
        let bytes = grant.canonical_bytes().unwrap();
        assert_eq!(AgentGrant::from_canonical_bytes(&bytes).unwrap(), grant);
        let trailing = [bytes.as_slice(), &[0]].concat();
        assert!(AgentGrant::from_canonical_bytes(&trailing).is_err());
        for length in 0..bytes.len() {
            assert!(AgentGrant::from_canonical_bytes(&bytes[..length]).is_err());
        }
        // Version byte widened to 2-byte CBOR integer must be rejected.
        let mut wide = bytes.clone();
        wide.splice(1..2, [0x18, 0x02]);
        assert!(AgentGrant::from_canonical_bytes(&wide).is_err());
    }
}

#[test]
fn http_classifier_handles_methods_git_and_graphql_adversarial_cases() {
    // Plain read methods.
    for m in ["GET", "HEAD", "OPTIONS", "get"] {
        assert_eq!(
            classify_http_request(m, "/repos/a/b", None, None, Some("/graphql")),
            AccessLevel::Read
        );
    }
    // Mutating methods.
    for m in ["POST", "PUT", "PATCH", "DELETE"] {
        assert_eq!(
            classify_http_request(m, "/repos/a/b", None, None, Some("/graphql")),
            AccessLevel::ReadWrite
        );
    }

    // Method override header detection.
    assert!(is_method_override_header("X-HTTP-Method-Override"));
    assert!(is_method_override_header("x-http-method"));
    assert!(is_method_override_header("X-Method-Override"));
    assert!(!is_method_override_header("X-GitHub-Api-Version"));

    // Git upload-pack read vs receive-pack write.
    assert_eq!(
        classify_http_request(
            "POST",
            "/owner/repo.git/git-upload-pack",
            Some("application/x-git-upload-pack-request"),
            Some(b"0032want ..."),
            Some("/graphql"),
        ),
        AccessLevel::Read
    );
    assert_eq!(
        classify_http_request(
            "POST",
            "/owner/repo.git/git-upload-pack",
            Some("application/json"),
            Some(b"{}"),
            Some("/graphql"),
        ),
        AccessLevel::ReadWrite
    );
    assert_eq!(
        classify_http_request(
            "POST",
            "/owner/repo.git/git-receive-pack",
            Some("application/x-git-receive-pack-request"),
            Some(b"0032..."),
            Some("/graphql"),
        ),
        AccessLevel::ReadWrite
    );

    // Valid GraphQL queries (named, anonymous, shorthand, with fragments & comments & string containing "mutation").
    for body in [
        r#"{"query":"query ListPrs($n: Int) { repository(owner:\"a\", name:\"b\") { pullRequests(first:$n) { nodes { title } } } }","variables":{"n":10},"operationName":"ListPrs"}"#,
        r#"{"query":"{ viewer { login } }"}"#,
        r##"{"query":"# comment\nquery Q { a(msg: \"mutation { hack }\") ...F } fragment F on Root { id }"}"##,
    ] {
        assert_eq!(
            classify_http_request(
                "POST",
                "/graphql",
                Some("application/json; charset=utf-8"),
                Some(body.as_bytes()),
                Some("/graphql"),
            ),
            AccessLevel::Read,
            "expected Read for {body}"
        );
    }

    // Adversarial / non-read GraphQL cases MUST all classify as ReadWrite!
    let hostile_bodies = [
        // Mutation
        r#"{"query":"mutation { deleteRepository(input:{repositoryId:\"1\"}) { clientMutationId } }"}"#,
        // Subscription
        r#"{"query":"subscription { onEvent { id } }"}"#,
        // Mixed operations (even when operationName selects the query!)
        r#"{"query":"query A { viewer { login } } mutation B { deleteRepo }","operationName":"A"}"#,
        // Batch array
        r#"[{"query":"query { viewer { login } }"}]"#,
        // Extra REST smuggling key
        r#"{"query":"query { a }","public":true}"#,
        // Extensions (persistedQuery smuggling)
        r#"{"query":"query { a }","extensions":{"persistedQuery":{"version":1}}}"#,
        // Shorthand combined with another operation
        r#"{"query":"{ a } query B { b }"}"#,
        // Unparseable / unclosed string / unbalanced braces / empty
        r#"{"query":"query { a \"unclosed }"}"#,
        r#"{"query":"query { a {"}"#,
        r#"{"query":""}"#,
        r#"not valid json"#,
    ];
    for body in hostile_bodies {
        assert_eq!(
            classify_http_request(
                "POST",
                "/graphql",
                Some("application/json"),
                Some(body.as_bytes()),
                Some("/graphql"),
            ),
            AccessLevel::ReadWrite,
            "expected ReadWrite for {body}"
        );
    }

    // REST write smuggling disguised as GraphQL sent to `/gists` MUST be ReadWrite!
    assert_eq!(
        classify_http_request(
            "POST",
            "/gists",
            Some("application/json"),
            Some(br#"{"query":"query { a }"}"#),
            Some("/graphql"),
        ),
        AccessLevel::ReadWrite
    );
}
