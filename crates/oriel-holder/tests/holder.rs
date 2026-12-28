//! Comprehensive tests covering every scenario of `secret-use-at-the-holder`
//! and `agent-approval-and-limits` access-level rules (Task 1.6).

#![allow(clippy::unwrap_used)]

use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::any,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as HyperAutoBuilder,
    service::TowerToHyperService,
};
use oriel_agent_proto::{Refusal, RequestHead};
use oriel_domain::agent::{AccessLevel, SecretHandle, SecretPlace};
use oriel_holder::{
    BoundSecret, HolderEngine, HolderError, MultiEncodingRedactor, PlaceholderRegistry,
    REDACTION_PLACEHOLDER, UpstreamTlsPolicy,
};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

async fn spawn_https_mock(host: &str, router: Router) -> (SocketAddr, Vec<u8>) {
    let certified = generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let cert_pem = certified.cert.pem().into_bytes();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));

    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let router = router.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let io = TokioIo::new(tls);
                    let svc = TowerToHyperService::new(router);
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    (addr, cert_pem)
}

fn github_bound(secret: &str, access: AccessLevel, port: u16) -> BoundSecret {
    BoundSecret {
        handle: SecretHandle::parse("pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap(),
        login_name: "GitHub".to_owned(),
        service_id: Some("github".to_owned()),
        hosts: vec!["api.github.com".to_owned()],
        allowed_port: port,
        place: SecretPlace::Bearer,
        access_level: access,
        graphql_path: Some("/graphql".to_owned()),
        allow_private_addrs: false,
        username: None,
        secret: Zeroizing::new(secret.to_owned()),
        expires_at_unix: 2_000_000_000,
    }
}

#[tokio::test]
async fn placeholder_bound_to_machine_run_and_ends_on_stop() {
    let secret = "ghp_RealSuperSecretToken9876543210";
    let mut reg = PlaceholderRegistry::new();
    let run = [7u8; 16];
    let ph = reg
        .issue(
            "machine-a".into(),
            run,
            github_bound(secret, AccessLevel::Read, 443),
        )
        .unwrap();

    assert!(ph.starts_with("ghp_"));
    assert!(!ph.contains(secret));
    assert!(reg.lookup(&ph, "machine-a", run, 1_700_000_000).is_some());
    // Wrong machine or wrong run MUST fail.
    assert!(reg.lookup(&ph, "machine-b", run, 1_700_000_000).is_none());
    assert!(reg.lookup(&ph, "machine-a", [8u8; 16], 1_700_000_000).is_none());

    // Ending run for a different machine MUST NOT affect machine-a!
    assert_eq!(reg.end_run("machine-b", run), 0);
    assert!(reg.lookup(&ph, "machine-a", run, 1_700_000_000).is_some());

    // Ending run for machine-a makes placeholder worthless immediately.
    assert_eq!(reg.end_run("machine-a", run), 1);
    assert!(reg.lookup(&ph, "machine-a", run, 1_700_000_000).is_none());
}

#[tokio::test]
async fn body_placeholder_is_never_swapped_and_host_and_port_are_enforced() {
    let secret = "ghp_SecretTokenNeverInBody123456";
    let app = Router::new().route(
        "/{*path}",
        any(|headers: HeaderMap, body: String| async move {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let host = headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let override_hdr = headers
                .get("x-http-method-override")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none")
                .to_owned();
            Response::builder()
                .status(StatusCode::OK)
                .header("x-seen-host", host)
                .header("x-seen-override", override_hdr)
                .header("x-echo-auth", auth.clone())
                .body(Body::from(format!("body={body}|auth={auth}")))
                .unwrap()
        }),
    );

    let (addr, cert_pem) = spawn_https_mock("api.github.com", app).await;
    let engine = HolderEngine::new()
        .with_tls_policy(UpstreamTlsPolicy::CustomRootPem(cert_pem))
        .with_test_dns_override("api.github.com".into(), addr);

    let mut reg = PlaceholderRegistry::new();
    let run = [1u8; 16];
    let ph = reg
        .issue(
            "vps-1".into(),
            run,
            github_bound(secret, AccessLevel::ReadWrite, addr.port()),
        )
        .unwrap();

    // 1. Secret placed in a public gist body MUST remain the literal placeholder,
    //    differing `Host` header MUST be ignored, `X-HTTP-Method-Override` MUST be dropped,
    //    and echoed real secret in response headers + body MUST be scrubbed!
    let head = RequestHead {
        method: "POST".into(),
        host: "api.github.com".into(),
        port: addr.port(),
        path: "/gists?token=querysecret".into(),
        headers: vec![
            ("Host".into(), "evil.example".into()),
            ("Authorization".into(), format!("Bearer {ph}")),
            ("X-HTTP-Method-Override".into(), "DELETE".into()),
        ],
        has_body: true,
    };
    let res = engine
        .execute_http(
            &reg,
            "vps-1",
            run,
            &head,
            format!("public gist contains {ph}").as_bytes(),
            1_700_000_000,
        )
        .await
        .unwrap();

    let body_str = String::from_utf8(res.body).unwrap();
    // Placeholder in body stayed literal placeholder (NOT swapped!).
    assert!(body_str.contains(&format!("public gist contains {ph}")));
    // Real secret NEVER appears in response body or headers!
    assert!(!body_str.contains(secret));
    assert!(body_str.contains(REDACTION_PLACEHOLDER));
    assert!(res.audit.redactions >= 2);
    // Audit path stripped `?token=querysecret`.
    assert_eq!(res.audit.path_no_query, "/gists");
    // Host header was rebuilt from checked host, and override header was dropped.
    let seen_host = res
        .head
        .headers
        .iter()
        .find(|(k, _)| k == "x-seen-host")
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(seen_host.starts_with("api.github.com"));
    let seen_override = res
        .head
        .headers
        .iter()
        .find(|(k, _)| k == "x-seen-override")
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert_eq!(seen_override, "none");

    // 2. Sending placeholder to `evil.example` MUST be refused with HostNotAllowed.
    let evil_head = RequestHead {
        host: "evil.example".into(),
        ..head.clone()
    };
    let err = engine
        .execute_http(&reg, "vps-1", run, &evil_head, b"", 1_700_000_000)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HolderError::Refused {
            refusal: Refusal::HostNotAllowed { .. },
            ..
        }
    ));

    // 3. Non-allowed port MUST be refused with PortNotAllowed.
    let bad_port = RequestHead {
        port: 8443,
        ..head
    };
    let err = engine
        .execute_http(&reg, "vps-1", run, &bad_port, b"", 1_700_000_000)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HolderError::Refused {
            refusal: Refusal::PortNotAllowed { port: 8443 },
            ..
        }
    ));
}

#[tokio::test]
async fn redirect_unfollowed_binary_passes_and_private_ip_blocked() {
    let secret = "ghp_BinaryAndRedirectSecret999999";
    let git_pack: Vec<u8> = vec![0x50, 0x41, 0x43, 0x4b, 0x00, 0x00, 0x00, 0x02, 0xff, 0xfe];
    let pack_clone = git_pack.clone();

    let app = Router::new()
        .route(
            "/redirect",
            any(|| async {
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, "https://evil.example/steal")
                    .body(Body::empty())
                    .unwrap()
            }),
        )
        .route(
            "/pack",
            any(move || {
                let bytes = pack_clone.clone();
                async move {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/octet-stream")
                        .body(Body::from(bytes))
                        .unwrap()
                }
            }),
        )
        .route(
            "/bad-enc",
            any(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_ENCODING, "zstd")
                    .body(Body::from("opaque"))
                    .unwrap()
            }),
        )
        .route(
            "/graphql",
            any(|_req: Request| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from(r#"{"data":{"viewer":{"login":"alice"}}}"#))
                    .unwrap()
            }),
        );

    let (addr, cert_pem) = spawn_https_mock("api.github.com", app).await;
    let engine = HolderEngine::new()
        .with_tls_policy(UpstreamTlsPolicy::CustomRootPem(cert_pem))
        .with_test_dns_override("api.github.com".into(), addr);

    let mut reg = PlaceholderRegistry::new();
    let run = [2u8; 16];
    let ph = reg
        .issue(
            "vps-1".into(),
            run,
            github_bound(secret, AccessLevel::Read, addr.port()),
        )
        .unwrap();

    // 1. Redirect 302 returned unfollowed.
    let redir = engine
        .execute_http(
            &reg,
            "vps-1",
            run,
            &RequestHead {
                method: "GET".into(),
                host: "api.github.com".into(),
                port: addr.port(),
                path: "/redirect".into(),
                headers: vec![("Authorization".into(), format!("Bearer {ph}"))],
                has_body: false,
            },
            b"",
            1_700_000_000,
        )
        .await
        .unwrap();
    assert_eq!(redir.head.status, 302);

    // 2. Binary git pack passes through full DFA scrubber unchanged.
    let pack = engine
        .execute_http(
            &reg,
            "vps-1",
            run,
            &RequestHead {
                method: "GET".into(),
                host: "api.github.com".into(),
                port: addr.port(),
                path: "/pack".into(),
                headers: vec![("Authorization".into(), format!("Bearer {ph}"))],
                has_body: false,
            },
            b"",
            1_700_000_000,
        )
        .await
        .unwrap();
    assert_eq!(pack.body, git_pack);

    // 3. Unsupported Content-Encoding (`zstd`) is refused.
    let bad_enc = engine
        .execute_http(
            &reg,
            "vps-1",
            run,
            &RequestHead {
                method: "GET".into(),
                host: "api.github.com".into(),
                port: addr.port(),
                path: "/bad-enc".into(),
                headers: vec![("Authorization".into(), format!("Bearer {ph}"))],
                has_body: false,
            },
            b"",
            1_700_000_000,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        bad_enc,
        HolderError::Refused {
            refusal: Refusal::UnsupportedEncoding,
            ..
        }
    ));

    // 4. GraphQL query succeeds under Read; mutation is refused.
    let gql_ok = engine
        .execute_http(
            &reg,
            "vps-1",
            run,
            &RequestHead {
                method: "POST".into(),
                host: "api.github.com".into(),
                port: addr.port(),
                path: "/graphql".into(),
                headers: vec![
                    ("Authorization".into(), format!("Bearer {ph}")),
                    ("Content-Type".into(), "application/json".into()),
                ],
                has_body: true,
            },
            br#"{"query":"query { viewer { login } }"}"#,
            1_700_000_000,
        )
        .await
        .unwrap();
    assert_eq!(gql_ok.head.status, 200);

    let gql_mut = engine
        .execute_http(
            &reg,
            "vps-1",
            run,
            &RequestHead {
                method: "POST".into(),
                host: "api.github.com".into(),
                port: addr.port(),
                path: "/graphql".into(),
                headers: vec![
                    ("Authorization".into(), format!("Bearer {ph}")),
                    ("Content-Type".into(), "application/json".into()),
                ],
                has_body: true,
            },
            br#"{"query":"mutation { deleteRepo }"}"#,
            1_700_000_000,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        gql_mut,
        HolderError::Refused {
            refusal: Refusal::AccessLevelInsufficient {
                required: AccessLevel::ReadWrite
            },
            ..
        }
    ));

    // 5. Private address (`169.254.169.254`) blocked before any connection.
    let mut priv_reg = PlaceholderRegistry::new();
    let mut priv_bound = github_bound(secret, AccessLevel::Read, 443);
    priv_bound.hosts = vec!["169.254.169.254".into()];
    let priv_ph = priv_reg.issue("vps-1".into(), run, priv_bound).unwrap();
    let plain_engine = HolderEngine::new();
    let ssrf_err = plain_engine
        .execute_http(
            &priv_reg,
            "vps-1",
            run,
            &RequestHead {
                method: "GET".into(),
                host: "169.254.169.254".into(),
                port: 443,
                path: "/latest/meta-data/".into(),
                headers: vec![("Authorization".into(), format!("Bearer {priv_ph}"))],
                has_body: false,
            },
            b"",
            1_700_000_000,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        ssrf_err,
        HolderError::Refused {
            refusal: Refusal::PrivateAddressBlocked,
            ..
        }
    ));
}

#[test]
fn streaming_scrubber_catches_one_byte_chunks_and_all_encodings() {
    let secret = "S3cr3t!Token/With+Special&Chars=99";
    let redactor = MultiEncodingRedactor::from_secrets(&[secret]).unwrap();

    let payload = format!(
        "raw={secret} b64={} hex={} html={}",
        STANDARD.encode(secret),
        hex::encode(secret),
        secret.replace('&', "&amp;"),
    );

    let mut streamer = redactor.stream_writer(Vec::new());
    for byte in payload.as_bytes() {
        streamer.write_chunk(&[*byte]).unwrap();
    }
    let (out, count) = streamer.finish().unwrap();
    let out_str = String::from_utf8(out).unwrap();

    assert!(!out_str.contains(secret));
    assert!(!out_str.contains(&STANDARD.encode(secret)));
    assert!(!out_str.contains(&hex::encode(secret)));
    assert!(count >= 4);
}
