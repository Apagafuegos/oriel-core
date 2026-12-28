//! A server for the tests: an imitation in memory, or a real one.
//!
//! CI has no `oriel-server`, so by default this is the imitation. With
//! `ORIEL_SERVER_URL=127.0.0.1:8080`, every test runs against that server.

#![allow(dead_code, clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU32, Ordering};

use base64ct::{Base64, Encoding};
use oriel_client::ApiRequest;
use oriel_crypto::{
    HybridLoginFinish, HybridLoginStart, HybridRegistrationFinish, HybridRegistrationStart,
    KdfParams, OpaqueServerRecord, OpaqueServerSetup, ServerLoginStarted,
};
use serde_json::{Value, json};

pub const USER: &str = "0b0e7c52-6f0a-4c5e-9d0c-1f0d4f1f7a11";

pub struct Fake {
    setup: OpaqueServerSetup,
    account: Option<(OpaqueServerRecord, Value)>,
    pending: Option<ServerLoginStarted>,
    device: Value,
    pub needs_code: bool,
    /// Folders too, which have no `created_at`.
    pub items: HashMap<String, Value>,
    pub revision: u64,
}

pub enum Server {
    Fake(Box<Fake>),
    Real(String),
}

fn bytes(value: &Value) -> Vec<u8> {
    Base64::decode_vec(value.as_str().unwrap()).unwrap()
}
fn text(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}
fn error(details: &Value) -> Value {
    json!({ "error": { "code": "x", "message": "x", "details": details } })
}

impl Server {
    pub fn new() -> Self {
        match std::env::var("ORIEL_SERVER_URL") {
            Ok(address) => Self::Real(address),
            Err(_) => Self::Fake(Box::new(Fake {
                setup: OpaqueServerSetup::generate().unwrap(),
                account: None,
                pending: None,
                device: Value::Null,
                needs_code: false,
                items: HashMap::new(),
                revision: 0,
            })),
        }
    }

    pub fn send(&mut self, request: &ApiRequest, token: Option<&str>) -> (u16, String) {
        let body: Value = request
            .body
            .as_deref()
            .map_or(Value::Null, |it| serde_json::from_str(it).unwrap());
        match self {
            Self::Fake(fake) => {
                let (status, answer) = fake.answer(request, &body);
                (status, answer.to_string())
            }
            Self::Real(address) => real(address, request, token),
        }
    }
}

impl Fake {
    fn accepted(&self, record: &Value) -> Value {
        json!({
            "status": "authenticated", "user_id": USER, "device_id": self.device,
            "account_wrap": record, "access_token": "access", "refresh_token": "refresh",
            "expires_in_secs": 900
        })
    }

    fn answer(&mut self, request: &ApiRequest, body: &Value) -> (u16, Value) {
        let path = request.path.strip_prefix("/api/v1/").unwrap();
        match path {
            "auth/register/start" => {
                let start = HybridRegistrationStart::from_bytes(&bytes(&body["message"])).unwrap();
                let answer = self.setup.register_start(&start).unwrap();
                (200, json!({ "message": text(&answer.to_bytes()) }))
            }
            "auth/register/finish" => {
                let reason = json!({ "reason": "account_already_exists" });
                if self.account.is_some() {
                    return (409, error(&reason));
                }
                let message = bytes(&body["message"]);
                let finish = HybridRegistrationFinish::from_bytes(&message).unwrap();
                let record = OpaqueServerRecord::finish_registration(&finish).unwrap();
                self.account = Some((record, body["account_wrap"].clone()));
                (200, json!({ "user_id": USER }))
            }
            "auth/kdf-params" => {
                let params = KdfParams::default_profile().to_bytes();
                (200, json!({ "kdf_params": text(&params) }))
            }
            "auth/login/start" => {
                self.device = body["device_id"].clone();
                let start = HybridLoginStart::from_bytes(&bytes(&body["message"])).unwrap();
                let account = self.account.as_ref().map(|it| &it.0);
                let (pending, answer) = self.setup.login_start(account, &start).unwrap();
                self.pending = Some(pending);
                (
                    200,
                    json!({ "login_id": USER, "message": text(&answer.to_bytes()) }),
                )
            }
            "auth/login/finish" => {
                let finish = HybridLoginFinish::from_bytes(&bytes(&body["message"])).unwrap();
                let Ok((_, confirmed)) = self.pending.take().unwrap().finish(&finish) else {
                    return (401, error(&Value::Null));
                };
                let confirmed = text(&confirmed.to_bytes());
                if self.needs_code {
                    return (
                        200,
                        json!({
                            "status": "mfa_required", "confirmed_message": confirmed,
                            "mfa_challenge_token": "challenge", "methods": ["totp"]
                        }),
                    );
                }
                let mut answer = self.accepted(&self.account.as_ref().unwrap().1);
                answer["confirmed_message"] = confirmed.into();
                (200, answer)
            }
            "auth/mfa/verify" => {
                assert_eq!(body["mfa_challenge_token"], "challenge");
                if body["totp_code"] != "123456" {
                    return (401, error(&Value::Null));
                }
                (200, self.accepted(&self.account.as_ref().unwrap().1))
            }
            _ => self.vault(request, path, body),
        }
    }

    fn vault(&mut self, request: &ApiRequest, path: &str, body: &Value) -> (u16, Value) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let number = |name: &str| -> u64 {
            query
                .split('&')
                .find_map(|it| it.strip_prefix(name)?.strip_prefix('='))
                .unwrap()
                .parse()
                .unwrap()
        };
        if path == "sync" {
            let since = number("since");
            let mut items: Vec<_> = self.items.values().cloned().collect();
            items.retain(|it| it["revision_id"].as_u64().unwrap() > since);
            items.sort_by_key(|it| it["revision_id"].as_u64());
            // Pages of two, so that there is more than one.
            let has_more = items.len() > 2;
            items.truncate(2);
            let latest = items
                .last()
                .map_or(since, |it| it["revision_id"].as_u64().unwrap());
            let (items, folders): (Vec<_>, Vec<_>) = items
                .into_iter()
                .partition(|it| it["created_at"] != Value::Null);
            return (
                200,
                json!({
                    "items": items, "folders": folders, "latest_revision": latest, "has_more": has_more
                }),
            );
        }
        let folder = path.strip_prefix("vault/folders/");
        let id = folder.or_else(|| path.strip_prefix("vault/items/"));
        let id = id.unwrap().to_owned();
        let expected = match request.method {
            "PUT" => body["expected_revision"].as_u64().unwrap(),
            _ => number("expected_revision"),
        };
        let current = self.items.get(&id);
        match current {
            None if expected > 0 || request.method == "DELETE" => {
                return (404, error(&Value::Null));
            }
            Some(it) if it["revision_id"] != expected => {
                return (
                    409,
                    error(&json!({
                        "current_revision": it["revision_id"], "current_envelope": it["envelope"]
                    })),
                );
            }
            _ => {}
        }
        self.revision += 1;
        let revision = self.revision;
        if request.method == "DELETE" {
            let item = self.items.get_mut(&id).unwrap();
            item["revision_id"] = revision.into();
            item["deleted_at"] = 5.into();
            return (
                200,
                json!({ "id": id, "revision_id": revision, "deleted_at": 5 }),
            );
        }
        // As the database of the server does.
        if let Some(folder) = body["folder_id"].as_str() {
            assert!(self.items.contains_key(folder));
        }
        let mut item = json!({
            "id": id, "folder_id": body["folder_id"], "collection_id": body["collection_id"],
            "revision_id": revision, "schema_version": 1, "envelope": body["envelope"],
            "deleted_at": null, "created_at": 1, "updated_at": 1
        });
        if folder.is_some() {
            item["created_at"] = Value::Null;
        }
        self.items.insert(id, item.clone());
        (200, item)
    }
}

/// The server only answers a few sign-ins of one address in a minute. It
/// believes this header with `ORIEL_TRUSTED_PROXIES=127.0.0.1/32`.
fn real(address: &str, request: &ApiRequest, token: Option<&str>) -> (u16, String) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let from = NEXT.fetch_add(1, Ordering::Relaxed);
    let body = request.body.as_deref().unwrap_or_default();
    let token = token.map_or(String::new(), |it| {
        format!("authorization: Bearer {it}\r\n")
    });
    let mut stream = TcpStream::connect(address).unwrap();
    write!(
        stream,
        "{} {} HTTP/1.0\r\nhost: {address}\r\ncontent-type: application/json\r\n\
         x-forwarded-for: 10.2.{}.{}\r\ncontent-length: {}\r\n{token}\r\n{body}",
        request.method,
        request.path,
        from >> 8,
        from & 255,
        body.len(),
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, body.to_owned())
}
