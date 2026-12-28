//! The other side of each protocol, for the tests of the npm package: server,
//! desktop app and agent authority. Reads `command hex...` lines and answers
//! each with one line of hex values. Not part of any product.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, Write};

use oriel_crypto::{
    HybridLoginFinish, HybridLoginStart, HybridRegistrationFinish, HybridRegistrationStart,
    HybridSigningKey, OpaqueServerRecord, OpaqueServerSetup, ServerLoginStarted, SessionMetadata,
    UserKey,
};
use oriel_domain::agent::{AccessLevel, AgentGrant, AgentOp, SecretPlace, SignedAgentGrant};
use oriel_ipc_proto::{
    BridgeIdentity, NoiseTransport, ResponderState, responder_finish, responder_step,
    seal_unlock_session,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn main() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let desktop = BridgeIdentity::generate().unwrap();
    let mut account: Option<OpaqueServerRecord> = None;
    let mut login: Option<ServerLoginStarted> = None;
    let mut handshake: Option<ResponderState> = None;
    let mut transport: Option<NoiseTransport> = None;

    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split(' ');
        let command = words.next().unwrap();
        let input: Vec<Vec<u8>> = words.map(unhex).collect();
        let answer: Vec<Vec<u8>> = match command {
            "register-start" => {
                let start = HybridRegistrationStart::from_bytes(&input[0]).unwrap();
                vec![setup.register_start(&start).unwrap().to_bytes()]
            }
            "register-finish" => {
                let finish = HybridRegistrationFinish::from_bytes(&input[0]).unwrap();
                account = Some(OpaqueServerRecord::finish_registration(&finish).unwrap());
                vec![]
            }
            "login-start" => {
                let start = HybridLoginStart::from_bytes(&input[0]).unwrap();
                let (state, response) = setup.login_start(account.as_ref(), &start).unwrap();
                login = Some(state);
                vec![response.to_bytes()]
            }
            "login-finish" => {
                let finish = HybridLoginFinish::from_bytes(&input[0]).unwrap();
                let (_, confirmed) = login.take().unwrap().finish(&finish).unwrap();
                vec![confirmed.to_bytes()]
            }
            "bridge-step" => {
                let (state, message) = responder_step(&desktop, &input[0]).unwrap();
                handshake = Some(state);
                vec![message]
            }
            "bridge-finish" => {
                let state = handshake.take().unwrap();
                let it = responder_finish(state, &desktop, &input[0], None).unwrap();
                let words = it.fingerprint().join("-").into_bytes();
                transport = Some(it);
                vec![words]
            }
            "bridge-echo" => {
                let it = transport.as_mut().unwrap();
                let text = it.open(&input[0]).unwrap();
                vec![it.seal(&text).unwrap()]
            }
            // Response key, account and user key of the session.
            "unlock" => {
                let user_key = UserKey::from_bytes(input[2].clone().try_into().unwrap());
                let metadata = SessionMetadata {
                    account_id: String::from_utf8(input[1].clone()).unwrap(),
                    created_at_unix: 100,
                    expires_at_unix: 200,
                    auth_epoch: 1,
                };
                vec![seal_unlock_session(&input[0], &user_key, &metadata).unwrap()]
            }
            "grant" => {
                let key = HybridSigningKey::generate().unwrap();
                let grant = AgentGrant {
                    grant_id: "g1".into(),
                    principal_id: "p1".into(),
                    item_ids: vec![],
                    tags: vec!["work".into()],
                    allowed_hosts: vec!["example.com".into()],
                    allowed_ops: vec![AgentOp::BrowserFill],
                    issued_at_unix: 100,
                    expires_at_unix: 200,
                    max_uses: Some(1),
                    require_user_presence: true,
                    access_level: AccessLevel::Read,
                    secret_place: SecretPlace::Bearer,
                };
                let signed = SignedAgentGrant::sign(grant, &key).unwrap();
                vec![
                    signed.grant.canonical_bytes().unwrap(),
                    signed.signature.to_bytes(),
                    key.verifying_key().to_bytes(),
                ]
            }
            other => panic!("unknown command {other}"),
        };
        let words: Vec<String> = answer.iter().map(|it| hex(it)).collect();
        println!("{}", words.join(" "));
        std::io::stdout().flush().unwrap();
    }
}
