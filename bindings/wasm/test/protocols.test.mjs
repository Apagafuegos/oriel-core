// Whole exchanges between the package and native code.

import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import { test } from "node:test";
import * as core from "@oriel/core-wasm";
import { startPeer, vectors } from "./support.mjs";

const PASSWORD = "correct horse battery staple";
const text = (bytes) => new TextDecoder().decode(bytes);
const base64url = (value) => Buffer.from(value, "base64url");
const { tenant_id: TENANT, item_id: ITEM, field_path: PATH, ...canonical } = vectors.item_envelope;
const AT = [TENANT, ITEM, PATH];
const { username, password } = canonical;
const login = JSON.stringify({
  schema_version: 1,
  item_version: 1,
  created_at: 1,
  updated_at: 1,
  name: canonical.name,
  data: { login: { username, password } },
});

const peer = startPeer(test);

async function register() {
  const kdf = core.default_kdf_params();
  const start = await core.opaque_register_start("jane", PASSWORD, kdf);
  const [response] = await peer("register-start", start.message);
  const registration = await core.opaque_register_finish(start.handle, response);
  await peer("register-finish", registration.message);
  return registration;
}

test("an account opens on a second device and then without the server", async () => {
  const kdf = core.default_kdf_params();
  const { session, account_wrap } = await register();
  const ciphertext = core.encrypt_item(session, login, ...AT);
  assert.ok(core.lock(session));
  const read = (handle) => core.decrypt_item_field(handle, ciphertext, ...AT, "password");
  assert.throws(() => read(session));

  const start = await core.opaque_login_start("jane", PASSWORD, kdf);
  const [response] = await peer("login-start", start.message);
  const finish = await core.opaque_login_finish(start.handle, response);
  const [confirmation] = await peer("login-finish", finish.message);
  const confirmed = await core.opaque_login_confirm(finish.handle, confirmation);
  const second = await core.unlock_with_account_wrap(confirmed, account_wrap);
  assert.equal(read(second), password);

  const record = await core.create_unlock_record(second, "jane", "laptop", PASSWORD, kdf);
  core.lock(second);
  const offline = await core.unlock_with_password("jane", "laptop", PASSWORD, record);
  assert.equal(read(offline), password);
  await assert.rejects(core.unlock_with_password("jane", "laptop", "wrong", record));

  const blob = core.export_session_blob(offline, "jane", 1000n, 2000n, 1n);
  assert.equal(read(core.unlock_with_session_blob("jane", blob, 1500n)), password);
  assert.throws(() => core.unlock_with_session_blob("jane", blob, 2000n));
});

test("a wrong password fails without a hint", async () => {
  await register();
  const start = await core.opaque_login_start("jane", "wrong", core.default_kdf_params());
  const [response] = await peer("login-start", start.message);
  await assert.rejects(core.opaque_login_finish(start.handle, response), {
    message: "authentication failed",
  });
  assert.equal(core.opaque_cancel(start.handle), false);
});

test("the desktop app is recognized after a restart", async () => {
  const connect = async (identity, pinned) => {
    const start = core.bridge_handshake_start(identity);
    const [reply] = await peer("bridge-step", start.message);
    const finish = core.bridge_handshake_finish(start.handle, identity, reply, pinned);
    const [words] = await peer("bridge-finish", finish.message);
    assert.equal(core.bridge_fingerprint(finish.handle), text(words));
    return finish.handle;
  };
  const identity = core.bridge_identity_create();
  const paired = await connect(identity);
  const pinned = core.bridge_peer_identity(paired);
  const seeds = core.bridge_identity_export(identity);
  assert.ok(core.bridge_close(identity) && core.bridge_close(paired));

  const transport = await connect(core.bridge_identity_import(seeds), pinned);
  const message = '{"lock/broadcast":{"reason":"idle"}}';
  const [reply] = await peer("bridge-echo", core.bridge_seal(transport, core.bridge_encode(message)));
  assert.equal(core.bridge_decode(core.bridge_open(transport, reply)), message);
  assert.throws(() => core.bridge_open(transport, reply), "a repeated frame");

  const stranger = core.bridge_identity_public(core.bridge_identity_create());
  await assert.rejects(connect(core.bridge_identity_create(), stranger), {
    message: "untrusted peer",
  });
});

test("the desktop app unlocks only the request that it answers", async () => {
  const account = Buffer.from("jane");
  const userKey = new Uint8Array(32).fill(7);
  const request = core.bridge_unlock_start();
  const [sealed] = await peer("unlock", request.message, account, userKey);

  // Through the message, because its JSON form is what an application handles.
  const message = {
    "unlock/request": { request_id: "r1", reason: "unlock", response_key: [...request.message] },
  };
  const encoded = core.bridge_encode(JSON.stringify(message));
  assert.deepEqual(JSON.parse(core.bridge_decode(encoded)), message);
  const answer = {
    "unlock/response": {
      request_id: "r1",
      account_id: "jane",
      sealed_session_blob: [...sealed],
    },
  };
  const answered = core.bridge_encode(JSON.stringify(answer));
  assert.deepEqual(JSON.parse(core.bridge_decode(answered)), answer);

  const other = core.bridge_unlock_start();
  assert.throws(() => core.bridge_unlock_finish(other.handle, "jane", sealed, 150n));
  const session = core.bridge_unlock_finish(request.handle, "jane", sealed, 150n);
  assert.ok(core.lock(session));
  assert.throws(() => core.bridge_unlock_finish(request.handle, "jane", sealed, 150n));
});

test("a grant fills only where and as often as it says", async () => {
  const [grant, signature, key] = await peer("grant");
  const check = ({ now = 150n, op = "browser_fill", host = "example.com", uses = 0 } = {}) =>
    core.verify_agent_grant(
      grant, signature, key, now, JSON.stringify(op), "i1", ["work"], host, uses,
    );
  assert.equal(JSON.parse(check()).grant_id, "g1");
  for (const refused of [
    { now: 200n }, { op: "http_proxy" }, { host: "example.org" }, { uses: 1 },
  ]) {
    assert.throws(() => check(refused), JSON.stringify(refused, (_, it) => String(it)));
  }
  signature[signature.length - 1] ^= 1;
  assert.throws(() => check());
});

test("other software accepts the passkeys, and no answer contains their keys", async () => {
  const { session } = await register();
  for (const [algorithm, digest] of [[-7, "sha256"], [-8, null]]) {
    const returned = [];
    const keep = (value) => (returned.push(value), JSON.parse(value));
    const site = { origin: "https://login.example.com", rp_id: "example.com", cross_origin: false };
    const challenge = Buffer.from("challenge").toString("base64url");
    const created = core.webauthn_create(
      session, ...AT, core.encrypt_item(session, login, ...AT), undefined,
      JSON.stringify({
        ...site, challenge, user_handle: "AQID", user_name: "jane",
        algorithms: [algorithm], user_verified: true, discoverable: true,
      }),
      5000n,
    );
    const { credential_id: id, public_key } = keep(created.response_json);
    const request = { ...site, challenge, allow_credentials: [id], user_verified: true };
    const signed = keep(
      core.webauthn_get(session, created.ciphertext, ...AT, id, JSON.stringify(request)),
    );

    const clientData = JSON.parse(text(base64url(signed.client_data_json)));
    assert.deepEqual(
      [clientData.type, clientData.challenge, clientData.origin],
      ["webauthn.get", challenge, site.origin],
    );
    const hash = async (it) => Buffer.from(await crypto.subtle.digest("SHA-256", it));
    const authenticatorData = base64url(signed.authenticator_data);
    assert.deepEqual(authenticatorData.subarray(0, 32), await hash(Buffer.from(site.rp_id)));
    const data = Buffer.concat([authenticatorData, await hash(base64url(signed.client_data_json))]);
    const key = createPublicKey({ key: base64url(public_key), format: "der", type: "spki" });
    assert.ok(verify(digest, data, key, base64url(signed.signature)));

    keep(core.webauthn_list(session, created.ciphertext, ...AT));
    const [passkey] = keep(core.decrypt_item(session, created.ciphertext, ...AT)).data.login.passkeys;
    assert.equal(passkey.private_key, "");
    const record = { tenant_id: TENANT, item_id: ITEM, field_path: PATH };
    const summaries = await core.decrypt_item_summaries(
      session, JSON.stringify([record]), [created.ciphertext],
    );
    assert.deepEqual(keep(summaries).failed, []);
    for (const field of ["summary", "/data/login/passkeys/0/private_key"]) {
      try {
        returned.push(core.decrypt_item_field(session, created.ciphertext, ...AT, field));
      } catch {
        // Refusing is fine, too.
      }
    }
    // Every private key in PKCS #8 starts with a sequence, version and algorithm.
    for (const answer of returned) {
      assert.ok(!/"private_key":"[^"]/.test(answer));
      assert.ok(!/MIG[EHI]AgEA|MC4CAQAw|MFECAQEw/.test(answer));
    }
  }
});
