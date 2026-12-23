// The vectors that every platform has to agree on, against the package as it is released. Those
// that start from a chosen vault key are left to the native tests, because nothing here takes one.

import assert from "node:assert/strict";
import { test } from "node:test";
import * as core from "@oriel/core-wasm";
import { vectors } from "./support.mjs";

test("registrable domains", () => {
  for (const { host, expected } of vectors.registrable_domain) {
    assert.equal(core.registrable_domain(host) ?? null, expected, host);
  }
});

test("one-time codes", () => {
  for (const { uri, unix_secs, expected_code } of vectors.totp) {
    assert.equal(JSON.parse(core.totp_now(uri, BigInt(unix_secs))).code, expected_code);
  }
});

test("password strength", () => {
  for (const { password, user_inputs, min_score = 0, max_score = 4 } of vectors.strength) {
    const { score } = JSON.parse(core.strength(password, JSON.stringify(user_inputs)));
    assert.ok(score >= min_score && score <= max_score, `${password}: ${score}`);
  }
});

test("matching of saved addresses", () => {
  for (const vector of vectors.uri_match) {
    const { target_url, item_uris, default_rule, expected_matched, expected_best_index } = vector;
    const found = JSON.parse(
      core.match_uris(target_url, JSON.stringify(item_uris), JSON.stringify(default_rule)),
    );
    assert.equal(found.matched, expected_matched, target_url);
    assert.equal(found.best_index ?? null, expected_best_index ?? null, target_url);
  }
});

test("import from Bitwarden", async () => {
  for (const vector of vectors.bitwarden_import) {
    const text = JSON.stringify(vector.input);
    const imported = JSON.parse(await core.import_bitwarden_json(text, BigInt(vector.now_ms)));
    assert.equal(imported.folders, vector.expected_folders);
    assert.equal(imported.items, vector.expected_items);
    assert.equal(imported.warnings, vector.expected_warnings);
  }
});
