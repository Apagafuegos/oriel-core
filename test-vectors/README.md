# `oriel-core` Cryptographic Test Vectors

Published Known-Answer Test (KAT) vectors and pinned format vectors used by `oriel-crypto`.
Every published vector file is extracted directly from its authoritative source without modifying expected outputs.

## Files & Sources

### 1. `xwing_draft.json`
- **Algorithm:** X-Wing Hybrid KEM (`X25519 + ML-KEM-768`)
- **Source URL:** `https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd/spec/test-vectors.json`
- **Version / Commit:** `draft-connolly-cfrg-xwing-kem` commit `984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd`
- **Subsetting:** None — includes all 3 published test vectors (`seed`, `sk`, `pk`, `eseed`, `ct`, `ss`).

### 2. `acvp_ml_kem_768.json`
- **Algorithm:** ML-KEM-768 (NIST FIPS 203)
- **Source URL:** `https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.44/gen-val/json-files`
- **Version / Tag:** NIST `ACVP-Server` `v1.1.0.44` (`ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`)
- **Subsetting:**
  - `keyGen` (`tgId = 2`, `ML-KEM-768`): `tcId` 26, 27, 28 (3 cases)
  - `encapsulation` (`tgId = 2`, `ML-KEM-768`): `tcId` 26, 27, 28 (3 cases)
  - `decapsulation` (`tgId = 5`, `ML-KEM-768`): `tcId` 86, 87, 88, 89 (4 cases)
  - `encapsulationKeyCheck` (`tgId = 10`, `ML-KEM-768`): 2 passing and 2 failing modulus-check cases

### 3. `acvp_ml_dsa_65.json`
- **Algorithm:** ML-DSA-65 (NIST FIPS 204)
- **Source URL:** `https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.44/gen-val/json-files`
- **Version / Tag:** NIST `ACVP-Server` `v1.1.0.44` (`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`)
- **Subsetting:**
  - `keyGen` (`tgId = 2`, `ML-DSA-65`): `tcId` 26, 27, 28 (3 cases)
  - `sigGenDeterministic` (`tgId = 3`, `ML-DSA-65`, external pure, deterministic): 2 smallest-message cases
  - `sigGenHedged` (`tgId = 15`, `ML-DSA-65`, external pure, hedged with explicit `rnd`): 2 smallest-message cases
  - `sigVer` (`tgId = 3`, `ML-DSA-65`, external pure): 3 passing cases (`tcId` 32, 43, 44) and 4 failing cases (`tcId` 31, 33, 40, 41 — including empty context and max 255-byte context)

### 4. `ed25519_rfc8032_and_strict.json`
- **Algorithm:** Ed25519 (RFC 8032) + strict verification edge cases
- **Sources:**
  - RFC 8032 Section 7.1 (`https://www.rfc-editor.org/rfc/rfc8032.txt`, January 2017): all 5 Ed25519 vectors (`TEST 1`, `TEST 2`, `TEST 3`, `TEST 1024`, `TEST SHA(abc)`).
  - C2SP CCTV `ed25519vectors` (`https://github.com/C2SP/CCTV/blob/5ea85644bd035c555900a2f707f7e4c31ea65ced/ed25519vectors/ed25519vectors.json`, commit `5ea85644bd035c555900a2f707f7e4c31ea65ced`): 8 selected vectors (`#305` canonical valid; `#303` `low_order_A`; `#304` `low_order_R`; `#302` `low_order_A + low_order_R`; `#307` `low_order_A + non_canonical_A`; `#316` `low_order_R + non_canonical_R`; `#324` `low_order_A + low_order_R + non_canonical_A + non_canonical_R`; `#6` `low_order_residue`).

### 5. `pk_hybrid_sig_v1_golden.json`
- **Algorithm:** `pk` Hybrid Signature Suite v1 (`suite_id = 1`, `Ed25519 + ML-DSA-65`)
- **Provenance:** Independently generated outside `oriel-crypto` using OpenSSL 3.5.5 (`EVP_PKEY_ML_DSA_65`, `deterministic:1`, `context-string:pk-hybrid-sig-v1`), Python `cryptography` 46.0.5 (`Ed25519PrivateKey`), and Python `hashlib.sha512`, seeded from RFC 8032 `TEST 1` (`ed25519_seed`) and NIST ACVP `ML-DSA-keyGen-FIPS204` `tcId = 26` (`mldsa65_seed`). Pins `verifying_key`, `pk_hash`, `message_representative` (`M'`), and the deterministic v1 wire `signature`.

### 6. `pk_key_hierarchy_v1_golden.json`
- **Algorithms & Formats:**
  - RFC 9106 Section 5.3 Argon2id v19 KAT (`p = 4, T = 32, m = 32 KiB, t = 3, K = 0x03*8, X = 0x04*12`)
  - Argon2id v19 `default` (`64 MiB, t = 3, p = 4`), `constrained` (`48 MiB, t = 4, p = 1`), and `floor` (`32 MiB, t = 4, p = 1`) profiles + canonical 13-byte `KdfParams` wire encodings
  - `MasterPassword` normalization vectors (NFC/NFD, non-ASCII `Zs` spaces, case/edge spaces, CJK, ZWJ emoji)
  - All 5 `UserKey` HKDF-SHA-512 subkeys (`ItemWrapKey`, `LocalDbKey`, `DomainIndexKey`, `ReuseIndexKey`, `HybridKeypairWrapKey`)
  - `AccountWrap` (`kdf_id = 0`), `DeviceUnlockRecord` (`kdf_id = 1`), `SessionBlob`, and `SealedSessionBlob` (`kdf_id = 0`) deterministic CBOR v1 wire encodings
- **Provenance & Re-running:** Independently computed outside `oriel-crypto` by [`generate_key_hierarchy_vectors.py`](generate_key_hierarchy_vectors.py) using `argon2-cffi` (wrapping the reference C `phc-winner-argon2` library) cross-checked byte-for-byte against OpenSSL (`cryptography.hazmat.primitives.kdf.argon2.Argon2id`), Python stdlib `hashlib`/`hmac`/`unicodedata`, independent HChaCha20 + `cryptography` `ChaCha20Poly1305` (self-tested against `draft-irtf-cfrg-xchacha-03` A.3.1), and a standalone RFC 8949 deterministic CBOR encoder.
- **How to regenerate:**
  ```bash
  uv run --no-project --with argon2-cffi --with cryptography \
      python3 test-vectors/generate_key_hierarchy_vectors.py \
      --output test-vectors/pk_key_hierarchy_v1_golden.json
  ```

### 7. `opaque_rfc9807_ristretto255.json`
- **Algorithm:** OPAQUE-3DH (`ristretto255-SHA512`, `HKDF-SHA-512`, `HMAC-SHA-512`, `SHA-512`, `Identity` KSF [test-only], `ristretto255`)
- **Source URL:** `https://www.rfc-editor.org/rfc/rfc9807.txt`
- **Version:** RFC 9807 (July 2025)
- **Subsetting:** All three Ristretto255-SHA512 / Ristretto255 vectors from Appendix C:
  - `C.1.1` (Real Test Vector 1, default/empty custom identities)
  - `C.1.2` (Real Test Vector 2, custom `client_identity` = `"alice"`, `server_identity` = `"bob"`)
  - `C.2.1` (Fake Test Vector 1, unknown account `KE2` response)

### 8. `pk_opaque_hybrid_v1_golden.json`
- **Algorithms & Formats:**
  - `pk` hybrid `OPAQUE + ML-KEM-768` v1 login context (`37 B`), `transcript_hash` (`SHA-512`), `HKDF-SHA-512` `prk`, `combined_session_key` (`32 B`), `client_confirm_key` (`64 B`), `server_confirm_key` (`64 B`), `client_confirm` (`64 B`), `server_confirm` (`64 B`)
  - Deterministic `fake_kdf_params` PRF examples for both `default` and `constrained` profiles
  - All 9 deterministic RFC 8949 CBOR v1 wire/record encodings (`OpaqueServerSetup`, `OpaqueServerRecord`, `HybridRegistrationStart`, `HybridRegistrationResponse`, `HybridRegistrationFinish`, `HybridLoginStart`, `HybridLoginResponse`, `HybridLoginFinish`, `HybridLoginConfirmed`)
- **Provenance & Re-running:** Independently computed outside `oriel-crypto` by [`generate_opaque_hybrid_vectors.py`](generate_opaque_hybrid_vectors.py) using only Python stdlib (`hashlib`, `hmac`, `struct`, `json`) and a standalone RFC 8949 deterministic CBOR encoder, seeded exclusively from published RFC 9807 Appendix C.1.2 OPAQUE outputs and NIST ACVP-Server `v1.1.0.44` `ML-KEM-768` `encapsulation` `tcId = 26`.
- **How to regenerate:**
  ```bash
  uv run --no-project python3 test-vectors/generate_opaque_hybrid_vectors.py \
      --output test-vectors/pk_opaque_hybrid_v1_golden.json
  ```

### 9. `pk_opaque_end_to_end_v1_golden.json`

One registration and one login with oriel-crypto's own inputs: Argon2id with a
non-standard profile (33 MiB, t=5, p=2), the all-zero KSF salt, the account and
server identities, and the login context. Client and server share this code, so
a mistake in these inputs would still log in; only an independent
implementation shows it.

`generate_opaque_end_to_end_vectors.py` implements ristretto255, the OPRF and
OPAQUE-3DH from RFCs 9496, 9497 and 9807, and must reproduce RFC 9807 C.1.1,
C.1.2 and C.2.1 before it writes anything. Argon2id comes from `argon2-cffi`.

```bash
uv run --no-project --with argon2-cffi \
    python3 test-vectors/generate_opaque_end_to_end_vectors.py
```
