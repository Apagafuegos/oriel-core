<img src="assets/icon.svg" width="64" height="64" alt="PK logo">

# pk-core

Shared Rust cryptographic, vault domain, encrypted local store, IPC protocol, and cross-platform FFI/WASM foundation for Password Keeper (`pk`).

## Workspace Crates

- `crates/pk-crypto` — Post-quantum hybrid zero-knowledge cryptography (`X-Wing`, `Ed25519 + ML-DSA-65`, hybrid `OPAQUE + ML-KEM-768` registration/login), secret key wrappers, OS key arena (`mlock` / `VirtualLock`), `MasterPassword` normalization, Argon2id `KdfParams`, dual `UserKey` wraps, session custody blobs, and `CipherEnvelope` AEAD.
- `crates/pk-domain` — Bitwarden-parity vault models, URI/PSL matching, TOTP/generator/strength, WebAuthn authenticator, Bitwarden importer, and agent capability primitives.
- `crates/pk-store` — Native-only SQLCipher encrypted local store, HMAC domain index, delta sync state machine, and tamper-evident audit log.
- `crates/pk-ipc-proto` — Versioned `postcard` IPC envelopes and Noise-XX hybrid (`X25519 + ML-KEM-768`) authenticated channel.
- `crates/pk-wasm` — Opaque-handle WebAssembly binding (`@pk/core-wasm`, excludes `pk-store`).
- `crates/pk-uniffi` — UniFFI Kotlin (Android AAR) and Swift (`PkCore.xcframework`) bindings.

## Hybrid `OPAQUE + ML-KEM-768` Wire Formats (`pk-crypto::opaque`, v1)

All registration/login messages and stored server records use strict deterministic RFC 8949 CBOR arrays starting with `version: u8 = 1` (no trailing bytes, minimal heads, exact byte-string lengths):

| Type | CBOR v1 Layout | Notes |
|---|---|---|
| `OpaqueServerSetup` | `[1, opaque_setup (128 B), fake_params_secret (32 B)]` | Secret-equivalent (`166 B`, zeroizing). Losing or changing it breaks login for every existing account. |
| `OpaqueServerRecord` | `[1, account_id (1..=255 B), kdf_params (13 B), password_file (192 B)]` | Zeroizing per-account server record. |
| `HybridRegistrationStart` | `[1, account_id, kdf_params (13 B), registration_request (32 B)]` | Msg R1 (Client -> Server). |
| `HybridRegistrationResponse` | `[1, registration_response (64 B)]` | Msg R2 (Server -> Client). |
| `HybridRegistrationFinish` | `[1, account_id, kdf_params (13 B), registration_upload (192 B)]` | Msg R3 (Client -> Server, zeroizing). |
| `HybridLoginStart` | `[1, account_id, kdf_params (13 B), ke1 (96 B), mlkem_ek (1184 B)]` | Msg 1 (Client -> Server); validates `KdfParams` floors/caps and FIPS 203 §7.2 `mlkem_ek` modulus check. |
| `HybridLoginResponse` | `[1, ke2 (320 B), mlkem_ct (1088 B)]` | Msg 2 (Server -> Client); identical length/structure for real and unknown accounts. |
| `HybridLoginFinish` | `[1, ke3 (64 B), client_confirm (64 B)]` | Msg 3 (Client -> Server). |
| `HybridLoginConfirmed` | `[1, server_confirm (64 B)]` | Msg 4 (Server -> Client). |

`ServerLoginStarted` is intentionally in-memory only (non-`Clone`, non-serializable, `ZeroizeOnDrop`). Neither side can access `HybridSessionKey` (nor the client `OpaqueExportKey` during login) until the peer's confirmation MAC verifies in constant time.

## Toolchain & Verification

The pinned Rust toolchain (`1.99.1`, Edition 2024, `rustfmt`, `clippy`, and `wasm32-unknown-unknown`) is defined in [`rust-toolchain.toml`](rust-toolchain.toml).

```bash
cargo fmt --all --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p pk-crypto -p pk-domain -p pk-ipc-proto -p pk-wasm --target wasm32-unknown-unknown
cargo deny check
cargo audit
```
