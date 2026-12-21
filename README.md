<img src="assets/icon.svg" width="64" height="64" alt="PK logo">

# pk-core

Shared Rust cryptographic, vault domain, encrypted local store, IPC protocol, and cross-platform FFI/WASM foundation for Password Keeper (`pk`).

## Workspace Crates

- `crates/pk-crypto` — Post-quantum hybrid zero-knowledge cryptography, secret key wrappers, OS key arena (`mlock` / `VirtualLock`), and `CipherEnvelope` AEAD.
- `crates/pk-domain` — Bitwarden-parity vault models, URI/PSL matching, TOTP/generator/strength, WebAuthn authenticator, Bitwarden importer, and agent capability primitives.
- `crates/pk-store` — Native-only SQLCipher encrypted local store, HMAC domain index, delta sync state machine, and tamper-evident audit log.
- `crates/pk-ipc-proto` — Versioned `postcard` IPC envelopes and Noise-XX hybrid (`X25519 + ML-KEM-768`) authenticated channel.
- `crates/pk-wasm` — Opaque-handle WebAssembly binding (`@pk/core-wasm`, excludes `pk-store`).
- `crates/pk-uniffi` — UniFFI Kotlin (Android AAR) and Swift (`PkCore.xcframework`) bindings.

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
