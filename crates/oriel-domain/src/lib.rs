//! Vault domain models, URI/PSL matching engine, WebAuthn authenticator,
//! TOTP/generator/strength utilities, Bitwarden importers, and agent
//! capability primitives for Oriel (`pk`).

mod codec;
mod error;
mod secret;

pub mod agent;
pub mod generator;
pub mod import;
pub mod models;
pub mod services;
pub mod strength;
pub mod totp;
pub mod uri;
pub mod webauthn;

pub use error::DomainError;
pub use secret::{Extra, SecretString, SecretValue};
