//! Content structs for the vault item kinds that carry data of their own.
//!
//! These types are the permanent JSON shape of a decrypted record, so Rust
//! field names and enum wire names must not change. Unknown fields land in
//! [`Extra`](crate::Extra) and unknown enum values in each enum's `Other`
//! variant, so a record written by a newer client survives a round trip
//! through this build instead of failing to open.

use serde::{Deserialize, Serialize};

mod kinds;
mod login;

#[cfg(test)]
mod tests;

pub use kinds::{ApiKey, Identity, PaymentCard, SecureNote, SshKey, SshKeyAlgorithm};
pub use login::{Login, LoginUri, Passkey, PasskeyAlgorithm, UriMatchRule};

/// Milliseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMillis(pub i64);
