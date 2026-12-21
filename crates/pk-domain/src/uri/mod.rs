//! Deterministic URI matching: registrable-domain extraction over the bundled
//! Public Suffix List and Bitwarden's built-in/custom equivalent domains.
//!
//! Everything here is a pure function of its arguments: no I/O, no clocks, no
//! mutable global state. Comparisons always use the *parsed* host, never the
//! raw string.

mod domain;
mod equivalents;

pub use domain::{ParsedUri, parse_uri, registrable_domain};
pub use equivalents::EquivalentDomains;
