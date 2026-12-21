//! Deterministic URI matching: registrable-domain extraction over the bundled
//! Public Suffix List and Bitwarden's built-in/custom equivalent domains.
//!
//! Everything here is a pure function of its arguments: no I/O, no clocks, no
//! mutable global state. Comparisons always use the *parsed* host, never the
//! raw string.

mod domain;
mod equivalents;
// `match` is a keyword, so the module is named `matcher` while its file keeps
// the `match.rs` name this crate's URI layout uses.
#[path = "match.rs"]
mod matcher;
mod suffix;

pub use domain::{ParsedUri, parse_uri, registrable_domain};
pub use equivalents::EquivalentDomains;
pub use matcher::{UriMatch, UriMatchOutcome, match_uris};
