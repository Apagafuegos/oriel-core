//! JSON encoding for decrypted records.
//!
//! The output buffer never reallocates, so encoding leaves no unwiped copy.
//! Decoding is best effort: `serde_json` unescapes strings through a private
//! scratch buffer that it frees without wiping.

use std::io;

use oriel_crypto::SecretVec;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::DomainError;

struct CountingWriter(usize);

impl io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Encode `value` as JSON into a buffer sized exactly up front.
pub(crate) fn to_json<T: Serialize>(value: &T) -> Result<SecretVec, DomainError> {
    let mut len = CountingWriter(0);
    serde_json::to_writer(&mut len, value).map_err(|_| DomainError::MalformedRecord)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(len.0));
    serde_json::to_writer(&mut *buf, value).map_err(|_| DomainError::MalformedRecord)?;
    debug_assert_eq!(buf.len(), len.0);
    Ok(SecretVec::new(std::mem::take(&mut *buf)))
}

/// Decode a record, checking `schema_version` before anything else.
///
/// New optional fields keep the version and land in [`crate::Extra`]. A version
/// bump means older builds must not touch the record.
pub(crate) fn from_json<T: DeserializeOwned>(
    bytes: &[u8],
    supported_version: u32,
) -> Result<T, DomainError> {
    #[derive(Deserialize)]
    struct Header {
        schema_version: u32,
    }

    let header: Header = serde_json::from_slice(bytes).map_err(|_| DomainError::MalformedRecord)?;
    if header.schema_version == 0 || header.schema_version > supported_version {
        return Err(DomainError::UnsupportedSchemaVersion(header.schema_version));
    }
    serde_json::from_slice(bytes).map_err(|_| DomainError::MalformedRecord)
}
