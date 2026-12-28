//! Streaming Multi-Encoding Secret Redactor for `oriel-holder`.
//!
//! Runs a linear-time `aho-corasick` DFA (`O(n)`) over EVERY response header
//! and EVERY response body (regardless of declared `Content-Type`, so binary
//! git packs pass unchanged while untyped error bodies are still scrubbed).
//! Unpacks ONLY single `gzip`, `deflate`, or `br` encodings and refuses any
//! unknown or stacked encoding.

use std::{
    collections::BTreeSet,
    io::{Read, Write},
};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use thiserror::Error;
use zeroize::Zeroizing;

/// Replacement token emitted in place of every matched raw or encoded secret.
pub const REDACTION_PLACEHOLDER: &str = "[REDACTED:pk_ref]";

/// Minimum byte length for secret redaction to avoid corrupting short prose.
pub const MIN_REDACT_LEN: usize = 6;

/// Maximum decompressed response size accepted by the redactor (32 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum RedactorError {
    #[error("failed to construct redaction automaton: {0}")]
    Build(String),

    #[error("failed to decompress upstream response ({encoding}): {reason}")]
    Decompression { encoding: String, reason: String },

    #[error("decompressed response exceeded {limit} bytes")]
    DecompressionLimitExceeded { limit: usize },

    #[error("unsupported or stacked content-encoding: '{encoding}'")]
    UnsupportedEncoding { encoding: String },
}

/// Decompress single `gzip`, `deflate`, or `br` response bytes with a strict output cap.
/// Refuses stacked encodings (e.g. `"gzip, br"`) or unknown encodings (`"zstd"`).
pub fn decompress_with_limit(
    content_encoding: Option<&str>,
    raw: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, RedactorError> {
    let Some(enc_raw) = content_encoding else {
        return Ok(raw.to_vec());
    };
    let enc = enc_raw.trim().to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" {
        return Ok(raw.to_vec());
    }
    // Stacked encodings like "gzip, br" are explicitly refused.
    if enc.contains(',') {
        return Err(RedactorError::UnsupportedEncoding { encoding: enc });
    }

    match enc.as_str() {
        "gzip" | "x-gzip" => read_bounded(GzDecoder::new(raw), "gzip", max_bytes),
        "deflate" => read_bounded(ZlibDecoder::new(raw), "deflate", max_bytes)
            .or_else(|_| read_bounded(DeflateDecoder::new(raw), "deflate", max_bytes)),
        "br" => read_bounded(brotli::Decompressor::new(raw, 4096), "br", max_bytes),
        other => Err(RedactorError::UnsupportedEncoding {
            encoding: other.to_owned(),
        }),
    }
}

fn read_bounded<R: Read>(
    reader: R,
    encoding: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, RedactorError> {
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|err| RedactorError::Decompression {
            encoding: encoding.to_owned(),
            reason: err.to_string(),
        })?;
    if out.len() > max_bytes {
        return Err(RedactorError::DecompressionLimitExceeded { limit: max_bytes });
    }
    Ok(out)
}

/// Multi-encoding DFA redactor compiled per request over all active secrets.
pub struct MultiEncodingRedactor {
    automaton: Option<AhoCorasick>,
    max_pattern_len: usize,
}

impl MultiEncodingRedactor {
    /// Build a short-lived multi-encoding DFA covering every supplied secret value.
    pub fn from_secrets<S: AsRef<str>>(secrets: &[S]) -> Result<Self, RedactorError> {
        let mut patterns: BTreeSet<Vec<u8>> = BTreeSet::new();

        for secret in secrets {
            let s = secret.as_ref();
            if s.len() < MIN_REDACT_LEN {
                continue;
            }
            expand_secret_variants(s, &mut patterns);
        }

        if patterns.is_empty() {
            return Ok(Self {
                automaton: None,
                max_pattern_len: 0,
            });
        }

        let max_pattern_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let pattern_vec: Vec<Zeroizing<Vec<u8>>> =
            patterns.into_iter().map(Zeroizing::new).collect();
        let slices: Vec<&[u8]> = pattern_vec.iter().map(|p| p.as_slice()).collect();

        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&slices)
            .map_err(|err| RedactorError::Build(err.to_string()))?;

        Ok(Self {
            automaton: Some(automaton),
            max_pattern_len,
        })
    }

    /// Redact a complete in-memory byte slice, returning `(redacted_bytes, redaction_count)`.
    pub fn redact_bytes(&self, input: &[u8]) -> (Vec<u8>, usize) {
        let Some(ac) = &self.automaton else {
            return (input.to_vec(), 0);
        };

        let mut out = Vec::with_capacity(input.len());
        let mut last_end = 0usize;
        let mut count = 0usize;

        for mat in ac.find_iter(input) {
            out.extend_from_slice(&input[last_end..mat.start()]);
            out.extend_from_slice(REDACTION_PLACEHOLDER.as_bytes());
            last_end = mat.end();
            count = count.saturating_add(1);
        }
        out.extend_from_slice(&input[last_end..]);
        (out, count)
    }

    /// Redact a UTF-8 string (headers, error strings, text bodies).
    pub fn redact_str(&self, input: &str) -> (String, usize) {
        let (bytes, count) = self.redact_bytes(input.as_bytes());
        (String::from_utf8_lossy(&bytes).into_owned(), count)
    }

    /// Create a stateful streaming redactor preserving a `max_pattern_len - 1`
    /// rolling overlap across arbitrary chunk boundaries (including 1-byte chunks).
    pub fn stream_writer<'a, W: Write>(&'a self, sink: W) -> StreamingRedactor<'a, W> {
        StreamingRedactor {
            redactor: self,
            sink,
            tail: Vec::new(),
            redaction_count: 0,
        }
    }
}

/// Stateful streaming redactor with sliding chunk-boundary overlap.
pub struct StreamingRedactor<'a, W: Write> {
    redactor: &'a MultiEncodingRedactor,
    sink: W,
    tail: Vec<u8>,
    redaction_count: usize,
}

impl<'a, W: Write> StreamingRedactor<'a, W> {
    /// Feed the next arbitrary-sized chunk from a stream.
    pub fn write_chunk(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let Some(ac) = &self.redactor.automaton else {
            return self.sink.write_all(chunk);
        };

        self.tail.extend_from_slice(chunk);
        let overlap = self.redactor.max_pattern_len.saturating_sub(1);
        if self.tail.len() <= overlap {
            return Ok(());
        }

        let safe_end = self.tail.len() - overlap;
        let mut cursor = 0usize;

        for mat in ac.find_iter(&self.tail) {
            if mat.end() <= safe_end {
                self.sink.write_all(&self.tail[cursor..mat.start()])?;
                self.sink.write_all(REDACTION_PLACEHOLDER.as_bytes())?;
                cursor = mat.end();
                self.redaction_count = self.redaction_count.saturating_add(1);
            } else if mat.start() < safe_end {
                self.sink.write_all(&self.tail[cursor..mat.start()])?;
                cursor = mat.start();
                break;
            } else {
                break;
            }
        }

        if cursor < safe_end {
            let has_match_at_cursor = ac
                .find_iter(&self.tail[cursor..])
                .next()
                .is_some_and(|m| cursor + m.start() < safe_end);
            if !has_match_at_cursor {
                self.sink.write_all(&self.tail[cursor..safe_end])?;
                cursor = safe_end;
            }
        }

        if cursor > 0 {
            self.tail.drain(..cursor);
        }
        Ok(())
    }

    /// Flush the remaining overlap tail at EOF and return `(sink, total_redactions)`.
    pub fn finish(mut self) -> std::io::Result<(W, usize)> {
        if !self.tail.is_empty() {
            let (redacted, count) = self.redactor.redact_bytes(&self.tail);
            self.sink.write_all(&redacted)?;
            self.redaction_count = self.redaction_count.saturating_add(count);
            self.tail.clear();
        }
        self.sink.flush()?;
        Ok((self.sink, self.redaction_count))
    }
}

fn expand_secret_variants(secret: &str, patterns: &mut BTreeSet<Vec<u8>>) {
    let raw = secret.as_bytes();
    insert_pattern(patterns, raw.to_vec());

    let (url_upper, url_lower) = url_encode_variants(raw);
    insert_pattern(patterns, url_upper);
    insert_pattern(patterns, url_lower);
    let (all_pct_upper, all_pct_lower) = percent_encode_all(raw);
    insert_pattern(patterns, all_pct_upper);
    insert_pattern(patterns, all_pct_lower);

    insert_pattern(patterns, STANDARD.encode(raw).into_bytes());
    insert_pattern(patterns, STANDARD_NO_PAD.encode(raw).into_bytes());
    insert_pattern(patterns, URL_SAFE.encode(raw).into_bytes());
    insert_pattern(patterns, URL_SAFE_NO_PAD.encode(raw).into_bytes());

    add_shifted_base64_slices(raw, patterns);

    insert_pattern(patterns, hex::encode(raw).into_bytes());
    insert_pattern(patterns, hex::encode_upper(raw).into_bytes());

    if let Ok(json_quoted) = serde_json::to_string(secret)
        && json_quoted.len() >= 2
    {
        insert_pattern(
            patterns,
            json_quoted.as_bytes()[1..json_quoted.len() - 1].to_vec(),
        );
    }

    insert_pattern(patterns, html_escape(secret).into_bytes());
}

fn insert_pattern(patterns: &mut BTreeSet<Vec<u8>>, bytes: Vec<u8>) {
    if bytes.len() >= MIN_REDACT_LEN {
        patterns.insert(bytes);
    }
}

fn add_shifted_base64_slices(raw: &[u8], patterns: &mut BTreeSet<Vec<u8>>) {
    for offset in 1usize..=2 {
        let mut padded = Vec::with_capacity(offset + raw.len() + 2);
        padded.resize(offset, b'A');
        padded.extend_from_slice(raw);
        let skip_chars = 4;
        let full_triplets_end = ((offset + raw.len()) / 3) * 4;
        if full_triplets_end > skip_chars + MIN_REDACT_LEN {
            for eng in [&STANDARD, &URL_SAFE] {
                let encoded = eng.encode(&padded);
                if encoded.len() >= full_triplets_end {
                    let core = &encoded.as_bytes()[skip_chars..full_triplets_end];
                    insert_pattern(patterns, core.to_vec());
                }
            }
        }
    }
}

fn url_encode_variants(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut upper = Vec::with_capacity(raw.len() * 3);
    let mut lower = Vec::with_capacity(raw.len() * 3);
    for &b in raw {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            upper.push(b);
            lower.push(b);
        } else {
            upper.extend_from_slice(format!("%{b:02X}").as_bytes());
            lower.extend_from_slice(format!("%{b:02x}").as_bytes());
        }
    }
    (upper, lower)
}

fn percent_encode_all(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut upper = Vec::with_capacity(raw.len() * 3);
    let mut lower = Vec::with_capacity(raw.len() * 3);
    for &b in raw {
        upper.extend_from_slice(format!("%{b:02X}").as_bytes());
        lower.extend_from_slice(format!("%{b:02x}").as_bytes());
    }
    (upper, lower)
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}
