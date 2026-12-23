//! RFC 4226 HOTP and RFC 6238 TOTP one-time passwords.
//!
//! Everything here is a pure function of its arguments: callers pass the Unix
//! time explicitly so behavior is deterministic and testable, and no clock is
//! read. Secrets live in [`oriel_crypto::SecretVec`] and generated codes in
//! [`SecretString`](crate::SecretString); neither is ever printed.

mod base32;
#[cfg(test)]
mod tests;

use hmac::{Hmac, KeyInit as HmacKeyInit, Mac as HmacMac};
use oriel_crypto::SecretVec;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use thiserror::Error;
use zeroize::Zeroize;

use crate::secret::{SecretString, redacted_debug};

/// Errors from OTP parsing and code generation.
///
/// No variant carries secret material or the raw input string, so an error can
/// be logged or displayed without leaking a shared secret.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TotpError {
    /// The secret was empty or decoded to zero bytes.
    #[error("empty secret")]
    EmptySecret,
    /// The secret is not valid RFC 4648 Base32.
    #[error("invalid base32 secret")]
    InvalidBase32,
    /// The input is not a parseable URI.
    #[error("invalid otpauth uri")]
    InvalidUri,
    /// The URI uses a scheme other than `otpauth`.
    #[error("unsupported otpauth scheme")]
    UnsupportedScheme,
    /// The URI host is neither `totp` nor `hotp`.
    #[error("unsupported otp type")]
    UnsupportedOtpType,
    /// The requested HMAC algorithm is not supported.
    #[error("unsupported otp algorithm")]
    UnsupportedAlgorithm,
    /// The digit count is outside `6..=8`.
    #[error("invalid otp digits: {0}")]
    InvalidDigits(u8),
    /// The period is zero.
    #[error("invalid otp period: {0}")]
    InvalidPeriod(u64),
    /// The HOTP counter is missing or not a number.
    #[error("invalid hotp counter")]
    InvalidCounter,
    /// A TOTP code was requested from an HOTP configuration.
    #[error("configuration is not totp")]
    NotTotp,
}

/// Hash algorithm backing the HMAC of an OTP configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtpAlgorithm {
    /// HMAC-SHA-1, the default required by the `otpauth` URI format.
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

/// Whether a configuration counts time steps or increments an event counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpKind {
    /// Time-based (RFC 6238) with a step size in seconds.
    Totp {
        /// Length of one time step in seconds.
        period: u64,
    },
    /// Counter-based (RFC 4226).
    Hotp {
        /// Event counter used for the next code.
        counter: u64,
    },
}

/// A validated OTP configuration: secret, algorithm, digits, and kind.
pub struct OtpConfig {
    secret: SecretVec,
    algorithm: OtpAlgorithm,
    digits: u8,
    kind: OtpKind,
    issuer: Option<String>,
    account: Option<String>,
}

redacted_debug!(OtpConfig);

impl OtpConfig {
    /// Build a TOTP configuration. `period` must be at least one second.
    pub fn totp(
        secret: SecretVec,
        algorithm: OtpAlgorithm,
        digits: u8,
        period: u64,
    ) -> Result<Self, TotpError> {
        Self::validate(&secret, digits)?;
        if period == 0 {
            return Err(TotpError::InvalidPeriod(period));
        }
        Ok(Self {
            secret,
            algorithm,
            digits,
            kind: OtpKind::Totp { period },
            issuer: None,
            account: None,
        })
    }

    /// Build an HOTP configuration.
    pub fn hotp(
        secret: SecretVec,
        algorithm: OtpAlgorithm,
        digits: u8,
        counter: u64,
    ) -> Result<Self, TotpError> {
        Self::validate(&secret, digits)?;
        Ok(Self {
            secret,
            algorithm,
            digits,
            kind: OtpKind::Hotp { counter },
            issuer: None,
            account: None,
        })
    }

    fn validate(secret: &SecretVec, digits: u8) -> Result<(), TotpError> {
        if secret.is_empty() {
            return Err(TotpError::EmptySecret);
        }
        if !(6..=8).contains(&digits) {
            return Err(TotpError::InvalidDigits(digits));
        }
        Ok(())
    }

    /// Borrow the decoded shared secret.
    #[must_use]
    pub fn secret(&self) -> &[u8] {
        self.secret.expose()
    }

    /// The HMAC algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> OtpAlgorithm {
        self.algorithm
    }

    /// Number of digits in each code.
    #[must_use]
    pub const fn digits(&self) -> u8 {
        self.digits
    }

    /// Whether this is TOTP or HOTP, and its counter/period.
    #[must_use]
    pub const fn kind(&self) -> OtpKind {
        self.kind
    }

    /// Issuer label, if the URI carried one.
    #[must_use]
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    /// Account label, if the URI carried one.
    #[must_use]
    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }
}

/// A generated TOTP code plus the window it is valid for.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpCode {
    /// The zero-padded code.
    pub code: SecretString,
    /// Length of the time step that produced the code.
    pub period: u64,
    /// Seconds left before the code expires, always in `1..=period`.
    pub remaining_secs: u64,
    /// Unix time at which the code's window opened.
    pub valid_from_secs: u64,
    /// Unix time at which the code's window closes.
    pub valid_until_secs: u64,
}

redacted_debug!(TotpCode);

/// Parse an `otpauth://` URI or a bare Base32 secret into a configuration.
///
/// Bare secrets produce a default TOTP configuration (SHA-1, 6 digits,
/// 30-second period).
pub fn parse_otp(input: &str) -> Result<OtpConfig, TotpError> {
    let trimmed = input.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Err(TotpError::EmptySecret);
    }

    if !trimmed.contains("://") {
        let secret = base32::decode_base32(trimmed)?;
        return OtpConfig::totp(secret, OtpAlgorithm::Sha1, 6, 30);
    }

    let url = url::Url::parse(trimmed).map_err(|_| TotpError::InvalidUri)?;
    if !url.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(TotpError::UnsupportedScheme);
    }

    let host = url.host_str().unwrap_or_default();
    let is_totp = host.eq_ignore_ascii_case("totp");
    let is_hotp = host.eq_ignore_ascii_case("hotp");
    if !is_totp && !is_hotp {
        return Err(TotpError::UnsupportedOtpType);
    }

    let mut secret: Option<SecretVec> = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut period: u64 = 30;
    let mut counter: Option<u64> = None;
    let mut issuer_param: Option<String> = None;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "secret" => secret = Some(base32::decode_base32(&value)?),
            "algorithm" => {
                algorithm = match value.to_ascii_uppercase().as_str() {
                    "SHA1" => OtpAlgorithm::Sha1,
                    "SHA256" => OtpAlgorithm::Sha256,
                    "SHA512" => OtpAlgorithm::Sha512,
                    _ => return Err(TotpError::UnsupportedAlgorithm),
                };
            }
            "digits" => {
                let parsed = value
                    .parse::<u8>()
                    .map_err(|_| TotpError::InvalidDigits(0))?;
                if !(6..=8).contains(&parsed) {
                    return Err(TotpError::InvalidDigits(parsed));
                }
                digits = parsed;
            }
            "period" => {
                let parsed = value
                    .parse::<u64>()
                    .map_err(|_| TotpError::InvalidPeriod(0))?;
                if parsed == 0 {
                    return Err(TotpError::InvalidPeriod(parsed));
                }
                period = parsed;
            }
            "counter" => {
                counter = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| TotpError::InvalidCounter)?,
                );
            }
            "issuer" if !value.is_empty() => {
                issuer_param = Some(value.into_owned());
            }
            _ => {}
        }
    }

    let label = percent_decode(url.path().trim_start_matches('/'));
    let (label_issuer, label_account) = match label.split_once(':') {
        Some((issuer, account)) => (
            Some(issuer.trim().to_owned()),
            Some(account.trim().to_owned()),
        ),
        None => (None, Some(label.trim().to_owned())),
    };
    let issuer = issuer_param
        .or(label_issuer)
        .filter(|value| !value.is_empty());
    let account = label_account.filter(|value| !value.is_empty());

    let secret = secret.ok_or(TotpError::EmptySecret)?;
    let mut config = if is_hotp {
        let counter = counter.ok_or(TotpError::InvalidCounter)?;
        OtpConfig::hotp(secret, algorithm, digits, counter)?
    } else {
        OtpConfig::totp(secret, algorithm, digits, period)?
    };
    config.issuer = issuer;
    config.account = account;
    Ok(config)
}

/// Compute the RFC 4226 HOTP value for `counter`.
pub fn hotp(
    secret: &[u8],
    counter: u64,
    algorithm: OtpAlgorithm,
    digits: u8,
) -> Result<SecretString, TotpError> {
    if secret.is_empty() {
        return Err(TotpError::EmptySecret);
    }
    if !(6..=8).contains(&digits) {
        return Err(TotpError::InvalidDigits(digits));
    }

    // HMAC accepts keys of any length, so the only possible failure here is a
    // library-level rejection; surface it as an empty-secret error rather than
    // inventing a new variant.
    let mut mac_bytes = [0u8; 64];
    let mac_len = match algorithm {
        OtpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as HmacKeyInit>::new_from_slice(secret)
                .map_err(|_| TotpError::EmptySecret)?;
            mac.update(&counter.to_be_bytes());
            let mut tag = mac.finalize().into_bytes();
            mac_bytes[..tag.len()].copy_from_slice(tag.as_slice());
            let len = tag.len();
            tag.zeroize();
            len
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(secret)
                .map_err(|_| TotpError::EmptySecret)?;
            mac.update(&counter.to_be_bytes());
            let mut tag = mac.finalize().into_bytes();
            mac_bytes[..tag.len()].copy_from_slice(tag.as_slice());
            let len = tag.len();
            tag.zeroize();
            len
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as HmacKeyInit>::new_from_slice(secret)
                .map_err(|_| TotpError::EmptySecret)?;
            mac.update(&counter.to_be_bytes());
            let mut tag = mac.finalize().into_bytes();
            mac_bytes[..tag.len()].copy_from_slice(tag.as_slice());
            let len = tag.len();
            tag.zeroize();
            len
        }
    };

    // RFC 4226 section 5.3 dynamic truncation.
    let offset = usize::from(mac_bytes[mac_len - 1] & 0x0f);
    let binary = u32::from_be_bytes([
        mac_bytes[offset] & 0x7f,
        mac_bytes[offset + 1],
        mac_bytes[offset + 2],
        mac_bytes[offset + 3],
    ]);
    mac_bytes.zeroize();

    let modulus = 10u32.pow(u32::from(digits));
    let code = binary % modulus;
    Ok(SecretString::new(format!(
        "{code:0width$}",
        width = usize::from(digits)
    )))
}

/// Compute the RFC 6238 TOTP code for `config` at `unix_secs`.
pub fn totp_at(config: &OtpConfig, unix_secs: u64) -> Result<TotpCode, TotpError> {
    let OtpKind::Totp { period } = config.kind else {
        return Err(TotpError::NotTotp);
    };

    let counter = unix_secs / period;
    let valid_from_secs = counter * period;
    let valid_until_secs = valid_from_secs.saturating_add(period);
    let remaining_secs = period - (unix_secs % period);
    let code = hotp(
        config.secret(),
        counter,
        config.algorithm(),
        config.digits(),
    )?;

    Ok(TotpCode {
        code,
        period,
        remaining_secs,
        valid_from_secs,
        valid_until_secs,
    })
}

/// Parse `input` and compute its TOTP code at `unix_secs`.
pub fn totp_now(input: &str, unix_secs: u64) -> Result<TotpCode, TotpError> {
    let config = parse_otp(input)?;
    totp_at(&config, unix_secs)
}

/// Return the current code, or the next one when it is about to expire.
///
/// The next period's code is returned only when the current code has fewer
/// than `min_remaining_secs` left, so callers can pre-fetch without skipping a
/// still-valid code.
pub fn totp_next_if_expiring(
    config: &OtpConfig,
    unix_secs: u64,
    min_remaining_secs: u64,
) -> Result<TotpCode, TotpError> {
    let current = totp_at(config, unix_secs)?;
    if current.remaining_secs < min_remaining_secs
        && let Some(next_start) = current.valid_from_secs.checked_add(current.period)
    {
        totp_at(config, next_start)
    } else {
        Ok(current)
    }
}

/// Decode `%XX` escapes in a URI path segment, leaving malformed escapes as-is.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            out.push((high << 4) | low);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
