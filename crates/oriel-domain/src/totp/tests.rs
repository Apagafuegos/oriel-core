#![allow(clippy::unwrap_used)]

//! RFC 4226/6238 conformance vectors, `otpauth://` parsing, and redaction.

use oriel_crypto::SecretVec;

use super::*;

/// RFC 4226 Appendix D shared secret.
const HOTP_SECRET: &[u8] = b"12345678901234567890";

/// RFC 4226 Appendix D codes for counters 0..=9.
const HOTP_CODES: [&str; 10] = [
    "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
    "520489",
];

/// RFC 6238 Appendix B timestamps.
const TOTP_TIMES: [u64; 6] = [
    59,
    1111111109,
    1111111111,
    1234567890,
    2000000000,
    20000000000,
];

const SHA1_SEED: &[u8] = b"12345678901234567890";
const SHA256_SEED: &[u8] = b"12345678901234567890123456789012";
const SHA512_SEED: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

const SHA1_CODES: [&str; 6] = [
    "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
];
const SHA256_CODES: [&str; 6] = [
    "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
];
const SHA512_CODES: [&str; 6] = [
    "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
];

fn totp_config(seed: &[u8], algorithm: OtpAlgorithm) -> OtpConfig {
    OtpConfig::totp(SecretVec::from_slice(seed), algorithm, 8, 30).unwrap()
}

#[test]
fn rfc4226_hotp_appendix_d() {
    for (counter, expected) in HOTP_CODES.iter().enumerate() {
        let code = hotp(HOTP_SECRET, counter as u64, OtpAlgorithm::Sha1, 6).unwrap();
        assert_eq!(code.expose(), *expected, "counter {counter}");
    }
}

#[test]
fn rfc6238_totp_appendix_b() {
    let sha1 = totp_config(SHA1_SEED, OtpAlgorithm::Sha1);
    let sha256 = totp_config(SHA256_SEED, OtpAlgorithm::Sha256);
    let sha512 = totp_config(SHA512_SEED, OtpAlgorithm::Sha512);

    for (index, time) in TOTP_TIMES.iter().enumerate() {
        assert_eq!(
            totp_at(&sha1, *time).unwrap().code.expose(),
            SHA1_CODES[index],
            "sha1 at {time}"
        );
        assert_eq!(
            totp_at(&sha256, *time).unwrap().code.expose(),
            SHA256_CODES[index],
            "sha256 at {time}"
        );
        assert_eq!(
            totp_at(&sha512, *time).unwrap().code.expose(),
            SHA512_CODES[index],
            "sha512 at {time}"
        );
    }
}

#[test]
fn generated_code_is_zero_padded_to_the_digit_count() {
    let config =
        OtpConfig::totp(SecretVec::from_slice(SHA1_SEED), OtpAlgorithm::Sha1, 6, 30).unwrap();
    assert_eq!(totp_at(&config, 59).unwrap().code.expose(), "287082");
    let config =
        OtpConfig::totp(SecretVec::from_slice(SHA1_SEED), OtpAlgorithm::Sha1, 8, 30).unwrap();
    assert_eq!(totp_at(&config, 59).unwrap().code.expose(), "94287082");
}

#[test]
fn bare_base32_spellings_decode_identically() {
    let canonical = parse_otp("MZXW6===").unwrap();
    assert_eq!(canonical.secret(), b"foo".as_slice());

    for spelling in [
        "MZXW6===",
        "mzxw6===",
        "MZXW6",
        "mzxw6",
        "MZ XW 6",
        "MZ-XW-6",
        " MZXW6=== ",
        "\tMZXW6===\n",
    ] {
        let config = parse_otp(spelling).unwrap();
        assert_eq!(config.secret(), b"foo".as_slice(), "{spelling}");
        assert_eq!(config.algorithm(), OtpAlgorithm::Sha1);
        assert_eq!(config.digits(), 6);
        assert_eq!(config.kind(), OtpKind::Totp { period: 30 });
        assert_eq!(config.issuer(), None);
        assert_eq!(config.account(), None);
    }

    let long = parse_otp("JBSWY3DPEHPK3PXP").unwrap();
    assert_eq!(long.secret().len(), 10);
}

#[test]
fn otpauth_totp_defaults_and_custom_parameters() {
    let default = parse_otp("otpauth://totp/Example:alice?secret=MZXW6===").unwrap();
    assert_eq!(default.algorithm(), OtpAlgorithm::Sha1);
    assert_eq!(default.digits(), 6);
    assert_eq!(default.kind(), OtpKind::Totp { period: 30 });
    assert_eq!(default.issuer(), Some("Example"));
    assert_eq!(default.account(), Some("alice"));

    let custom = parse_otp(
        "otpauth://totp/ACME%20Co:john@example.com?secret=JBSWY3DPEHPK3PXP\
         &issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60",
    )
    .unwrap();
    assert_eq!(custom.algorithm(), OtpAlgorithm::Sha256);
    assert_eq!(custom.digits(), 8);
    assert_eq!(custom.kind(), OtpKind::Totp { period: 60 });
    assert_eq!(custom.issuer(), Some("ACME Co"));
    assert_eq!(custom.account(), Some("john@example.com"));

    let sha512 = parse_otp("otpauth://totp/x?secret=MZXW6&algorithm=sha512").unwrap();
    assert_eq!(sha512.algorithm(), OtpAlgorithm::Sha512);
}

#[test]
fn otpauth_label_is_percent_decoded_and_issuer_override_wins() {
    let encoded = parse_otp("otpauth://totp/ACME%20Co%3Ajohn%40example.com?secret=MZXW6").unwrap();
    assert_eq!(encoded.issuer(), Some("ACME Co"));
    assert_eq!(encoded.account(), Some("john@example.com"));

    let overridden =
        parse_otp("otpauth://totp/LabelIssuer:alice?secret=MZXW6&issuer=QueryIssuer").unwrap();
    assert_eq!(overridden.issuer(), Some("QueryIssuer"));
    assert_eq!(overridden.account(), Some("alice"));

    let account_only = parse_otp("otpauth://totp/alice?secret=MZXW6").unwrap();
    assert_eq!(account_only.issuer(), None);
    assert_eq!(account_only.account(), Some("alice"));
}

#[test]
fn otpauth_hotp_requires_and_uses_a_counter() {
    let config = parse_otp("otpauth://hotp/Example:bob?secret=MZXW6&counter=7").unwrap();
    assert_eq!(config.kind(), OtpKind::Hotp { counter: 7 });
    assert_eq!(config.issuer(), Some("Example"));
    assert_eq!(config.account(), Some("bob"));
    assert_eq!(config.digits(), 6);

    let counter_0 = parse_otp("otpauth://hotp/x?secret=MZXW6&counter=0").unwrap();
    assert_eq!(counter_0.kind(), OtpKind::Hotp { counter: 0 });
}

#[test]
fn totp_now_matches_parse_then_totp_at() {
    let direct = totp_now("otpauth://totp/x?secret=MZXW6&period=30", 59).unwrap();
    let config = parse_otp("otpauth://totp/x?secret=MZXW6&period=30").unwrap();
    assert_eq!(direct, totp_at(&config, 59).unwrap());
    assert_eq!(direct.remaining_secs, 1);
    assert_eq!(direct.valid_from_secs, 30);
    assert_eq!(direct.valid_until_secs, 60);
}

#[test]
fn invalid_base32_is_rejected() {
    // Characters outside the RFC 4648 alphabet.
    for bad in ["0189", "MZXW6!"] {
        assert_eq!(
            parse_otp(bad).unwrap_err(),
            TotpError::InvalidBase32,
            "{bad}"
        );
    }
    // Unpadded lengths that cannot encode whole bytes: 1, 3, 6 (mod 8).
    for bad in ["A", "AAA", "AAAAAA", "AAAAAAAAA"] {
        assert_eq!(
            parse_otp(bad).unwrap_err(),
            TotpError::InvalidBase32,
            "{bad}"
        );
    }
    // Padding that is misplaced or an impossible count.
    for bad in ["MZ=XW6===", "MZXW6==", "MZXW6====", "====", "AAA====="] {
        assert_eq!(
            parse_otp(bad).unwrap_err(),
            TotpError::InvalidBase32,
            "{bad}"
        );
    }
}

#[test]
fn empty_input_is_an_empty_secret() {
    for bad in ["", "   ", "\t\r\n"] {
        assert_eq!(parse_otp(bad).unwrap_err(), TotpError::EmptySecret, "{bad}");
    }
}

#[test]
fn uri_scheme_and_type_are_validated() {
    assert_eq!(
        parse_otp("https://totp/x?secret=MZXW6").unwrap_err(),
        TotpError::UnsupportedScheme
    );
    assert_eq!(
        parse_otp("otpauth://steam/x?secret=MZXW6").unwrap_err(),
        TotpError::UnsupportedOtpType
    );
    assert_eq!(
        parse_otp("otpauth:///x?secret=MZXW6").unwrap_err(),
        TotpError::UnsupportedOtpType
    );
}

#[test]
fn invalid_uri_is_rejected() {
    assert_eq!(
        parse_otp("otpauth://totp:99999/x?secret=MZXW6").unwrap_err(),
        TotpError::InvalidUri
    );
}

#[test]
fn algorithm_digits_and_period_are_validated() {
    assert_eq!(
        parse_otp("otpauth://totp/x?secret=MZXW6&algorithm=MD5").unwrap_err(),
        TotpError::UnsupportedAlgorithm
    );
    assert_eq!(
        parse_otp("otpauth://totp/x?secret=MZXW6&digits=5").unwrap_err(),
        TotpError::InvalidDigits(5)
    );
    assert_eq!(
        parse_otp("otpauth://totp/x?secret=MZXW6&digits=9").unwrap_err(),
        TotpError::InvalidDigits(9)
    );
    assert_eq!(
        parse_otp("otpauth://totp/x?secret=MZXW6&digits=abc").unwrap_err(),
        TotpError::InvalidDigits(0)
    );
    assert_eq!(
        parse_otp("otpauth://totp/x?secret=MZXW6&period=0").unwrap_err(),
        TotpError::InvalidPeriod(0)
    );
    assert_eq!(
        parse_otp("otpauth://totp/x?secret=MZXW6&period=abc").unwrap_err(),
        TotpError::InvalidPeriod(0)
    );
}

#[test]
fn hotp_counter_is_validated() {
    assert_eq!(
        parse_otp("otpauth://hotp/x?secret=MZXW6").unwrap_err(),
        TotpError::InvalidCounter
    );
    assert_eq!(
        parse_otp("otpauth://hotp/x?secret=MZXW6&counter=abc").unwrap_err(),
        TotpError::InvalidCounter
    );
    assert_eq!(
        parse_otp("otpauth://hotp/x?secret=MZXW6&counter=-1").unwrap_err(),
        TotpError::InvalidCounter
    );
}

#[test]
fn missing_secret_on_a_uri_is_an_empty_secret() {
    assert_eq!(
        parse_otp("otpauth://totp/x?digits=6").unwrap_err(),
        TotpError::EmptySecret
    );
}

#[test]
fn totp_at_rejects_hotp_configurations() {
    let config =
        OtpConfig::hotp(SecretVec::from_slice(SHA1_SEED), OtpAlgorithm::Sha1, 6, 0).unwrap();
    assert_eq!(totp_at(&config, 59).unwrap_err(), TotpError::NotTotp);
}

#[test]
fn hotp_rejects_empty_secrets_and_bad_digits() {
    assert_eq!(
        hotp(&[], 0, OtpAlgorithm::Sha1, 6).unwrap_err(),
        TotpError::EmptySecret
    );
    assert_eq!(
        hotp(HOTP_SECRET, 0, OtpAlgorithm::Sha1, 5).unwrap_err(),
        TotpError::InvalidDigits(5)
    );
    assert_eq!(
        hotp(HOTP_SECRET, 0, OtpAlgorithm::Sha1, 9).unwrap_err(),
        TotpError::InvalidDigits(9)
    );
}

#[test]
fn constructors_validate_secret_digits_and_period() {
    assert_eq!(
        OtpConfig::totp(SecretVec::from_slice(&[]), OtpAlgorithm::Sha1, 6, 30).unwrap_err(),
        TotpError::EmptySecret
    );
    assert_eq!(
        OtpConfig::hotp(SecretVec::from_slice(HOTP_SECRET), OtpAlgorithm::Sha1, 5, 0).unwrap_err(),
        TotpError::InvalidDigits(5)
    );
    assert_eq!(
        OtpConfig::totp(SecretVec::from_slice(HOTP_SECRET), OtpAlgorithm::Sha1, 8, 0).unwrap_err(),
        TotpError::InvalidPeriod(0)
    );
}

#[test]
fn next_if_expiring_returns_the_current_code_until_the_threshold() {
    let config = totp_config(SHA1_SEED, OtpAlgorithm::Sha1);

    // 30 seconds remain at t=60, which is not below a 10-second threshold.
    let current = totp_at(&config, 60).unwrap();
    assert_eq!(current.remaining_secs, 30);
    assert_eq!(totp_next_if_expiring(&config, 60, 10).unwrap(), current);

    // Exactly at the threshold the current code is still returned.
    assert_eq!(totp_next_if_expiring(&config, 60, 30).unwrap(), current);
}

#[test]
fn next_if_expiring_returns_the_next_code_below_the_threshold() {
    let config = totp_config(SHA1_SEED, OtpAlgorithm::Sha1);

    // 15 seconds remain at t=75, which is below a 20-second threshold.
    let current = totp_at(&config, 75).unwrap();
    assert_eq!(current.remaining_secs, 15);
    let next = totp_next_if_expiring(&config, 75, 20).unwrap();
    assert_eq!(next.valid_from_secs, 90);
    assert_eq!(next.valid_until_secs, 120);
    assert_eq!(next, totp_at(&config, 90).unwrap());
    assert_ne!(next.code, current.code);
}

#[test]
fn debug_output_never_reveals_secrets_or_codes() {
    let config = parse_otp("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP").unwrap();
    let debug = format!("{config:?}");
    assert_eq!(debug, "OtpConfig { .. }");
    assert!(!debug.contains("JBSWY3DPEHPK3PXP"));

    let code = totp_at(&config, 59).unwrap();
    let debug = format!("{code:?}");
    assert_eq!(debug, "TotpCode { .. }");
    assert!(!debug.contains(code.code.expose()));
}

#[test]
fn errors_never_quote_the_invalid_input() {
    for bad in ["0189", "!!!not base32!!!", "MZ=XW6==="] {
        let err = parse_otp(bad).unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(!text.contains(bad), "{text} leaked {bad}");
    }
    let err = parse_otp("otpauth://totp/x?secret=SECRET0189").unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(!text.contains("SECRET0189"));
}

#[test]
fn next_if_expiring_does_not_overflow_at_u64_max() {
    let config = totp_config(SHA1_SEED, OtpAlgorithm::Sha1);
    let current = totp_at(&config, u64::MAX).unwrap();
    let result = totp_next_if_expiring(&config, u64::MAX, 30).unwrap();
    assert_eq!(result, current);
}
