//! Secret-carrying field types shared by all vault models.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Implement `Debug` as the bare type name, so logging a model never prints
/// vault contents, including non-secret ones such as usernames and addresses.
macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {
        $(
            impl ::std::fmt::Debug for $name {
                fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                    f.debug_struct(stringify!($name)).finish_non_exhaustive()
                }
            }
        )+
    };
}
pub(crate) use redacted_debug;

/// Secret text that is wiped on drop, redacts `Debug`, has no `Display`, and
/// compares in constant time for equal lengths.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Take ownership of `value`.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self { inner: value }
    }

    /// Borrow the secret text explicitly.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.inner
    }

    /// Returns `true` if the text is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_bytes().ct_eq(other.inner.as_bytes()))
    }
}

impl Eq for SecretString {}

redacted_debug!(SecretString, SecretValue, Extra);

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.inner)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = SecretString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<SecretString, E> {
                Ok(SecretString::from(v))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<SecretString, E> {
                Ok(SecretString::new(v))
            }
        }

        deserializer.deserialize_string(Visitor)
    }
}

fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(map) => wipe_map(map),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn wipe_map(map: &mut Map<String, Value>) {
    for (mut key, mut value) in std::mem::take(map) {
        key.zeroize();
        wipe(&mut value);
    }
}

/// JSON of a kind this build does not know, kept verbatim. Its strings are
/// treated as secret: wiped on drop and never printed.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretValue(Value);

impl Drop for SecretValue {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Fields written by a newer version, kept so that editing a record with an
/// older client does not delete them. Use as
/// `#[serde(flatten)] pub extra: Extra` on every model struct.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Extra(Map<String, Value>);

impl Extra {
    /// Returns `true` if the record had no unknown fields.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for Extra {
    fn drop(&mut self) {
        wipe_map(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::{DomainError, codec};

    #[derive(Clone, PartialEq, Serialize, Deserialize)]
    struct Sample {
        schema_version: u32,
        password: SecretString,
        #[serde(flatten)]
        extra: Extra,
    }
    redacted_debug!(Sample);

    #[test]
    fn unknown_fields_survive_a_round_trip_and_are_never_printed() {
        let json = br#"{"schema_version":1,"password":"p\"w\u00e9","future":{"a":["hunter2",1.5,null,true]},"big":18446744073709551615}"#;
        let sample: Sample = codec::from_json(json, 1).unwrap();
        assert_eq!(sample.password.expose(), "p\"w\u{e9}");
        assert!(!sample.extra.is_empty());

        let encoded = codec::to_json(&sample).unwrap();
        let before: Value = serde_json::from_slice(json).unwrap();
        let after: Value = serde_json::from_slice(encoded.expose()).unwrap();
        assert_eq!(before, after);

        assert_eq!(format!("{sample:?}"), "Sample { .. }");
        assert_eq!(format!("{:?}", sample.extra), "Extra { .. }");
        assert_eq!(format!("{:?}", sample.password), "SecretString { .. }");
        let unknown: SecretValue = serde_json::from_slice(json).unwrap();
        assert_eq!(format!("{unknown:?}"), "SecretValue { .. }");
    }

    #[test]
    fn decode_errors_never_quote_the_input() {
        for json in [
            r#"{"schema_version":1,"password":["hunter2"]}"#,
            r#"{"schema_version":"hunter2","password":"x"}"#,
            r#"{"schema_version":1,"password":"hunter2"} hunter2"#,
            r#"{"password":"hunter2"}"#,
            r#""hunter2""#,
            "",
        ] {
            let err = codec::from_json::<Sample>(json.as_bytes(), 1).unwrap_err();
            assert_eq!(err, DomainError::MalformedRecord);
            assert!(!format!("{err} {err:?}").contains("hunter2"));
        }
    }

    #[test]
    fn schema_version_is_checked_before_the_rest_of_the_record() {
        for v in [0, 2, u32::MAX] {
            let json = format!(r#"{{"schema_version":{v},"password":{{"new":"shape"}}}}"#);
            assert_eq!(
                codec::from_json::<Sample>(json.as_bytes(), 1).unwrap_err(),
                DomainError::UnsupportedSchemaVersion(v)
            );
        }
    }

    #[test]
    fn wiping_clears_nested_values() {
        let mut value: Value = serde_json::json!({"a": ["s1", {"b": "s2"}], "c": "s3"});
        wipe(&mut value);
        assert_eq!(value, serde_json::json!({}));
        let mut list = serde_json::json!(["s1", ["s2"], 7]);
        wipe(&mut list);
        assert_eq!(list, serde_json::json!(["", [""], 7]));
    }
}
