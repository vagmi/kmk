use std::fmt;

use base64::{Engine, prelude::BASE64_STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Podman rejects secrets of 512,000 bytes or more.
pub const MAX_SECRET_BYTES: usize = 511_999;

/// One secret value. It is wiped on drop and hidden from debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty() || bytes.len() > MAX_SECRET_BYTES {
            return Err(Error::SecretSize {
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([redacted])")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Encoding {
    Utf8,
    Base64,
}

#[derive(Serialize)]
struct EncodedRef<'a> {
    encoding: Encoding,
    value: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Encoded {
    encoding: Encoding,
    value: Zeroizing<String>,
}

impl Serialize for SecretValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(&self.0) {
            Ok(value) => EncodedRef {
                encoding: Encoding::Utf8,
                value,
            }
            .serialize(serializer),
            Err(_) => EncodedRef {
                encoding: Encoding::Base64,
                value: &Zeroizing::new(BASE64_STANDARD.encode(&*self.0)),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut encoded = Encoded::deserialize(deserializer)?;
        let bytes = match encoded.encoding {
            Encoding::Utf8 => std::mem::take(&mut *encoded.value).into_bytes(),
            // The decoder's message can quote input bytes, so it is not passed on.
            Encoding::Base64 => BASE64_STANDARD
                .decode(encoded.value.as_bytes())
                .map_err(|_| D::Error::custom("secret is not valid base64"))?,
        };
        Self::new(bytes).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_round_trip_exactly() {
        for bytes in [
            b"plain".to_vec(),
            b"trailing newline\n".to_vec(),
            b"quotes \" and \\ and \0 nul".to_vec(),
            "தமிழ்".as_bytes().to_vec(),
            vec![0xff, 0x00, 0xfe],
        ] {
            let value = SecretValue::new(bytes.clone()).unwrap();
            let json = serde_json::to_string(&value).unwrap();
            let back: SecretValue = serde_json::from_str(&json).unwrap();
            assert_eq!(back.expose(), bytes, "{json}");
        }
    }

    #[test]
    fn size_limits() {
        assert!(SecretValue::new(vec![]).is_err());
        assert!(SecretValue::new(vec![0; MAX_SECRET_BYTES]).is_ok());
        assert!(SecretValue::new(vec![0; MAX_SECRET_BYTES + 1]).is_err());
    }

    #[test]
    fn debug_is_redacted() {
        let value = SecretValue::new(b"hunter2".to_vec()).unwrap();
        assert!(!format!("{value:?}").contains("hunter2"));
    }
}
