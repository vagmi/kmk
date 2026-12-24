use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::Error;

const MAX_LEN: usize = 63;

fn valid(value: &str, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    let bytes = value.as_bytes();
    bytes.len() <= MAX_LEN
        && bytes.first().is_some_and(|b| first(*b))
        && bytes[1..].iter().all(|b| rest(*b))
}

fn lower(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

macro_rules! name {
    ($(#[$doc:meta])* $type:ident, $kind:literal, $expected:literal, $first:expr, $rest:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $type(String);

        impl $type {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $type {
            type Error = Error;

            fn try_from(value: String) -> Result<Self, Error> {
                if valid(&value, $first, $rest) {
                    Ok(Self(value))
                } else {
                    Err(Error::InvalidName { kind: $kind, value, expected: $expected })
                }
            }
        }

        impl FromStr for $type {
            type Err = Error;

            fn from_str(value: &str) -> Result<Self, Error> {
                value.to_owned().try_into()
            }
        }

        impl From<$type> for String {
            fn from(name: $type) -> String {
                name.0
            }
        }

        impl fmt::Display for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

// Names never contain dots, slashes or shell metacharacters. They are used in
// object paths, in Podman secret names (`bundle.key`) and in shell commands.
name!(
    /// The name of a bundle.
    BundleName,
    "bundle",
    "[a-z0-9][a-z0-9_-]{0,62}",
    lower,
    |b| lower(b) || b == b'_' || b == b'-'
);
name!(
    /// The name of one secret within a bundle.
    KeyName,
    "key",
    "[A-Za-z0-9_][A-Za-z0-9_-]{0,62}",
    |b| b.is_ascii_alphanumeric() || b == b'_',
    |b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
);
name!(
    /// The label of an identity.
    Label,
    "identity",
    "[a-z0-9][a-z0-9_-]{0,62}",
    lower,
    |b| lower(b) || b == b'_' || b == b'-'
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_restricted() {
        for good in ["a", "0", "my-app_2", &"a".repeat(63)] {
            assert!(good.parse::<BundleName>().is_ok(), "{good}");
            assert!(good.parse::<Label>().is_ok(), "{good}");
        }
        for bad in [
            "",
            "-a",
            "_a",
            "A",
            "a.b",
            "a/b",
            "..",
            "a b",
            "a'b",
            "a$b",
            "a\n",
            "é",
            &"a".repeat(64),
        ] {
            assert!(bad.parse::<BundleName>().is_err(), "{bad:?}");
            assert!(bad.parse::<Label>().is_err(), "{bad:?}");
        }
        for good in ["DB_PASSWORD", "_x", "tls-key"] {
            assert!(good.parse::<KeyName>().is_ok(), "{good}");
        }
        for bad in ["", "-x", "a.b", "a/b", "a=b", "a;b"] {
            assert!(bad.parse::<KeyName>().is_err(), "{bad:?}");
        }
    }
}
