use std::{fmt, str::FromStr};

use crate::{Error, Result, Revision, Seen};

const PREFIX: &str = "sha256:";
/// 128 bits. Finding another registry with the same code is infeasible.
const HEX_DIGITS: usize = 32;

/// Names one registry revision, so that a new machine knows where to start.
///
/// An existing identity shows it as a short code, such as `7-3f2a...`. It is not
/// secret, but it must reach the new machine by a route an attacker cannot alter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    revision: Revision,
    digest: String,
}

impl Anchor {
    pub(crate) fn new(seen: &Seen) -> Self {
        let digest = seen.hash.strip_prefix(PREFIX).unwrap_or(&seen.hash);
        Self {
            revision: seen.revision,
            digest: digest.chars().take(HEX_DIGITS).collect(),
        }
    }

    pub fn revision(&self) -> Revision {
        self.revision
    }

    pub(crate) fn matches(&self, seen: &Seen) -> bool {
        *self == Self::new(seen)
    }
}

impl fmt::Display for Anchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.revision, self.digest)
    }
}

impl FromStr for Anchor {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let parse = || {
            let (revision, digest) = value.trim().split_once('-')?;
            let digest = digest.to_ascii_lowercase();
            if digest.len() != HEX_DIGITS || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(Self {
                revision: revision.parse::<u32>().ok()?.try_into().ok()?,
                digest,
            })
        };
        parse().ok_or(Error::InvalidAnchor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256;

    #[test]
    fn codes_round_trip_and_must_be_complete() {
        let seen = Seen {
            revision: Revision::FIRST,
            hash: sha256(b"registry"),
        };
        let anchor = Anchor::new(&seen);
        let code = anchor.to_string();
        assert_eq!(code.parse::<Anchor>().unwrap(), anchor);
        assert!(anchor.matches(&seen));
        assert!(!anchor.matches(&Seen {
            hash: sha256(b"other"),
            ..seen
        }));
        // A shortened code would match far more registries.
        for bad in [
            "",
            "1-",
            "1",
            &code[..code.len() - 1],
            &format!("{code}0"),
            "0-00",
        ] {
            assert!(bad.parse::<Anchor>().is_err(), "{bad:?}");
        }
    }
}
