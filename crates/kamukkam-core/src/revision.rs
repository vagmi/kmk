use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{BundleName, Error};

const DIGITS: usize = 8;
const EXTENSION: &str = ".age";

/// The number of one immutable version of a bundle or the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct Revision(u32);

impl Revision {
    pub const FIRST: Self = Self(1);
    pub const MAX: Self = Self(99_999_999);

    pub fn get(self) -> u32 {
        self.0
    }

    pub(crate) fn next(self) -> Option<Self> {
        (self < Self::MAX).then(|| Self(self.0 + 1))
    }

    pub(crate) fn previous(self) -> Option<Self> {
        (self > Self::FIRST).then(|| Self(self.0 - 1))
    }

    /// Fixed width, so that listing order is revision order.
    pub(crate) fn file_name(self) -> String {
        format!("{:0DIGITS$}{EXTENSION}", self.0)
    }

    pub(crate) fn from_file_name(name: &str) -> Option<Self> {
        let digits = name.strip_suffix(EXTENSION)?;
        if digits.len() != DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u32>().ok()?.try_into().ok()
    }
}

impl TryFrom<u32> for Revision {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self, Error> {
        if (Self::FIRST.0..=Self::MAX.0).contains(&value) {
            Ok(Self(value))
        } else {
            Err(Error::InvalidRevision(value.to_string()))
        }
    }
}

impl From<Revision> for u32 {
    fn from(revision: Revision) -> u32 {
        revision.0
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A sequence of revisions: the registry, or one bundle.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stream {
    Registry,
    Bundle(BundleName),
}

impl fmt::Display for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registry => f.write_str("registry"),
            Self::Bundle(name) => write!(f, "bundles/{name}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_round_trip_and_sort() {
        let nine = Revision(9);
        let ten = nine.next().unwrap();
        assert_eq!(ten.file_name(), "00000010.age");
        assert!(nine.file_name() < ten.file_name());
        assert_eq!(Revision::from_file_name("00000010.age"), Some(ten));
    }

    #[test]
    fn other_file_names_are_ignored() {
        for name in [
            "10.age",
            "00000000.age",
            "000000010.age",
            "+0000010.age",
            "00000010",
            "00000010.sig",
        ] {
            assert_eq!(Revision::from_file_name(name), None, "{name}");
        }
    }

    #[test]
    fn revisions_do_not_overflow() {
        assert_eq!(Revision::MAX.next(), None);
        assert_eq!(Revision::FIRST.previous(), None);
    }
}
