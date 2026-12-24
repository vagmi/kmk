use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};

use crate::{
    BundleName, Error, Fingerprint, KeyName, Label, PublicKey, Result, Revision, SecretValue,
    Stream,
};

/// The payload format this version reads and writes.
///
/// Unknown fields are rejected, because rewriting a payload would silently drop
/// them. Any change to the fields therefore needs a new format number.
pub const FORMAT: u32 = 1;

pub type Secrets = BTreeMap<KeyName, SecretValue>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Bundle,
    Registry,
}

/// Who a revision was encrypted to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientRef {
    pub label: Label,
    pub fingerprint: Fingerprint,
}

/// One decrypted revision of a bundle.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub(crate) format: u32,
    pub(crate) kind: Kind,
    pub bundle: BundleName,
    pub revision: Revision,
    pub updated_at: DateTime<Utc>,
    /// Informational only. Nothing proves who wrote a revision.
    pub updated_by: Label,
    pub restored_from: Option<Revision>,
    pub recipients: BTreeSet<RecipientRef>,
    pub secrets: Secrets,
}

/// One decrypted revision of the registry.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub(crate) format: u32,
    pub(crate) kind: Kind,
    pub revision: Revision,
    pub updated_at: DateTime<Utc>,
    pub updated_by: Label,
    pub identities: BTreeMap<Label, IdentityEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEntry {
    pub public_key: PublicKey,
    pub scope: Scope,
    pub status: IdentityStatus,
    pub added_by: Label,
    pub added_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityStatus {
    Active,
    Revoked,
}

/// The bundles an identity can decrypt: `"*"`, or a list of names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    Bundles(BTreeSet<BundleName>),
}

impl Scope {
    pub fn includes(&self, bundle: &BundleName) -> bool {
        match self {
            Self::All => true,
            Self::Bundles(names) => names.contains(bundle),
        }
    }
}

impl Serialize for Scope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::All => serializer.serialize_str("*"),
            Self::Bundles(names) => names.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        enum Star {
            #[serde(rename = "*")]
            All,
        }
        #[derive(Deserialize)]
        #[serde(untagged, expecting = "expected \"*\" or a list of bundle names")]
        enum Raw {
            All(Star),
            Bundles(BTreeSet<BundleName>),
        }
        Ok(match Raw::deserialize(deserializer)? {
            Raw::All(Star::All) => Self::All,
            Raw::Bundles(names) => Self::Bundles(names),
        })
    }
}

impl Registry {
    pub fn active(&self) -> impl Iterator<Item = (&Label, &IdentityEntry)> {
        self.identities
            .iter()
            .filter(|(_, entry)| entry.status == IdentityStatus::Active)
    }

    /// The active identities whose scope includes `bundle`.
    pub fn recipients_of(&self, bundle: &BundleName) -> BTreeMap<Label, PublicKey> {
        self.active()
            .filter(|(_, entry)| entry.scope.includes(bundle))
            .map(|(label, entry)| (label.clone(), entry.public_key.clone()))
            .collect()
    }

    pub(crate) fn find_active(&self, key: &PublicKey) -> Result<(&Label, &IdentityEntry)> {
        self.active()
            .find(|(_, entry)| entry.public_key == *key)
            .ok_or(Error::NotActive)
    }

    /// Rules that hold for every registry, whatever the change was.
    pub(crate) fn check(&self) -> std::result::Result<(), String> {
        let mut keys = BTreeSet::new();
        for (label, entry) in &self.identities {
            if !keys.insert(entry.public_key.as_str()) {
                return Err(format!("{label} reuses the public key of another identity"));
            }
        }
        if !self.active().any(|(_, entry)| entry.scope == Scope::All) {
            return Err("at least one active identity must have scope *".to_owned());
        }
        Ok(())
    }

    /// Labels are never reused, and revoking is permanent.
    pub(crate) fn check_follows(
        &self,
        old: &BTreeMap<Label, IdentityEntry>,
    ) -> std::result::Result<(), String> {
        for (label, before) in old {
            let Some(after) = self.identities.get(label) else {
                return Err(format!("{label} cannot be deleted, only revoked"));
            };
            if after.public_key != before.public_key {
                return Err(format!("the public key of {label} cannot change"));
            }
            if before.status == IdentityStatus::Revoked && after.status == IdentityStatus::Active {
                return Err(format!("{label} was revoked and cannot be reactivated"));
            }
        }
        Ok(())
    }
}

/// A payload that knows which path it belongs to.
pub(crate) trait Payload: Serialize + DeserializeOwned {
    fn kind(&self) -> Kind;
    fn stream(&self) -> Stream;
    fn revision(&self) -> Revision;
    fn check(&self) -> std::result::Result<(), String>;
}

impl Payload for Bundle {
    fn kind(&self) -> Kind {
        self.kind
    }
    fn stream(&self) -> Stream {
        Stream::Bundle(self.bundle.clone())
    }
    fn revision(&self) -> Revision {
        self.revision
    }
    fn check(&self) -> std::result::Result<(), String> {
        Ok(())
    }
}

impl Payload for Registry {
    fn kind(&self) -> Kind {
        self.kind
    }
    fn stream(&self) -> Stream {
        Stream::Registry
    }
    fn revision(&self) -> Revision {
        self.revision
    }
    fn check(&self) -> std::result::Result<(), String> {
        Registry::check(self)
    }
}

/// Parses a decrypted payload and checks that it belongs at this path.
///
/// This is what stops an old revision or another bundle from being copied to a
/// new path and accepted.
pub(crate) fn parse<T: Payload>(stream: &Stream, revision: Revision, json: &[u8]) -> Result<T> {
    #[derive(Deserialize)]
    struct Header {
        format: u32,
        kind: Kind,
    }

    let corrupt = |reason: String| Error::Corrupt {
        stream: stream.clone(),
        revision,
        reason,
    };
    // serde_json messages can quote the input, which here holds secrets.
    let syntax = |e: serde_json::Error| {
        corrupt(format!(
            "unexpected content at line {} column {}",
            e.line(),
            e.column()
        ))
    };

    let header: Header = serde_json::from_slice(json).map_err(syntax)?;
    if header.format != FORMAT {
        return Err(Error::UnsupportedFormat {
            stream: stream.clone(),
            revision,
            format: header.format,
        });
    }
    let expected = match stream {
        Stream::Registry => Kind::Registry,
        Stream::Bundle(_) => Kind::Bundle,
    };
    let misplaced = |found: String| Error::Misplaced {
        stream: stream.clone(),
        revision,
        found,
    };
    if header.kind != expected {
        return Err(misplaced(format!("a {:?}", header.kind).to_lowercase()));
    }
    let payload: T = serde_json::from_slice(json).map_err(syntax)?;
    if payload.kind() != expected || payload.stream() != *stream || payload.revision() != revision {
        return Err(misplaced(format!(
            "{} revision {}",
            payload.stream(),
            payload.revision()
        )));
    }
    payload.check().map_err(corrupt)?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_format() {
        let all: Scope = serde_json::from_str("\"*\"").unwrap();
        assert_eq!(all, Scope::All);
        let some: Scope = serde_json::from_str("[\"myapp\"]").unwrap();
        assert!(some.includes(&"myapp".parse().unwrap()));
        assert!(!some.includes(&"other".parse().unwrap()));
        assert_eq!(serde_json::to_string(&all).unwrap(), "\"*\"");
        assert_eq!(serde_json::to_string(&some).unwrap(), "[\"myapp\"]");
        // A name that looks like a wildcard must not become one.
        for bad in ["\"myapp\"", "[\"*\"]", "null", "true"] {
            assert!(serde_json::from_str::<Scope>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_formats_and_fields_are_rejected_without_leaking() {
        let stream = Stream::Bundle("myapp".parse().unwrap());
        let future = br#"{"format":2,"kind":"bundle","new":true}"#;
        assert!(matches!(
            parse::<Bundle>(&stream, Revision::FIRST, future),
            Err(Error::UnsupportedFormat { format: 2, .. })
        ));
        let extra = br#"{"format":1,"kind":"bundle","hunter2":true}"#;
        let error = parse::<Bundle>(&stream, Revision::FIRST, extra).unwrap_err();
        assert!(matches!(error, Error::Corrupt { .. }));
        assert!(!error.to_string().contains("hunter2"));
    }
}
