use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};

use zeroize::Zeroizing;

use crate::{
    BundleName, Error, Fingerprint, IdentityKey, KeyName, Label, PublicIdentity, PublicKey, Result,
    Revision, SecretValue, Stream, VerifyingKey,
    crypto::{Signature, sha256},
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

/// A random name for a store, fixed when it is created. It stops a revision
/// signed for one store from being accepted by another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreId(String);

impl StoreId {
    pub(crate) fn random() -> Result<Self> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(Error::Random)?;
        Ok(Self(sha256(&bytes)))
    }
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
    pub store: StoreId,
    pub bundle: BundleName,
    pub revision: Revision,
    pub updated_at: DateTime<Utc>,
    /// The signer.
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
    pub store: StoreId,
    pub revision: Revision,
    pub updated_at: DateTime<Utc>,
    /// The signer.
    pub updated_by: Label,
    pub identities: BTreeMap<Label, IdentityEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEntry {
    pub public_key: PublicKey,
    pub signing_key: VerifyingKey,
    pub scope: Scope,
    pub status: IdentityStatus,
    pub added_by: Label,
    pub added_at: DateTime<Utc>,
    /// For a revoked identity, the newest revision of each bundle at the time.
    /// Its signatures stay valid up to there, so history remains readable.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signed_until: BTreeMap<BundleName, Revision>,
}

impl IdentityEntry {
    pub fn identity(&self) -> PublicIdentity {
        PublicIdentity {
            encryption: self.public_key.clone(),
            signing: self.signing_key,
        }
    }

    fn may_sign(&self, bundle: &BundleName, revision: Revision) -> bool {
        self.scope.includes(bundle)
            && match self.status {
                IdentityStatus::Active => true,
                IdentityStatus::Revoked => self
                    .signed_until
                    .get(bundle)
                    .is_some_and(|last| revision <= *last),
            }
    }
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

    /// Whether every bundle in `other` is also in this scope.
    pub fn covers(&self, other: &Scope) -> bool {
        match (self, other) {
            (Self::All, _) => true,
            (Self::Bundles(_), Self::All) => false,
            (Self::Bundles(mine), Self::Bundles(theirs)) => theirs.is_subset(mine),
        }
    }

    pub(crate) fn union(&self, other: &Scope) -> Scope {
        match (self, other) {
            (Self::Bundles(a), Self::Bundles(b)) => Self::Bundles(a | b),
            _ => Self::All,
        }
    }
}

impl std::str::FromStr for Scope {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim() {
            "*" => Ok(Self::All),
            "" => Err(Error::InvalidScope),
            names => names
                .split(',')
                .map(|name| name.trim().parse())
                .collect::<Result<_>>()
                .map(Self::Bundles),
        }
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::All => f.write_str("*"),
            Self::Bundles(names) => {
                let names: Vec<&str> = names.iter().map(BundleName::as_str).collect();
                f.write_str(&names.join(","))
            }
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
    pub fn recipients_of(&self, bundle: &BundleName) -> BTreeMap<Label, PublicIdentity> {
        self.active()
            .filter(|(_, entry)| entry.scope.includes(bundle))
            .map(|(label, entry)| (label.clone(), entry.identity()))
            .collect()
    }

    /// The entry for this identity, if it is active.
    pub fn find_active(&self, key: &PublicIdentity) -> Result<(&Label, &IdentityEntry)> {
        self.active()
            .find(|(_, entry)| entry.identity() == *key)
            .ok_or(Error::NotActive)
    }

    /// Rules that hold for every registry, whatever came before it.
    pub(crate) fn check(&self) -> std::result::Result<(), String> {
        let mut encryption = BTreeSet::new();
        let mut signing = BTreeSet::new();
        for (label, entry) in &self.identities {
            if !encryption.insert(entry.public_key.as_str())
                || !signing.insert(entry.signing_key.to_string())
            {
                return Err(format!(
                    "the key of {label} already belongs to another identity, or to one that was removed"
                ));
            }
        }
        if !self.active().any(|(_, entry)| entry.scope == Scope::All) {
            return Err("at least one active identity must have scope *".to_owned());
        }
        Ok(())
    }

    /// Rules for replacing `old` with this registry.
    ///
    /// Writers and readers both apply these. Readers must, because a peer could
    /// use a modified client. Does not check the signature.
    pub(crate) fn check_follows(&self, old: &Registry) -> std::result::Result<(), String> {
        if self.store != old.store {
            return Err("it belongs to a different store".to_owned());
        }
        let signer = &self.updated_by;
        let authority = match old.identities.get(signer) {
            Some(entry) if entry.status == IdentityStatus::Active => &entry.scope,
            _ => return Err(format!("{signer} was not an active identity")),
        };
        if self
            .identities
            .get(signer)
            .is_none_or(|entry| entry.status != IdentityStatus::Active)
        {
            return Err(format!("{signer} cannot remove itself"));
        }

        for label in old.identities.keys() {
            if !self.identities.contains_key(label) {
                return Err(format!("{label} cannot be deleted, only revoked"));
            }
        }
        for (label, new) in &self.identities {
            let Some(before) = old.identities.get(label) else {
                if new.status != IdentityStatus::Active || !new.signed_until.is_empty() {
                    return Err(format!("{label} must be active when added"));
                }
                if new.added_by != *signer {
                    return Err(format!("{label} was not added by {signer}"));
                }
                if !authority.covers(&new.scope) {
                    return Err(format!("{signer} cannot grant the scope given to {label}"));
                }
                continue;
            };
            if new == before {
                continue;
            }
            if before.status == IdentityStatus::Revoked {
                return Err(format!("{label} was revoked and cannot change"));
            }
            if new.identity() != before.identity() {
                return Err(format!("the keys of {label} cannot change"));
            }
            if new.added_by != before.added_by || new.added_at != before.added_at {
                return Err(format!("the origin of {label} cannot change"));
            }
            match new.status {
                IdentityStatus::Active => {
                    if !new.signed_until.is_empty() {
                        return Err(format!("{label} is active but has a signing limit"));
                    }
                    // Narrowing would invalidate what the identity has signed.
                    if !new.scope.covers(&before.scope) {
                        return Err(format!("the scope of {label} cannot be reduced"));
                    }
                    if !authority.covers(&new.scope) {
                        return Err(format!("{signer} cannot grant the scope given to {label}"));
                    }
                }
                IdentityStatus::Revoked => {
                    if new.scope != before.scope {
                        return Err(format!("the scope of {label} cannot change"));
                    }
                    if !authority.covers(&before.scope) {
                        return Err(format!(
                            "{signer} cannot remove {label}, whose scope is wider"
                        ));
                    }
                }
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

/// A payload with a signature that has not been checked yet.
///
/// The plaintext is a line of JSON holding the signature, then the payload. The
/// signature is inside the encryption, so each revision is still one object and
/// a write is still one step.
pub(crate) struct Signed<T> {
    pub payload: T,
    signature: Signature,
    plaintext: Zeroizing<Vec<u8>>,
    body: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureLine {
    signature: Signature,
}

impl<T> Signed<T> {
    pub fn is_signed_by(&self, key: &VerifyingKey) -> bool {
        key.verify(&self.plaintext[self.body..], &self.signature)
    }
}

pub(crate) fn sign<T: Payload>(payload: &T, key: &IdentityKey) -> Result<Zeroizing<Vec<u8>>> {
    let encode = |e: serde_json::Error| age::EncryptError::Io(e.into());
    let mut body = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *body, payload).map_err(encode)?;
    let line = serde_json::to_vec(&SignatureLine {
        signature: key.sign(&body),
    })
    .map_err(encode)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(line.len() + 1 + body.len()));
    plaintext.extend_from_slice(&line);
    plaintext.push(b'\n');
    plaintext.extend_from_slice(&body);
    Ok(plaintext)
}

impl Bundle {
    pub fn drift(&self, registry: &Registry) -> Drift {
        let wanted = registry.recipients_of(&self.bundle);
        Drift {
            missing: wanted
                .iter()
                .filter(|(_, key)| {
                    let fingerprint = key.fingerprint();
                    !self.recipients.iter().any(|r| r.fingerprint == fingerprint)
                })
                .map(|(label, _)| label.clone())
                .collect(),
            extra: self
                .recipients
                .iter()
                .filter(|r| {
                    !wanted
                        .values()
                        .any(|key| key.fingerprint() == r.fingerprint)
                })
                .map(|r| r.label.clone())
                .collect(),
        }
    }

    /// Checks a bundle's signature, and that its signer was allowed to write it.
    pub(crate) fn check_signer(signed: &Signed<Self>, registry: &Registry) -> Result<()> {
        let bundle = &signed.payload;
        let untrusted = |reason: String| Error::Untrusted {
            stream: bundle.stream(),
            revision: bundle.revision,
            reason,
        };
        if bundle.store != registry.store {
            return Err(untrusted("it belongs to a different store".to_owned()));
        }
        let signer = &bundle.updated_by;
        let entry = registry
            .identities
            .get(signer)
            .ok_or_else(|| untrusted(format!("{signer} is not registered")))?;
        if !signed.is_signed_by(&entry.signing_key) {
            return Err(untrusted(format!("it was not signed by {signer}")));
        }
        if !entry.may_sign(&bundle.bundle, bundle.revision) {
            return Err(untrusted(format!("{signer} was not allowed to write it")));
        }
        Ok(())
    }
}

/// How a bundle's readers differ from what the registry says they should be.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Drift {
    /// Should be able to read the bundle, but cannot yet.
    pub missing: Vec<Label>,
    /// Can still read the bundle, but should not.
    pub extra: Vec<Label>,
}

impl Drift {
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty()
    }
}

/// Parses a decrypted payload and checks that it belongs at this path.
///
/// This is what stops an old revision or another bundle from being copied to a
/// new path and accepted.
pub(crate) fn parse<T: Payload>(
    stream: &Stream,
    revision: Revision,
    plaintext: Zeroizing<Vec<u8>>,
) -> Result<Signed<T>> {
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

    let body = plaintext
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| corrupt("it has no signature".to_owned()))?
        + 1;
    let line: SignatureLine = serde_json::from_slice(&plaintext[..body]).map_err(syntax)?;
    let json = &plaintext[body..];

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
    Ok(Signed {
        payload,
        signature: line.signature,
        plaintext,
        body,
    })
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
        for text in ["*", "myapp", "a,b"] {
            assert_eq!(text.parse::<Scope>().unwrap().to_string(), text);
        }
        for bad in ["", " ", ",", "a,", "a,*", "a b"] {
            assert!(bad.parse::<Scope>().is_err(), "{bad:?}");
        }
        for bad in ["\"myapp\"", "[\"*\"]", "null", "true"] {
            assert!(serde_json::from_str::<Scope>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_formats_and_fields_are_rejected_without_leaking() {
        let stream = Stream::Bundle("myapp".parse().unwrap());
        let error = |body: &str| {
            let line = serde_json::to_string(&SignatureLine {
                signature: IdentityKey::generate().sign(body.as_bytes()),
            })
            .unwrap();
            let text = format!("{line}\n{body}").into_bytes();
            parse::<Bundle>(&stream, Revision::FIRST, Zeroizing::new(text))
                .err()
                .unwrap()
        };
        assert!(matches!(
            error(r#"{"format":2,"kind":"bundle","new":true}"#),
            Error::UnsupportedFormat { format: 2, .. }
        ));
        let extra = error(r#"{"format":1,"kind":"bundle","hunter2":true}"#);
        assert!(matches!(extra, Error::Corrupt { .. }));
        assert!(!extra.to_string().contains("hunter2"));
    }

    #[test]
    fn scope_comparisons() {
        let of =
            |names: &[&str]| Scope::Bundles(names.iter().map(|n| n.parse().unwrap()).collect());
        assert!(Scope::All.covers(&Scope::All));
        assert!(Scope::All.covers(&of(&["a"])));
        assert!(!of(&["a"]).covers(&Scope::All));
        assert!(of(&["a", "b"]).covers(&of(&["a"])));
        assert!(!of(&["a"]).covers(&of(&["a", "b"])));
        assert_eq!(of(&["a"]).union(&of(&["b"])), of(&["a", "b"]));
        assert_eq!(of(&["a"]).union(&Scope::All), Scope::All);
    }
}
