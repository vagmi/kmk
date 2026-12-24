use std::{fmt, io::Write, iter, str::FromStr};

use age::secrecy::{ExposeSecret, SecretString};
use base64::{Engine, prelude::BASE64_STANDARD};
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Changing this changes every identity's signing key.
const SIGNING_KEY_CONTEXT: &[u8] = b"kamukkam ed25519 signing key v1";
/// Keeps these signatures from being valid for anything else.
const SIGNATURE_CONTEXT: &[u8] = b"kamukkam signed payload v1\n";
const ED25519: &str = "ed25519:";

/// A private key. It never leaves the machine that generated it.
///
/// The signing key is derived from the age key, so that there is one secret to
/// store and back up, in a file that the standard age tools can also use.
#[derive(Clone)]
pub struct IdentityKey {
    age: age::pq::Identity,
    signing: ed25519_dalek::SigningKey,
}

impl IdentityKey {
    pub fn generate() -> Self {
        Self::from_age(age::pq::Identity::generate())
    }

    fn from_age(age: age::pq::Identity) -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(None, age.to_string().expose_secret().as_bytes())
            .expand(SIGNING_KEY_CONTEXT, &mut *seed)
            .expect("32 bytes is a valid output length");
        Self {
            age,
            signing: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            encryption: PublicKey(self.age.to_public().to_string()),
            signing: VerifyingKey(self.signing.verifying_key()),
        }
    }

    /// The `AGE-SECRET-KEY-PQ-1...` form, for saving to a key file.
    pub fn to_secret_string(&self) -> SecretString {
        self.age.to_string()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.signing.sign(&with_context(message)))
    }
}

fn with_context(message: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([SIGNATURE_CONTEXT, message].concat())
}

impl FromStr for IdentityKey {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        value
            .trim()
            .parse()
            .map(Self::from_age)
            .map_err(Error::InvalidKey)
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityKey({})", self.public().fingerprint())
    }
}

/// The public half of an identity: what others need to add it.
///
/// Its text form has the encryption key on one line and the signing key on the
/// next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    pub encryption: PublicKey,
    pub signing: VerifyingKey,
}

impl PublicIdentity {
    /// Covers both keys, so comparing it confirms the whole identity.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(sha256(self.to_string().as_bytes()))
    }
}

impl fmt::Display for PublicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}\n{}", self.encryption, self.signing)
    }
}

impl FromStr for PublicIdentity {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let mut lines = value.split_whitespace();
        match (lines.next(), lines.next(), lines.next()) {
            (Some(encryption), Some(signing), None) => Ok(Self {
                encryption: encryption.parse()?,
                signing: signing.parse()?,
            }),
            _ => Err(Error::InvalidKey(
                "expected an encryption key and a signing key",
            )),
        }
    }
}

/// An `ed25519:...` key for checking signatures.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl VerifyingKey {
    pub(crate) fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        self.0
            .verify_strict(&with_context(message), &signature.0)
            .is_ok()
    }
}

impl FromStr for VerifyingKey {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let bytes = decode_ed25519(value).ok_or(Error::InvalidKey("invalid signing key"))?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| Error::InvalidKey("invalid signing key"))?;
        if key.is_weak() {
            return Err(Error::InvalidKey("weak signing key"));
        }
        Ok(Self(key))
    }
}

impl TryFrom<String> for VerifyingKey {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<VerifyingKey> for String {
    fn from(key: VerifyingKey) -> String {
        key.to_string()
    }
}

impl fmt::Display for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ED25519}{}", BASE64_STANDARD.encode(self.0.as_bytes()))
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({self})")
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Signature(ed25519_dalek::Signature);

impl TryFrom<String> for Signature {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        decode_ed25519(&value)
            .map(|bytes| Self(ed25519_dalek::Signature::from_bytes(&bytes)))
            .ok_or(Error::InvalidKey("invalid signature"))
    }
}

impl From<Signature> for String {
    fn from(signature: Signature) -> String {
        format!(
            "{ED25519}{}",
            BASE64_STANDARD.encode(signature.0.to_bytes())
        )
    }
}

fn decode_ed25519<const N: usize>(value: &str) -> Option<[u8; N]> {
    let bytes = BASE64_STANDARD.decode(value.strip_prefix(ED25519)?).ok()?;
    bytes.try_into().ok()
}

/// A validated `age1pq1...` public key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey(String);

impl PublicKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PublicKey {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let key: age::pq::Recipient = value.trim().parse().map_err(Error::InvalidKey)?;
        // Re-encoding gives every key exactly one form, and so one fingerprint.
        Ok(Self(key.to_string()))
    }
}

impl From<PublicKey> for String {
    fn from(key: PublicKey) -> String {
        key.0
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", sha256(self.0.as_bytes()))
    }
}

/// `sha256:` followed by the hash of a public identity.
///
/// Any text can be parsed. One that is not a real fingerprint matches nothing.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Fingerprint(String);

impl From<String> for Fingerprint {
    fn from(value: String) -> Self {
        Self(value.trim().to_ascii_lowercase())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    use fmt::Write;
    let mut out = String::from("sha256:");
    for byte in Sha256::digest(bytes) {
        write!(out, "{byte:02x}").expect("writing to a string cannot fail");
    }
    out
}

pub(crate) fn encrypt<'a>(
    recipients: impl IntoIterator<Item = &'a PublicKey>,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let recipients = recipients
        .into_iter()
        .map(|key| key.0.parse().map_err(Error::InvalidKey))
        .collect::<Result<Vec<age::pq::Recipient>>>()?;
    let encryptor =
        age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))?;
    let mut ciphertext = Vec::with_capacity(plaintext.len() + 2048 * recipients.len());
    let write = |out: &mut Vec<u8>| -> std::io::Result<()> {
        let mut writer = encryptor.wrap_output(out)?;
        writer.write_all(plaintext)?;
        writer.finish()?;
        Ok(())
    };
    write(&mut ciphertext).map_err(age::EncryptError::Io)?;
    Ok(ciphertext)
}

pub(crate) fn decrypt(
    key: &IdentityKey,
    ciphertext: &[u8],
) -> std::result::Result<Zeroizing<Vec<u8>>, age::DecryptError> {
    let decryptor = age::Decryptor::new_buffered(ciphertext)?;
    let mut reader = decryptor.decrypt(iter::once(&key.age as &dyn age::Identity))?;
    // Reserving up front avoids leaving copies behind as the buffer grows.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    std::io::Read::read_to_end(&mut reader, &mut plaintext)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_recipient_can_decrypt_and_others_cannot() {
        let (a, b, c) = (
            IdentityKey::generate(),
            IdentityKey::generate(),
            IdentityKey::generate(),
        );
        let ciphertext =
            encrypt([&a.public().encryption, &b.public().encryption], b"hello").unwrap();
        assert_eq!(&**decrypt(&a, &ciphertext).unwrap(), b"hello");
        assert_eq!(&**decrypt(&b, &ciphertext).unwrap(), b"hello");
        assert!(matches!(
            decrypt(&c, &ciphertext),
            Err(age::DecryptError::NoMatchingKeys)
        ));
    }

    #[test]
    fn altered_ciphertext_is_rejected() {
        let key = IdentityKey::generate();
        let good = encrypt([&key.public().encryption], b"hello").unwrap();
        for index in [0, good.len() / 2, good.len() - 1] {
            let mut bad = good.clone();
            bad[index] ^= 1;
            assert!(decrypt(&key, &bad).is_err(), "byte {index}");
        }
        assert!(decrypt(&key, &good[..good.len() - 1]).is_err());
    }

    #[test]
    fn keys_round_trip_as_text() {
        let key = IdentityKey::generate();
        let saved = key.to_secret_string();
        assert!(saved.expose_secret().starts_with("AGE-SECRET-KEY-PQ-1"));
        let loaded: IdentityKey = format!("{}\n", saved.expose_secret()).parse().unwrap();
        assert_eq!(loaded.public(), key.public());

        let public = key.public();
        assert!(public.encryption.as_str().starts_with("age1pq1"));
        assert_eq!(
            format!(" {public}\n")
                .parse::<PublicIdentity>()
                .unwrap()
                .fingerprint(),
            public.fingerprint()
        );
        assert!("age1notakey".parse::<PublicKey>().is_err());
        assert!(!format!("{key:?}").contains("SECRET"));
    }

    #[test]
    fn at_least_one_recipient_is_required() {
        assert!(encrypt([], b"hello").is_err());
    }

    /// If this fails, existing identities would no longer be able to sign. The
    /// expected value was computed separately, with Python and OpenSSL.
    #[test]
    fn signing_key_derivation_is_stable() {
        let key: IdentityKey =
            "AGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR"
                .parse()
                .unwrap();
        assert_eq!(
            key.public().signing.to_string(),
            "ed25519:rp+zSQ+sLLcyg/0gBzR0yI7zYS4yOltvFLOb1fn9pqs="
        );
    }

    #[test]
    fn signatures_cover_the_message_and_the_signer() {
        let (a, b) = (IdentityKey::generate(), IdentityKey::generate());
        let signature = a.sign(b"message");
        assert!(a.public().signing.verify(b"message", &signature));
        assert!(!a.public().signing.verify(b"massage", &signature));
        assert!(!b.public().signing.verify(b"message", &signature));
        // A bare signature, made without our context, must not count.
        let bare = Signature(a.signing.sign(b"message"));
        assert!(!a.public().signing.verify(b"message", &bare));
    }

    #[test]
    fn weak_and_malformed_signing_keys_are_rejected() {
        // The identity point accepts signatures that anyone can make.
        let mut weak = [0; 32];
        weak[0] = 1;
        let weak = format!("{ED25519}{}", BASE64_STANDARD.encode(weak));
        for bad in [weak.as_str(), "", "ed25519:", "ed25519:AAAA", "rsa:AAAA"] {
            assert!(bad.parse::<VerifyingKey>().is_err(), "{bad:?}");
        }
        let public = IdentityKey::generate().public();
        assert!(
            public
                .encryption
                .as_str()
                .parse::<PublicIdentity>()
                .is_err()
        );
        assert!(
            format!("{public}\nextra")
                .parse::<PublicIdentity>()
                .is_err()
        );
    }
}
