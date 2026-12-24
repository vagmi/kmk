use std::{fmt, io::Write, iter, str::FromStr};

use age::secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// A private key. It never leaves the machine that generated it.
#[derive(Clone)]
pub struct IdentityKey(age::pq::Identity);

impl IdentityKey {
    pub fn generate() -> Self {
        Self(age::pq::Identity::generate())
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.to_public().to_string())
    }

    /// The `AGE-SECRET-KEY-PQ-1...` form, for saving to a key file.
    pub fn to_secret_string(&self) -> SecretString {
        self.0.to_string()
    }
}

impl FromStr for IdentityKey {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        value.trim().parse().map(Self).map_err(Error::InvalidKey)
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityKey({})", self.public().fingerprint())
    }
}

/// A validated `age1pq1...` public key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey(String);

impl PublicKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(sha256(self.0.as_bytes()))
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
        write!(f, "PublicKey({})", self.fingerprint())
    }
}

/// `sha256:` followed by the hash of a public key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Fingerprint(String);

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
    let mut reader = decryptor.decrypt(iter::once(&key.0 as &dyn age::Identity))?;
    // Reserving up front avoids leaving copies behind as the buffer grows.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    std::io::Read::read_to_end(&mut reader, &mut plaintext)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use age::secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn any_recipient_can_decrypt_and_others_cannot() {
        let (a, b, c) = (
            IdentityKey::generate(),
            IdentityKey::generate(),
            IdentityKey::generate(),
        );
        let ciphertext = encrypt([&a.public(), &b.public()], b"hello").unwrap();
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
        let good = encrypt([&key.public()], b"hello").unwrap();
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
        assert!(public.as_str().starts_with("age1pq1"));
        assert_eq!(
            format!(" {public}\n")
                .parse::<PublicKey>()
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
}
