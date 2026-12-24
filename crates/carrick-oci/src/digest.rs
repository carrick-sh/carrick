//! What a blob is called: the SHA-256 of its bytes.
use crate::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    fmt,
    io::{self, Read},
    str::FromStr,
};

const DIGITS: usize = 64;

/// The SHA-256 of a blob. Registries and the store use it as the blob's name.
///
/// There is no other way to a file name in the store than through one of these, and it holds 64 digits and
/// nothing else. So a registry can't send a name that leads out of the store.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Digest(Box<str>);

impl Digest {
    /// The one that a blob of these bytes has.
    pub fn of(bytes: &[u8]) -> Digest {
        let mut all = Hash::default();
        all.add(bytes);
        all.digest()
    }
    /// Its 64 digits, in small letters.
    pub fn hex(&self) -> &str {
        &self.0
    }
    /// From the digits alone.
    pub(crate) fn from_hex(hex: &str) -> Option<Digest> {
        let digits = hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        (hex.len() == DIGITS && digits).then(|| Digest(hex.into()))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.0)
    }
}

impl FromStr for Digest {
    type Err = Error;
    fn from_str(text: &str) -> Result<Digest, Error> {
        let hex = text.strip_prefix("sha256:");
        hex.and_then(Digest::from_hex)
            .ok_or_else(|| Error::BadDigest(crate::error::excerpt(text)))
    }
}

impl TryFrom<String> for Digest {
    type Error = Error;
    fn try_from(text: String) -> Result<Digest, Error> {
        text.parse()
    }
}

impl From<Digest> for String {
    fn from(digest: Digest) -> String {
        digest.to_string()
    }
}

/// The digest of what has come so far.
#[derive(Default)]
pub(crate) struct Hash(Sha256);

impl Hash {
    /// How many bytes are left in there, and their digest.
    pub(crate) fn of(from: &mut dyn Read) -> io::Result<(u64, Digest)> {
        let mut all = Hash::default();
        let size = io::copy(from, &mut all.0)?;
        Ok((size, all.digest()))
    }
    pub(crate) fn add(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    pub(crate) fn digest(self) -> Digest {
        Digest(format!("{:x}", self.0.finalize()).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_is_64_small_digits() {
        // From FIPS 180-4's own example, "abc".
        let abc = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(Digest::of(b"abc").to_string(), abc);
        assert_eq!(abc.parse::<Digest>().unwrap(), Digest::of(b"abc"));
        let hex = abc.strip_prefix("sha256:").unwrap();
        for bad in [
            String::new(),
            "sha256:".into(),
            hex.into(),
            abc.to_uppercase(),
            format!("sha256:{}", hex.to_uppercase()),
            format!("sha512:{hex}{hex}"),
            format!("{abc}0"),
            abc.strip_suffix('d').unwrap().into(),
            format!("sha256:../../{}", hex.get(6..).unwrap()),
            // 64 bytes, and not 64 digits.
            format!("sha256:{}", "é".repeat(32)),
        ] {
            let why = bad.parse::<Digest>().expect_err(&bad).to_string();
            assert!(why.contains("isn't a digest"), "{why}");
        }
    }
}
