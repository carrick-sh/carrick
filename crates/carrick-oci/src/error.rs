//! What can go wrong, in words for whoever asked for the image.
use crate::{Digest, Name, Platform};
use carrick_wire::wrong;
use std::{fmt, io, path::PathBuf};
use ureq::http::StatusCode;

/// Why there is no image, or why one is still there. None of these has a token in it.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// This can't be the name of an image.
    BadName { name: String, why: &'static str },
    /// This isn't `sha256:` and 64 small digits.
    BadDigest(String),
    /// Nothing in the store has this name or this ID.
    NotThere(String),
    /// The beginning of an ID that several images share. Nothing was removed.
    SeveralImages { start: String, ids: Vec<Digest> },
    /// One image, and it has several names. Nothing was removed.
    SeveralNames { id: Digest, names: Vec<Name> },
    /// A file in the store isn't what was written there.
    Damaged { file: PathBuf, why: String },
    /// Nobody knows what these images still need. So the clean-up has deleted nothing.
    Unreadable(Vec<Error>),
    /// The disk, or whatever the store is on, said no.
    Disk {
        doing: &'static str,
        path: PathBuf,
        why: io::Error,
    },
    /// The registry can't be reached, or doesn't speak HTTP as it should.
    Unreachable { host: String, why: String },
    /// The registry answered, and it's no.
    Refused {
        host: String,
        status: StatusCode,
        wanted: String,
    },
    /// Nothing came for as long as [`Limits::silence`](crate::Limits::silence) allows.
    Silent { host: String },
    /// A redirect, or an address of a token server, that nobody should follow.
    BadAddress { host: String, why: &'static str },
    /// The registry wants a login that we can't give.
    NoToken { host: String, why: String },
    /// The connection ended in the middle, or the registry had less than it said.
    TooShort { blob: Digest, got: u64, size: u64 },
    /// More bytes came than the manifest says that there are.
    TooLong { blob: Digest, size: u64 },
    /// The bytes that came aren't those that were asked for.
    WrongDigest { wanted: Digest, got: Digest },
    /// More than we take of anything of this kind.
    TooBig { what: &'static str, most: u64 },
    /// What came is no image that we know how to read.
    NotAnImage(String),
    /// There is such an image, but not for this CPU.
    NotForThisCpu { wanted: Platform, has: String },
    /// This CPU lacks the instructions that our TLS needs.
    OldCpu,
    /// This machine knows nobody who could vouch for a registry.
    NoCertificates(String),
    /// Whoever watched wanted it to stop.
    Stopped,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadName { name, why } => write!(f, "{name:?} can't be an image's name: {why}"),
            Error::BadDigest(text) => write!(
                f,
                "{text:?} isn't a digest. That is `sha256:` and 64 digits, with small letters"
            ),
            Error::NotThere(what) => write!(f, "there is no image {what:?} here"),
            Error::SeveralImages { start, ids } => {
                write!(f, "several images have an ID that begins with {start:?}, so none was removed:")?;
                list(f, ids)
            }
            Error::SeveralNames { id, names } => {
                write!(f, "{id} has several names, so none was removed. Say which one:")?;
                list(f, names)
            }
            Error::Damaged { file, why } => write!(f, "{} is damaged: {why}", file.display()),
            Error::Unreadable(why) => {
                f.write_str(
                    "nothing was deleted, because nobody knows what these images need. Remove them, or pull them again:",
                )?;
                list(f, why)
            }
            Error::Disk { doing, path, why } => {
                write!(f, "couldn't {doing} {}: {why}", path.display())
            }
            Error::Unreachable { host, why } => write!(f, "couldn't talk to {host}: {why}"),
            Error::Refused { host, status, wanted } => {
                write!(f, "{host} answered {status} when asked for {wanted}")?;
                match *status {
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                        f.write_str(". It isn't there, or it isn't public")
                    }
                    StatusCode::TOO_MANY_REQUESTS => f.write_str(". Try again later"),
                    _ => Ok(()),
                }
            }
            Error::Silent { host } => write!(f, "{host} doesn't answer any more"),
            Error::BadAddress { host, why } => {
                write!(f, "{host} sent us to an address that we don't go to: {why}")
            }
            Error::NoToken { host, why } => write!(f, "{host} gave us no token: {why}"),
            Error::TooShort { blob, got, size } => {
                write!(f, "only {got} of the {size} bytes of {blob} came")
            }
            Error::TooLong { blob, size } => {
                write!(f, "{blob} should have {size} bytes, and more came")
            }
            Error::WrongDigest { wanted, got } => write!(f, "asked for {wanted}, and got {got}"),
            Error::TooBig { what, most } => {
                write!(f, "{what} is too big: we take {most} bytes at most")
            }
            Error::NotAnImage(why) => write!(f, "this is no image that we can read: {why}"),
            Error::NotForThisCpu { wanted, has } => {
                write!(f, "there is no image for {wanted}, only for {has}")
            }
            Error::OldCpu => f.write_str(
                "this CPU is too old for our TLS. On x86-64 it needs AES, PCLMULQDQ, BMI, ADX and AVX2",
            ),
            Error::NoCertificates(why) => {
                write!(f, "this machine has no certificates to check a registry with: {why}")
            }
            Error::Stopped => f.write_str("it was stopped"),
        }
    }
}

fn list(f: &mut fmt::Formatter<'_>, all: &[impl fmt::Display]) -> fmt::Result {
    all.iter().try_for_each(|one| write!(f, "\n  {one}"))
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Error::Disk { why, .. } = self {
            Some(why)
        } else {
            None
        }
    }
}

/// The first part of something that somebody else wrote. They may have sent megabytes, and orders for the terminal.
pub(crate) fn excerpt(text: &str) -> String {
    const MOST: usize = 300;
    let mut plain = String::new();
    for (n, c) in text.chars().enumerate() {
        if n == MOST {
            plain.push_str("...");
            break;
        }
        if matches!(c, '"' | '\'' | '\\') || wrong!(PrintsAnything) {
            plain.push(c);
        } else {
            plain.extend(c.escape_debug());
        }
    }
    plain
}
