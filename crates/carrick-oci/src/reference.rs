//! What an image is called, as a user types it.
use crate::{Digest, Error, error::excerpt};
use serde::{Deserialize, Serialize};
use std::{fmt, net::Ipv4Addr, str::FromStr};

const HUB: &str = "docker.io";
const LONGEST_REPOSITORY: usize = 255;
const LONGEST_TAG: usize = 128;

/// The name of an image: its registry, its repository there, and a tag or a digest or both.
///
/// What a user leaves out is filled in as Docker does it: `debian` is `docker.io/library/debian:latest`. The
/// grammar is that of the OCI distribution specification. It has no `..` and no empty part.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct Reference {
    registry: Box<str>,
    repository: Box<str>,
    tag: Option<Box<str>>,
    digest: Option<Digest>,
}

impl Reference {
    /// `docker.io` if nobody has written one.
    pub fn registry(&self) -> &str {
        &self.registry
    }
    /// The path of the image there, such as `library/debian`.
    pub fn repository(&self) -> &str {
        &self.repository
    }
    /// `latest` if there is neither a tag nor a digest.
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }
    /// If there is one, it says which image is meant, whatever the tag says.
    pub fn digest(&self) -> Option<&Digest> {
        self.digest.as_ref()
    }
    /// Where the registry answers. Docker's own has another name for that.
    pub(crate) fn host(&self) -> &str {
        match &*self.registry {
            HUB => "registry-1.docker.io",
            host => host,
        }
    }
    /// Only a registry on this very machine may be asked without TLS, as Docker has it.
    pub(crate) fn is_local(&self) -> bool {
        let host = self.registry.split(':').next().unwrap_or_default();
        host == "localhost" || host.parse().is_ok_and(|it: Ipv4Addr| it.is_loopback())
    }
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

impl FromStr for Reference {
    type Err = Error;
    fn from_str(text: &str) -> Result<Reference, Error> {
        let bad = |why| Error::BadName {
            name: excerpt(text),
            why,
        };
        let (rest, digest) = match text.split_once('@') {
            Some((rest, digest)) => (rest, Some(digest.parse::<Digest>()?)),
            None => (text, None),
        };
        // A colon before a slash belongs to the registry's port.
        let (name, tag) = match rest.rsplit_once(':') {
            Some((name, tag)) if !tag.contains('/') => (name, Some(tag)),
            _ => (rest, None),
        };
        if !tag.is_none_or(is_tag) {
            return Err(bad(
                "a tag is up to 128 letters, digits, `_`, `.` and `-`, and begins with none of the last two",
            ));
        }
        let (registry, path) = match name.split_once('/') {
            Some((first, path)) if first.contains(['.', ':']) || first == "localhost" => {
                (first, path)
            }
            _ => (HUB, name),
        };
        if !is_registry(registry) {
            return Err(bad("this is no registry"));
        }
        let registry = match registry {
            "index.docker.io" => HUB,
            other => other,
        };
        let repository = match registry {
            HUB if !path.contains('/') => format!("library/{path}"),
            _ => path.to_owned(),
        };
        if !repository.split('/').all(is_part) {
            return Err(bad(
                "each part of a name is small letters and digits, joined by `.`, `_`, `__` or `-`",
            ));
        }
        if repository.len() > LONGEST_REPOSITORY {
            return Err(bad("it is longer than 255 letters"));
        }
        let tag = match (tag, &digest) {
            (None, None) => Some("latest"),
            (tag, _) => tag,
        };
        Ok(Reference {
            registry: registry.into(),
            repository: repository.into(),
            tag: tag.map(Into::into),
            digest,
        })
    }
}

impl TryFrom<String> for Reference {
    type Error = Error;
    fn try_from(text: String) -> Result<Reference, Error> {
        text.parse()
    }
}

impl From<Reference> for String {
    fn from(name: Reference) -> String {
        name.to_string()
    }
}

fn is_tag(tag: &str) -> bool {
    let fits = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    (1..=LONGEST_TAG).contains(&tag.len()) && tag.chars().all(fits) && !tag.starts_with(['.', '-'])
}

/// One part of a repository's name, between two slashes.
fn is_part(part: &str) -> bool {
    let letter = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    // What is between two letters: nothing, or what joins them.
    let joins = |between: &str| {
        matches!(between, "" | "." | "_" | "__") || between.chars().all(|c| c == '-')
    };
    part.starts_with(letter) && part.ends_with(letter) && part.split(letter).all(joins)
}

/// A host's name or address, and perhaps a port.
fn is_registry(registry: &str) -> bool {
    let (host, port) = match registry.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (registry, None),
    };
    let letter = |c: char| c.is_ascii_alphanumeric();
    let label = |label: &str| {
        let fits = label.chars().all(|c| letter(c) || c == '-');
        fits && label.starts_with(letter) && label.ends_with(letter)
    };
    let number =
        |port: &str| port.chars().all(|c| c.is_ascii_digit()) && port.parse::<u16>().is_ok();
    host.split('.').all(label) && port.is_none_or(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(text: &str) -> String {
        text.parse::<Reference>()
            .map_or_else(|why| why.to_string(), |name| name.to_string())
    }

    #[test]
    fn a_short_name_is_filled_in() {
        let digest = Digest::of(b"");
        for (text, is) in [
            ("ubuntu", "docker.io/library/ubuntu:latest"),
            ("ubuntu:24.04", "docker.io/library/ubuntu:24.04"),
            ("a/b", "docker.io/a/b:latest"),
            ("docker.io/ubuntu", "docker.io/library/ubuntu:latest"),
            ("index.docker.io/a/b:c", "docker.io/a/b:c"),
            ("localhost/a", "localhost/a:latest"),
            ("localhost:5000/a", "localhost:5000/a:latest"),
            // Docker reads this as a tag too.
            ("localhost:5000", "docker.io/library/localhost:5000"),
            ("ghcr.io/a/b.c/d__e/f---g:V1", "ghcr.io/a/b.c/d__e/f---g:V1"),
            ("127.0.0.1:80/a:_", "127.0.0.1:80/a:_"),
        ] {
            assert_eq!(whole(text), is, "{text}");
            assert_eq!(whole(is), is, "it is already whole");
        }
        for (text, is) in [
            ("ubuntu", "docker.io/library/ubuntu"),
            ("ubuntu:1", "docker.io/library/ubuntu:1"),
        ] {
            assert_eq!(whole(&format!("{text}@{digest}")), format!("{is}@{digest}"));
        }
    }

    #[test]
    fn a_name_leads_nowhere_else() {
        let long = "a".repeat(256);
        let digest = Digest::of(b"");
        for text in [
            "",
            "/",
            "a/",
            "/a",
            "a//b",
            "..",
            "../a",
            "a/../b",
            "a/..",
            "a/.",
            "ghcr.io/../a",
            "ghcr.io/a/../../b:c",
            "a:..",
            "a:.",
            "a:-b",
            "a:b/../c",
            "a:",
            "a:b:c",
            "a b",
            "a\n",
            "a\0",
            "A/b",
            "Ubuntu",
            "a..b",
            "a___b",
            "a._b",
            "-a",
            "a-",
            ".a",
            "a.",
            "é",
            "a:é",
            "ghcr.io:x/a",
            "ghcr.io:/a",
            "ghcr.io:+1/a",
            "ghcr.io:99999/a",
            "ghcr..io/a",
            "-ghcr.io/a",
            "user@ghcr.io/a",
            "user:word@ghcr.io/a",
            "ghcr.io?x/a",
            "https://ghcr.io/a",
            "a@sha256:../../a",
            "a@b",
            &format!("a@{digest}@{digest}"),
            &long,
            &format!("a:{}", "b".repeat(129)),
        ] {
            assert!(
                text.parse::<Reference>().is_err(),
                "{text:?}: {}",
                whole(text)
            );
        }
        // The longest there may be, `library/` included.
        assert!("a".repeat(255 - 8).parse::<Reference>().is_ok());
        assert!("a".repeat(256 - 8).parse::<Reference>().is_err());
        assert!(
            format!("a:{}", "b".repeat(128))
                .parse::<Reference>()
                .is_ok()
        );
    }

    #[test]
    fn only_this_machine_is_asked_without_tls() {
        for (text, local) in [
            ("localhost/a", true),
            ("localhost:5000/a", true),
            ("127.0.0.1:5000/a", true),
            ("127.9.9.9/a", true),
            ("a", false),
            ("localhost", false),
            ("localhost.example.com/a", false),
            ("127.0.0.1.example.com/a", false),
            ("10.0.0.1:5000/a", false),
        ] {
            assert_eq!(
                text.parse::<Reference>().unwrap().is_local(),
                local,
                "{text}"
            );
        }
    }
}
