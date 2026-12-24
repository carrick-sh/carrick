//! Which CPU an image is for.
use crate::manifest::ForPlatform;
use serde::{Deserialize, Serialize};
use std::fmt;

/// The kind of machine that an image's programs run on. The system is always Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Platform {
    /// x86-64. Registries call it `amd64`.
    #[serde(rename = "linux/amd64")]
    Amd64,
    /// AArch64, 64 bits.
    #[serde(rename = "linux/arm64")]
    Arm64,
}

impl Platform {
    pub(crate) const ALL: [Platform; 2] = [Platform::Amd64, Platform::Arm64];

    /// Is this for us? A registry may also name a variant of the CPU. `v1` and `v8` are what every CPU of the
    /// kind can do. Whatever is above that, such as `amd64/v3`, may use instructions that a machine doesn't have.
    pub(crate) fn takes(self, it: &ForPlatform) -> bool {
        let (cpu, plain) = match self {
            Platform::Amd64 => ("amd64", "v1"),
            Platform::Arm64 => ("arm64", "v8"),
        };
        let variant = it.variant.as_deref().unwrap_or_default();
        it.os == "linux" && it.architecture == cpu && (variant.is_empty() || variant == plain)
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Platform::Amd64 => "linux/amd64",
            Platform::Arm64 => "linux/arm64",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_variant_that_needs_more_isnt_for_us() {
        let rows = [
            ("linux", "amd64", None, Some(Platform::Amd64)),
            ("linux", "amd64", Some(""), Some(Platform::Amd64)),
            ("linux", "amd64", Some("v1"), Some(Platform::Amd64)),
            ("linux", "amd64", Some("v3"), None),
            ("linux", "arm64", None, Some(Platform::Arm64)),
            ("linux", "arm64", Some("v8"), Some(Platform::Arm64)),
            ("linux", "arm64", Some("v7"), None),
            ("linux", "arm64", Some("v9"), None),
            ("linux", "arm", Some("v7"), None),
            ("windows", "amd64", None, None),
            ("unknown", "unknown", None, None),
        ];
        for (os, architecture, variant, whose) in rows {
            let it = ForPlatform {
                os: os.into(),
                architecture: architecture.into(),
                variant: variant.map(Into::into),
            };
            for platform in Platform::ALL {
                assert_eq!(platform.takes(&it), whose == Some(platform), "{it:?}");
            }
        }
    }
}
