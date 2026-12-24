//! Debian's and Alpine's official images. Slice 3 has to run a shell from each, and to list all that is in them.
//!
//! `native/images.json` says which images these are, by the digest that each has for a CPU. **Nothing of them is in this repository.** They
//! contain programs whose licences ask for more than a copy. Each machine that tests keeps them in a store of its own, so somebody
//! else's server is asked once and not in each run. If an image can't be had, nobody can say whether carrick is right.

use crate::programs::TargetArch;
use carrick_oci::{Error, Image, Limits, Platform, Reference, Store};
use serde::Deserialize;
use std::{env, fs, io, ops::ControlFlow, path::PathBuf};

/// One image, as somebody publishes it for several CPUs.
#[derive(Clone, Debug, Deserialize)]
pub struct Official {
    /// For people. Tomorrow it may be another image: only the digests stay.
    pub name: String,
    pub version: String,
    /// Of the list that names one for each CPU.
    pub every_cpu: String,
    pub x86_64: String,
    pub aarch64: String,
}
#[derive(Clone, Debug, Deserialize)]
pub struct Officials {
    pub debian: Official,
    pub alpine: Official,
}

/// What `native/images.json` says.
pub fn officials() -> io::Result<Officials> {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("native/images.json");
    Ok(serde_json::from_str(&fs::read_to_string(file)?)?)
}
/// This machine's store: `CARRICK_IMAGES`, or a folder below `target`.
pub fn store() -> Result<Store, Error> {
    let ours = || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/images");
    Store::open(&env::var_os("CARRICK_IMAGES").map_or_else(ours, PathBuf::from))
}
impl Official {
    /// Of its manifest for this CPU.
    pub fn digest(&self, arch: TargetArch) -> &str {
        match arch {
            TargetArch::X86_64 => &self.x86_64,
            TargetArch::Aarch64 => &self.aarch64,
        }
    }
    /// The image for this CPU. The registry is asked only if the store doesn't have it yet.
    pub fn get<'store>(
        &self,
        store: &'store Store,
        arch: TargetArch,
    ) -> Result<Image<'store>, Error> {
        let name: Reference = format!("{}@{}", self.name, self.digest(arch)).parse()?;
        let platform = match arch {
            TargetArch::X86_64 => Platform::Amd64,
            TargetArch::Aarch64 => Platform::Arm64,
        };
        if let Some(image) = store.image(&name, platform)? {
            return Ok(image);
        }
        let mut go_on = |_: carrick_oci::Step<'_>| ControlFlow::Continue(());
        store.pull(&name, platform, &Limits::default(), &mut go_on)
    }
}
