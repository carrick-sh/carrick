//! Debian's and Alpine's official images. Slice 3 has to run a shell from each, and to list all that is in them.
//!
//! `native/images.json` says which images these are, by the digest that each has for a CPU. **Nothing of them is in this repository.** They
//! contain programs whose licences ask for more than a copy. Each machine that tests keeps them in a store of its own, so somebody
//! else's server is asked once and not in each run. If an image can't be had, nobody can say whether carrick is right.

pub mod theirs;

use crate::{
    native::{Linux, sha256_hex},
    programs::TargetArch,
};
use carrick_oci::{Image, Limits, Platform, Reference, Step, Store, TreeLimits};
use serde::Deserialize;
use std::{
    env, fs, io,
    ops::ControlFlow,
    path::PathBuf,
    process,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Official {
    Debian,
    Alpine,
}

/// `native/images.json`.
#[derive(Deserialize)]
struct All {
    debian: One,
    alpine: One,
}
/// One image, and the digest of its manifest for each CPU. The name is for people, and may be another image tomorrow.
#[derive(Deserialize)]
struct One {
    name: String,
    x86_64: String,
    aarch64: String,
}

/// Where this machine keeps them: `CARRICK_IMAGES`, or a folder below `target`.
fn folder() -> PathBuf {
    let ours = || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/images");
    env::var_os("CARRICK_IMAGES").map_or_else(ours, PathBuf::from)
}
pub fn store() -> io::Result<Store> {
    Store::open(&folder()).map_err(io::Error::other)
}
impl Official {
    pub const ALL: [Official; 2] = [Official::Debian, Official::Alpine];

    /// Its name with the digest, so it's always the same image.
    pub fn name(self, arch: TargetArch) -> io::Result<Reference> {
        let file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("native/images.json");
        let all: All = serde_json::from_str(&fs::read_to_string(file)?)?;
        let one = match self {
            Official::Debian => all.debian,
            Official::Alpine => all.alpine,
        };
        let digest = match arch {
            TargetArch::X86_64 => one.x86_64,
            TargetArch::Aarch64 => one.aarch64,
        };
        let name = format!("{}@{digest}", one.name);
        name.parse().map_err(io::Error::other)
    }
    /// The whole image as one archive, beside the store. Docker makes it, if nobody has done so yet. **It goes when carrick can put layers
    /// together by itself.** Until then a program of this image can already run.
    pub fn archive(self, arch: TargetArch) -> io::Result<PathBuf> {
        let folder = folder().join("archives");
        let name = sha256_hex(self.name(arch)?.to_string().as_bytes());
        let archive = folder.join(format!("{name}.tar"));
        if !archive.exists() {
            fs::create_dir_all(&folder)?;
            // Somebody else may be making it too. Each writes one of its own, and it only gets its name when it's whole.
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let number = NEXT.fetch_add(1, Relaxed);
            let ours = folder.join(format!("{name}.{}-{number}", process::id()));
            Linux::of_official(arch, self)?.export(&ours)?;
            fs::rename(ours, &archive)?
        }
        Ok(archive)
    }
    /// The image for this CPU. The registry is asked only if the store doesn't have it yet. An error says that nobody has asked anything, so
    /// it says nothing about carrick.
    pub fn get(self, store: &Store, arch: TargetArch) -> io::Result<Image<'_>> {
        let name = self.name(arch)?;
        let platform = match arch {
            TargetArch::X86_64 => Platform::Amd64,
            TargetArch::Aarch64 => Platform::Arm64,
        };
        let mut go_on = |_: Step<'_>| ControlFlow::Continue(());
        let image = match store.image(&name, platform) {
            Ok(None) => store.pull(&name, platform, &Limits::default(), &mut go_on),
            Ok(Some(image)) => Ok(image),
            Err(why) => Err(why),
        };
        image.map_err(|why| {
            let why = format!("{name} can't be had, so nobody has asked anything: {why}");
            io::Error::other(why)
        })
    }
    /// The image alone, as an embedder gets it: carrick puts its layers together, and Docker has no part in that. The store keeps what
    /// somebody has packed once.
    pub fn packed(self, arch: TargetArch) -> io::Result<carrick_linux::Image> {
        let store = store()?;
        let mut go_on = |_: Step<'_>| ControlFlow::Continue(());
        let packed = (self.get(&store, arch)?).packed(&TreeLimits::default(), &mut go_on);
        packed.map_err(io::Error::other)
    }
}
