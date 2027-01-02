//! Linux programs for `carrick`.
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use carrick::{LaunchSpec, Machine, Stdio};
//! use carrick_linux::{Container, Image, linux};
//! use std::time::Duration;
//!
//! let machine = Machine::new(linux(), Duration::from_secs(10))?;
//! let image = Image::pack("rootfs")?;
//! let hello = Container {
//!     features: carrick_linux::without(["internet", "ptrace"])?,
//!     ..Container::new(image).command(["/bin/hello"])
//! };
//! let running = machine.run(LaunchSpec {
//!     stdout: Stdio::Captured { most: 1 << 20 },
//!     ..hello.launch()?
//! })?;
//! println!("{:?}", running.wait_with_output()?);
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]
#![deny(clippy::todo)]
#![deny(missing_docs)]
mod container;
mod image;
#[cfg(carrick_planted)]
pub mod mistakes;
mod mounts;
mod pack;

#[cfg(not(miri))]
use carrick::System;
pub use carrick_linux_abi::{Device, Feature, Features, Gid, MissingNeed, Mode, RootIs, Uid};
pub use carrick_pack::{Contents, PackError, TreePath, WritesIt};
pub use carrick_wire::WallTime;
pub use container::{BadContainer, Container, Settings};
pub use image::Image;
pub use mounts::{BadMount, BadSize, Memory, Mount, Size};
pub use pack::{About, Packer, Special};
use std::{error::Error, fmt};

/// The kernel for Linux programs. It comes with this crate, for the CPU that you build for, so you need no other file.
///
/// Building it needs Rust's target `x86_64-unknown-none` or `aarch64-unknown-none-softfloat`. If that isn't there, the
/// build says which command installs it. It needs nothing from the internet, and no flag, profile or Cargo config file of
/// yours changes the kernel. Only on a nightly Rust, `[unstable]` in such a file still counts. And with `RUSTC_BOOTSTRAP` under
/// `[env]` there, the kernel's symbols get other names, but its instructions stay the same.
#[cfg(not(miri))]
pub fn linux() -> System {
    let file: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/carrick-kernel-linux"));
    System::from_kernel_file(file)
}

/// Everything but these features, by their names, as a command line or a file has them. [`Feature`] has the list. In code,
/// [`Features::without`] takes the features themselves.
///
/// ```
/// # use carrick_linux::{Feature, without};
/// let features = without(["sockets", "internet"])?;
/// assert!(!features.has(Feature::Sockets) && features.has(Feature::Epoll));
///
/// let why = without(["sockets"]).expect_err("the internet needs them");
/// assert_eq!(why.to_string(), "`internet` needs `sockets`, which is off");
/// # Ok::<(), carrick_linux::BadFeatures>(())
/// ```
pub fn without(off: impl IntoIterator<Item: AsRef<str>>) -> Result<Features, BadFeatures> {
    let named = |name: &str| Feature::named(name).ok_or_else(|| BadFeatures::Unknown(name.into()));
    let off: Result<Vec<_>, _> = off.into_iter().map(|name| named(name.as_ref())).collect();
    Features::without(off?).map_err(BadFeatures::Missing)
}
/// No program can have such [`Features`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BadFeatures {
    /// Nothing in the list has this name.
    Unknown(String),
    /// One of them is on, and something that it needs is off.
    Missing(MissingNeed),
}
impl fmt::Display for BadFeatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BadFeatures::Unknown(name) => {
                let all: Vec<_> = Feature::ALL.iter().map(|one| one.entry().name).collect();
                write!(f, "there is no feature `{name}`, only {}", all.join(", "))
            }
            BadFeatures::Missing(why) => why.fmt(f),
        }
    }
}
impl Error for BadFeatures {}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_feature_that_nobody_knows_is_named() {
        let why = without(["epoll", "sokcets"]).expect_err("there is none");
        assert_eq!(why, BadFeatures::Unknown("sokcets".into()));
        let says = why.to_string();
        assert!(says.starts_with("there is no feature `sokcets`, only sockets, internet, "));
    }
    #[test]
    fn a_need_that_is_off_is_named() {
        let missing = MissingNeed {
            feature: Feature::Internet,
            needs: Feature::Sockets,
        };
        assert_eq!(without(["sockets"]), Err(BadFeatures::Missing(missing)));
        assert!(without(["sockets", "internet"]).is_ok());
        assert_eq!(without([""; 0]), Ok(Features::default()));
    }
}
