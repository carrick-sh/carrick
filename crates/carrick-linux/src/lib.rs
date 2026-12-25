//! Linux programs for `carrick`.
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use carrick::{LaunchSpec, Machine, Stdio};
//! use carrick_linux::{Program, linux};
//! use std::time::Duration;
//!
//! let machine = Machine::new(linux(), Duration::from_secs(10))?;
//! let hello = Program {
//!     path: c"/bin/hello".into(),
//!     file: std::fs::read("hello")?,
//!     args: vec![c"hello".into()],
//!     env: vec![c"HOME=/".into()],
//!     features: carrick_linux::without(["internet", "ptrace"])?,
//!     brings: Vec::new(),
//! };
//! let running = machine.run(LaunchSpec {
//!     stdout: Stdio::Captured { most: 1 << 20 },
//!     ..hello.into()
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
mod pack;

use carrick::LaunchSpec;
#[cfg(not(miri))]
use carrick::System;
use carrick_linux_abi::{self as abi, First, LINUX, Payload};
pub use carrick_linux_abi::{Device, Feature, Features, Gid, MissingNeed, Mode, Uid};
pub use carrick_wire::WallTime;
pub use container::{BadContainer, Container, Settings};
pub use image::Image;
pub use pack::{About, Contents, PackError, Packer, Special, TreePath, WritesIt};
use std::{
    error::Error,
    ffi::{CStr, CString},
    fmt, iter,
};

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

/// A Linux program, and what it finds when it starts.
#[derive(Clone, Debug, Default)]
pub struct Program {
    /// Where the program and its children find it again, such as `/bin/hello`. It also hears this itself (`AT_EXECFN`).
    /// If it's empty, nobody can run it a second time.
    pub path: CString,
    /// A static ELF file for this CPU. It may be one that can go anywhere. One that wants an interpreter doesn't run yet.
    /// With the strings below and all that it [brings](Program::brings) it has to fit into 1 MiB.
    pub file: Vec<u8>,
    /// The first is the program's own name.
    pub args: Vec<CString>,
    /// Each is `NAME=value`.
    pub env: Vec<CString>,
    /// What it and all its children have of Linux. The default is everything but [`Feature::Rseq`]. If one is off, they
    /// see a Linux that was built without it, and none of them can switch it on again.
    pub features: Features,
    /// What else it and its children can run. There are no images yet, so these files and the program's own are all that
    /// `execve` finds, and only by exactly their path.
    ///
    /// The kernel keeps the files of a launch in the machine's memory, each byte once, until the last process that comes from
    /// it has ended. It doesn't if no file has a path.
    pub brings: Vec<File>,
}
/// A file that a program can run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct File {
    /// Where programs find it. They have to say exactly this.
    pub path: CString,
    /// May it be run? If not, `execve` says EACCES.
    pub runs: bool,
    /// All that is in it.
    pub bytes: Vec<u8>,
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
impl From<Program> for LaunchSpec {
    fn from(program: Program) -> LaunchSpec {
        LaunchSpec::new(LINUX, brought(&program).unwrap_or_default())
    }
}
fn brought(program: &Program) -> Option<Vec<u8>> {
    let own = abi::File {
        path: &program.path,
        ..abi::File::unnamed(&program.file)
    };
    let others = program.brings.iter().map(|file| abi::File {
        path: &file.path,
        runs: file.runs,
        bytes: &file.bytes,
    });
    let files: Vec<_> = iter::once(own).chain(others).collect();
    let first = First::brought(program.features);
    payload(&first, &program.args, &program.env, &files)
}
/// `None` if there are 2³² arguments or more, or as many strings in the environment. What the kernel gets then is
/// no payload, so it refuses that.
fn payload(
    first: &First<'_>,
    args: &[CString],
    env: &[CString],
    files: &[abi::File<'_>],
) -> Option<Vec<u8>> {
    let args: Vec<&CStr> = args.iter().map(CString::as_c_str).collect();
    let env: Vec<&CStr> = env.iter().map(CString::as_c_str).collect();
    let mut payload = vec![0; Payload::len(first, &args, &env, files)?];
    Payload::write(first, &args, &env, files, &mut payload)?;
    Some(payload)
}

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
    /// What the kernel gets, it can read, and it's what the program asked for.
    #[test]
    fn a_launch_takes_its_features_along() {
        for off in [&[][..], &["rseq"], &["internet", "sockets"]] {
            let program = Program {
                features: without(off).expect("a good set"),
                ..Program::default()
            };
            let launch = LaunchSpec::from(program.clone());
            let payload = Payload::read(&launch.payload).expect("a payload");
            assert_eq!(
                payload.first().features,
                program.features,
                "without {off:?}"
            );
        }
    }
    #[test]
    fn a_launch_takes_every_file_along() {
        let file = |path: &CStr, runs, bytes: &[u8]| File {
            path: path.into(),
            runs,
            bytes: bytes.into(),
        };
        let brings = vec![file(c"/b", true, b"two"), file(c"/c", false, b"")];
        let program = Program {
            path: c"/a".into(),
            file: b"one".into(),
            brings: brings.clone(),
            ..Program::default()
        };
        let launch = LaunchSpec::from(program);
        let payload = Payload::read(&launch.payload).expect("a payload");
        assert_eq!(payload.program.bytes, b"one");
        let there = payload
            .files()
            .map(|one| file(one.path, one.runs, one.bytes));
        let all = iter::once(file(c"/a", true, b"one")).chain(brings);
        assert!(there.eq(all));
    }
}
