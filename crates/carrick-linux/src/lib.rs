//! Linux programs for `carrick`.
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use carrick::{LaunchSpec, Machine, Stdio, System};
//! use carrick_linux::Program;
//! use std::time::Duration;
//!
//! let system = System::from_kernel_file(std::fs::read("carrick-kernel-linux")?);
//! let machine = Machine::new(system, Duration::from_secs(10))?;
//! let hello = Program {
//!     file: std::fs::read("hello")?,
//!     args: vec![c"hello".into()],
//!     env: vec![c"HOME=/".into()],
//!     features: carrick_linux::without(["internet", "ptrace"])?,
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
use carrick::LaunchSpec;
pub use carrick_linux_abi::{Feature, Features, MissingNeed};
use carrick_linux_abi::{LINUX, Payload};
use std::{
    error::Error,
    ffi::{CStr, CString},
    fmt,
};

/// A Linux program, and what it finds when it starts.
#[derive(Clone, Debug, Default)]
pub struct Program {
    /// A static ELF file for this CPU. It may be one that can go anywhere. One that wants an interpreter doesn't run yet.
    /// With the strings below it has to fit into 1 MiB.
    pub file: Vec<u8>,
    /// The first is the program's own name.
    pub args: Vec<CString>,
    /// Each is `NAME=value`.
    pub env: Vec<CString>,
    /// What it and all its children have of Linux. The default is everything. If one is off, they see a Linux that was built
    /// without it, and none of them can switch it on again.
    pub features: Features,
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
        LaunchSpec::new(LINUX, payload(&program).unwrap_or_default())
    }
}
/// `None` if there are 2³² arguments or more, or as many strings in the environment. What the kernel gets then is
/// no payload, so it refuses that.
fn payload(program: &Program) -> Option<Vec<u8>> {
    let args: Vec<&CStr> = program.args.iter().map(CString::as_c_str).collect();
    let env: Vec<&CStr> = program.env.iter().map(CString::as_c_str).collect();
    let mut payload = vec![0; Payload::len(&args, &env, &program.file)?];
    let features = program.features;
    Payload::write(features, &args, &env, &program.file, &mut payload)?;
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
            assert_eq!(payload.features, program.features, "without {off:?}");
        }
    }
}
