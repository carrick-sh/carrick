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
use carrick::LaunchSpec;
use carrick_linux_abi::{LINUX, Payload};
use std::ffi::{CStr, CString};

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
}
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
    Payload::write(&args, &env, &program.file, &mut payload)?;
    Some(payload)
}
