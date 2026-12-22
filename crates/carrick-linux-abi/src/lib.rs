//! Linux's numbers for the guest personality and host builder.
//!
//! No allocation, no unsafe code, and no way to invent an [`Errno`] from a bare integer (NUMBER).
//! `elf` and `payload` moved to piece 1.5c (`slice1/1.5c-payload`) to build on `carrick-elf` and
//! `carrick_wire::bytes` (1.0a, BYTES).
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]
// `scripts/lint.sh` has the other lints of DESIGN.md 3.1. These still have to come to every crate:
// the first three with 1.0a, and the rest with 1.0b.
#![warn(
    clippy::little_endian_bytes,
    clippy::host_endian_bytes,
    clippy::big_endian_bytes,
    clippy::panic,
    clippy::expect_used,
    clippy::unreachable,
    clippy::unimplemented
)]

mod call;
mod errno;
mod fd;
mod status;

pub use call::{Answer, Call, WriteCount, aarch64, x86_64};
pub use errno::Errno;
pub use fd::Fd;
pub use status::{BadEnd, ExitCode, Signal, Status};
