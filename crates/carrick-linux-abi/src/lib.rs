//! Linux's numbers for the guest personality and host builder.
//!
//! No allocation, no unsafe code, and no way to invent an [`Errno`] from a bare integer (NUMBER).
//! `elf` and `payload` moved to piece 1.5c (`slice1/1.5c-payload`) to build on `carrick-elf` and
//! `carrick_wire::bytes` (1.0a, BYTES).
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]
// Hold this crate to the 1.0c lints (DESIGN.md 3.1, SLICES.md 1.0c).
#![warn(
    clippy::little_endian_bytes,
    clippy::host_endian_bytes,
    clippy::big_endian_bytes,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::unwrap_used,
    clippy::wildcard_enum_match_arm,
    clippy::let_underscore_must_use,
    clippy::unused_result_ok,
    clippy::undocumented_unsafe_blocks,
    clippy::mem_forget,
    clippy::fn_params_excessive_bools,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason,
    clippy::ignore_without_reason,
    clippy::panic,
    clippy::expect_used,
    clippy::unreachable,
    clippy::unimplemented,
    clippy::large_stack_frames,
    clippy::arithmetic_side_effects
)]

mod call;
mod errno;
mod fd;
mod status;

pub use call::{Answer, Call, WriteCount, aarch64, x86_64};
pub use errno::Errno;
pub use fd::Fd;
pub use status::{BadEnd, ExitCode, Signal, Status};
