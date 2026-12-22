//! Linux's numbers and wire formats for the guest personality and host builder.
//!
//! No allocation, no unsafe code, and no way to invent an [`Errno`] from a bare integer (NUMBER).
#![no_std]
#![forbid(unsafe_code)]
#![warn(unreachable_pub)]
#![deny(clippy::todo)]
// Hold this crate to the 1.0 lints (DESIGN.md 3.1) until 1.0 sets them workspace-wide.
#![warn(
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
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

mod call;
mod elf;
mod errno;
mod fd;
mod payload;
mod status;

pub use call::{Answer, Call, aarch64, x86_64};
pub use elf::{BadProgram, Program, Segment, Segments, parse};
pub use errno::Errno;
pub use fd::Fd;
pub use payload::{Payload, PayloadError, Strings, StringsIter};
pub use status::{BadEnd, ExitCode, Signal, Status};
