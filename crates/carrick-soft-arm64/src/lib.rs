//! A soft CPU for arm64 guests, on arm64 Linux.
//!
//! It copies the guest's instructions into memory of its own, a block at a time. Most of them run there as they are,
//! with an address check in front of each access to memory (`translate`). The exclusives and the atomic instructions
//! are among those, so the host's own CPU keeps their promises. The rest run in Rust, one by one (`handler`).
//! `dispatch` finds the next block, `host` jumps into it, and `cpu` is one CPU of a machine whose CPUs run at the same
//! moment, each on a thread of the host.
//!
//! It came from the old carrick, `spike/4398-arm` at 49f34e65f8. On x86-64 Linux everything but `host` and `cpu` is
//! there for the tests, which don't run a block. On any other machine this crate is empty.
#![cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    expect(
        clippy::indexing_slicing,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::little_endian_bytes,
        clippy::disallowed_methods,
        clippy::wildcard_enum_match_arm,
        clippy::fn_params_excessive_bools,
        clippy::let_underscore_must_use,
        clippy::enum_variant_names,
        reason = "imported from spike/4398-arm at 49f34e65f8: 1.7c"
    )
)]

extern crate alloc;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub mod cpu;
pub mod trial;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod cpu_profile;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod dispatch;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod exception;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod gic;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod handler;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub mod host;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod interrupts;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod isa;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod machine;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod memory;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod mmu;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod physical_tlb;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod simd;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod stage1_walk;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod state;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod translate;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use cpu_profile::{Feature, GUEST_CPU_PROFILE, GuestCpuProfile};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use isa::*;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use machine::{Soft, SoftCpu};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use simd::SimdCompute;
