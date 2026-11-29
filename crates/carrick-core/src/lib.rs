//! Shared owner algorithms; hardware and Linux lowering stay with clients.
#![no_std]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
extern crate alloc;
pub use carrick_core_abi::Served;
pub use carrick_sched_core::process::{TaskRusage, TerminationStatus};
pub mod cancellation;
pub mod entry;
pub mod exec;
pub mod file;
pub mod ipc_permissions;
pub mod lifecycle;
pub mod mm;
pub mod personality;
pub mod terminal;
pub mod user_copy;
pub mod wait;
/// Shared typed refusal vocabulary owned by the scheduler wait substrate.
pub mod refusal {
    pub use carrick_sched_core::refusal::*;
}
pub use personality::{
    CallContext, CallOrdinal, EntryDecodeError, Personality, PersonalityAbi, ServiceError, TaskId,
    TaskKey, TaskSerial, ThreadKey, UserMemory, UserStackOffset,
};

// Host test support keeps per-thread injection state (`mm::reservation`).
#[cfg(any(test, all(feature = "test-support", not(target_os = "none"))))]
extern crate std;

pub mod affinity;
