//! What the soft CPUs share. A soft CPU runs guest code on a host that has no hypervisor: it copies the
//! guest's instructions into memory of its own, a block at a time, and checks each address first.
//!
//! - `ExtentTable` says which guest memory there is and who owns it. `LinearPlacement` says where it is in the
//!   host. `SoftTlb` is one CPU's cache of what a walk through the page tables found.
//! - `retirement` tells every CPU that a translation is gone, and knows when the last one has heard it. The
//!   protocol is in `invalidation`.
//! - `block_cache` keeps translated blocks, and `arena` the memory that they run in.
//!
//! The engines run on Linux, on the guest's own kind of CPU. Anywhere else this crate is empty.
//!
//! It came from the old carrick, `main` at 0dca8939e7.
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
        clippy::fn_params_excessive_bools,
        clippy::let_underscore_must_use,
        clippy::disallowed_methods,
        reason = "imported from main at 0dca8939e7: 1.7c"
    )
)]

extern crate alloc;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod arena;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod block_cache;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod budget;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod code;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod domains;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod everyone;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod invalidation;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod memory;
#[cfg(carrick_planted)]
pub mod mistakes;
#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod model;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod placement;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod retirement;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod served;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod slow_path;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod sync;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod tables;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod tlb;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod walker;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use domains::*;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use invalidation::{DomainCompletion, GenerationExhausted, InvalidationGeneration};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use memory::Way;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use memory::{Checked, Word};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use placement::*;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use retirement::{
    InventoryTerminal, LookupAdmission, PendingRetirement, RetirementWaitError, RunningSeat,
    SOFT_VCPU_MEMBERS, SeatAdmission, SoftAdmitError, SoftDomainHandle, SoftRequester,
    SoftSeatError, SoftVcpu, SoftVcpuSeat,
};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use tables::*;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use tlb::*;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use walker::*;

/// A soft CPU (or its running state) that must be marked broken if a panic
/// unwinds out of running or stepping it.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub trait GuardedCpu {
    /// Called only on unwind when `work` in [`guard_panic`] panics.
    fn break_on_panic(&mut self);
}

/// Runs `work` on `target`. If `work` panics, the guard's drop marks `target`
/// broken before the panic goes on to the caller.
///
/// Normal returns disarm the guard at zero cost: the drop glue lives only on
/// the unwind path.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[inline]
pub fn guard_panic<T: GuardedCpu, R>(target: &mut T, work: impl FnOnce(&mut T) -> R) -> R {
    struct PanicGuard<'a, T: GuardedCpu> {
        target: &'a mut T,
        armed: bool,
    }
    impl<T: GuardedCpu> Drop for PanicGuard<'_, T> {
        fn drop(&mut self) {
            if self.armed {
                self.target.break_on_panic();
            }
        }
    }
    let mut guard = PanicGuard {
        target,
        armed: true,
    };
    let result = work(guard.target);
    guard.armed = false;
    result
}

/// Some microseconds, which is long enough for another CPU to answer. Only a planted mistake takes its time.
#[doc(hidden)]
pub fn linger() {
    for _ in 0..500 {
        std::hint::spin_loop();
    }
}
