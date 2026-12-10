//! Carrick guest EL1 runtime: neutral mechanisms. The Linux personality
//! client and the image binary live in `carrick-el1-linux`.
//!
//! One kernel body is compiled into the AArch64 EL1 and x86_64 CPL0 images.
#![cfg_attr(target_os = "none", no_std)]
#[cfg(target_os = "none")]
extern crate alloc as rust_alloc;
pub mod alloc;
pub mod cow;
pub mod fault;
pub mod isa;
pub mod lock;
pub mod memory;
pub mod substrate;

/// Production host fatal sink routed through `carrick_fatal::fatal`.
#[doc(hidden)]
#[cold]
#[inline(never)]
#[track_caller]
#[cfg(not(target_os = "none"))]
pub fn fatal_host_prod(domain: &'static str, args: core::fmt::Arguments<'_>) -> ! {
    carrick_fatal::fatal(domain, args)
}

/// Host-test unwinding boundary so VM-free `#[should_panic]` and
/// `std::panic::catch_unwind` witnesses observe the exact fatal message
/// without aborting the test process. Production host builds route to
/// `fatal_host_prod`, and bare-metal ring builds route to
/// `substrate::sched::hw::fatal_entry_binding`.
#[doc(hidden)]
#[cold]
#[inline(never)]
#[track_caller]
#[cfg(all(not(target_os = "none"), any(test, feature = "host-test")))]
#[expect(
    clippy::panic,
    reason = "host-test unwinding boundary for VM-free #[should_panic] and catch_unwind fatal witnesses"
)]
pub fn fatal_host_test(args: core::fmt::Arguments<'_>) -> ! {
    panic!("{args}")
}

/// Terminal ring invariant failure:
/// - Bare-metal EL1/CPL0 (`target_os = "none"`): enters the non-returning
///   `fatal_entry_binding` boundary without formatting on the ring stack.
/// - Production host builds: routes to `carrick_fatal::fatal` (`CARRICK_LAST_FATAL` + abort).
/// - Host-test / unit-test builds: unwinds through `fatal_host_test`.
#[macro_export]
macro_rules! ring_fatal {
    ($reason:expr, $domain:expr, $($arg:tt)+) => {{
        #[cfg(target_os = "none")]
        {
            let _ = || {
                let _ = ::core::format_args!($($arg)+);
            };
            $crate::substrate::sched::hw::fatal_entry_binding($reason)
        }
        #[cfg(all(not(target_os = "none"), not(any(test, feature = "host-test"))))]
        {
            let _ = $reason;
            $crate::fatal_host_prod($domain, ::core::format_args!($($arg)+))
        }
        #[cfg(all(not(target_os = "none"), any(test, feature = "host-test")))]
        {
            let _ = ($reason, $domain);
            $crate::fatal_host_test(::core::format_args!($($arg)+))
        }
    }};
}

#[cfg(test)]
#[path = "isa/x86/context_resume.rs"]
mod x86_context_resume_tests;
#[cfg(test)]
#[path = "isa/x86/context_words.rs"]
mod x86_context_words_tests;
#[cfg(test)]
#[path = "isa/x86/interrupts.rs"]
#[allow(dead_code)]
mod x86_interrupt_timer_tests;
