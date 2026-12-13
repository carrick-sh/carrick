//! A policy signal death through the production KVM CPL0 host forward.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::expect_used)]

#[path = "common/kvm_pool_fixture.rs"]
#[allow(dead_code)]
mod kvm_pool_fixture;

#[path = "common/bounded_child.rs"]
#[allow(dead_code)]
mod bounded_child;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use carrick_kernel::observe::{ProcessInfo, SyscallAction, SyscallInfo, SyscallObserver};

struct KillForwardedGetcwd(Arc<AtomicUsize>);

impl SyscallObserver for KillForwardedGetcwd {
    fn on_syscall(&self, _: &ProcessInfo<'_>, call: &SyscallInfo<'_>) -> SyscallAction {
        if call.canonical_number() == carrick_personality_linux::crossing::nr::GETCWD {
            self.0.fetch_add(1, Ordering::SeqCst);
            SyscallAction::Kill(carrick_kernel::dispatch::Signal(31))
        } else {
            SyscallAction::Allow
        }
    }
}

/// A normal observer kills the root on a host-forwarded getcwd. The CPL0
/// carrier must publish SIGSYS without a core bit and never return to the
/// fixture's exit_group(91). The observer count proves the real dispatcher
/// made the policy decision, and the forward census proves it reached CPL0.
#[test]
fn host_forwarded_policy_signal_death_publishes_no_core() {
    if !bounded_child::in_bounded_child(
        "host_forwarded_policy_signal_death_publishes_no_core",
        std::time::Duration::from_secs(60),
    ) {
        return;
    }
    let elf = kvm_pool_fixture::assemble_fixture("native_forward_signal_death.S", &[]);
    let observations = Arc::new(AtomicUsize::new(0));
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.install_observer(Arc::new(KillForwardedGetcwd(Arc::clone(&observations))));
    let outcome = kvm_pool_fixture::run_instrumented_pool_fixture_with_dispatcher(
        &elf,
        256,
        dispatcher,
    );
    assert_eq!(observations.load(Ordering::SeqCst), 1);
    assert_eq!(
        outcome.published_owned_exit_status,
        Some(31),
        "the completion channel must carry SIGSYS without the core bit"
    );
    assert_eq!(
        (outcome.run.terminating_signal, outcome.run.exit_code),
        (Some(31), 128 + 31),
        "the forwarded policy kill is SIGSYS: {:?}",
        outcome.run
    );
    let execution = outcome
        .run
        .report
        .execution_witness
        .as_ref()
        .expect("production execution witness");
    assert!(
        execution.host_forwards >= 1,
        "the policy kill must cross through CPL0's host forward: {execution:?}"
    );
}
