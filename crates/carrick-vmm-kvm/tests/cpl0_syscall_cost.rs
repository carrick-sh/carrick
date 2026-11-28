//! Live KVM structural witness for `kernel.x86.ring-syscall-cost` (#3229):
//! a syscall the production x86 CPL0 ring serves, with no signal or terminal
//! work owed at its return, enters the shared Linux process runtime once, to
//! dispatch. Each entry costs a context capture, the registry and graph
//! locks and member-control custody (about 0.6-0.7 us on the hz worker), so
//! a second entry at the return-to-user checkpoint doubles the per-call cost.
//! The census is the guest kernel's own `Counters::process_entries`, which
//! counts every `enter_registered` by site.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::expect_used, clippy::panic)]

#[path = "common/kvm_pool_fixture.rs"]
#[allow(dead_code)]
mod kvm_pool_fixture;

use carrick_el1_abi::ProcessEntrySite;
use std::sync::atomic::Ordering;

/// Rounds per scale point; each round is two ring-served syscalls
/// (`getppid`, then `rt_sigprocmask` copying the old mask out).
const SCALE_POINTS: [u32; 3] = [256, 2048, 16384];
const SYSCALLS_PER_ROUND: u64 = 2;

struct Point {
    rounds: u32,
    dispatch: u64,
    syscall_return: u64,
    irq_return: u64,
}

fn run_point(rounds: u32) -> Point {
    let elf = kvm_pool_fixture::assemble_fixture(
        "native_root_syscall_exits.S",
        &[&format!("-DLOOP_COUNT={rounds}")],
    );
    let outcome = kvm_pool_fixture::run_pool_fixture(&elf, 128);
    assert_eq!(
        outcome.run.exit_code, 0,
        "every round's getppid and rt_sigprocmask must succeed in ring (91 = wrong answer)"
    );
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("guest kernel counters");
    let site =
        |site: ProcessEntrySite| counters.process_entries[site as usize].load(Ordering::Relaxed);
    Point {
        rounds,
        dispatch: site(ProcessEntrySite::Dispatch),
        syscall_return: site(ProcessEntrySite::SyscallReturn),
        irq_return: site(ProcessEntrySite::IrqReturn),
    }
}

/// Structural budget: between scale points, the process entries a served
/// syscall pays (its dispatch entry plus its return checkpoint's) grow by at
/// most one per syscall, and the return checkpoint enters for none of them:
/// the loop owes no signal, mask, restart or terminal work. Interrupt
/// returns scale with wall time, not calls, and are reported only. Fixed
/// boot and exit work cancels between scale points.
#[test]
fn serial_host_native_root_ring_syscall_enters_the_process_once() {
    const TEST: &str = "serial_host_native_root_ring_syscall_enters_the_process_once";
    // Bound the whole fixture in a child test process, so a lost wake fails
    // within the bound instead of hanging the lane.
    if !kvm_pool_fixture::bounded_child::in_bounded_child(TEST, std::time::Duration::from_secs(120))
    {
        return;
    }
    let points: Vec<Point> = SCALE_POINTS
        .iter()
        .map(|rounds| run_point(*rounds))
        .collect();
    for point in &points {
        eprintln!(
            "rounds={} syscalls={} dispatch_entries={} syscall_return_entries={} irq_return_entries={}",
            point.rounds,
            u64::from(point.rounds) * SYSCALLS_PER_ROUND,
            point.dispatch,
            point.syscall_return,
            point.irq_return
        );
    }
    // The loop owes no return work at all, at any scale: a fixed extra
    // return entry per run is as wrong as one per call.
    for point in &points {
        assert_eq!(
            point.syscall_return, 0,
            "WorkBudgetExceeded: {} syscall-return process entries at {} rounds; a return \
             that owes no signal or terminal work must not enter the process",
            point.syscall_return, point.rounds
        );
    }
    let base = &points[0];
    for point in &points[1..] {
        let syscalls = u64::from(point.rounds - base.rounds) * SYSCALLS_PER_ROUND;
        let delta = |at: u64, from: u64, what: &str| {
            at.checked_sub(from).unwrap_or_else(|| {
                panic!("IncompleteMeasurement: {what} entries fell from {from} to {at}")
            })
        };
        let dispatch = delta(point.dispatch, base.dispatch, "dispatch");
        let returns = delta(point.syscall_return, base.syscall_return, "syscall-return");
        assert!(
            dispatch >= syscalls,
            "IncompleteMeasurement: {dispatch} more dispatch entries for {syscalls} more ring \
             syscalls; the census did not observe the served calls"
        );
        assert!(
            dispatch + returns <= syscalls,
            "WorkBudgetExceeded: {} more process entries ({dispatch} dispatch, {returns} \
             syscall return) for {syscalls} more ring syscalls (budget {syscalls}, one per \
             call); rounds {} vs {}",
            dispatch + returns,
            point.rounds,
            base.rounds
        );
    }
}
