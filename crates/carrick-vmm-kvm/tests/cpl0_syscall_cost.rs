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
    run_point_with(rounds, &[])
}

fn run_point_with(rounds: u32, flags: &[&str]) -> Point {
    let count = format!("-DLOOP_COUNT={rounds}");
    let mut all = vec![count.as_str()];
    all.extend_from_slice(flags);
    let elf = kvm_pool_fixture::assemble_fixture("native_root_syscall_exits.S", &all);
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

/// What one return-window run observed.
struct WindowRun {
    exit_code: i32,
    syscall_return_entries: u64,
}

fn run_window(flag: &str) -> WindowRun {
    let elf = kvm_pool_fixture::assemble_fixture("native_return_window_signal.S", &[flag]);
    let outcome = kvm_pool_fixture::run_instrumented_pool_fixture(&elf, 256);
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("guest kernel counters");
    WindowRun {
        exit_code: outcome.run.exit_code,
        syscall_return_entries: counters.process_entries[ProcessEntrySite::SyscallReturn as usize]
            .load(Ordering::Relaxed),
    }
}

/// The native oracle: on the host kernel, a SIGUSR1 the thread sends itself
/// with `tgkill` is pending at that syscall's return to user, and its
/// handler has run before the next user instruction (exit 0).
fn native_window_oracle() {
    let elf =
        kvm_pool_fixture::assemble_fixture("native_return_window_signal.S", &["-DNATIVE_ORACLE=1"]);
    let directory = tempfile::tempdir().expect("oracle directory");
    let path = directory.path().join("native_oracle");
    carrick_test_support::executable::write_executable_mode(&path, &elf, 0o700);
    let status = std::process::Command::new(&path)
        .status()
        .expect("run the native oracle");
    assert_eq!(
        status.code(),
        Some(0),
        "native oracle: a signal pending at a syscall's return runs its handler before the next \
         instruction (61 = one syscall late, 62 = never)"
    );
}

fn assert_window_delivered(run: &WindowRun, what: &str) {
    eprintln!(
        "{what}: exit={} syscall_return_entries={}",
        run.exit_code, run.syscall_return_entries
    );
    assert_ne!(
        run.exit_code, 65,
        "FixtureFailed: {what}: the injection's precondition did not hold (the window call's \
         WORK doorbell was not serviced, or the ingress queue was not empty), so nothing was \
         injected"
    );
    assert_eq!(
        run.exit_code, 0,
        "{what}: the caught SIGUSR1 must run its handler at the window call's own return, and \
         that return must take its syscall-return process entry (61 = delivered one syscall \
         late, 62 = never, 63 = before the window, 64 = in time but the window's return took \
         no process entry, 91 = a syscall failed)"
    );
    // Cross-check the guest's per-window answer against the run's census:
    // the window's return is the only one that owes work.
    assert_eq!(
        run.syscall_return_entries, 1,
        "IncompleteMeasurement: {what}: expected exactly the window's syscall-return entry \
         over the run, saw {}",
        run.syscall_return_entries
    );
}

/// #3229 race witness 1: the window syscall rings its post-dispatch
/// `WORK_PORT` doorbell; once the host has serviced it (checked: the task's
/// host-work word is consumed), a guest-injected caught SIGUSR1 for the
/// returning member enters the shared signal ingress queue, with the
/// owner's pending set still empty and the queue checked empty first. The
/// return-work word, read after the doorbell, owes `INGRESS`, so the
/// checkpoint drains it and the handler runs at this return. A gate that
/// skipped the ingress queue delivers it late (exit 61) or, as measured,
/// not even by the next syscall's return (exit 62). The
/// source is guest-injected queue ingress: host targeting and producer
/// notification are outside this witness (#3258).
#[test]
fn serial_host_ingress_signal_after_the_return_doorbell_runs_at_that_return() {
    const TEST: &str = "serial_host_ingress_signal_after_the_return_doorbell_runs_at_that_return";
    if !kvm_pool_fixture::bounded_child::in_bounded_child(TEST, std::time::Duration::from_secs(60))
    {
        return;
    }
    native_window_oracle();
    let run = run_window("-DWINDOW_INGRESS=1");
    assert_window_delivered(&run, "ingress after the return doorbell");
}

/// #3229 race witness 2: a signal is admitted to the member's owner after
/// its syscall's dispatch, with the ingress queue empty, as a sibling's
/// `kill` lands between the two. The return-work word owes `SIGNAL_OWNER`,
/// so the syscall return enters the process and the handler runs at this
/// return (exit 0, as native). A gate that skipped the owner takes no
/// entry at that return; the guest still sees the handler in time because
/// the admission's reschedule request delivers it at the IRQ-return
/// checkpoint, so the guest asks what the window call's own return did and
/// that mutant fails with exit 64 (no syscall-return entry at the window).
/// The claim is structural: the window's return enters the process for an
/// owner-admitted signal. The injection models the owner state after
/// admission; a sibling's recipient selection and publication are outside
/// this witness.
#[test]
fn serial_host_owner_signal_admitted_after_dispatch_enters_at_that_return() {
    const TEST: &str = "serial_host_owner_signal_admitted_after_dispatch_enters_at_that_return";
    if !kvm_pool_fixture::bounded_child::in_bounded_child(TEST, std::time::Duration::from_secs(60))
    {
        return;
    }
    native_window_oracle();
    let run = run_window("-DWINDOW_OWNER=1");
    assert_window_delivered(&run, "owner admission after dispatch");
}

/// #3229: a default-action stop signal pending on the thread is not return
/// work. The lane has no stop owner yet (#831), so the checkpoint leaves it
/// pending and entering for it would consume nothing: with SIGTSTP pending,
/// the rounds' returns take no process entry (the scale points'
/// syscall-return entries are equal; the `tgkill` that queued it cancels
/// between them). That the stop is really pending in the owner is shown by
/// the mutant, not by `rt_sigpending`: with the `a2a976b72` predicate (every
/// unblocked pending signal owes the return) every round's return enters
/// (513 vs 4097). Linux would stop the group here instead, so the pending
/// set is not a Linux observable, and this lane's `rt_sigpending` does not
/// report the retained stop.
#[test]
fn serial_host_pending_default_stop_owes_no_return_entry() {
    const TEST: &str = "serial_host_pending_default_stop_owes_no_return_entry";
    if !kvm_pool_fixture::bounded_child::in_bounded_child(TEST, std::time::Duration::from_secs(120))
    {
        return;
    }
    let base = run_point_with(256, &["-DPENDING_STOP=1"]);
    let point = run_point_with(2048, &["-DPENDING_STOP=1"]);
    eprintln!(
        "pending stop: rounds {} vs {}: syscall_return_entries {} vs {}, dispatch {} vs {}",
        base.rounds,
        point.rounds,
        base.syscall_return,
        point.syscall_return,
        base.dispatch,
        point.dispatch
    );
    assert!(
        point.dispatch - base.dispatch
            >= u64::from(point.rounds - base.rounds) * SYSCALLS_PER_ROUND,
        "IncompleteMeasurement: the census did not observe the served calls"
    );
    assert_eq!(
        point.syscall_return,
        base.syscall_return,
        "WorkBudgetExceeded: a pending default stop made {} more syscall returns enter the \
         process over {} more ring syscalls; the checkpoint cannot consume it",
        point.syscall_return.saturating_sub(base.syscall_return),
        u64::from(point.rounds - base.rounds) * SYSCALLS_PER_ROUND
    );
}

/// #3229: a closing group owes its running members `TERMINAL` at their
/// return. The root forks a child group with two live members. The worker
/// enters a ring syscall that publishes its readiness from inside dispatch
/// (before any process entry, holding no lock) and stays there until its
/// terminal exit is requested; the leader waits for that readiness, then
/// calls `exit_group(42)`, so the request lands while the worker is
/// certainly inside that syscall. Its return then owes `TERMINAL`, enters
/// the process, and the terminal owner retires it there. The root reaps
/// the child (status 42) and reads back what the worker's own return of
/// that syscall did. A gate that dropped `TERMINAL` returns the worker to
/// user code (exit 64): measured, that mutant retires the worker later at
/// an IRQ-return checkpoint, so the child's status alone cannot tell. The
/// worker's spin holds its vCPU, so the leader runs on the carrier's
/// second vCPU.
#[test]
fn serial_host_exit_group_retires_a_sibling_at_its_syscall_return() {
    const TEST: &str = "serial_host_exit_group_retires_a_sibling_at_its_syscall_return";
    if !kvm_pool_fixture::bounded_child::in_bounded_child(TEST, std::time::Duration::from_secs(60))
    {
        return;
    }
    let elf = kvm_pool_fixture::assemble_fixture("native_return_terminal.S", &[]);
    let outcome = kvm_pool_fixture::run_instrumented_pool_fixture(&elf, 256);
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("guest kernel counters");
    let entries =
        |site: ProcessEntrySite| counters.process_entries[site as usize].load(Ordering::Relaxed);
    let syscall_return = entries(ProcessEntrySite::SyscallReturn);
    eprintln!(
        "exit_group sibling: exit={} syscall_return_entries={syscall_return} irq_return_entries={}",
        outcome.run.exit_code,
        entries(ProcessEntrySite::IrqReturn)
    );
    assert_ne!(
        outcome.run.exit_code, 66,
        "FixtureFailed: the worker's terminal exit was never requested within the bound"
    );
    assert_eq!(
        outcome.run.exit_code, 0,
        "the worker, inside a ring syscall when its group closed, must retire at that syscall's \
         own return entry (64 = that return took no process entry, 67 = no window return was \
         recorded, 68 = the child's status was not the leader's 42, 91 = a syscall failed)"
    );
    assert!(
        syscall_return >= 1,
        "IncompleteMeasurement: the run took no syscall-return process entry at all"
    );
}

/// #3694: a host request that closes a user fault's park is contention.
///
/// The worker's write faults on a fresh page with the MM editor held, so the
/// #PF entry enrolls it on the editor's release. While it stands between
/// that enrollment and the park's publication, the leader, on the carrier's
/// second vCPU, calls `exit_group(42)`: its cancellation claims the worker's
/// running record (`OnCpu -> OnCpuRequested`), which closes the park. The
/// worker then leaves for its run queue with the fault's context, the
/// request is honoured there, and the group exits 42. Before the fix the
/// closed park was reported as an unresolved fault and the carrier died with
/// `kernel fault policy refused: reason 0x9`.
#[test]
fn serial_host_request_closing_a_fault_park_requeues_the_faulting_thread() {
    const TEST: &str = "serial_host_request_closing_a_fault_park_requeues_the_faulting_thread";
    if !kvm_pool_fixture::bounded_child::in_bounded_child(TEST, std::time::Duration::from_secs(60))
    {
        return;
    }
    let elf = kvm_pool_fixture::assemble_fixture("native_fault_park_host_request.S", &[]);
    let outcome = match kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 256) {
        Ok(outcome) => outcome,
        Err(error) => panic!(
            "a host request that closed a fault park ended the carrier instead of requeueing \
             the faulting thread: {error}"
        ),
    };
    assert_ne!(
        outcome.run.exit_code, 65,
        "FixtureFailed: the worker's fault was never held inside its park"
    );
    assert_ne!(
        outcome.run.exit_code, 66,
        "FixtureFailed: no host request reached the held worker within the bound"
    );
    assert_eq!(
        outcome.run.exit_code, 0,
        "the closed fault park must requeue the worker exactly once and the group must exit 42 \
         (64 = no requeue was recorded, 68 = the child's status was not 42, 91 = a syscall \
         failed)"
    );
    assert_eq!(outcome.run.terminating_signal, None);
}
