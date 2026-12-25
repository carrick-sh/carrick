//! The bare guest on x86-64 KVM.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick_bare::{
    End, GUEST_PROFILE, ODD_PARTS, TESTS, TestKernel, assert_passed, guest_file, passes,
    passes_with, run, run_told, run_with,
    switch_cost::{self, SwitchCost},
};
use carrick_kvm::{Kvm, KvmOptions};
use carrick_machine::{CpuId, HaltCode};
use std::{
    arch::x86_64::__cpuid_count,
    env, fs,
    mem::zeroed,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering::*},
    },
    thread,
};

const SIGNAL: i32 = libc::SIGUSR1;

fn guest() -> TestKernel {
    let path = env::var_os("CARRICK_BARE_GUEST").map_or_else(
        || guest_file(env!("CARGO_TARGET_TMPDIR"), "x86_64-unknown-none"),
        PathBuf::from,
    );
    let file = fs::read(&path).unwrap_or_else(|why| {
        panic!(
            "cannot read bare x86-64 guest at {}: {why} (build it with `cargo build --locked --profile {GUEST_PROFILE} --target x86_64-unknown-none -p carrick-bare`)",
            path.display()
        )
    });
    TestKernel {
        file,
        tests: TESTS,
        image: None,
    }
}

fn opts() -> KvmOptions {
    KvmOptions {
        kick_signal: SIGNAL,
    }
}

#[test]
fn user_registers_survive_a_trap() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        let end = passes::<Kvm>(&kernel, opts(), "user_registers_survive_a_trap", cpus, 200);
        let [rounds, early, late, aim, alarm_hits, wake_hits, ..] = end.out;
        let hit = end.done[0];
        let rate = hit as f64 * 100.0 / rounds.max(1) as f64;
        println!(
            "user_registers_survive_a_trap: cpus={cpus} hit={hit}/{rounds} ({rate:.2}%) early={early} late={late} aim={aim} alarm_hits={alarm_hits} wake_hits={wake_hits}"
        );
        assert!(rounds >= 200, "only {rounds} rounds");
    }
}

#[test]
fn kernel_switch_keeps_registers() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(&kernel, opts(), "kernel_switch_keeps_registers", cpus, 5000);
    }
}

#[test]
fn copy_stops_at_a_hole() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(&kernel, opts(), "copy_stops_at_a_hole", cpus, 5000);
    }
}

#[test]
fn bytes_go_as_one_by_one() {
    let kernel = guest();
    for cpus in [1, 4] {
        passes::<Kvm>(&kernel, opts(), "bytes_go_as_one_by_one", cpus, 256);
    }
}

#[test]
fn cleared_frames_are_zeros() {
    let kernel = guest();
    for cpus in [1, 4] {
        passes::<Kvm>(&kernel, opts(), "cleared_frames_are_zeros", cpus, 20);
    }
}

#[test]
fn a_forged_frame_cannot_raise_privilege() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(
            &kernel,
            opts(),
            "a_forged_frame_cannot_raise_privilege",
            cpus,
            200,
        );
    }
}

#[test]
fn stack_overflow_is_caught() {
    let kernel = guest();
    let end = run::<Kvm>(&kernel, opts(), "stack_overflow_is_caught", 1, 1);
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(end.words.is_empty(), "unexpected panic words: {end}");
    assert_eq!(end.crashes.len(), 1, "{end}");
    let crash = &end.crashes[0];
    assert_eq!(crash.cpu, CpuId(0), "{end}");
    assert_eq!(crash.thread, 0xdead_beef_cafe_babe, "{end}");
    assert_eq!(crash.why, "a kernel stack overflowed", "{end}");
    let lowest = end.out[1];
    let addr = crash.site[4];
    assert!(
        addr < lowest && lowest - addr <= 4096,
        "fault address {addr:#x} not in guard page below {lowest:#x}: {end}"
    );
    let used = end.trap_stack.expect("the test says where it is");
    assert!(
        used.deepest > 0 && used.leaves_a_quarter(),
        "STACK: {used:?}: {end}"
    );
}

#[test]
fn a_stack_that_has_gone_is_named() {
    let kernel = guest();
    let end = run::<Kvm>(&kernel, opts(), "a_stack_that_has_gone_is_named", 1, 1);
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(end.words.is_empty(), "unexpected panic words: {end}");
    assert_eq!(end.crashes.len(), 1, "{end}");
    let crash = &end.crashes[0];
    let why = "a kernel stack was used that isn't there";
    assert_eq!(crash.why, why, "{end}");
    assert_eq!(crash.site[4], end.out[1], "{end}");
}

/// The boot record wants a mistake, and the kernel was built without any. If it went on, the test would pass, and look as if it didn't
/// notice the mistake.
#[test]
fn a_kernel_without_mistakes_says_so() {
    let test = "user_access_before_any_space_is_refused";
    let end = run_told::<Kvm>(&guest(), opts(), test, 1, |record| record.planted = 1);
    let says = end.crashes.first().map(|crash| crash.why.as_str());
    // A planted build's kernel has mistakes, though none with this number.
    let wants = (!cfg!(carrick_planted))
        .then_some("a mistake is planted, and this kernel was built without any");
    assert_eq!(says, wants, "{end}");
}

#[test]
fn user_access_before_any_space_is_refused() {
    let kernel = guest();
    for cpus in [1, 2] {
        passes::<Kvm>(
            &kernel,
            opts(),
            "user_access_before_any_space_is_refused",
            cpus,
            200,
        );
    }
}

#[test]
fn null_write_before_any_space_faults() {
    let kernel = guest();
    let end = run::<Kvm>(&kernel, opts(), "null_write_before_any_space_faults", 1, 1);
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(end.words.is_empty(), "unexpected panic words: {end}");
    assert_eq!(end.crashes.len(), 1, "{end}");
    let crash = &end.crashes[0];
    assert_eq!(crash.why, "a fault in the kernel", "{end}");
    assert_eq!(crash.site[4], 0, "{end}");
}

#[test]
fn concurrent_map_stack_loses_no_table() {
    let kernel = guest();
    passes::<Kvm>(
        &kernel,
        opts(),
        "concurrent_map_stack_loses_no_table",
        8,
        200,
    );
}

#[test]
fn a_stack_takes_anothers_place() {
    let kernel = guest();
    for (cpus, rounds) in [(1, 1000), (2, 1000), (4, 1000), (20, 100)] {
        passes::<Kvm>(
            &kernel,
            opts(),
            "a_stack_takes_anothers_place",
            cpus,
            rounds,
        );
    }
}

#[test]
fn wake_reaches_the_target() {
    let kernel = guest();
    for cpus in [2, 4] {
        passes::<Kvm>(&kernel, opts(), "wake_reaches_the_target", cpus, 2000);
    }
}

#[test]
fn idle_never_misses_a_wake() {
    let kernel = guest();
    for cpus in [2, 4] {
        passes::<Kvm>(&kernel, opts(), "idle_never_misses_a_wake", cpus, 5000);
    }
}

#[test]
fn flush_never_late() {
    let kernel = guest();
    for (cpus, rounds) in [(2, 1000), (4, 1000), (8, 500), (16, 200), (20, 100)] {
        passes::<Kvm>(&kernel, opts(), "flush_never_late", cpus, rounds);
    }
}

#[test]
fn control_flush_without_flush() {
    let kernel = guest();
    let end = run::<Kvm>(&kernel, opts(), "control_flush_without_flush", 4, 500);
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(
        end.crashes.is_empty(),
        "expected panic words, not crash: {end}"
    );
    assert!(
        end.words.contains("stale translation"),
        "control did not catch stale translation: {end}"
    );
}

#[test]
fn a_leafs_own_stacks_are_measured() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(
            &kernel,
            opts(),
            "a_leafs_own_stacks_are_measured",
            cpus,
            200,
        );
    }
}

#[test]
fn control_a_stack_too_full() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        let end = run::<Kvm>(&kernel, opts(), "control_a_stack_too_full", cpus, 1);
        assert_eq!(end.halt, HaltCode::FATAL, "{end}");
        let words = format!("STACK: cpu {} is too deep", cpus - 1);
        assert!(end.words.contains(&words), "{cpus} CPUs: {end}");
    }
}

#[test]
fn a_cpu_flushes_its_own_range() {
    passes::<Kvm>(&guest(), opts(), "a_cpu_flushes_its_own_range", 1, 200);
}

#[test]
fn control_own_range_not_flushed() {
    let end = run::<Kvm>(&guest(), opts(), "control_own_range_not_flushed", 1, 200);
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(end.crashes.is_empty(), "{end}");
    assert!(end.words.contains("stale translation"), "{end}");
}

#[test]
fn the_fault_path_answers_a_flush() {
    let kernel = guest();
    for cpus in [2, 4] {
        let test = "the_fault_path_answers_a_flush";
        passes::<Kvm>(&kernel, opts(), test, cpus, 1_000);
    }
}

#[test]
fn space_switch_drops_old_mapping() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(
            &kernel,
            opts(),
            "space_switch_drops_old_mapping",
            cpus,
            2000,
        );
    }
}

#[test]
fn rewritten_code_runs_new() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(&kernel, opts(), "rewritten_code_runs_new", cpus, 500);
    }
}

/// x86-64 has coherent instruction caches, so omitting `publish_code` still executes new code and
/// halts with `DONE` (unlike arm64, which is why [`TESTS`](carrick_bare::TESTS) marks it `Fatal`).
#[test]
fn control_code_without_publish() {
    let kernel = guest();
    for cpus in [1, 2, 4] {
        let rounds = 500;
        let end = run::<Kvm>(
            &kernel,
            opts(),
            "control_code_without_publish",
            cpus,
            rounds,
        );
        assert_eq!(end.halt, HaltCode::DONE, "{end}");
        assert!(end.words.is_empty(), "{end}");
        assert!(end.crashes.is_empty(), "{end}");
        assert_eq!(end.done.len(), cpus as usize, "{end}");
        assert!(
            end.done.iter().all(|&d| d >= rounds),
            "control_code_without_publish on {cpus} CPUs: {end}"
        );
    }
}

#[test]
fn flush_waits_for_readers() {
    let kernel = guest();
    for (cpus, rounds) in [(4, 1000), (8, 1000), (16, 400), (20, 200)] {
        let end = passes::<Kvm>(&kernel, opts(), "flush_waits_for_readers", cpus, rounds);
        let meetings = u64::from(rounds) * u64::from(cpus - 1);
        assert!(
            end.out[1] >= meetings,
            "each reader copies the pages as they go, in each of {rounds} rounds on {cpus} CPUs, and that's {meetings} times, not {}",
            end.out[1]
        );
        println!(
            "{rounds} unmaps on {cpus} CPUs cut {} copies short",
            end.out[2]
        );
        assert!(
            end.out[2] > 0,
            "no copy was in the middle of a page as it went, on {cpus} CPUs"
        );
    }
}

#[test]
fn x86_selectors() {
    passes::<Kvm>(&guest(), opts(), "x86_selectors", 1, 1);
}

#[test]
fn x86_last_word() {
    passes::<Kvm>(&guest(), opts(), "x86_last_word", 1, 1);
}

#[test]
fn x86_local_table() {
    passes::<Kvm>(&guest(), opts(), "x86_local_table", 1, 1);
}

/// `SGDT`, `SIDT`, `SLDT`, `STR` and `SMSW`, on every CPU. Without UMIP on the host the row shows only what a program
/// sees there, so it says which of the two it was.
#[test]
fn a_program_cant_read_the_tables_places() {
    let kernel = guest();
    let host_has_it = __cpuid_count(7, 0).ecx & 1 << 2 != 0;
    for cpus in [1, 2, 4] {
        let test = "a_program_cant_read_the_tables_places";
        let end = passes::<Kvm>(&kernel, opts(), test, cpus, 200);
        let with_umip = end.out[0];
        println!("{test}: {with_umip} of {cpus} CPUs have UMIP, and the host's: {host_has_it}");
        assert!(
            with_umip == u64::from(cpus) || !host_has_it && with_umip == 0,
            "the host has UMIP ({host_has_it}), and {with_umip} of {cpus} CPUs show it: {end}"
        );
    }
}

/// Not every one that there is, but a list: those that a hypervisor could want to hear of, and some that few CPUs have.
#[test]
fn every_instruction_ends_in_the_kernel() {
    let kernel = guest();
    for cpus in [1, 4] {
        let test = "every_instruction_ends_in_the_kernel";
        let end = passes::<Kvm>(&kernel, opts(), test, cpus, 20 * ODD_PARTS);
        assert_eq!(end.rings, 0, "a program rang the host's bell: {end}");
    }
}

#[test]
fn x86_step_over_syscall() {
    passes::<Kvm>(&guest(), opts(), "x86_step_over_syscall", 1, 1000);
}

#[test]
fn x86_flush_storm() {
    let kernel = guest();
    for (cpus, rounds) in [(4, 1000), (12, 300), (20, 150)] {
        let end = passes::<Kvm>(&kernel, opts(), "x86_flush_storm", cpus, rounds);
        let readers = cpus - (cpus / 3).max(1);
        assert!(end.out[0] > 0, "readers never read a page on {cpus} CPUs");
        assert_eq!(
            end.out[1],
            u64::from(readers),
            "only {} of {readers} readers read during the storm on {cpus} CPUs",
            end.out[1]
        );
    }
}

#[test]
fn x86_flush_waits_out_masked_section() {
    passes::<Kvm>(
        &guest(),
        opts(),
        "x86_flush_waits_out_masked_section",
        4,
        200,
    );
}

/// As many CPUs as a machine may have.
#[test]
fn x86_a_flush_reaches_every_cpu() {
    let test = "x86_a_flush_reaches_every_cpu";
    passes::<Kvm>(&guest(), opts(), test, 64, 50);
}

#[test]
fn x86_stacks_arent_global() {
    passes::<Kvm>(&guest(), opts(), "x86_stacks_arent_global", 1, 100);
}

#[test]
fn x86_every_cpu_starts_with_a_table() {
    let kernel = guest();
    for cpus in [1, 4, 64] {
        let test = "x86_every_cpu_starts_with_a_table";
        passes::<Kvm>(&kernel, opts(), test, cpus, 1);
    }
}

/// The record says which interrupt it was, and what it interrupted.
#[test]
fn x86_unknown_interrupt() {
    let elf = guest();
    for test in [
        "x86_unknown_interrupt",
        "x86_unknown_interrupt_in_a_program",
    ] {
        let end = run::<Kvm>(&elf, opts(), test, 1, 1);
        assert_eq!(end.halt, HaltCode::FATAL, "{test}: {end}");
        assert!(end.words.is_empty(), "{test}: {end}");
        assert_eq!(end.crashes.len(), 1, "{test}: {end}");
        let crash = &end.crashes[0];
        assert_eq!(crash.why, "nobody sends this interrupt", "{test}: {end}");
        let [_, pc, sp, frame, ..] = end.out;
        assert_ne!(pc, 0, "{test}: {end}");
        assert_eq!(crash.site, [pc, sp, frame, 0x44 << 32, 0], "{test}: {end}");
    }
}

fn pin(core: usize) {
    // SAFETY: plain bit set passed to Linux sched_setaffinity for the calling thread.
    unsafe {
        let mut set: libc::cpu_set_t = zeroed();
        libc::CPU_SET(core, &mut set);
        assert_eq!(
            libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set),
            0,
            "sched_setaffinity({core})"
        );
    }
}

/// Every row that pins CPUs takes this lock so two pinned rows never share a core.
static PINNED_ROWS: Mutex<()> = Mutex::new(());

struct StopSpinner {
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Drop for StopSpinner {
    fn drop(&mut self) {
        self.stop.store(true, Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn spawn_spinner(share_core: bool) -> Option<StopSpinner> {
    share_core.then(|| {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = thread::spawn(move || {
            pin(0);
            while !flag.load(Acquire) {
                std::hint::spin_loop();
            }
        });
        StopSpinner {
            stop,
            thread: Some(thread),
        }
    })
}

fn run_pinned(test: &str, rounds: u32, share_core: bool) -> End {
    let _pinned = PINNED_ROWS.lock().unwrap_or_else(PoisonError::into_inner);
    let _spinner = spawn_spinner(share_core);
    let peer_core = if share_core { 0 } else { 2 };
    run_with::<Kvm>(&guest(), opts(), test, 2, rounds, move |id| {
        pin(if id == CpuId(0) { 1 } else { peer_core });
    })
}

fn passes_pinned(test: &str, rounds: u32) -> End {
    let _pinned = PINNED_ROWS.lock().unwrap_or_else(PoisonError::into_inner);
    passes_with::<Kvm>(&guest(), opts(), test, 2, rounds, |id| {
        pin(if id == CpuId(0) { 1 } else { 2 });
    })
}

/// On nested KVM the hypervisor can flush the guest TLB on reschedule, so a pass here is not proof
/// of parked-CPU flushing; only bare-metal runs (paired with `control_parked_cpu_not_flushed`
/// failing with stale reads) prove it.
#[test]
fn a_parked_cpu_is_flushed() {
    let rounds = env::var("CARRICK_FLUSH_PARKED_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let end = run_pinned("a_parked_cpu_is_flushed", rounds, true);
    assert_ne!(
        end.platform[0] & carrick_wire::x86::FLUSHES_PARKED,
        0,
        "a_parked_cpu_is_flushed: host does not advertise FLUSHES_PARKED"
    );
    assert_passed(TESTS, "a_parked_cpu_is_flushed", 2, rounds, &end);
    let [ran, late, reads, skipped, ..] = end.out;
    println!("a_parked_cpu_is_flushed: rounds={ran} late={late} reads={reads} skipped={skipped}");
    assert_eq!(ran, u64::from(rounds));
    assert!(reads > 0, "reader never ran");
    assert!(skipped > 0, "flush never took the parked-CPU skip path");
    assert_eq!(
        late, 0,
        "saw {late} stale reads after KVM was asked to flush"
    );
}

#[test]
#[ignore = "runs on bare metal only: nested KVM flushes the guest TLB on reschedule, hiding unrequested stale reads; see docs/design/SLICES.md 0.7"]
fn control_parked_cpu_not_flushed() {
    let rounds = env::var("CARRICK_FLUSH_PARKED_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let end = run_pinned("control_parked_cpu_not_flushed", rounds, true);
    assert_ne!(
        end.platform[0] & carrick_wire::x86::FLUSHES_PARKED,
        0,
        "control_parked_cpu_not_flushed: host does not advertise FLUSHES_PARKED"
    );
    assert_passed(TESTS, "control_parked_cpu_not_flushed", 2, rounds, &end);
    let [ran, late, reads, skipped, ..] = end.out;
    println!(
        "control_parked_cpu_not_flushed: rounds={ran} late={late} reads={reads} skipped={skipped}"
    );
    assert_eq!(ran, u64::from(rounds));
    assert!(reads > 0, "reader never ran");
    assert_eq!(skipped, 0, "control must not ask KVM to flush");
    assert!(late > 0, "control saw 0 stale reads; test is blind");
}

#[test]
fn control_flush_tell_nobody() {
    let rounds = 500;
    let end = passes_pinned("control_flush_tell_nobody", rounds);
    let [ran, late, reads, skipped, fair, total, ..] = end.out;
    println!(
        "control_flush_tell_nobody: rounds={ran} total={total} fair={fair} late={late} reads={reads} skipped={skipped}"
    );
    assert_eq!(ran, u64::from(rounds));
    assert_eq!(fair, u64::from(rounds));
    assert!(reads > 0, "reader never ran");
    assert_eq!(skipped, 0, "control must not ask KVM to flush");
    assert!(
        late > 0,
        "control saw 0 stale reads in {fair} fair rounds; test is blind"
    );
}

/// Only a machine that does nothing else gives numbers that mean something, and on x86-64 only bare metal. Here it
/// just has to run. `CARRICK_SWITCH_ROUNDS=1000` with `--nocapture` measures.
#[test]
fn what_a_switch_costs() {
    let _pinned = PINNED_ROWS.lock().unwrap_or_else(PoisonError::into_inner);
    let test = "what_a_switch_costs";
    let end = passes_with::<Kvm>(&guest(), opts(), test, 1, switch_cost::rounds(), |_| pin(1));
    for cost in SwitchCost::all(&end) {
        println!("what_a_switch_costs: {cost}");
    }
}
