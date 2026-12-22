//! The bare guest on x86-64 KVM.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick_bare::{End, assert_passed, passes, passes_with, run, run_with};
use carrick_kvm::{Kvm, KvmOptions};
use carrick_machine::{CpuId, HaltCode};
use std::{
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

fn guest() -> Vec<u8> {
    let path = env::var_os("CARRICK_BARE_GUEST").map_or_else(
        || {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/x86_64-unknown-none/release/guest")
        },
        PathBuf::from,
    );
    fs::read(&path).unwrap_or_else(|why| {
        panic!(
            "cannot read bare x86-64 guest at {}: {why} (build it with `cargo build --locked --release --target x86_64-unknown-none -p carrick-bare`)",
            path.display()
        )
    })
}

fn opts() -> KvmOptions {
    KvmOptions {
        kick_signal: SIGNAL,
    }
}

#[test]
fn user_registers_survive_a_trap() {
    let elf = guest();
    for cpus in [1, 2, 4] {
        let end = passes::<Kvm>(&elf, opts(), "user_registers_survive_a_trap", cpus, 2000);
        assert!(end.out[0] >= 2000, "only {} rounds", end.out[0]);
    }
}

#[test]
fn kernel_switch_keeps_registers() {
    let elf = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(&elf, opts(), "kernel_switch_keeps_registers", cpus, 5000);
    }
}

#[test]
fn copy_stops_at_a_hole() {
    let elf = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(&elf, opts(), "copy_stops_at_a_hole", cpus, 5000);
    }
}

#[test]
fn a_forged_frame_cannot_raise_privilege() {
    let elf = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(
            &elf,
            opts(),
            "a_forged_frame_cannot_raise_privilege",
            cpus,
            200,
        );
    }
}

#[test]
fn stack_overflow_is_caught() {
    let elf = guest();
    let end = run::<Kvm>(&elf, opts(), "stack_overflow_is_caught", 1, 1);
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
}

#[test]
fn user_access_before_any_space_is_refused() {
    let elf = guest();
    for cpus in [1, 2] {
        passes::<Kvm>(
            &elf,
            opts(),
            "user_access_before_any_space_is_refused",
            cpus,
            200,
        );
    }
}

#[test]
fn null_write_before_any_space_faults() {
    let elf = guest();
    let end = run::<Kvm>(&elf, opts(), "null_write_before_any_space_faults", 1, 1);
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(end.words.is_empty(), "unexpected panic words: {end}");
    assert_eq!(end.crashes.len(), 1, "{end}");
    let crash = &end.crashes[0];
    assert_eq!(crash.why, "a fault in the kernel", "{end}");
    assert_eq!(crash.site[4], 0, "{end}");
}

#[test]
fn concurrent_map_stack_loses_no_table() {
    let elf = guest();
    passes::<Kvm>(&elf, opts(), "concurrent_map_stack_loses_no_table", 8, 200);
}

#[test]
fn wake_reaches_the_target() {
    let elf = guest();
    for cpus in [2, 4] {
        passes::<Kvm>(&elf, opts(), "wake_reaches_the_target", cpus, 2000);
    }
}

#[test]
fn idle_never_misses_a_wake() {
    let elf = guest();
    for cpus in [2, 4] {
        passes::<Kvm>(&elf, opts(), "idle_never_misses_a_wake", cpus, 5000);
    }
}

#[test]
fn flush_never_late() {
    let elf = guest();
    for (cpus, rounds) in [(2, 1000), (4, 1000), (8, 500), (16, 200), (20, 100)] {
        passes::<Kvm>(&elf, opts(), "flush_never_late", cpus, rounds);
    }
}

#[test]
fn control_flush_without_flush() {
    let elf = guest();
    let end = run::<Kvm>(&elf, opts(), "control_flush_without_flush", 4, 500);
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
fn space_switch_drops_old_mapping() {
    let elf = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(&elf, opts(), "space_switch_drops_old_mapping", cpus, 2000);
    }
}

#[test]
fn rewritten_code_runs_new() {
    let elf = guest();
    for cpus in [1, 2, 4] {
        passes::<Kvm>(&elf, opts(), "rewritten_code_runs_new", cpus, 500);
    }
}

/// x86-64 has coherent instruction caches, so omitting `publish_code` still executes new code and
/// halts with `DONE` (unlike arm64, which is why [`TESTS`](carrick_bare::TESTS) marks it `Fatal`).
#[test]
fn control_code_without_publish() {
    let elf = guest();
    for cpus in [1, 2, 4] {
        let rounds = 500;
        let end = run::<Kvm>(&elf, opts(), "control_code_without_publish", cpus, rounds);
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
    let elf = guest();
    for (cpus, rounds) in [(4, 1000), (8, 1000), (16, 400), (20, 200)] {
        let end = passes::<Kvm>(&elf, opts(), "flush_waits_for_readers", cpus, rounds);
        assert!(end.out[1] > 0, "readers never copied page 2 on {cpus} CPUs");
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

#[test]
fn x86_step_over_syscall() {
    passes::<Kvm>(&guest(), opts(), "x86_step_over_syscall", 1, 1000);
}

#[test]
fn x86_flush_storm() {
    let elf = guest();
    for (cpus, rounds) in [(4, 1000), (12, 300), (20, 150)] {
        passes::<Kvm>(&elf, opts(), "x86_flush_storm", cpus, rounds);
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
    if end.platform[0] & carrick_wire::x86::FLUSHES_PARKED == 0 {
        assert_eq!(end.halt, HaltCode::DONE, "{end}");
        assert!(end.words.is_empty(), "{end}");
        assert!(end.crashes.is_empty(), "{end}");
        assert_eq!(end.out[0], 0);
        assert!(end.done.iter().all(|&d| d == 0), "{end}");
        println!("a_parked_cpu_is_flushed: SKIPPED (host does not advertise FLUSHES_PARKED)");
        return;
    }
    assert_passed("a_parked_cpu_is_flushed", 2, rounds, &end);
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
    if end.platform[0] & carrick_wire::x86::FLUSHES_PARKED == 0 {
        assert_eq!(end.halt, HaltCode::DONE, "{end}");
        assert!(end.words.is_empty(), "{end}");
        assert!(end.crashes.is_empty(), "{end}");
        assert_eq!(end.out[0], 0);
        assert!(end.done.iter().all(|&d| d == 0), "{end}");
        println!(
            "control_parked_cpu_not_flushed: SKIPPED (host does not advertise FLUSHES_PARKED)"
        );
        return;
    }
    assert_passed("control_parked_cpu_not_flushed", 2, rounds, &end);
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
    let [ran, late, reads, skipped, ..] = end.out;
    println!("control_flush_tell_nobody: rounds={ran} late={late} reads={reads} skipped={skipped}");
    assert_eq!(ran, u64::from(rounds));
    assert!(reads > 0, "reader never ran");
    assert_eq!(skipped, 0, "control must not ask KVM to flush");
    assert!(late > 0, "control saw 0 stale reads; test is blind");
}

// ---- review probes for #4433 --------------------------------------------------------------------

#[test]
fn stack_at_is_where_map_stack_put_it() {
    let end = passes::<Kvm>(&guest(), opts(), "stack_at_is_where_map_stack_put_it", 1, 1);
    println!("first {:#x} last {:#x}", end.out[0], end.out[1]);
}

#[test]
fn below_a_stack_is_nothing() {
    let elf = guest();
    for (which, why) in [
        (1, "a kernel stack overflowed"),
        (2, "a kernel stack overflowed"),
        (3, "a fault in the kernel"),
    ] {
        let end = run::<Kvm>(&elf, opts(), "below_a_stack_is_nothing", 1, which);
        println!("{which}: {end}");
        assert_eq!(end.halt, HaltCode::FATAL, "{end}");
        assert_eq!(end.crashes.len(), 1, "{end}");
        assert_eq!(end.crashes[0].site[4], end.out[0], "{end}");
        assert_eq!(end.crashes[0].why, why, "{end}");
    }
}

#[test]
fn a_cpu_flushes_its_own_range() {
    passes::<Kvm>(&guest(), opts(), "a_cpu_flushes_its_own_range", 1, 200);
}

#[test]
fn control_own_range_not_flushed() {
    let end = run::<Kvm>(&guest(), opts(), "control_own_range_not_flushed", 1, 200);
    println!("{end}");
    assert_eq!(end.halt, HaltCode::FATAL, "{end}");
    assert!(end.words.contains("stale"), "{end}");
}

#[test]
fn a_broken_law_reaches_the_host() {
    let elf = guest();
    for (how, law) in [
        (1, "R1: a law of its own"),
        (2, "R2: something is there"),
        (3, "R3: it stops"),
    ] {
        let end = run::<Kvm>(&elf, opts(), "a_broken_law_reaches_the_host", 1, how);
        println!(
            "used {} of the stack before, {} after: {}",
            end.out[6], end.out[7], end.words
        );
        assert_eq!(end.halt, HaltCode::FATAL, "{end}");
        assert!(end.crashes.is_empty(), "{end}");
        assert!(end.words.ends_with(law), "{end}");
        assert!(end.words.contains("guest/review.rs:"), "{end}");
    }
}
