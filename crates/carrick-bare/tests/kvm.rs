//! The bare guest on x86-64 KVM.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick_bare::{End, assert_passed, passes, passes_with, run_with};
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
        assert_eq!(end.done, 0);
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
        assert_eq!(end.done, 0);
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
fn flush_never_late() {
    let rounds = 2000;
    let end = passes_pinned("flush_never_late", rounds);
    let [ran, late, reads, skipped, ..] = end.out;
    println!("flush_never_late: rounds={ran} late={late} reads={reads} skipped={skipped}");
    assert_eq!(ran, u64::from(rounds));
    assert!(reads > 0, "reader never ran");
    assert_eq!(late, 0, "saw {late} stale reads after flush");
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
