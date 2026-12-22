//! The bare guest on x86-64 KVM.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use carrick_bare::{End, Shared, TESTS, passes};
use carrick_kvm::{Kvm, KvmOptions};
use carrick_machine::{
    Backend, Bell, CpuCount, CpuId, Gpa, GuestRam, HaltCode, KernelFile, Next, Roster, Stop,
    VmConfig, run_cpu,
};
use carrick_wire::{Atomics, BootRecord, CrashRecord, MAX_CPUS};
use std::{
    env, fs,
    mem::{offset_of, zeroed},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::*},
        mpsc::channel,
    },
    thread,
    time::Duration,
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

struct NoBell;
impl Bell for NoBell {
    fn ring(&self, _: CpuId) {}
}

fn view<T: Atomics>(ram: &GuestRam, at: Gpa) -> &T {
    ram.bytes(at, size_of::<T>() as u64)
        .expect("inside RAM")
        .view(0)
        .expect("aligned")
}

/// Runs a 2-CPU test. When `share_core` is true, CPU 1 shares core 0 with a busy spinner so KVM
/// parks CPU 1 repeatedly; otherwise CPU 1 runs alone on core 2.
fn run_with_peer(test: &str, rounds: u32, share_core: bool) -> (End, u64) {
    const RAM: u64 = 64 << 20;
    const STUCK: Duration = Duration::from_secs(60);
    let elf = guest();
    let kernel = KernelFile::parse(&elf, Kvm::ELF_MACHINE).expect("valid x86-64 guest");
    let cpus = CpuCount::new(2).expect("2 CPUs");
    let (vm, facts) =
        Kvm::create(&VmConfig { cpus, ram: RAM }, opts(), Arc::new(NoBell)).expect("create KVM VM");
    let platform0 = facts.platform[0];
    let vm = Arc::new(vm);
    let ram = vm.ram();
    let crashes = Gpa(ram.base().0 + RAM - (MAX_CPUS * size_of::<CrashRecord>()) as u64);
    let record = BootRecord {
        protocol: 0,
        bytes: 0,
        _pad: 0,
        ram_base: 0,
        ram_len: 0,
        free_base: 0,
        cpus: 2,
        images_base: facts.images_base.0,
        images_len: facts.images_len,
        counter_hz: facts.counter_hz.get(),
        slots: 0,
        trace: 0,
        crash: crashes.0,
        platform: facts.platform,
        seed: [0; 32],
    };
    let entry = kernel.load(ram, record).expect("load guest");
    let free = view::<AtomicU64>(
        ram,
        Gpa(entry.record + offset_of!(BootRecord, free_base) as u64),
    )
    .load(Relaxed);
    let shared: &Shared = view(ram, Gpa(free));
    let number = TESTS.iter().position(|n| *n == test).expect("test exists") as u32;
    shared.test.store(number, Relaxed);
    shared.rounds.store(rounds, Relaxed);

    let (roster, seats) = Roster::new(cpus);
    let over = Arc::new(AtomicBool::new(false));
    let (tell, news) = channel();
    let spinner_over = over.clone();
    let spinner = share_core.then(|| {
        thread::spawn(move || {
            pin(0);
            while !spinner_over.load(SeqCst) {
                std::hint::spin_loop();
            }
        })
    });
    let threads: Vec<_> = seats
        .into_iter()
        .map(|seat| {
            let (vm, roster, entry) = (vm.clone(), roster.clone(), entry.clone());
            let (over, tell) = (over.clone(), tell.clone());
            thread::spawn(move || {
                let peer_core = if share_core { 0 } else { 2 };
                pin(if seat.id() == CpuId(0) { 1 } else { peer_core });
                run_cpu(vm, roster, seat, &entry, &|id, stop| match stop {
                    Stop::Kicked if !over.load(SeqCst) => Next::Again,
                    Stop::Kicked => Next::Leave,
                    stop => {
                        let _ = tell.send((id, stop));
                        Next::Leave
                    }
                });
            })
        })
        .collect();
    drop(tell);
    let first = news.recv_timeout(STUCK);
    over.store(true, SeqCst);
    for cpu in 0..2 {
        vm.kick(CpuId(cpu));
    }
    for t in threads {
        t.join().expect("cpu thread");
    }
    if let Some(spinner) = spinner {
        spinner.join().expect("spinner thread");
    }
    let out = shared.out.each_ref().map(|w| w.load(Relaxed));
    let len = (shared.words_len.load(Acquire) as usize).min(shared.words.len());
    let raw: Vec<u8> = shared.words[..len]
        .iter()
        .map(|b| b.load(Relaxed))
        .collect();
    let words = String::from_utf8_lossy(&raw).into_owned();
    let halt = match first {
        Ok((_, Stop::Halted(halt))) => halt,
        other => panic!("{test}: {other:?}, words={words}, out={out:?}"),
    };
    (
        End {
            halt,
            done: shared.done.load(Acquire),
            words,
            crashes: Vec::new(),
            out,
            rings: 0,
        },
        platform0,
    )
}

#[test]
fn a_parked_cpu_is_flushed() {
    let rounds = env::var("CARRICK_FLUSH_PARKED_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let (end, platform0) = run_with_peer("a_parked_cpu_is_flushed", rounds, true);
    assert_eq!(end.halt, HaltCode::DONE, "{end}");
    if platform0 & carrick_wire::x86::FLUSHES_PARKED == 0 {
        assert_eq!(end.out[0], 0);
        return;
    }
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
#[ignore = "nested KVM flushes guest TLB on reschedule; run on bare metal via CARRICK_FLUSH_PARKED_ROUNDS"]
fn control_parked_cpu_not_flushed() {
    let rounds = env::var("CARRICK_FLUSH_PARKED_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let (end, platform0) = run_with_peer("control_parked_cpu_not_flushed", rounds, true);
    assert_eq!(end.halt, HaltCode::DONE, "{end}");
    if platform0 & carrick_wire::x86::FLUSHES_PARKED == 0 {
        assert_eq!(end.out[0], 0);
        return;
    }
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
    let (end, _) = run_with_peer("flush_never_late", rounds, false);
    assert_eq!(end.halt, HaltCode::DONE, "{end}");
    let [ran, late, reads, skipped, ..] = end.out;
    println!("flush_never_late: rounds={ran} late={late} reads={reads} skipped={skipped}");
    assert_eq!(ran, u64::from(rounds));
    assert!(reads > 0, "reader never ran");
    assert_eq!(late, 0, "saw {late} stale reads after flush");
}

#[test]
fn control_flush_tell_nobody() {
    let rounds = 500;
    let (end, _) = run_with_peer("control_flush_tell_nobody", rounds, false);
    assert_eq!(end.halt, HaltCode::DONE, "{end}");
    let [ran, late, reads, skipped, ..] = end.out;
    println!("control_flush_tell_nobody: rounds={ran} late={late} reads={reads} skipped={skipped}");
    assert_eq!(ran, u64::from(rounds));
    assert!(reads > 0, "reader never ran");
    assert_eq!(skipped, 0, "control must not ask KVM to flush");
    assert!(late > 0, "control saw 0 stale reads; test is blind");
}
