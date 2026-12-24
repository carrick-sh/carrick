//! The registers that hold floating-point numbers and vectors survive a call that blocks, while other threads fight
//! for the CPUs and the process forks.
//!
//! The old carrick had fewer CPUs than its guest had threads. It took the CPU of a thread that blocked and gave it
//! back later, perhaps another one, and twice that went wrong: a thread found other values in its registers, and a
//! fork waited for a thread that waited for the fork.
//!
//! Six workers block in each of 30 rounds, and five threads do nothing but yield. In each round the process forks
//! while the workers block, and only then wakes them. A worker writes a pattern of its own to 32 bytes of vector
//! registers, waits, and reads them, all in one piece of assembly, so that no other code comes between: YMM12 on x86-64
//! (XMM12 on a CPU without AVX), and Q12 and Q28 on arm64.

use conformance_probes::{Child, must};
use std::arch::asm;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::Duration;

const ROUNDS: u32 = 30;
const WORKERS: usize = 6;
const SPINNERS: usize = 5;
const WAIT: i32 = libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG;
const WAKE: i32 = libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG;

/// Rounds that are over.
static GATE: AtomicU32 = AtomicU32::new(0);
/// How often a worker was about to block.
static READY: AtomicUsize = AtomicUsize::new(0);
static SURVIVED: AtomicUsize = AtomicUsize::new(0);
static STOP: AtomicBool = AtomicBool::new(false);

/// `futex(gate, WAIT, round, no timeout)` with the pattern in the registers. Gives its answer, and what they hold afterwards.
#[cfg(target_arch = "x86_64")]
fn wait_with(pattern: &[u8; 32], gate: &AtomicU32, round: u32) -> (i64, [u8; 32]) {
    let mut after = [0u8; 32];
    let answer: i64;
    macro_rules! wait {
        ($load:literal, $store:literal) => {
            asm!(
                $load,
                "syscall",
                $store,
                before = in(reg) pattern.as_ptr(),
                after = in(reg) after.as_mut_ptr(),
                inout("rax") libc::SYS_futex => answer,
                in("rdi") gate.as_ptr(),
                in("rsi") WAIT,
                in("rdx") round,
                in("r10") 0,
                out("rcx") _,
                out("r11") _,
                out("xmm12") _,
                options(nostack),
            )
        };
    }
    unsafe {
        if std::arch::is_x86_feature_detected!("avx") {
            wait!(
                "vmovdqu ymm12, [{before}]",
                "vmovdqu [{after}], ymm12\nvzeroupper"
            );
        } else {
            wait!("movdqu xmm12, [{before}]", "movdqu [{after}], xmm12");
            after[16..].copy_from_slice(&pattern[16..]);
        }
    }
    (answer, after)
}
#[cfg(target_arch = "aarch64")]
fn wait_with(pattern: &[u8; 32], gate: &AtomicU32, round: u32) -> (i64, [u8; 32]) {
    let mut after = [0u8; 32];
    let answer: i64;
    unsafe {
        asm!(
            "ldp q12, q28, [{before}]",
            "svc #0",
            "stp q12, q28, [{after}]",
            before = in(reg) pattern.as_ptr(),
            after = in(reg) after.as_mut_ptr(),
            in("x8") libc::SYS_futex,
            inout("x0") gate.as_ptr() => answer,
            in("x1") WAIT,
            in("x2") round,
            in("x3") 0,
            out("v12") _,
            out("v28") _,
            options(nostack),
        );
    }
    (answer, after)
}

fn work(worker: usize) {
    for round in 0..ROUNDS {
        let pattern: [u8; 32] =
            std::array::from_fn(|i| round as u8 ^ (worker as u8) << 4 ^ i as u8 ^ 0xa5);
        READY.fetch_add(1, SeqCst);
        let mut all = true;
        while GATE.load(SeqCst) <= round {
            let (answer, after) = wait_with(&pattern, &GATE, round);
            // It was woken, or the round was over before it could fall asleep. Otherwise it never blocked.
            if ![0, -i64::from(libc::EAGAIN)].contains(&answer) {
                eprintln!("futex gave {answer}");
                unsafe { libc::_exit(101) };
            }
            all &= after == pattern;
        }
        if all {
            SURVIVED.fetch_add(1, SeqCst);
        } else {
            println!("vector_bad round={round} worker={worker}");
        }
    }
}

fn main() {
    let spinners = [(); SPINNERS].map(|()| {
        thread::spawn(|| {
            while !STOP.load(SeqCst) {
                thread::yield_now();
            }
        })
    });
    let workers: [_; WORKERS] = std::array::from_fn(|worker| thread::spawn(move || work(worker)));

    let mut forks_reaped = 0;
    for round in 0..ROUNDS {
        while READY.load(SeqCst) < (round as usize + 1) * WORKERS {
            thread::yield_now();
        }
        // Time for them to block. If one is late, it only asks less in this round.
        thread::sleep(Duration::from_millis(10));
        let pid = unsafe { must(libc::fork()) };
        if pid == 0 {
            unsafe { libc::_exit(0) };
        }
        if unsafe { Child::of(pid).ended() } == 0 {
            forks_reaped += 1;
        }
        GATE.store(round + 1, SeqCst);
        unsafe {
            must(libc::syscall(
                libc::SYS_futex,
                GATE.as_ptr(),
                WAKE,
                i32::MAX,
            ))
        };
    }
    for worker in workers {
        worker.join().unwrap();
    }
    STOP.store(true, SeqCst);
    for spinner in spinners {
        spinner.join().unwrap();
    }
    println!(
        "workers_ok={} forks_reaped={forks_reaped}",
        SURVIVED.load(SeqCst)
    );
    println!("FORKFPRECLAIM_DONE");
}
