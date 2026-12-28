//! Multithreaded-fork PARENT-heap-corruption reducer.
//!
//! A sibling thread churns `pipe(2)`s while the MAIN thread repeatedly `fork()`s a child that fails to `execve` a nonexistent
//! command and `_exit`s, as CPython's test_subprocess.test_double_close_on_error does. The parent reaps each child.
//!
//! None of this may change the parent's memory. In the old carrick, a pointer in it was overwritten after about 130 such
//! rounds. Here a large region with known content is compared after every fork. Each fork waits until the sibling has made one more
//! pipe since the last, so that it is at work beside all of them.

use conformance_probes::{errno, Child};
use slice5::must;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[path = "../slice5/mod.rs"]
mod slice5;

static STOP: AtomicBool = AtomicBool::new(false);
/// How many pipes the sibling has made.
static PIPES: AtomicUsize = AtomicUsize::new(0);

/// Sibling thread: create pipes without a pause, concurrently with the
/// main thread's forks — exactly the window where a multithreaded fork must
/// quiesce a sibling that is mid-syscall. It closes them after every 16, and the last ones at the end.
extern "C" fn pipe_churner(_: *mut c_void) -> *mut c_void {
    let mut fds: Vec<i32> = Vec::new();
    let close_all = |fds: &mut Vec<i32>| {
        for fd in fds.drain(..) {
            unsafe { must(libc::close(fd)) };
        }
    };
    while !STOP.load(Ordering::Relaxed) {
        let mut p = [0i32; 2];
        unsafe { must(libc::pipe(p.as_mut_ptr())) };
        fds.extend(p);
        PIPES.fetch_add(1, Ordering::Relaxed);
        if fds.len() == 2 * 16 {
            close_all(&mut fds);
        }
    }
    close_all(&mut fds);
    std::ptr::null_mut()
}

const N_CANARY: usize = 1 << 16; // 64Ki u64 = 512 KiB heap canary region
/// More than the 130 rounds that the old mistake took.
const ITERS: usize = 200;

#[inline]
fn canary(i: usize) -> u64 {
    0xCA11_AB1E_0000_0000u64 ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn main() {
    use std::io::Write;

    // Heap canary region kept alive across every fork.
    let buf: Vec<u64> = (0..N_CANARY).map(canary).collect();

    let mut tid: libc::pthread_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::pthread_create(
            &mut tid,
            std::ptr::null(),
            pipe_churner,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "pthread_create");
    println!("thread_started=true");
    let _ = std::io::stdout().flush();

    let bogus = c"/nonexisting_i_hope_mtforkcorrupt";
    let argv = [bogus.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null()];

    let mut forks_ok = 0usize;
    let mut first_corrupt_iter: i64 = -1;
    let mut pipes = 0;
    for it in 0..ITERS {
        // Heap churn each iteration, like CPython object allocation between
        // subprocess spawns — gives any stray write a fresh target.
        let churn: Vec<u64> = (0..2048).map(|x| canary(x ^ it)).collect();
        std::hint::black_box(&churn);

        while PIPES.load(Ordering::Relaxed) == pipes {
            std::thread::yield_now();
        }
        pipes = PIPES.load(Ordering::Relaxed);
        let pid = unsafe { must(libc::fork()) };
        if pid == 0 {
            // Fails to exec, and must _exit without returning into Rust.
            unsafe {
                libc::execve(bogus.as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(if errno() == libc::ENOENT { 127 } else { 1 });
            }
        } else if pid > 0 {
            let status = unsafe { Child::of(pid).ended() };
            forks_ok += usize::from(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 127);
        }

        // Verify the parent's heap canaries survived the fork+reap.
        if first_corrupt_iter < 0 {
            for (i, &v) in buf.iter().enumerate() {
                if v != canary(i) {
                    first_corrupt_iter = it as i64;
                    break;
                }
            }
        }
        std::hint::black_box(&buf);
    }
    STOP.store(true, Ordering::Relaxed);
    let joined = unsafe { libc::pthread_join(tid, std::ptr::null_mut()) };
    println!("thread_joined={}", joined == 0);

    println!("forks_done={}", forks_ok == ITERS);
    println!("canaries_intact={}", first_corrupt_iter < 0);
}
