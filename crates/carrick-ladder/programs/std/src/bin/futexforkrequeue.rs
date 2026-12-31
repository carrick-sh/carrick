//! Cross-process `FUTEX_CMP_REQUEUE` on shared anonymous memory: six forked
//! children park in shared `FUTEX_WAIT` on `word0`; the parent calls
//! `FUTEX_CMP_REQUEUE` to wake 1, requeue 2 to `word1`, and leave 3 on `word0`,
//! then wakes `word1` and `word0` in turn and verifies all counts.

use std::sync::atomic::{AtomicU32, Ordering};

const SYS_FUTEX: libc::c_long = libc::SYS_futex;
const FUTEX_WAIT: libc::c_int = 0;
const FUTEX_WAKE: libc::c_int = 1;
const FUTEX_CMP_REQUEUE: libc::c_int = 4;

const WAITERS: usize = 6;
const WAKE_COUNT: u32 = 1;
const REQUEUE_COUNT: u32 = 2;
const WAKE_ALL: u32 = i32::MAX as u32;

#[repr(C)]
struct SharedPage {
    word0: AtomicU32,
    word1: AtomicU32,
    returned: AtomicU32,
    normal_wakes: AtomicU32,
    other_returns: AtomicU32,
}

unsafe fn futex_wait(addr: *const AtomicU32, value: u32) -> libc::c_long {
    libc::syscall(
        SYS_FUTEX,
        addr,
        FUTEX_WAIT,
        value,
        std::ptr::null::<libc::timespec>(),
    )
}

unsafe fn futex_wake(addr: *const AtomicU32, count: u32) -> libc::c_long {
    libc::syscall(
        SYS_FUTEX,
        addr,
        FUTEX_WAKE,
        count,
        std::ptr::null::<libc::timespec>(),
    )
}

unsafe fn futex_cmp_requeue(
    from: *const AtomicU32,
    wake: u32,
    requeue: u32,
    to: *const AtomicU32,
    compare: u32,
) -> libc::c_long {
    libc::syscall(
        SYS_FUTEX,
        from,
        FUTEX_CMP_REQUEUE,
        wake,
        requeue as u64,
        to,
        compare as u64,
    )
}

fn proc_state(pid: libc::pid_t) -> Option<char> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = s.rsplit_once(") ")?.1;
    after.chars().next()
}

unsafe fn cleanup_and_exit(shared: *const SharedPage, pids: &[libc::pid_t], code: i32) -> ! {
    (*shared).word0.store(1, Ordering::Release);
    futex_wake(&(*shared).word0, WAKE_ALL);
    futex_wake(&(*shared).word1, WAKE_ALL);
    for &pid in pids {
        let mut st = 0;
        libc::waitpid(pid, &mut st, 0);
    }
    libc::_exit(code);
}

fn main() {
    unsafe {
        let page = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if page == libc::MAP_FAILED {
            libc::_exit(1);
        }
        let shared = page as *const SharedPage;

        let mut ready_pipe = [-1i32; 2];
        if libc::pipe(ready_pipe.as_mut_ptr()) != 0 {
            libc::_exit(1);
        }

        let mut pids = Vec::with_capacity(WAITERS);
        for _ in 0..WAITERS {
            let pid = libc::fork();
            if pid < 0 {
                libc::close(ready_pipe[0]);
                libc::close(ready_pipe[1]);
                cleanup_and_exit(shared, &pids, 1);
            }
            if pid == 0 {
                libc::close(ready_pipe[0]);
                let b = [1u8];
                let _ = libc::write(ready_pipe[1], b.as_ptr() as *const libc::c_void, 1);
                libc::close(ready_pipe[1]);
                let rc = futex_wait(&(*shared).word0, 0);
                if rc == 0 {
                    (*shared).normal_wakes.fetch_add(1, Ordering::SeqCst);
                } else {
                    (*shared).other_returns.fetch_add(1, Ordering::SeqCst);
                }
                (*shared).returned.fetch_add(1, Ordering::SeqCst);
                futex_wake(&(*shared).returned, 1);
                libc::_exit(0);
            }
            pids.push(pid);
        }
        libc::close(ready_pipe[1]);

        let mut got = 0usize;
        let mut buf = [0u8; 16];
        while got < WAITERS {
            let n = libc::read(
                ready_pipe[0],
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            );
            if n <= 0 {
                libc::close(ready_pipe[0]);
                cleanup_and_exit(shared, &pids, 1);
            }
            got += n as usize;
        }
        libc::close(ready_pipe[0]);

        for &pid in &pids {
            loop {
                match proc_state(pid) {
                    Some('S') => break,
                    Some('Z' | 'X') | None => cleanup_and_exit(shared, &pids, 1),
                    Some(_) => {
                        libc::sched_yield();
                    }
                }
            }
        }

        let moved = futex_cmp_requeue(
            &(*shared).word0,
            WAKE_COUNT,
            REQUEUE_COUNT,
            &(*shared).word1,
            0,
        );
        let returned_after_requeue = if moved > 0 {
            loop {
                let cur = (*shared).returned.load(Ordering::Acquire);
                if cur >= WAKE_COUNT {
                    break cur;
                }
                let _ = futex_wait(&(*shared).returned, cur);
            }
        } else {
            (*shared).returned.load(Ordering::Acquire)
        };

        let wake1 = futex_wake(&(*shared).word1, WAKE_ALL);
        (*shared).word0.store(1, Ordering::Release);
        let wake0 = futex_wake(&(*shared).word0, WAKE_ALL);

        let mut exited_ok = 0usize;
        for &pid in &pids {
            let mut st = 0;
            if libc::waitpid(pid, &mut st, 0) == pid
                && libc::WIFEXITED(st)
                && libc::WEXITSTATUS(st) == 0
            {
                exited_ok += 1;
            }
        }

        println!(
            "cmp_requeue_returned_requested={}",
            moved == i64::from(WAKE_COUNT + REQUEUE_COUNT) as libc::c_long
        );
        println!(
            "only_direct_wake_returned_before_dest={}",
            returned_after_requeue == WAKE_COUNT
        );
        println!(
            "wake_destination_count_expected={}",
            wake1 == i64::from(REQUEUE_COUNT) as libc::c_long
        );
        println!(
            "wake_original_count_expected={}",
            wake0 == i64::from(WAITERS as u32 - WAKE_COUNT - REQUEUE_COUNT) as libc::c_long
        );
        println!(
            "normal_wake_count_expected={}",
            (*shared).normal_wakes.load(Ordering::SeqCst) == WAITERS as u32
        );
        println!(
            "other_return_count_zero={}",
            (*shared).other_returns.load(Ordering::SeqCst) == 0
        );
        println!("children_exited_all={}", exited_ok == WAITERS);

        libc::munmap(page, 4096);
    }
}
