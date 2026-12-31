//! Forked child futex wake groups: 55 threads (`sum(1..=10)`) sleep on a
//! private futex, are checked via `/proc/<tid>/stat` and
//! `/proc/<tgid>/task/<tid>/stat`, and are woken in groups of 1..=10.

use conformance_probes::{Child, errno, must};
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

const FUTEX_WAIT: libc::c_int = 0;
const FUTEX_WAKE: libc::c_int = 1;
const FUTEX_PRIVATE_FLAG: libc::c_int = 128;
const MAX_GROUP: usize = 10;
const WAITERS: usize = MAX_GROUP * (MAX_GROUP + 1) / 2;

static WORD: AtomicU32 = AtomicU32::new(0);
static EXITED: AtomicU32 = AtomicU32::new(0);
static TIDS: [AtomicI32; WAITERS] = [const { AtomicI32::new(0) }; WAITERS];

unsafe fn futex_wait_private(uaddr: *mut u32, val: u32) -> libc::c_long {
    libc::syscall(
        libc::SYS_futex,
        uaddr,
        FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
        val,
        std::ptr::null::<libc::timespec>(),
    )
}

unsafe fn futex_wake_private(uaddr: *mut u32, n: u32) -> libc::c_long {
    libc::syscall(
        libc::SYS_futex,
        uaddr,
        FUTEX_WAKE | FUTEX_PRIVATE_FLAG,
        n,
        std::ptr::null::<libc::timespec>(),
    )
}

fn stat_state(path: String) -> Option<char> {
    let stat = std::fs::read_to_string(&path).expect("read /proc/.../stat");
    let rparen = stat.rfind(')')?;
    stat[rparen + 1..].split_whitespace().next()?.chars().next()
}

extern "C" fn child_thread(arg: *mut libc::c_void) -> *mut libc::c_void {
    let idx = arg as usize;
    unsafe {
        let tid = must(libc::syscall(libc::SYS_gettid)) as i32;
        TIDS[idx].store(tid, Ordering::SeqCst);
        let rc = futex_wait_private(WORD.as_ptr(), 0);
        if rc == -1 && errno() == libc::ENOSYS {
            libc::_exit(101);
        }
    }
    EXITED.fetch_add(1, Ordering::SeqCst);
    std::ptr::null_mut()
}

fn child_main() -> i32 {
    WORD.store(0, Ordering::SeqCst);
    EXITED.store(0, Ordering::SeqCst);
    for slot in &TIDS {
        slot.store(0, Ordering::SeqCst);
    }
    let tgid = std::process::id();
    let mut threads = Vec::with_capacity(WAITERS);
    for idx in 0..WAITERS {
        let mut thread = std::mem::MaybeUninit::<libc::pthread_t>::uninit();
        let ret = unsafe {
            libc::pthread_create(
                thread.as_mut_ptr(),
                std::ptr::null(),
                child_thread,
                idx as *mut libc::c_void,
            )
        };
        assert_eq!(ret, 0, "pthread_create failed: {ret}");
        threads.push(unsafe { thread.assume_init() });
    }

    while !TIDS.iter().all(|tid| tid.load(Ordering::SeqCst) > 0) {
        std::thread::yield_now();
    }
    let known = TIDS.iter().filter(|t| t.load(Ordering::SeqCst) > 0).count();

    let task_dir_has_tgid = std::fs::read_dir(format!("/proc/{tgid}/task"))
        .map(|entries| {
            entries.filter_map(Result::ok).any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name == tgid.to_string())
            })
        })
        .unwrap_or(false);

    loop {
        let mut direct_sleeping = 0usize;
        let mut task_sleeping = 0usize;
        for slot in &TIDS {
            let tid = slot.load(Ordering::SeqCst);
            if stat_state(format!("/proc/{tid}/stat")) == Some('S') {
                direct_sleeping += 1;
            }
            if stat_state(format!("/proc/{tgid}/task/{tid}/stat")) == Some('S') {
                task_sleeping += 1;
            }
        }
        if direct_sleeping == WAITERS && task_sleeping == WAITERS {
            break;
        }
        std::thread::yield_now();
    }

    let mut wake_ok = true;
    let mut wake_returns = Vec::with_capacity(MAX_GROUP);
    for count in 1..=MAX_GROUP {
        let woken = unsafe { must(futex_wake_private(WORD.as_ptr(), count as u32)) };
        wake_returns.push(woken);
        wake_ok &= woken == count as libc::c_long;
    }
    for thread in threads {
        let ret = unsafe { libc::pthread_join(thread, std::ptr::null_mut()) };
        assert_eq!(ret, 0, "pthread_join failed: {ret}");
    }

    println!("child_known_tids={known}");
    println!("spawned_threads={WAITERS}");
    println!("task_dir_has_tgid={task_dir_has_tgid}");
    println!("child_direct_sleeping={WAITERS}");
    println!("child_task_sleeping={WAITERS}");
    println!("wake_returns={wake_returns:?}");
    println!("wake_counts_ok={wake_ok}");
    println!("child_exited={}", EXITED.load(Ordering::SeqCst));
    println!("child_joined=true");
    if known == WAITERS
        && task_dir_has_tgid
        && wake_ok
        && EXITED.load(Ordering::SeqCst) == WAITERS as u32
    {
        0
    } else {
        1
    }
}

fn main() {
    let pid = must(unsafe { libc::fork() });
    if pid == 0 {
        let grandchild = must(unsafe { libc::fork() });
        if grandchild == 0 {
            std::process::exit(child_main());
        }
        let status = unsafe { Child::of(grandchild).ended() };
        println!("grandchild_fork_ok=true");
        let exit_ok = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
        std::process::exit(if exit_ok { 0 } else { 1 });
    }
    let status = unsafe { Child::of(pid).ended() };
    let exit_ok = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    println!("fork_ok=true");
    println!("child_exit_ok={exit_ok}");
}
