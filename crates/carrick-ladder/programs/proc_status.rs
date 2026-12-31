#![no_std]
#![no_main]

//! `/proc/<pid>/status` and `/proc/<pid>/task/<tid>/status`, also through `/proc/self`:
//! proc_pid_status(5).
//!
//! Asks real Linux about:
//! - `proc_status`: mode, size, EOF, lseek(0), `Name`, `State`, `Tgid`, `Pid`, `PPid`, `Threads`,
//!   `SigPnd`, `ShdPnd`, `SigBlk`, `SigIgn`, `SigCgt` on self, a sleeping sibling thread, and a
//!   zombie child, plus `ENOENT` after exit/reap.
//! - `proc_status sigtimedwait`: `SigBlk` while a sibling thread sleeps in `rt_sigtimedwait(2)`
//!   waiting for `SIGUSR1` while both `SIGUSR1` and `SIGUSR2` are blocked.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

mod shared;
mod shared_files;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_files::*;
use shared_proc::{sleeps_in, state_of};
use shared_signals::*;

const EXIT_THREAD: u64 = number(60, 93);
const RT_SIGTIMEDWAIT: u64 = number(128, 137);
const RT_SIGSUSPEND: u64 = number(130, 133);
const PR_SET_NAME: u64 = 15;
const SEEK_SET: u64 = 0;
const SIGALRM: u64 = 14;
const SIGTERM: u64 = 15;
const OUR_SIGNALS: u64 = only(SIGUSR1) | only(SIGUSR2) | only(SIGALRM);

struct PathBuf {
    buf: [u8; 96],
    from: usize,
}
impl PathBuf {
    fn new() -> Self {
        let mut buf = [0u8; 96];
        buf[95] = 0;
        PathBuf { buf, from: 95 }
    }
    fn push(&mut self, bytes: &[u8]) {
        self.from -= bytes.len();
        self.buf[self.from..][..bytes.len()].copy_from_slice(bytes);
    }
    fn push_num(&mut self, mut n: u64) {
        loop {
            self.push(&[b'0' + (n % 10) as u8]);
            n /= 10;
            if n == 0 {
                break;
            }
        }
    }
    fn as_cstr(&self) -> &CStr {
        CStr::from_bytes_with_nul(&self.buf[self.from..]).unwrap()
    }
}

fn path_pid_status(pid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/status");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}
fn path_task_status(pid: u64, tid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/status");
    p.push_num(tid);
    p.push(b"/task/");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}

fn put_bytes(bytes: &[u8]) {
    must(call(WRITE, [1, bytes.as_ptr() as u64, bytes.len() as u64]));
}

fn say_hex(label: &[u8], value: u64) {
    put_bytes(label);
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in 0..16 {
        let nibble = ((value >> ((15 - i) * 4)) & 0xf) as u8;
        buf[2 + i] = if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        };
    }
    put_bytes(&buf);
    put_bytes(b"\n");
}

fn read_all(fd: u64, buf: &mut [u8]) -> i64 {
    let mut total = 0usize;
    while total < buf.len() {
        let n = call(
            READ,
            [
                fd,
                buf[total..].as_mut_ptr() as u64,
                (buf.len() - total) as u64,
            ],
        );
        if n < 0 {
            return n;
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    total as i64
}

fn read_file(path: &CStr, buf: &mut [u8]) -> i64 {
    let fd = open(path, 0);
    if fd < 0 {
        return fd;
    }
    let n = read_all(fd as u64, buf);
    must(call(CLOSE, [fd as u64]));
    n
}

fn find_field<'a>(content: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    for line in content.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(key) {
            return Some(rest);
        }
    }
    None
}

fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut n = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(n)
}

fn parse_hex_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => return None,
        };
        v = v.checked_mul(16)?.checked_add(d)?;
    }
    Some(v)
}

fn say_bytes_hex(label: &[u8], bytes: &[u8]) {
    put_bytes(label);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pair = [0u8; 2];
    for &b in bytes {
        pair[0] = HEX[usize::from(b >> 4)];
        pair[1] = HEX[usize::from(b & 0xf)];
        put_bytes(&pair);
    }
    put_bytes(b"\n");
}

fn say_field_hex_bytes(prefix: &[u8], content: &[u8], key: &[u8]) {
    put_bytes(prefix);
    put_bytes(key);
    match find_field(content, key) {
        Some(val) => say_bytes_hex(b"", val),
        None => put_bytes(b"<missing>\n"),
    }
}

fn say_field_text(prefix: &[u8], content: &[u8], key: &[u8]) {
    put_bytes(prefix);
    put_bytes(key);
    match find_field(content, key) {
        Some(val) => {
            put_bytes(val);
            put_bytes(b"\n");
        }
        None => put_bytes(b"<missing>\n"),
    }
}

fn say_field_diff(prefix: &[u8], content: &[u8], key: &[u8], expected: u64) {
    put_bytes(prefix);
    put_bytes(key);
    match find_field(content, key).and_then(parse_u64) {
        Some(val) => say(b"diff ", val as i64 - expected as i64),
        None => put_bytes(b"<missing>\n"),
    }
}

fn say_field_hex_masked(prefix: &[u8], content: &[u8], key: &[u8], mask: u64) {
    put_bytes(prefix);
    put_bytes(key);
    match find_field(content, key).and_then(parse_hex_u64) {
        Some(val) => say_hex(b"", val & mask),
        None => put_bytes(b"<missing>\n"),
    }
}

fn wait_sleeps_in(pid: u64, tid: u64, wanted: u64) {
    loop {
        match state_of(pid, tid) {
            Ok(b'Z') => stop(b"thread exited while waiting to sleep", 0),
            Ok(b'S') => match sleeps_in(pid, tid) {
                Ok(Some(n)) if n == wanted => return,
                Ok(_) => {}
                Err(e) => stop(b"sleeps_in failed", e),
            },
            Ok(_) => {}
            Err(e) => stop(b"state_of failed", e),
        }
        must(call(SCHED_YIELD, []));
    }
}

fn wait_zombie(pid: u64) {
    loop {
        match state_of(pid, pid) {
            Ok(b'Z') => return,
            Ok(_) => {}
            Err(e) => stop(b"state_of failed", e),
        }
        must(call(SCHED_YIELD, []));
    }
}

fn wait_gone(path: &CStr) {
    loop {
        let fd = open(path, 0);
        if fd < 0 {
            return;
        }
        must(call(CLOSE, [fd as u64]));
        must(call(SCHED_YIELD, []));
    }
}

extern "C" fn usr2_handler(_sig: i32) {}

struct SleepCtx {
    tid: AtomicU64,
    ready: AtomicU32,
    pipe_r: u64,
}

extern "C" fn sleeping_sibling(arg: u64) {
    // SAFETY: pointer to stack-pinned SleepCtx outliving the thread.
    let ctx = unsafe { &*(arg as *const SleepCtx) };
    must(call(
        PRCTL,
        [PR_SET_NAME, c"sib_status".as_ptr() as u64, 0, 0, 0],
    ));
    ctx.tid.store(must(call(GETTID, [])), Ordering::Release);
    ctx.ready.store(1, Ordering::Release);
    let mut b = [0u8; 8];
    let _ = call(READ, [ctx.pipe_r, b.as_mut_ptr() as u64, 8]);
    call(EXIT_THREAD, [0]);
    exit(98);
}

struct TimedWaitCtx {
    tid: AtomicU64,
    ready: AtomicU32,
    result: AtomicU64,
}

extern "C" fn sigtimedwait_sibling(arg: u64) {
    // SAFETY: pointer to stack-pinned TimedWaitCtx outliving the thread.
    let ctx = unsafe { &*(arg as *const TimedWaitCtx) };
    must(call(
        PRCTL,
        [PR_SET_NAME, c"sigwait_thr".as_ptr() as u64, 0, 0, 0],
    ));
    block_only(only(SIGUSR1) | only(SIGUSR2));
    ctx.tid.store(must(call(GETTID, [])), Ordering::Release);
    ctx.ready.store(1, Ordering::Release);
    let wait_set = only(SIGUSR1);
    let r = call(RT_SIGTIMEDWAIT, [&raw const wait_set as u64, 0, 0, SET_LEN]);
    ctx.result.store(r as u64, Ordering::Release);
    call(EXIT_THREAD, [0]);
    exit(97);
}

struct ExitedLeaderCtx {
    pipe_r: u64,
}

extern "C" fn exited_leader_sibling(arg: u64) {
    // SAFETY: pointer to stack-pinned ExitedLeaderCtx outliving the thread.
    let ctx = unsafe { &*(arg as *const ExitedLeaderCtx) };
    let mut b = [0u8; 8];
    let _ = call(READ, [ctx.pipe_r, b.as_mut_ptr() as u64, 8]);
    exit(0);
}

fn make_pipe() -> [u64; 2] {
    let mut fds = [0u32; 2];
    must(call(PIPE2, [fds.as_mut_ptr() as u64, 0]));
    [u64::from(fds[0]), u64::from(fds[1])]
}

fn main(start: Start) {
    match start.part {
        b"" => check_basic(),
        b"sigtimedwait" => check_sigtimedwait(),
        b"stopped" => check_stopped(),
        _ => no_such_part(),
    }
    exit(0);
}

fn check_stopped() {
    const SIGSTOP: u64 = 19;
    const SIGCONT: u64 = 18;
    const WUNTRACED: u64 = 2;
    const WCONTINUED: u64 = 8;

    let mut buf = [0u8; 4096];
    let p = make_pipe();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [p[1]]));
        must(call(
            PRCTL,
            [PR_SET_NAME, c"stopped_kid".as_ptr() as u64, 0, 0, 0],
        ));
        let mut b = [0u8; 1];
        let _ = call(READ, [p[0], b.as_mut_ptr() as u64, 1]);
        exit(0);
    }
    must(call(CLOSE, [p[0]]));
    wait_sleeps_in(child, child, READ);
    must(call(KILL, [child, SIGSTOP]));
    let mut wstatus: u32 = 0;
    let w = must(call(WAIT4, [child, &raw mut wstatus as u64, WUNTRACED, 0]));
    title(b"stopped child");
    say(b"  waited_same ", (w == child).into());
    say(b"  stopped_sig ", ((wstatus >> 8) & 0xff) as i64);

    let pid_path = path_pid_status(child);
    let n = must(read_file(pid_path.as_cstr(), &mut buf)) as usize;
    say_field_text(b"  pid ", &buf[..n], b"Name:\t");
    say_field_text(b"  pid ", &buf[..n], b"State:\t");

    let task_path = path_task_status(child, child);
    let n = must(read_file(task_path.as_cstr(), &mut buf)) as usize;
    say_field_text(b"  task ", &buf[..n], b"Name:\t");
    say_field_text(b"  task ", &buf[..n], b"State:\t");

    must(call(KILL, [child, SIGCONT]));
    let mut cstatus: u32 = 0;
    let cw = must(call(WAIT4, [child, &raw mut cstatus as u64, WCONTINUED, 0]));
    say(b"  continued_same ", (cw == child).into());
    let one = [1u8];
    must(call(WRITE, [p[1], one.as_ptr() as u64, 1]));
    must(call(CLOSE, [p[1]]));
    ended(child, 0);
}

fn check_sigtimedwait() {
    let pid = must(call(GETPID, []));
    let mut buf = [0u8; 4096];
    title(b"rt_sigtimedwait SigBlk");
    let tw_ctx = TimedWaitCtx {
        tid: AtomicU64::new(0),
        ready: AtomicU32::new(0),
        result: AtomicU64::new(0),
    };
    let _ = must(clone_does(
        A_THREAD,
        [0, 0, 0],
        sigtimedwait_sibling,
        &raw const tw_ctx as u64,
    ));
    while tw_ctx.ready.load(Ordering::Acquire) == 0 {
        must(call(SCHED_YIELD, []));
    }
    let tw_tid = tw_ctx.tid.load(Ordering::Acquire);
    wait_sleeps_in(pid, tw_tid, RT_SIGTIMEDWAIT);
    let tw_path = path_task_status(pid, tw_tid);
    let n = must(read_file(tw_path.as_cstr(), &mut buf)) as usize;
    let content = &buf[..n];
    say_field_text(b"  ", content, b"Name:\t");
    say_field_text(b"  ", content, b"State:\t");
    say_field_hex_masked(b"  ", content, b"SigBlk:\t", only(SIGUSR1) | only(SIGUSR2));
    must(call(TGKILL, [pid, tw_tid, SIGUSR1]));
    wait_gone(tw_path.as_cstr());
    say(
        b"  rt_sigtimedwait ret ",
        tw_ctx.result.load(Ordering::Acquire) as i64,
    );
}

fn check_basic() {
    let pid = must(call(GETPID, []));
    must(call(
        PRCTL,
        [PR_SET_NAME, c"status_main".as_ptr() as u64, 0, 0, 0],
    ));

    // 1. Self: mode, size, EOF, lseek(0), Name, State, Tgid, Pid, Threads.
    title(b"self /proc/self/status");
    let fd = must(open(c"/proc/self/status", 0));
    let st = Stat::opened(fd).unwrap();
    say(b"  mode ", i64::from(st.mode));
    say(b"  size ", st.size);
    let mut buf = [0u8; 4096];
    let n1 = must(read_all(fd, &mut buf)) as usize;
    let content = &buf[..n1];
    say_field_text(b"  ", content, b"Name:\t");
    say_field_text(b"  ", content, b"State:\t");
    say_field_diff(b"  ", content, b"Tgid:\t", pid);
    say_field_diff(b"  ", content, b"Pid:\t", pid);
    say_field_text(b"  ", content, b"Threads:\t");

    let mut eof = [0u8; 16];
    say(
        b"  second read ",
        call(READ, [fd, eof.as_mut_ptr() as u64, eof.len() as u64]),
    );
    say(b"  lseek 0 ", call(LSEEK, [fd, 0, SEEK_SET]));
    let mut buf2 = [0u8; 4096];
    let n2 = must(read_all(fd, &mut buf2)) as usize;
    say_field_text(b"  after lseek ", &buf2[..n2], b"Name:\t");
    say_field_text(b"  after lseek ", &buf2[..n2], b"State:\t");
    must(call(CLOSE, [fd]));

    // 2. Signal masks on self: SIGUSR1 ignored, SIGUSR2 caught, SIGUSR1|SIGUSR2|SIGALRM blocked,
    //    SIGUSR2 pending on thread (tgkill), SIGALRM pending on process (kill).
    title(b"signal masks on self");
    Action::plain(IGNORE).set(SIGUSR1);
    Action::plain(usr2_handler as *const () as u64).set(SIGUSR2);
    block_only(OUR_SIGNALS);
    must(call(TGKILL, [pid, pid, SIGUSR2]));
    must(call(KILL, [pid, SIGALRM]));
    let n = must(read_file(c"/proc/self/status", &mut buf)) as usize;
    let content = &buf[..n];
    say_field_hex_masked(b"  ", content, b"SigPnd:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"ShdPnd:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigBlk:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigIgn:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigCgt:\t", OUR_SIGNALS);

    // Discard pending signals by setting SIG_IGN before unblocking, without needing rt_sigtimedwait.
    Action::plain(IGNORE).set(SIGUSR2);
    Action::plain(IGNORE).set(SIGALRM);
    block_only(NONE_AT_ALL);
    Action::plain(DEFAULT).set(SIGUSR1);
    Action::plain(DEFAULT).set(SIGUSR2);
    Action::plain(DEFAULT).set(SIGALRM);

    // 3. Sibling thread sleeping in read: /proc/self/status, /proc/<pid>/task/<tid>/status, /proc/<tid>/status.
    title(b"sleeping sibling thread");
    let pipe = make_pipe();
    let s_ctx = SleepCtx {
        tid: AtomicU64::new(0),
        ready: AtomicU32::new(0),
        pipe_r: pipe[0],
    };
    let _ = must(clone_does(
        A_THREAD,
        [0, 0, 0],
        sleeping_sibling,
        &raw const s_ctx as u64,
    ));
    while s_ctx.ready.load(Ordering::Acquire) == 0 {
        must(call(SCHED_YIELD, []));
    }
    let sib_tid = s_ctx.tid.load(Ordering::Acquire);
    wait_sleeps_in(pid, sib_tid, READ);

    let n = must(read_file(c"/proc/self/status", &mut buf)) as usize;
    say_field_text(b"  leader ", &buf[..n], b"Threads:\t");

    let task_path = path_task_status(pid, sib_tid);
    let n = must(read_file(task_path.as_cstr(), &mut buf)) as usize;
    let content = &buf[..n];
    say_field_text(b"  task/tid ", content, b"Name:\t");
    say_field_text(b"  task/tid ", content, b"State:\t");
    say_field_diff(b"  task/tid ", content, b"Tgid:\t", pid);
    say_field_diff(b"  task/tid ", content, b"Pid:\t", sib_tid);
    say_field_text(b"  task/tid ", content, b"Threads:\t");

    let top_path = path_pid_status(sib_tid);
    let n = must(read_file(top_path.as_cstr(), &mut buf)) as usize;
    let content = &buf[..n];
    say_field_text(b"  /proc/tid ", content, b"Name:\t");
    say_field_text(b"  /proc/tid ", content, b"State:\t");
    say_field_diff(b"  /proc/tid ", content, b"Tgid:\t", pid);
    say_field_diff(b"  /proc/tid ", content, b"Pid:\t", sib_tid);

    let one = [1u8; 1];
    must(call(WRITE, [pipe[1], one.as_ptr() as u64, 1]));
    wait_gone(task_path.as_cstr());
    must(call(CLOSE, [pipe[0]]));
    must(call(CLOSE, [pipe[1]]));

    say(b"  after exit open task/tid ", open(task_path.as_cstr(), 0));
    say(b"  after exit open /proc/tid ", open(top_path.as_cstr(), 0));
    let n = must(read_file(c"/proc/self/status", &mut buf)) as usize;
    say_field_text(b"  after exit leader ", &buf[..n], b"Threads:\t");

    // 4. Escaping of Name: in /proc/self/status for bytes 1..=31, '\\', 127, and a\nb\c.
    title(b"escaped name in status");
    let name_a: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0];
    let name_b: [u8; 16] = [
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 0,
    ];
    let name_c: [u8; 9] = [31, b'\\', 127, b'a', b'\n', b'b', b'\\', b'c', 0];
    for (label, name) in [
        (&b"  bytes 1..15 "[..], &name_a[..]),
        (&b"  bytes 16..30 "[..], &name_b[..]),
        (&b"  bytes 31,bs,127,nl "[..], &name_c[..]),
    ] {
        must(call(PRCTL, [PR_SET_NAME, name.as_ptr() as u64, 0, 0, 0]));
        let n = must(read_file(c"/proc/self/status", &mut buf)) as usize;
        say_field_hex_bytes(label, &buf[..n], b"Name:\t");
        say_field_text(label, &buf[..n], b"State:\t");
    }
    must(call(
        PRCTL,
        [PR_SET_NAME, c"status_main".as_ptr() as u64, 0, 0, 0],
    ));

    // 5. Live child sleeping in rt_sigsuspend with distinct signal masks.
    title(b"sleeping child in sigsuspend");
    let child = fork();
    if child == 0 {
        let cpid = must(call(GETPID, []));
        must(call(
            PRCTL,
            [PR_SET_NAME, c"suspend_kid".as_ptr() as u64, 0, 0, 0],
        ));
        Action::plain(IGNORE).set(SIGALRM);
        Action::plain(usr2_handler as *const () as u64).set(SIGUSR2);
        Action::heard(0).set(SIGTERM);
        block_only(only(SIGUSR1) | only(SIGUSR2));
        must(call(TGKILL, [cpid, cpid, SIGUSR1]));
        must(call(KILL, [cpid, SIGUSR2]));
        let susp = only(SIGUSR1) | only(SIGUSR2) | only(SIGALRM);
        let _ = call(RT_SIGSUSPEND, [&raw const susp as u64, SET_LEN]);
        exit(0);
    }
    wait_sleeps_in(child, child, RT_SIGSUSPEND);
    let s_path = path_pid_status(child);
    let n = must(read_file(s_path.as_cstr(), &mut buf)) as usize;
    let content = &buf[..n];
    say_field_text(b"  ", content, b"Name:\t");
    say_field_text(b"  ", content, b"State:\t");
    say_field_hex_masked(b"  ", content, b"SigPnd:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"ShdPnd:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigBlk:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigIgn:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigCgt:\t", OUR_SIGNALS);
    must(call(KILL, [child, SIGTERM]));
    ended(child, 0);

    // 6. Zombie child: /proc/<child>/status with signal masks, then ENOENT after reap.
    title(b"zombie child");
    let child = fork();
    if child == 0 {
        let cpid = must(call(GETPID, []));
        must(call(
            PRCTL,
            [PR_SET_NAME, c"zombie_kid".as_ptr() as u64, 0, 0, 0],
        ));
        Action::plain(IGNORE).set(SIGALRM);
        Action::plain(usr2_handler as *const () as u64).set(SIGUSR2);
        block_only(only(SIGUSR1) | only(SIGUSR2));
        must(call(TGKILL, [cpid, cpid, SIGUSR1]));
        must(call(KILL, [cpid, SIGUSR2]));
        exit(0);
    }
    wait_zombie(child);
    let z_path = path_pid_status(child);
    let n = must(read_file(z_path.as_cstr(), &mut buf)) as usize;
    let content = &buf[..n];
    say_field_text(b"  ", content, b"Name:\t");
    say_field_text(b"  ", content, b"State:\t");
    say_field_diff(b"  ", content, b"Tgid:\t", child);
    say_field_diff(b"  ", content, b"Pid:\t", child);
    say_field_diff(b"  ", content, b"PPid:\t", pid);
    say_field_text(b"  ", content, b"Threads:\t");
    say_field_hex_masked(b"  ", content, b"SigPnd:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"ShdPnd:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigBlk:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigIgn:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigCgt:\t", OUR_SIGNALS);

    ended(child, 0);
    say(b"  after reap open ", open(z_path.as_cstr(), 0));

    // 7. Exited first thread while sibling thread still lives.
    title(b"exited leader while sibling lives");
    let el_pipe = make_pipe();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [el_pipe[1]]));
        let cpid = must(call(GETPID, []));
        must(call(
            PRCTL,
            [PR_SET_NAME, c"dead_leader".as_ptr() as u64, 0, 0, 0],
        ));
        Action::plain(IGNORE).set(SIGALRM);
        Action::plain(usr2_handler as *const () as u64).set(SIGUSR2);
        block_only(only(SIGUSR1) | only(SIGUSR2));
        must(call(TGKILL, [cpid, cpid, SIGUSR1]));
        must(call(KILL, [cpid, SIGUSR2]));
        static mut EL_CTX: ExitedLeaderCtx = ExitedLeaderCtx { pipe_r: 0 };
        // SAFETY: only this child process accesses EL_CTX before spawning its sibling.
        let ptr = unsafe {
            EL_CTX.pipe_r = el_pipe[0];
            &raw const EL_CTX as u64
        };
        let _ = must(clone_does(A_THREAD, [0, 0, 0], exited_leader_sibling, ptr));
        call(EXIT_THREAD, [0]);
        exit(96);
    }
    must(call(CLOSE, [el_pipe[0]]));
    wait_zombie(child);
    let el_path = path_pid_status(child);
    let n = must(read_file(el_path.as_cstr(), &mut buf)) as usize;
    let content = &buf[..n];
    say_field_text(b"  ", content, b"Name:\t");
    say_field_text(b"  ", content, b"State:\t");
    say_field_text(b"  ", content, b"Threads:\t");
    say_field_hex_masked(b"  ", content, b"SigPnd:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"ShdPnd:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigBlk:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigIgn:\t", OUR_SIGNALS);
    say_field_hex_masked(b"  ", content, b"SigCgt:\t", OUR_SIGNALS);
    must(call(WRITE, [el_pipe[1], one.as_ptr() as u64, 1]));
    must(call(CLOSE, [el_pipe[1]]));
    ended(child, 0);
}
