#![no_std]
#![no_main]

//! `/proc/<pid>/syscall` and `/proc/<pid>/task/<tid>/syscall`, also through `/proc/self`: proc_pid_syscall(5).
//!
//! - `proc_syscall` asks about self, a sleeping child, a zombie child (held-open and fresh open),
//!   a reaped child, a spinning child, and a sleeping sibling thread.
//! - `proc_syscall stopped` asks about a child stopped with `SIGSTOP` while sleeping in `read`
//!   and while spinning in user space.

use core::{
    ffi::CStr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

mod shared;
mod shared_files;
mod shared_signals;
use shared::*;
use shared_files::*;
use shared_signals::*;

const EXIT_THREAD: u64 = number(60, 93);
const SETUID: u64 = number(105, 146);
const PR_SET_DUMPABLE: u64 = 4;
const SEEK_SET: u64 = 0;
const WUNTRACED: u64 = 2;
const PROT_READ_WRITE: u64 = 3;
const MAP_SHARED_ANON: u64 = 0x21;
/// Base address of this static ELF (`--image-base=0x400000`) and a generous upper bound for its code.
const CODE_LO: u64 = 0x40_0000;
const CODE_HI: u64 = 0x44_0000;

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

fn path_pid_stat(pid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/stat");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}
fn path_pid_syscall(pid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/syscall");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}
fn path_pid_task_tid_stat(pid: u64, tid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/stat");
    p.push_num(tid);
    p.push(b"/task/");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}
fn path_pid_task_tid_syscall(pid: u64, tid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/syscall");
    p.push_num(tid);
    p.push(b"/task/");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}

fn open(path: &CStr) -> i64 {
    call(OPENAT, [AT_FDCWD, path.as_ptr() as u64, 0, 0])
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

fn read_stat_state(path: &CStr) -> Result<u8, i64> {
    let fd = open(path);
    if fd < 0 {
        return Err(fd);
    }
    let mut buf = [0u8; 512];
    let n = read_all(fd as u64, &mut buf);
    must(call(CLOSE, [fd as u64]));
    if n < 0 {
        return Err(n);
    }
    let line = &buf[..n as usize];
    let close = line.iter().rposition(|&b| b == b')').unwrap_or(0);
    Ok(line.get(close + 2).copied().unwrap_or(0))
}

fn put_bytes(bytes: &[u8]) {
    must(call(WRITE, [1, bytes.as_ptr() as u64, bytes.len() as u64]));
}

fn make_pipe() -> [u64; 2] {
    let mut fds = [0u32; 2];
    must(call(PIPE2, [&raw mut fds as u64, 0]));
    [u64::from(fds[0]), u64::from(fds[1])]
}

fn wait_state(path: &CStr, want: u8) {
    loop {
        match read_stat_state(path) {
            Ok(s) if s == want => return,
            Ok(_) => {
                must(call(SCHED_YIELD, []));
            }
            Err(_) => exit(1),
        }
    }
}

fn wait_gone(path: &CStr) {
    loop {
        match read_stat_state(path) {
            Ok(_) => {
                must(call(SCHED_YIELD, []));
            }
            Err(_) => return,
        }
    }
}

struct Parsed {
    ends_nl: bool,
    running: bool,
    is_read: bool,
    is_neg1: bool,
    fields: u64,
    hex_ok: bool,
    all_zero_hex: bool,
    hex: [u64; 8],
}

/// Waits until `/proc/.../syscall` no longer reports `"running\n"` (so the thread has actually
/// entered its kernel wait rather than only setting `'S'` in `stat`).
fn wait_not_running(path: &CStr) {
    let mut buf = [0u8; 64];
    for _ in 0..200_000 {
        let fd = open(path);
        if fd < 0 {
            return;
        }
        let n = call(READ, [fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64]);
        must(call(CLOSE, [fd as u64]));
        if n <= 0 || &buf[..n as usize] != b"running\n" {
            return;
        }
        let _ = call(SCHED_YIELD, []);
    }
}

/// After `/proc/<pid>/stat` says `'Z'`, Linux 7.0 on SMP can still briefly report `exit_group`
/// in `/proc/<pid>/syscall` until the exiting task finishes scheduling off its CPU. Wait only
/// while it still reports `exit_group` (any other answer exits immediately so bugs are not hidden).
fn wait_zombie_settled(path: &CStr) {
    let exit_prefix: &[u8] = if cfg!(target_arch = "x86_64") {
        b"231 "
    } else {
        b"94 "
    };
    let mut buf = [0u8; 64];
    for _ in 0..200_000 {
        let fd = open(path);
        if fd < 0 {
            return;
        }
        let n = call(READ, [fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64]);
        must(call(CLOSE, [fd as u64]));
        if n <= 0 || !buf[..n as usize].starts_with(exit_prefix) {
            return;
        }
        let _ = call(SCHED_YIELD, []);
    }
}

fn parse_hex_field(s: &[u8]) -> Option<u64> {
    if s.len() < 3 || s[0] != b'0' || s[1] != b'x' {
        return None;
    }
    let mut v = 0u64;
    for &b in &s[2..] {
        let d = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            _ => return None,
        };
        v = v.checked_mul(16)?.checked_add(d)?;
    }
    Some(v)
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

fn parse_syscall(raw: &[u8]) -> Parsed {
    let ends_nl = raw.last() == Some(&b'\n');
    let line = if ends_nl { &raw[..raw.len() - 1] } else { raw };
    if line == b"running" {
        return Parsed {
            ends_nl,
            running: true,
            is_read: false,
            is_neg1: false,
            fields: 1,
            hex_ok: true,
            all_zero_hex: false,
            hex: [0; 8],
        };
    }
    let mut fields = 0u64;
    let mut is_read = false;
    let mut is_neg1 = false;
    let mut hex_ok = true;
    let mut all_zero_hex = true;
    let mut hex = [0u64; 8];
    for part in line.split(|&b| b == b' ') {
        if part.is_empty() {
            hex_ok = false;
            continue;
        }
        if fields == 0 {
            if part == b"-1" {
                is_neg1 = true;
            } else if parse_u64(part) == Some(READ) {
                is_read = true;
            }
        } else {
            match parse_hex_field(part) {
                Some(v) => {
                    if let Some(slot) = hex.get_mut((fields - 1) as usize) {
                        *slot = v;
                    }
                }
                None => hex_ok = false,
            }
            if part != b"0x0" {
                all_zero_hex = false;
            }
        }
        fields += 1;
    }
    if fields <= 1 {
        all_zero_hex = false;
    }
    Parsed {
        ends_nl,
        running: false,
        is_read,
        is_neg1,
        fields,
        hex_ok,
        all_zero_hex,
        hex,
    }
}

fn say_parsed(prefix: &[u8], raw: &[u8]) -> Parsed {
    let p = parse_syscall(raw);
    put_bytes(prefix);
    say(b"ends_nl ", p.ends_nl.into());
    put_bytes(prefix);
    say(b"running ", p.running.into());
    put_bytes(prefix);
    say(b"is_read ", p.is_read.into());
    put_bytes(prefix);
    say(b"is_neg1 ", p.is_neg1.into());
    put_bytes(prefix);
    say(b"fields ", p.fields as i64);
    put_bytes(prefix);
    say(b"hex_ok ", p.hex_ok.into());
    if p.is_neg1 {
        put_bytes(prefix);
        say(b"all_zero_hex ", p.all_zero_hex.into());
    }
    p
}

fn near_stack(sp: u64, anchor: u64) -> bool {
    let diff = sp.abs_diff(anchor);
    sp != 0 && diff < (64 << 10)
}

fn in_code(pc: u64) -> bool {
    (CODE_LO..CODE_HI).contains(&pc)
}

fn say_read_values(prefix: &[u8], p: &Parsed, want_fd: u64, want_buf: u64, want_len: u64) {
    put_bytes(prefix);
    say(b"arg0_ok ", (p.hex[0] == want_fd).into());
    put_bytes(prefix);
    say(b"arg1_ok ", (p.hex[1] == want_buf).into());
    put_bytes(prefix);
    say(b"arg2_ok ", (p.hex[2] == want_len).into());
    put_bytes(prefix);
    say(b"sp_ok ", near_stack(p.hex[6], want_buf).into());
    put_bytes(prefix);
    say(b"pc_ok ", in_code(p.hex[7]).into());
}

fn read_fd_and_say(prefix: &[u8], fd: u64) -> Option<(Parsed, u64, u64)> {
    let mut buf = [0u8; 256];
    let buf_addr = buf.as_mut_ptr() as u64;
    let n = read_all(fd, &mut buf);
    if n < 0 {
        put_bytes(prefix);
        say(b"read ", n);
        None
    } else {
        let p = say_parsed(prefix, &buf[..n as usize]);
        Some((p, buf_addr, buf.len() as u64))
    }
}

#[repr(C)]
struct SpinShared {
    ready: AtomicU32,
    stop: AtomicU32,
    buf_addr: AtomicU64,
}

fn shared_page() -> &'static SpinShared {
    let at = must(call(
        MMAP,
        [
            0,
            PAGE as u64,
            PROT_READ_WRITE,
            MAP_SHARED_ANON,
            u64::MAX,
            0,
        ],
    )) as usize;
    // SAFETY: newly mapped zeroed anonymous shared page.
    unsafe { &*(at as *const SpinShared) }
}

struct ThreadCtx {
    tid: AtomicU64,
    ready: AtomicU32,
    buf_addr: AtomicU64,
    pipe_r: u64,
}

extern "C" fn sleeping_sibling(arg: u64) {
    // SAFETY: pointer to stack-pinned ThreadCtx outliving the thread.
    let ctx = unsafe { &*(arg as *const ThreadCtx) };
    let tid = must(call(GETTID, []));
    let mut b = [0u8; 8];
    ctx.buf_addr.store(b.as_mut_ptr() as u64, Ordering::Release);
    ctx.tid.store(tid, Ordering::Release);
    ctx.ready.store(1, Ordering::Release);
    let _ = call(READ, [ctx.pipe_r, b.as_mut_ptr() as u64, 8]);
    call(EXIT_THREAD, [0]);
    exit(98);
}

fn check_basic() {
    let pid = must(call(GETPID, []));

    title(b"self /proc/self/syscall");
    let fd = must(open(c"/proc/self/syscall"));
    let st = Stat::opened(fd).unwrap();
    say(b"  mode == 0100400 ", (st.mode == 0o100_400).into());
    say(b"  size == 0 ", (st.size == 0).into());
    if let Some((p, buf_addr, buf_len)) = read_fd_and_say(b"  first ", fd) {
        say_read_values(b"  first ", &p, fd, buf_addr, buf_len);
    }
    let mut eof = [0u8; 16];
    say(
        b"  second read ",
        call(READ, [fd, eof.as_mut_ptr() as u64, eof.len() as u64]),
    );
    say(b"  lseek 0 ", call(LSEEK, [fd, 0, SEEK_SET]));
    if let Some((p, buf_addr, buf_len)) = read_fd_and_say(b"  after lseek ", fd) {
        say_read_values(b"  after lseek ", &p, fd, buf_addr, buf_len);
    }
    must(call(CLOSE, [fd]));

    title(b"self /proc/<pid>/task/<pid>/syscall");
    let self_tid_path = path_pid_task_tid_syscall(pid, pid);
    let fd_self_t = must(open(self_tid_path.as_cstr()));
    let st_t = Stat::opened(fd_self_t).unwrap();
    say(b"  mode == 0100400 ", (st_t.mode == 0o100_400).into());
    say(b"  size == 0 ", (st_t.size == 0).into());
    if let Some((p, buf_addr, buf_len)) = read_fd_and_say(b"  read ", fd_self_t) {
        say_read_values(b"  read ", &p, fd_self_t, buf_addr, buf_len);
    }
    must(call(CLOSE, [fd_self_t]));

    title(b"sleeping child");
    let child_shared = shared_page();
    let p_block = make_pipe();
    let p_ready = make_pipe();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [p_block[1]]));
        must(call(CLOSE, [p_ready[0]]));
        let mut b = [0u8; 8];
        child_shared
            .buf_addr
            .store(b.as_mut_ptr() as u64, Ordering::Release);
        let one = [1u8; 1];
        must(call(WRITE, [p_ready[1], one.as_ptr() as u64, 1]));
        must(call(CLOSE, [p_ready[1]]));
        let _ = call(READ, [p_block[0], b.as_mut_ptr() as u64, 8]);
        must(call(CLOSE, [p_block[0]]));
        exit(0);
    }
    must(call(CLOSE, [p_block[0]]));
    must(call(CLOSE, [p_ready[1]]));
    let mut ack = [0u8; 1];
    if call(READ, [p_ready[0], ack.as_mut_ptr() as u64, 1]) != 1 {
        exit(1);
    }
    must(call(CLOSE, [p_ready[0]]));
    let child_buf = child_shared.buf_addr.load(Ordering::Acquire);

    let child_stat = path_pid_stat(child);
    let child_sys = path_pid_syscall(child);
    let child_tsys = path_pid_task_tid_syscall(child, child);
    wait_state(child_stat.as_cstr(), b'S');
    wait_not_running(child_sys.as_cstr());

    let held_fd = must(open(child_sys.as_cstr()));
    if let Some((p, _, _)) = read_fd_and_say(b"  pid ", held_fd) {
        say_read_values(b"  pid ", &p, p_block[0], child_buf, 8);
    }
    let held_tid_fd = must(open(child_tsys.as_cstr()));
    if let Some((p, _, _)) = read_fd_and_say(b"  task/tid ", held_tid_fd) {
        say_read_values(b"  task/tid ", &p, p_block[0], child_buf, 8);
    }

    // Wake child so it becomes a zombie.
    let wake = [1u8; 1];
    must(call(WRITE, [p_block[1], wake.as_ptr() as u64, 1]));
    must(call(CLOSE, [p_block[1]]));
    wait_state(child_stat.as_cstr(), b'Z');
    wait_zombie_settled(child_sys.as_cstr());

    title(b"zombie child");
    say(b"  held pid lseek 0 ", call(LSEEK, [held_fd, 0, SEEK_SET]));
    read_fd_and_say(b"  held pid ", held_fd);
    say(
        b"  held task/tid lseek 0 ",
        call(LSEEK, [held_tid_fd, 0, SEEK_SET]),
    );
    read_fd_and_say(b"  held task/tid ", held_tid_fd);

    let z_open = open(child_sys.as_cstr());
    say(b"  fresh open pid ", if z_open >= 0 { 0 } else { z_open });
    if z_open >= 0 {
        read_fd_and_say(b"  fresh pid ", z_open as u64);
        must(call(CLOSE, [z_open as u64]));
    }
    let z_topen = open(child_tsys.as_cstr());
    say(
        b"  fresh open task/tid ",
        if z_topen >= 0 { 0 } else { z_topen },
    );
    if z_topen >= 0 {
        read_fd_and_say(b"  fresh task/tid ", z_topen as u64);
        must(call(CLOSE, [z_topen as u64]));
    }

    title(b"reaped child");
    ended(child, 0);
    say(b"  held pid lseek 0 ", call(LSEEK, [held_fd, 0, SEEK_SET]));
    read_fd_and_say(b"  held pid ", held_fd);
    say(
        b"  held task/tid lseek 0 ",
        call(LSEEK, [held_tid_fd, 0, SEEK_SET]),
    );
    read_fd_and_say(b"  held task/tid ", held_tid_fd);
    say(b"  open pid ", open(child_sys.as_cstr()));
    say(b"  open task/tid ", open(child_tsys.as_cstr()));
    must(call(CLOSE, [held_fd]));
    must(call(CLOSE, [held_tid_fd]));

    title(b"running child");
    let spin = shared_page();
    let runner = fork();
    if runner == 0 {
        spin.ready.store(1, Ordering::Release);
        while spin.stop.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
        }
        exit(0);
    }
    while spin.ready.load(Ordering::Acquire) == 0 {
        must(call(SCHED_YIELD, []));
    }
    let runner_sys = path_pid_syscall(runner);
    loop {
        let rfd = must(open(runner_sys.as_cstr()));
        let mut buf = [0u8; 128];
        let n = read_all(rfd, &mut buf);
        must(call(CLOSE, [rfd]));
        if n > 0 && &buf[..n as usize] == b"running\n" {
            break;
        }
        must(call(SCHED_YIELD, []));
    }
    say(b"  saw running ", 1);
    spin.stop.store(1, Ordering::Release);
    ended(runner, 0);

    title(b"sleeping sibling thread");
    let p_thr = make_pipe();
    let ctx = ThreadCtx {
        tid: AtomicU64::new(0),
        ready: AtomicU32::new(0),
        buf_addr: AtomicU64::new(0),
        pipe_r: p_thr[0],
    };
    let _ = must(clone_does(
        A_THREAD,
        [0, 0, 0],
        sleeping_sibling,
        &raw const ctx as u64,
    ));
    while ctx.ready.load(Ordering::Acquire) == 0 {
        must(call(SCHED_YIELD, []));
    }
    let tid = ctx.tid.load(Ordering::Acquire);
    let thr_buf = ctx.buf_addr.load(Ordering::Acquire);
    let t_stat = path_pid_task_tid_stat(pid, tid);
    let t_sys = path_pid_task_tid_syscall(pid, tid);
    let top_t_sys = path_pid_syscall(tid);
    wait_state(t_stat.as_cstr(), b'S');
    wait_not_running(t_sys.as_cstr());

    let fd_t = must(open(t_sys.as_cstr()));
    if let Some((p, _, _)) = read_fd_and_say(b"  task/tid ", fd_t) {
        say_read_values(b"  task/tid ", &p, p_thr[0], thr_buf, 8);
    }
    let fd_top = must(open(top_t_sys.as_cstr()));
    if let Some((p, _, _)) = read_fd_and_say(b"  /proc/tid ", fd_top) {
        say_read_values(b"  /proc/tid ", &p, p_thr[0], thr_buf, 8);
    }
    must(call(CLOSE, [fd_top]));

    must(call(WRITE, [p_thr[1], wake.as_ptr() as u64, 1]));
    must(call(CLOSE, [p_thr[1]]));
    wait_gone(t_stat.as_cstr());
    must(call(CLOSE, [p_thr[0]]));

    say(b"  gone held lseek 0 ", call(LSEEK, [fd_t, 0, SEEK_SET]));
    read_fd_and_say(b"  gone held ", fd_t);
    say(b"  gone open task/tid ", open(t_sys.as_cstr()));
    say(b"  gone open /proc/tid ", open(top_t_sys.as_cstr()));
    must(call(CLOSE, [fd_t]));

    title(b"access after prctl");
    let p_pre = make_pipe();
    let p_go = make_pipe();
    let p_post = make_pipe();
    let p_end = make_pipe();
    let nd = fork();
    if nd == 0 {
        must(call(CLOSE, [p_pre[0]]));
        must(call(CLOSE, [p_go[1]]));
        must(call(CLOSE, [p_post[0]]));
        must(call(CLOSE, [p_end[1]]));
        let one = [1u8; 1];
        must(call(WRITE, [p_pre[1], one.as_ptr() as u64, 1]));
        must(call(CLOSE, [p_pre[1]]));
        let mut b = [0u8; 1];
        must(call(READ, [p_go[0], b.as_mut_ptr() as u64, 1]));
        must(call(CLOSE, [p_go[0]]));
        must(call(PRCTL, [PR_SET_DUMPABLE, 0, 0, 0, 0]));
        // Check own /proc/self/syscall while non-dumpable.
        let my_fd = open(c"/proc/self/syscall");
        say(b"  own open ", if my_fd >= 0 { 0 } else { my_fd });
        if my_fd >= 0 {
            read_fd_and_say(b"  own ", my_fd as u64);
            must(call(CLOSE, [my_fd as u64]));
        }
        must(call(WRITE, [p_post[1], one.as_ptr() as u64, 1]));
        must(call(CLOSE, [p_post[1]]));
        let mut w = [0u8; 8];
        let _ = call(READ, [p_end[0], w.as_mut_ptr() as u64, 8]);
        must(call(CLOSE, [p_end[0]]));
        exit(0);
    }
    must(call(CLOSE, [p_pre[1]]));
    must(call(CLOSE, [p_go[0]]));
    must(call(CLOSE, [p_post[1]]));
    must(call(CLOSE, [p_end[0]]));
    let mut b1 = [0u8; 1];
    if call(READ, [p_pre[0], b1.as_mut_ptr() as u64, 1]) != 1 {
        exit(1);
    }
    must(call(CLOSE, [p_pre[0]]));
    let nd_stat = path_pid_stat(nd);
    let nd_sys = path_pid_syscall(nd);
    let nd_tsys = path_pid_task_tid_syscall(nd, nd);
    let pre_fd = must(open(nd_sys.as_cstr()));
    let pre_tfd = must(open(nd_tsys.as_cstr()));
    must(call(WRITE, [p_go[1], wake.as_ptr() as u64, 1]));
    must(call(CLOSE, [p_go[1]]));
    if call(READ, [p_post[0], b1.as_mut_ptr() as u64, 1]) != 1 {
        exit(1);
    }
    must(call(CLOSE, [p_post[0]]));
    wait_state(nd_stat.as_cstr(), b'S');

    let after_open = open(nd_sys.as_cstr());
    say(
        b"  other open pid ",
        if after_open >= 0 { 0 } else { after_open },
    );
    if after_open >= 0 {
        read_fd_and_say(b"  other read pid ", after_open as u64);
        must(call(CLOSE, [after_open as u64]));
    }
    let after_topen = open(nd_tsys.as_cstr());
    say(
        b"  other open task/tid ",
        if after_topen >= 0 { 0 } else { after_topen },
    );
    if after_topen >= 0 {
        read_fd_and_say(b"  other read task/tid ", after_topen as u64);
        must(call(CLOSE, [after_topen as u64]));
    }
    say(
        b"  pre-open pid lseek 0 ",
        call(LSEEK, [pre_fd, 0, SEEK_SET]),
    );
    read_fd_and_say(b"  pre-open pid ", pre_fd);
    say(
        b"  pre-open task/tid lseek 0 ",
        call(LSEEK, [pre_tfd, 0, SEEK_SET]),
    );
    read_fd_and_say(b"  pre-open task/tid ", pre_tfd);
    must(call(CLOSE, [pre_fd]));
    must(call(CLOSE, [pre_tfd]));
    must(call(WRITE, [p_end[1], wake.as_ptr() as u64, 1]));
    must(call(CLOSE, [p_end[1]]));
    ended(nd, 0);
}

fn check_stopped() {
    title(b"stopped while sleeping in read");
    let p_block = make_pipe();
    let p_ready = make_pipe();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [p_block[1]]));
        must(call(CLOSE, [p_ready[0]]));
        let one = [1u8; 1];
        must(call(WRITE, [p_ready[1], one.as_ptr() as u64, 1]));
        must(call(CLOSE, [p_ready[1]]));
        let mut b = [0u8; 8];
        let _ = call(READ, [p_block[0], b.as_mut_ptr() as u64, 8]);
        must(call(CLOSE, [p_block[0]]));
        exit(0);
    }
    must(call(CLOSE, [p_block[0]]));
    must(call(CLOSE, [p_ready[1]]));
    let mut ack = [0u8; 1];
    if call(READ, [p_ready[0], ack.as_mut_ptr() as u64, 1]) != 1 {
        exit(1);
    }
    must(call(CLOSE, [p_ready[0]]));

    let child_stat = path_pid_stat(child);
    let child_sys = path_pid_syscall(child);
    wait_state(child_stat.as_cstr(), b'S');
    wait_not_running(child_sys.as_cstr());
    must(call(KILL, [child, SIGSTOP]));
    let mut status = 0u32;
    must(call(WAIT4, [child, &raw mut status as u64, WUNTRACED, 0]));
    let fd = must(open(child_sys.as_cstr()));
    read_fd_and_say(b"  stopped in read ", fd);
    must(call(CLOSE, [fd]));
    must(call(KILL, [child, SIGCONT]));
    let wake = [1u8; 1];
    must(call(WRITE, [p_block[1], wake.as_ptr() as u64, 1]));
    must(call(CLOSE, [p_block[1]]));
    ended(child, 0);

    title(b"stopped while spinning");
    let spin = shared_page();
    let runner = fork();
    if runner == 0 {
        spin.ready.store(1, Ordering::Release);
        while spin.stop.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
        }
        exit(0);
    }
    while spin.ready.load(Ordering::Acquire) == 0 {
        must(call(SCHED_YIELD, []));
    }
    must(call(KILL, [runner, SIGSTOP]));
    let mut status2 = 0u32;
    must(call(WAIT4, [runner, &raw mut status2 as u64, WUNTRACED, 0]));
    let runner_sys = path_pid_syscall(runner);
    let rfd = must(open(runner_sys.as_cstr()));
    read_fd_and_say(b"  stopped spinning ", rfd);
    must(call(CLOSE, [rfd]));
    must(call(KILL, [runner, SIGKILL]));
    let mut status3 = 0u32;
    must(call(WAIT4, [runner, &raw mut status3 as u64, 0, 0]));
}

fn check_other_user() {
    let parent = must(call(GETPID, []));
    let p_done = make_pipe();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [p_done[0]]));
        must(call(SETUID, [65534]));

        let parent_sys = path_pid_syscall(parent);
        let parent_tsys = path_pid_task_tid_syscall(parent, parent);

        title(b"other user on root parent");
        let st_p = Stat::of(AT_FDCWD, parent_sys.as_cstr(), 0).unwrap();
        say(
            b"  parent mode == 0100400 ",
            (st_p.mode == 0o100_400).into(),
        );
        say(b"  parent uid == 0 ", (st_p.user == 0).into());
        say(b"  open parent pid ", open(parent_sys.as_cstr()));
        say(b"  open parent task/tid ", open(parent_tsys.as_cstr()));

        title(b"other user on self (non-dumpable after setuid)");
        let st_nd = Stat::of(AT_FDCWD, c"/proc/self/syscall", 0).unwrap();
        say(b"  uid == 0 ", (st_nd.user == 0).into());
        say(b"  open self ", open(c"/proc/self/syscall"));

        must(call(PRCTL, [PR_SET_DUMPABLE, 1, 0, 0, 0]));
        title(b"other user on self (dumpable)");
        let st_s = Stat::of(AT_FDCWD, c"/proc/self/syscall", 0).unwrap();
        say(b"  self mode == 0100400 ", (st_s.mode == 0o100_400).into());
        say(b"  self uid == 65534 ", (st_s.user == 65534).into());
        let fd_s = open(c"/proc/self/syscall");
        say(b"  open self ", if fd_s >= 0 { 0 } else { fd_s });
        if fd_s >= 0 {
            read_fd_and_say(b"  self ", fd_s as u64);
            must(call(CLOSE, [fd_s as u64]));
        }
        say(b"  still open parent pid ", open(parent_sys.as_cstr()));

        title(b"other user on same-uid child");
        let p_block = make_pipe();
        let p_ready = make_pipe();
        let gc = fork();
        if gc == 0 {
            must(call(CLOSE, [p_block[1]]));
            must(call(CLOSE, [p_ready[0]]));
            let one = [1u8; 1];
            must(call(WRITE, [p_ready[1], one.as_ptr() as u64, 1]));
            must(call(CLOSE, [p_ready[1]]));
            let mut b = [0u8; 8];
            let _ = call(READ, [p_block[0], b.as_mut_ptr() as u64, 8]);
            must(call(CLOSE, [p_block[0]]));
            exit(0);
        }
        must(call(CLOSE, [p_block[0]]));
        must(call(CLOSE, [p_ready[1]]));
        let mut ack = [0u8; 1];
        must(call(READ, [p_ready[0], ack.as_mut_ptr() as u64, 1]));
        must(call(CLOSE, [p_ready[0]]));

        let gc_stat = path_pid_stat(gc);
        let gc_sys = path_pid_syscall(gc);
        wait_state(gc_stat.as_cstr(), b'S');
        wait_not_running(gc_sys.as_cstr());
        let fd_gc = open(gc_sys.as_cstr());
        say(
            b"  open same-uid child ",
            if fd_gc >= 0 { 0 } else { fd_gc },
        );
        if fd_gc >= 0 {
            read_fd_and_say(b"  same-uid child ", fd_gc as u64);
            must(call(CLOSE, [fd_gc as u64]));
        }
        let wake = [1u8; 1];
        must(call(WRITE, [p_block[1], wake.as_ptr() as u64, 1]));
        must(call(CLOSE, [p_block[1]]));
        ended(gc, 0);

        must(call(WRITE, [p_done[1], wake.as_ptr() as u64, 1]));
        must(call(CLOSE, [p_done[1]]));
        exit(0);
    }
    must(call(CLOSE, [p_done[1]]));
    let mut b = [0u8; 1];
    let _ = call(READ, [p_done[0], b.as_mut_ptr() as u64, 1]);
    must(call(CLOSE, [p_done[0]]));
    ended(child, 0);
}

fn main(start: Start) {
    match start.part {
        b"" => check_basic(),
        b"stopped" => check_stopped(),
        b"other-user" => check_other_user(),
        _ => no_such_part(),
    }
}
