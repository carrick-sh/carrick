#![no_std]
#![no_main]

//! `/proc/<pid>/comm` and `/proc/<pid>/task/<tid>/comm`, also through `/proc/self`:
//! proc_pid_comm(5).
//!
//! Asks real Linux about:
//! - mode, size, EOF, and lseek(0) re-read on `/proc/self/comm`
//! - `prctl(PR_SET_NAME)` reflected in `/proc/self/comm`, including 15-byte truncation
//! - writing `/proc/self/comm` (with newline, without newline, >15 bytes, empty) and
//!   observing the result via both `/proc/self/comm` and `prctl(PR_GET_NAME)`
//! - per-thread `/proc/self/task/<tid>/comm` and `/proc/<tid>/comm` read and write
//! - reading another process's `/proc/<child>/comm` and refusing write (`-EINVAL`)
//! - reading a zombie child's `/proc/<child>/comm` and `-ENOENT` after reap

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
const WRITEV: u64 = number(20, 66);
const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;
const SEEK_SET: u64 = 0;
const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_PRIVATE: u64 = 2;
const MAP_ANONYMOUS: u64 = 0x20;
const PAGE: usize = 4096;

#[repr(C)]
struct IoVec {
    base: u64,
    len: u64,
}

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

fn path_pid_comm(pid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/comm");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}
fn path_task_comm(pid: u64, tid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/comm");
    p.push_num(tid);
    p.push(b"/task/");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}

fn put_bytes(bytes: &[u8]) {
    must(call(WRITE, [1, bytes.as_ptr() as u64, bytes.len() as u64]));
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

fn say_comm(label: &[u8], path: &CStr) {
    let fd = open(path, 0);
    if fd < 0 {
        put_bytes(label);
        say(b"open ", fd);
        return;
    }
    let mut buf = [0u8; 64];
    let n = read_all(fd as u64, &mut buf);
    must(call(CLOSE, [fd as u64]));
    if n < 0 {
        put_bytes(label);
        say(b"read ", n);
        return;
    }
    let raw = &buf[..n as usize];
    let ends_nl = raw.last() == Some(&b'\n');
    let text = if ends_nl { &raw[..raw.len() - 1] } else { raw };
    put_bytes(label);
    say(b"len ", n);
    put_bytes(label);
    put_bytes(b"text ");
    put_bytes(text);
    put_bytes(if ends_nl { b" (nl)\n" } else { b" (no-nl)\n" });
}

fn write_comm(path: &CStr, data: &[u8]) -> i64 {
    let fd = open(path, O_WRONLY);
    if fd < 0 {
        return fd;
    }
    let r = call(WRITE, [fd as u64, data.as_ptr() as u64, data.len() as u64]);
    must(call(CLOSE, [fd as u64]));
    r
}

fn say_prctl_name(label: &[u8]) {
    let mut buf = [0u8; 16];
    let r = call(PRCTL, [PR_GET_NAME, buf.as_mut_ptr() as u64, 0, 0, 0]);
    if r < 0 {
        put_bytes(label);
        say(b"prctl ", r);
        return;
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    put_bytes(label);
    put_bytes(&buf[..len]);
    put_bytes(b"\n");
}

fn wait_sleeps_in(pid: u64, tid: u64, wanted: u64) {
    loop {
        match sleeps_in(pid, tid) {
            Ok(Some(n)) if n == wanted => return,
            Ok(_) => {}
            Err(e) => stop(b"sleeps_in failed", e),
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
        [PR_SET_NAME, c"sib_one".as_ptr() as u64, 0, 0, 0],
    ));
    ctx.tid.store(must(call(GETTID, [])), Ordering::Release);
    ctx.ready.store(1, Ordering::Release);
    let mut b = [0u8; 8];
    let _ = call(READ, [ctx.pipe_r, b.as_mut_ptr() as u64, 8]);
    call(EXIT_THREAD, [0]);
    exit(98);
}

fn writev_comm(path: &CStr, iovs: &[IoVec]) -> i64 {
    let fd = open(path, O_WRONLY);
    if fd < 0 {
        return fd;
    }
    let r = call(WRITEV, [fd as u64, iovs.as_ptr() as u64, iovs.len() as u64]);
    must(call(CLOSE, [fd as u64]));
    r
}

extern "C" fn exited_leader_comm_sibling(arg: u64) {
    let pid = arg;
    wait_zombie(pid);
    say(
        b"  write dead leader ",
        write_comm(c"/proc/self/comm", b"still_named\n"),
    );
    say_comm(b"  dead leader after ", c"/proc/self/comm");
    exit(0);
}

fn make_pipe() -> [u64; 2] {
    let mut fds = [0u32; 2];
    must(call(PIPE2, [fds.as_mut_ptr() as u64, 0]));
    [u64::from(fds[0]), u64::from(fds[1])]
}

fn main(_: Start) {
    let pid = must(call(GETPID, []));

    // 1. Mode, size, EOF, lseek(0), and PR_SET_NAME reflection.
    title(b"self /proc/self/comm");
    must(call(
        PRCTL,
        [PR_SET_NAME, c"comm_init".as_ptr() as u64, 0, 0, 0],
    ));
    let fd = must(open(c"/proc/self/comm", 0));
    let st = Stat::opened(fd).unwrap();
    say(b"  mode ", i64::from(st.mode));
    say(b"  size ", st.size);
    let mut buf = [0u8; 64];
    let n1 = must(read_all(fd, &mut buf)) as usize;
    say(b"  first len ", n1 as i64);
    put_bytes(b"  first text ");
    put_bytes(&buf[..n1]);
    let mut eof = [0u8; 16];
    say(
        b"  second read ",
        call(READ, [fd, eof.as_mut_ptr() as u64, eof.len() as u64]),
    );
    say(b"  lseek 0 ", call(LSEEK, [fd, 0, SEEK_SET]));
    let n2 = must(read_all(fd, &mut buf)) as usize;
    say(b"  after lseek len ", n2 as i64);
    must(call(CLOSE, [fd]));

    must(call(
        PRCTL,
        [
            PR_SET_NAME,
            c"0123456789abcdef_extra".as_ptr() as u64,
            0,
            0,
            0,
        ],
    ));
    say_comm(b"  prctl truncated ", c"/proc/self/comm");

    // 2. Writing /proc/self/comm.
    title(b"write /proc/self/comm");
    say(
        b"  write nl ",
        write_comm(c"/proc/self/comm", b"written_self\n"),
    );
    say_comm(b"  after nl ", c"/proc/self/comm");
    say_prctl_name(b"  prctl after nl ");

    say(
        b"  write no-nl ",
        write_comm(c"/proc/self/comm", b"no_newline"),
    );
    say_comm(b"  after no-nl ", c"/proc/self/comm");

    say(
        b"  write long ",
        write_comm(c"/proc/self/comm", b"0123456789abcdef_long\n"),
    );
    say_comm(b"  after long ", c"/proc/self/comm");

    say(b"  write empty ", write_comm(c"/proc/self/comm", b""));
    say_comm(b"  after empty ", c"/proc/self/comm");

    // 2b. writev to /proc/self/comm: each non-empty piece is its own write; empty leaves name.
    title(b"writev /proc/self/comm");
    let one_s = b"one";
    let two_s = b"two";
    let two_pieces = [
        IoVec {
            base: one_s.as_ptr() as u64,
            len: one_s.len() as u64,
        },
        IoVec {
            base: two_s.as_ptr() as u64,
            len: two_s.len() as u64,
        },
    ];
    say(
        b"  writev one+two ",
        writev_comm(c"/proc/self/comm", &two_pieces),
    );
    say_comm(b"  after one+two ", c"/proc/self/comm");

    let zero_piece = [IoVec {
        base: one_s.as_ptr() as u64,
        len: 0,
    }];
    say(
        b"  writev zero-len ",
        writev_comm(c"/proc/self/comm", &zero_piece),
    );
    say_comm(b"  after zero-len ", c"/proc/self/comm");

    say(b"  writev empty ", writev_comm(c"/proc/self/comm", &[]));
    say_comm(b"  after empty list ", c"/proc/self/comm");

    // 2c. 100-byte write with only 15 bytes mapped (succeeds, returns 100) vs 14 bytes (EFAULT).
    title(b"write /proc/self/comm at page edge");
    let base = must(call(
        MMAP,
        [
            0,
            (2 * PAGE) as u64,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            !0u64,
            0,
        ],
    ));
    must(call(MPROTECT, [base + PAGE as u64, PAGE as u64, PROT_NONE]));
    let edge15 = (base + PAGE as u64 - 15) as *mut u8;
    // SAFETY: 15 bytes before the guard page are mapped read-write.
    unsafe {
        core::ptr::copy_nonoverlapping(b"fifteen_bytes15".as_ptr(), edge15, 15);
    }
    let fd = must(open(c"/proc/self/comm", O_WRONLY));
    say(
        b"  write 100 at -15 ",
        call(WRITE, [fd, edge15 as u64, 100]),
    );
    say(
        b"  write 100 at -14 ",
        call(WRITE, [fd, (base + PAGE as u64 - 14), 100]),
    );
    must(call(CLOSE, [fd]));
    say_comm(b"  after edge15 ", c"/proc/self/comm");
    must(call(MUNMAP, [base, (2 * PAGE) as u64]));

    // 3. Sibling thread: per-thread comm read & write.
    title(b"sibling thread comm");
    must(call(
        PRCTL,
        [PR_SET_NAME, c"leader_comm".as_ptr() as u64, 0, 0, 0],
    ));
    let pipe = make_pipe();
    let ctx = SleepCtx {
        tid: AtomicU64::new(0),
        ready: AtomicU32::new(0),
        pipe_r: pipe[0],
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
    wait_sleeps_in(pid, tid, READ);

    let task_path = path_task_comm(pid, tid);
    let top_path = path_pid_comm(tid);
    say_comm(b"  leader ", c"/proc/self/comm");
    say_comm(b"  task/tid ", task_path.as_cstr());
    say_comm(b"  /proc/tid ", top_path.as_cstr());
    say(
        b"  write task/tid ",
        write_comm(task_path.as_cstr(), b"sib_two\n"),
    );
    say_comm(b"  task/tid after ", task_path.as_cstr());
    say_comm(b"  leader after ", c"/proc/self/comm");

    let one = [1u8; 1];
    must(call(WRITE, [pipe[1], one.as_ptr() as u64, 1]));
    wait_gone(task_path.as_cstr());
    must(call(CLOSE, [pipe[0]]));
    must(call(CLOSE, [pipe[1]]));
    say(b"  after exit open ", open(task_path.as_cstr(), 0));

    // 4. Child process: read ok, write refused, zombie readable, reaped ENOENT.
    title(b"child process comm");
    let p_block = make_pipe();
    let p_ready = make_pipe();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [p_block[1]]));
        must(call(CLOSE, [p_ready[0]]));
        must(call(
            PRCTL,
            [PR_SET_NAME, c"child_comm".as_ptr() as u64, 0, 0, 0],
        ));
        must(call(WRITE, [p_ready[1], one.as_ptr() as u64, 1]));
        must(call(CLOSE, [p_ready[1]]));
        let mut b = [0u8; 8];
        let _ = call(READ, [p_block[0], b.as_mut_ptr() as u64, 8]);
        must(call(CLOSE, [p_block[0]]));
        exit(0);
    }
    must(call(CLOSE, [p_block[0]]));
    must(call(CLOSE, [p_ready[1]]));
    let mut b = [0u8; 1];
    must(call(READ, [p_ready[0], b.as_mut_ptr() as u64, 1]));
    must(call(CLOSE, [p_ready[0]]));
    wait_sleeps_in(child, child, READ);

    let child_path = path_pid_comm(child);
    say_comm(b"  living ", child_path.as_cstr());
    say(
        b"  write child ",
        write_comm(child_path.as_cstr(), b"other_proc\n"),
    );
    say_comm(b"  after write ", child_path.as_cstr());

    must(call(WRITE, [p_block[1], one.as_ptr() as u64, 1]));
    must(call(CLOSE, [p_block[1]]));
    wait_zombie(child);
    say_comm(b"  zombie ", child_path.as_cstr());
    ended(child, 0);
    say(b"  after reap open ", open(child_path.as_cstr(), 0));

    // 5. Writing comm of an ended first thread while a sibling thread still lives.
    title(b"exited leader comm write");
    let child = fork();
    if child == 0 {
        let cpid = must(call(GETPID, []));
        must(call(
            PRCTL,
            [PR_SET_NAME, c"dead_lead".as_ptr() as u64, 0, 0, 0],
        ));
        let _ = must(clone_does(
            A_THREAD,
            [0, 0, 0],
            exited_leader_comm_sibling,
            cpid,
        ));
        call(EXIT_THREAD, [0]);
        exit(96);
    }
    ended(child, 0);

    exit(0);
}
