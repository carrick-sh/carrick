#![no_std]
#![no_main]

//! `/proc/<pid>/stat`, `/proc/<pid>/task/<tid>/stat`, and `/proc/<pid>/task`, also through `/proc/self`: proc_pid_stat(5).
//!
//! - `proc_stat` asks about a single process, its name with a bracket and a space, small reads and offsets, a zombie,
//!   a process that has gone, and a file that stays open while its process ends.
//! - `proc_stat threads` asks about a sibling thread, `/proc/<pid>/task/<tid>/stat`, `/proc/<pid>/task` listings,
//!   and a thread that has gone.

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

const GETPGID: u64 = number(121, 155);
const GETSID: u64 = number(124, 156);
const PR_SET_NAME: u64 = 15;
const SEEK_SET: u64 = 0;
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const DT_DIR: u8 = 4;

/// Writes a path from right to left into `buf` (with a trailing NUL) and returns the NUL-terminated slice.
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
fn path_pid_task(pid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/task");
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
fn path_self_task_tid_stat(tid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/stat");
    p.push_num(tid);
    p.push(b"/proc/self/task/");
    p
}

/// Parsed fields of a `/proc/.../stat` line that are deterministic across runs.
struct ParsedStat<'a> {
    pid: u64,
    comm: &'a [u8],
    state: u8,
    ppid: u64,
    pgrp: u64,
    session: u64,
    num_threads: u64,
    fields_after_comm: u64,
    ends_with_nl: bool,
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

fn parse_num(s: &[u8]) -> Option<u64> {
    if let Some(rest) = s.strip_prefix(b"-") {
        parse_u64(rest)
    } else {
        parse_u64(s)
    }
}

fn parse_stat(raw: &[u8]) -> Option<ParsedStat<'_>> {
    let ends_with_nl = raw.last() == Some(&b'\n');
    let line = raw.strip_suffix(b"\n").unwrap_or(raw);
    let open_paren = line.iter().position(|&b| b == b'(')?;
    let close_paren = line.iter().rposition(|&b| b == b')')?;
    if open_paren < 2 || line[open_paren - 1] != b' ' || close_paren <= open_paren {
        return None;
    }
    let pid = parse_u64(&line[..open_paren - 1])?;
    let comm = &line[open_paren + 1..close_paren];
    let after = line.get(close_paren + 1..)?;
    let after = after.strip_prefix(b" ")?;
    let mut fields = after.split(|&b| b == b' ');
    let state_field = fields.next()?;
    if state_field.len() != 1 {
        return None;
    }
    let state = state_field[0];
    let ppid = parse_u64(fields.next()?)?;
    let pgrp = parse_u64(fields.next()?)?;
    let session = parse_u64(fields.next()?)?;
    // Fields 7..=19 (13 fields before num_threads which is field 20).
    let mut count = 4u64;
    for _ in 0..13 {
        let f = fields.next()?;
        let _ = parse_num(f)?;
        count += 1;
    }
    let num_threads = parse_u64(fields.next()?)?;
    count += 1;
    for f in fields {
        let _ = parse_num(f)?;
        count += 1;
    }
    Some(ParsedStat {
        pid,
        comm,
        state,
        ppid,
        pgrp,
        session,
        num_threads,
        fields_after_comm: count,
        ends_with_nl,
    })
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

fn read_stat(path: &CStr, buf: &mut [u8; 512]) -> i64 {
    let fd = open(path, 0);
    if fd < 0 {
        return fd;
    }
    let n = read_all(fd as u64, buf);
    must(call(CLOSE, [fd as u64]));
    n
}

fn check_stat(
    label: &[u8],
    raw: &[u8],
    want_pid: u64,
    want_comm: &[u8],
    want_state: u8,
    want_ppid: u64,
    want_pgrp: u64,
    want_sid: u64,
    want_threads: u64,
) {
    title(label);
    let Some(p) = parse_stat(raw) else {
        say(b"  parsed ", 0);
        return;
    };
    say(b"  parsed ", 1);
    say(b"  pid matches ", (p.pid == want_pid).into());
    say(b"  comm matches ", (p.comm == want_comm).into());
    say(b"  state matches ", (p.state == want_state).into());
    say(b"  ppid matches ", (p.ppid == want_ppid).into());
    say(b"  pgrp matches ", (p.pgrp == want_pgrp).into());
    say(b"  session matches ", (p.session == want_sid).into());
    say(b"  num_threads ", p.num_threads as i64);
    say(b"  fields after comm ", p.fields_after_comm as i64);
    say(b"  ends with newline ", p.ends_with_nl.into());
    let _ = want_threads;
}

fn set_name(name: &CStr) {
    must(call(PRCTL, [PR_SET_NAME, name.as_ptr() as u64]));
}

fn wait_state(path: &CStr, want: u8) -> ([u8; 512], usize) {
    let mut buf = [0u8; 512];
    loop {
        let n = read_stat(path, &mut buf);
        if n < 0 {
            exit(1);
        }
        if n > 0 {
            if let Some(p) = parse_stat(&buf[..n as usize]) {
                if p.state == want {
                    return (buf, n as usize);
                }
            }
        }
        must(call(SCHED_YIELD, []));
    }
}

fn single_process() {
    let pid = must(call(GETPID, []));
    let ppid = must(call(GETPPID, []));
    let pgrp = must(call(GETPGID, [0]));
    let sid = must(call(GETSID, [0]));

    // /proc/self symlink points to our pid.
    title(b"/proc/self symlink");
    let mut link = [0u8; 32];
    let n = call(
        READLINKAT,
        [
            AT_FDCWD,
            c"/proc/self".as_ptr() as u64,
            link.as_mut_ptr() as u64,
            32,
        ],
    );
    let link_ok = n > 0 && parse_u64(&link[..n as usize]) == Some(pid);
    say(b"  points to pid ", link_ok.into());

    // Name with a closing bracket and a space.
    set_name(c"a) b");
    let mut buf = [0u8; 512];
    let n = must(read_stat(c"/proc/self/stat", &mut buf)) as usize;
    check_stat(
        b"/proc/self/stat",
        &buf[..n],
        pid,
        b"a) b",
        b'R',
        ppid,
        pgrp,
        sid,
        1,
    );

    let pid_path = path_pid_stat(pid);
    let mut buf2 = [0u8; 512];
    let n2 = must(read_stat(pid_path.as_cstr(), &mut buf2)) as usize;
    check_stat(
        b"/proc/<pid>/stat",
        &buf2[..n2],
        pid,
        b"a) b",
        b'R',
        ppid,
        pgrp,
        sid,
        1,
    );

    // Small reads, pread64, and lseek.
    title(b"small reads and offsets");
    let fd = must(open(c"/proc/self/stat", 0));
    let mut small = [0u8; 512];
    let mut got = 0usize;
    loop {
        let step = 7.min(small.len() - got);
        let r = must(call(
            READ,
            [fd, small[got..].as_mut_ptr() as u64, step as u64],
        )) as usize;
        if r == 0 {
            break;
        }
        got += r;
    }
    let small_ok = parse_stat(&small[..got]).is_some_and(|p| {
        p.pid == pid
            && p.comm == b"a) b"
            && p.state == b'R'
            && p.ppid == ppid
            && p.fields_after_comm == 50
            && p.ends_with_nl
    });
    say(b"  7-byte chunks valid ", small_ok.into());

    // lseek back to 0 and re-read.
    say(b"  lseek 0 ", call(LSEEK, [fd, 0, SEEK_SET]));
    let mut again = [0u8; 512];
    let again_n = must(read_all(fd, &mut again)) as usize;
    let again_ok = parse_stat(&again[..again_n]).is_some_and(|p| p.pid == pid && p.comm == b"a) b");
    say(b"  re-read after lseek 0 valid ", again_ok.into());

    // pread64 at offset 2.
    let mut at2 = [0u8; 16];
    let pread_n = call(PREAD64, [fd, at2.as_mut_ptr() as u64, 16, 2]);
    let pread_ok = pread_n == 16 && again_n >= 18 && &at2[..16] == &again[2..18];
    say(b"  pread64 at 2 matches ", pread_ok.into());

    // lseek far past end -> read returns 0.
    say(b"  lseek 10000 ", call(LSEEK, [fd, 10000, SEEK_SET]));
    let mut dummy = [0u8; 8];
    say(
        b"  read past end ",
        call(READ, [fd, dummy.as_mut_ptr() as u64, 8]),
    );

    // fstat on /proc/self/stat.
    let mut st: Stat = unsafe { core::mem::zeroed() };
    say(b"  fstat ", call(FSTAT, [fd, &raw mut st as u64]));
    say(
        b"  fstat is regular ",
        ((st.mode & S_IFMT) == S_IFREG).into(),
    );
    say(b"  fstat size ", st.size);
    must(call(CLOSE, [fd]));

    // Open errors.
    title(b"open errors");
    say(
        b"  dir /proc/self/stat ",
        opens(open(c"/proc/self/stat", O_DIRECTORY)),
    );
    let nobody_stat = path_pid_stat(NOBODY);
    say(
        b"  missing pid stat ",
        opens(open(nobody_stat.as_cstr(), 0)),
    );
    let nobody_tstat = path_self_task_tid_stat(NOBODY);
    say(
        b"  missing tid stat ",
        opens(open(nobody_tstat.as_cstr(), 0)),
    );

    // Zombie child.
    let child = fork();
    if child == 0 {
        set_name(c"zomb) 1");
        exit(0);
    }
    let child_stat = path_pid_stat(child);
    let (zbuf, zn) = wait_state(child_stat.as_cstr(), b'Z');
    check_stat(
        b"zombie /proc/<child>/stat",
        &zbuf[..zn],
        child,
        b"zomb) 1",
        b'Z',
        pid,
        pgrp,
        sid,
        1,
    );

    let child_tstat = path_pid_task_tid_stat(child, child);
    let mut ztbuf = [0u8; 512];
    let ztn = must(read_stat(child_tstat.as_cstr(), &mut ztbuf)) as usize;
    check_stat(
        b"zombie /proc/<child>/task/<child>/stat",
        &ztbuf[..ztn],
        child,
        b"zomb) 1",
        b'Z',
        pid,
        pgrp,
        sid,
        1,
    );

    // Keep descriptors open across reap.
    let child_task = path_pid_task(child);
    let fd_z_stat = must(open(child_stat.as_cstr(), 0));
    let fd_z_tstat = must(open(child_tstat.as_cstr(), 0));
    let fd_z_task = must(open(child_task.as_cstr(), O_DIRECTORY));
    ended(child, 0);

    title(b"after child is reaped");
    say(b"  open stat ", opens(open(child_stat.as_cstr(), 0)));
    say(
        b"  open task/tid/stat ",
        opens(open(child_tstat.as_cstr(), 0)),
    );
    say(
        b"  open task ",
        opens(open(child_task.as_cstr(), O_DIRECTORY)),
    );
    let mut rbuf = [0u8; 64];
    say(
        b"  read unread stat ",
        call(READ, [fd_z_stat, rbuf.as_mut_ptr() as u64, 64]),
    );
    say(
        b"  read unread task/tid/stat ",
        call(READ, [fd_z_tstat, rbuf.as_mut_ptr() as u64, 64]),
    );
    let mut dbuf = [0u8; 256];
    say(
        b"  getdents64 on reaped task ",
        call(GETDENTS64, [fd_z_task, dbuf.as_mut_ptr() as u64, 256]),
    );
    must(call(CLOSE, [fd_z_stat]));
    must(call(CLOSE, [fd_z_tstat]));
    must(call(CLOSE, [fd_z_task]));

    // File open while process is alive, then process exits and is reaped.
    title(b"open while alive then reaped");
    let ready = Pipe::new();
    let go = Pipe::new();
    let child2 = fork();
    if child2 == 0 {
        let ready = ready.writer();
        let go = go.reader();
        set_name(c"live) 2");
        ready.give(1);
        go.wait();
        exit(0);
    }
    let ready = ready.reader();
    let go = go.writer();
    let _ = ready.take();
    let child2_stat = path_pid_stat(child2);
    let fd_partial = must(open(child2_stat.as_cstr(), 0));
    let fd_unread = must(open(child2_stat.as_cstr(), 0));
    let mut head = [0u8; 5];
    say(
        b"  read 5 bytes while alive ",
        call(READ, [fd_partial, head.as_mut_ptr() as u64, 5]),
    );
    go.close();
    ready.close();
    ended(child2, 0);
    let mut tail = [0u8; 512];
    let tail_n = read_all(fd_partial, &mut tail);
    say(b"  read rest after reap > 0 ", (tail_n > 0).into());
    say(
        b"  lseek 0 on partial ",
        call(LSEEK, [fd_partial, 0, SEEK_SET]),
    );
    let mut after_seek = [0u8; 64];
    say(
        b"  read after lseek 0 ",
        call(READ, [fd_partial, after_seek.as_mut_ptr() as u64, 64]),
    );
    say(
        b"  read unread after reap ",
        call(READ, [fd_unread, after_seek.as_mut_ptr() as u64, 64]),
    );
    must(call(CLOSE, [fd_partial]));
    must(call(CLOSE, [fd_unread]));
}

struct DirCheck {
    count: i64,
    has_dot: bool,
    has_dotdot: bool,
    has_a: bool,
    has_b: bool,
    all_dir: bool,
}

fn list_task(path: &CStr, chunk_size: usize, want_a: u64, want_b: Option<u64>) -> DirCheck {
    let fd = must(open(path, O_DIRECTORY));
    let mut res = DirCheck {
        count: 0,
        has_dot: false,
        has_dotdot: false,
        has_a: false,
        has_b: false,
        all_dir: true,
    };
    let mut buf = [0u8; 1024];
    loop {
        let n = must(call(
            GETDENTS64,
            [
                fd,
                buf.as_mut_ptr() as u64,
                chunk_size.min(buf.len()) as u64,
            ],
        )) as usize;
        if n == 0 {
            break;
        }
        let mut at = 0usize;
        while at < n {
            // linux_dirent64: d_ino (8), d_off (8), d_reclen (2), d_type (1), d_name (NUL-terminated)
            let reclen = u16::from_le_bytes([buf[at + 16], buf[at + 17]]) as usize;
            let d_type = buf[at + 18];
            if d_type != DT_DIR {
                res.all_dir = false;
            }
            let name_bytes = &buf[at + 19..at + reclen];
            let nul = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let name = &name_bytes[..nul];
            res.count += 1;
            if name == b"." {
                res.has_dot = true;
            } else if name == b".." {
                res.has_dotdot = true;
            } else if parse_u64(name) == Some(want_a) {
                res.has_a = true;
            } else if want_b.is_some() && parse_u64(name) == want_b {
                res.has_b = true;
            }
            at += reclen;
        }
    }
    must(call(CLOSE, [fd]));
    res
}

static SIB_TID: AtomicU64 = AtomicU64::new(0);
static SIB_READY_WR: AtomicU64 = AtomicU64::new(0);
static SIB_GO_RD: AtomicU64 = AtomicU64::new(0);
static SIB_FUTEX: AtomicU32 = AtomicU32::new(0);

extern "C" fn sibling(_: u64) {
    const FUTEX_WAIT: u64 = 0;
    set_name(c"sib) 2");
    SIB_TID.store(must(call(GETTID, [])), Ordering::Release);
    let wr = SIB_READY_WR.load(Ordering::Acquire);
    let one = 1u64;
    must(call(WRITE, [wr, &raw const one as u64, 8]));
    let rd = SIB_GO_RD.load(Ordering::Acquire);
    let mut b = 0u64;
    let _ = call(READ, [rd, &raw mut b as u64, 8]);
    // Now sleep in a futex wait.
    must(call(WRITE, [wr, &raw const one as u64, 8]));
    while SIB_FUTEX.load(Ordering::Acquire) == 0 {
        let _ = call(FUTEX, [&raw const SIB_FUTEX as u64, FUTEX_WAIT, 0, 0]);
    }
}

fn with_threads() {
    let pid = must(call(GETPID, []));
    let ppid = must(call(GETPPID, []));
    let pgrp = must(call(GETPGID, [0]));
    let sid = must(call(GETSID, [0]));

    title(b"/proc/self/task single thread");
    let fd_dir = must(open(c"/proc/self/task", O_DIRECTORY));
    let mut st: Stat = unsafe { core::mem::zeroed() };
    say(b"  fstat ", call(FSTAT, [fd_dir, &raw mut st as u64]));
    say(b"  fstat is dir ", ((st.mode & S_IFMT) == S_IFDIR).into());
    must(call(CLOSE, [fd_dir]));

    let d1 = list_task(c"/proc/self/task", 1024, pid, None);
    say(b"  count ", d1.count);
    say(b"  has . ", d1.has_dot.into());
    say(b"  has .. ", d1.has_dotdot.into());
    say(b"  has pid ", d1.has_a.into());
    say(b"  all DT_DIR ", d1.all_dir.into());

    // Spawn sibling thread and wait until it sleeps in read().
    let mut ready_fds = [0u32; 2];
    let mut go_fds = [0u32; 2];
    must(call(PIPE2, [ready_fds.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [go_fds.as_mut_ptr() as u64, 0]));
    SIB_READY_WR.store(u64::from(ready_fds[1]), Ordering::Release);
    SIB_GO_RD.store(u64::from(go_fds[0]), Ordering::Release);
    let thread = Thread::new(sibling, 0);
    let mut got = 0u64;
    must(call(
        READ,
        [u64::from(ready_fds[0]), &raw mut got as u64, 8],
    ));
    let tid = SIB_TID.load(Ordering::Acquire);

    let self_tstat = path_self_task_tid_stat(tid);
    let (sbuf, sn) = wait_state(self_tstat.as_cstr(), b'S');
    check_stat(
        b"/proc/self/task/<tid>/stat",
        &sbuf[..sn],
        tid,
        b"sib) 2",
        b'S',
        ppid,
        pgrp,
        sid,
        2,
    );

    let pid_tstat = path_pid_task_tid_stat(pid, tid);
    let mut pbuf = [0u8; 512];
    let pn = must(read_stat(pid_tstat.as_cstr(), &mut pbuf)) as usize;
    check_stat(
        b"/proc/<pid>/task/<tid>/stat",
        &pbuf[..pn],
        tid,
        b"sib) 2",
        b'S',
        ppid,
        pgrp,
        sid,
        2,
    );

    // /proc/<tid>/stat directly for a non-leader thread.
    let tid_stat = path_pid_stat(tid);
    let mut tbuf = [0u8; 512];
    let tn = must(read_stat(tid_stat.as_cstr(), &mut tbuf)) as usize;
    check_stat(
        b"/proc/<tid>/stat",
        &tbuf[..tn],
        tid,
        b"sib) 2",
        b'S',
        ppid,
        pgrp,
        sid,
        2,
    );

    // /proc/self/stat now shows num_threads == 2.
    set_name(c"main) 1");
    let mut mbuf = [0u8; 512];
    let mn = must(read_stat(c"/proc/self/stat", &mut mbuf)) as usize;
    check_stat(
        b"/proc/self/stat with sibling",
        &mbuf[..mn],
        pid,
        b"main) 1",
        b'R',
        ppid,
        pgrp,
        sid,
        2,
    );

    // /proc/self/task with 2 threads: full buffer and small buffer.
    title(b"/proc/self/task two threads");
    let d2 = list_task(c"/proc/self/task", 1024, pid, Some(tid));
    say(b"  count ", d2.count);
    say(b"  has . ", d2.has_dot.into());
    say(b"  has .. ", d2.has_dotdot.into());
    say(b"  has pid ", d2.has_a.into());
    say(b"  has tid ", d2.has_b.into());
    say(b"  all DT_DIR ", d2.all_dir.into());

    let pid_task = path_pid_task(pid);
    let d2_small = list_task(pid_task.as_cstr(), 40, pid, Some(tid));
    say(b"  small buf count ", d2_small.count);
    say(b"  small buf has pid ", d2_small.has_a.into());
    say(b"  small buf has tid ", d2_small.has_b.into());

    // Another process's pid is not in our /proc/self/task.
    let other_ready = Pipe::new();
    let other_go = Pipe::new();
    let other = fork();
    if other == 0 {
        let r = other_ready.writer();
        let g = other_go.reader();
        r.give(1);
        g.wait();
        exit(0);
    }
    let other_ready = other_ready.reader();
    let other_go = other_go.writer();
    let _ = other_ready.take();
    title(b"wrong process in task");
    let wrong_tid = path_self_task_tid_stat(other);
    say(
        b"  open other pid in self/task ",
        opens(open(wrong_tid.as_cstr(), 0)),
    );
    other_go.close();
    other_ready.close();
    ended(other, 0);

    // Move sibling from pipe read to futex wait and check its state there too.
    let one = 1u64;
    must(call(
        WRITE,
        [u64::from(go_fds[1]), &raw const one as u64, 8],
    ));
    must(call(
        READ,
        [u64::from(ready_fds[0]), &raw mut got as u64, 8],
    ));
    let (fbuf, fn_) = wait_state(self_tstat.as_cstr(), b'S');
    check_stat(
        b"sibling in futex wait",
        &fbuf[..fn_],
        tid,
        b"sib) 2",
        b'S',
        ppid,
        pgrp,
        sid,
        2,
    );

    // Keep thread stat fds open while sibling exits.
    let fd_t_partial = must(open(self_tstat.as_cstr(), 0));
    let fd_t_unread = must(open(self_tstat.as_cstr(), 0));
    let mut thead = [0u8; 5];
    must(call(READ, [fd_t_partial, thead.as_mut_ptr() as u64, 5]));

    // Wake sibling from futex and wait until it is gone.
    const FUTEX_WAKE: u64 = 1;
    SIB_FUTEX.store(1, Ordering::Release);
    must(call(FUTEX, [&raw const SIB_FUTEX as u64, FUTEX_WAKE, 1]));
    must(call(CLOSE, [u64::from(go_fds[1])]));
    thread.join();
    loop {
        let f = open(self_tstat.as_cstr(), 0);
        if f < 0 {
            break;
        }
        must(call(CLOSE, [f as u64]));
        must(call(SCHED_YIELD, []));
    }
    must(call(CLOSE, [u64::from(ready_fds[0])]));
    must(call(CLOSE, [u64::from(ready_fds[1])]));
    must(call(CLOSE, [u64::from(go_fds[0])]));

    title(b"after sibling exits");
    say(
        b"  open task/tid/stat ",
        opens(open(self_tstat.as_cstr(), 0)),
    );
    say(
        b"  open /proc/tid/stat ",
        opens(open(tid_stat.as_cstr(), 0)),
    );
    let mut ttail = [0u8; 512];
    let ttail_n = read_all(fd_t_partial, &mut ttail);
    say(b"  read rest of partial > 0 ", (ttail_n > 0).into());
    let mut tunread = [0u8; 64];
    say(
        b"  read unread ",
        call(READ, [fd_t_unread, tunread.as_mut_ptr() as u64, 64]),
    );
    must(call(CLOSE, [fd_t_partial]));
    must(call(CLOSE, [fd_t_unread]));

    let d3 = list_task(c"/proc/self/task", 1024, pid, Some(tid));
    say(b"  task count after exit ", d3.count);
    say(b"  still has tid ", d3.has_b.into());

    // Zombie child's /proc/<child>/task listing.
    let zchild = fork();
    if zchild == 0 {
        exit(0);
    }
    let zchild_stat = path_pid_stat(zchild);
    let _ = wait_state(zchild_stat.as_cstr(), b'Z');
    let zchild_task = path_pid_task(zchild);
    let dz = list_task(zchild_task.as_cstr(), 1024, zchild, None);
    title(b"zombie /proc/<child>/task");
    say(b"  count ", dz.count);
    say(b"  has . ", dz.has_dot.into());
    say(b"  has .. ", dz.has_dotdot.into());
    say(b"  has child ", dz.has_a.into());
    say(b"  all DT_DIR ", dz.all_dir.into());
    ended(zchild, 0);
}

fn writev_ro() {
    const READV: u64 = number(19, 65);
    const WRITEV: u64 = number(20, 66);
    const PIDFD_OPEN: u64 = 434;
    const O_WRONLY: u64 = 1;
    const O_RDWR: u64 = 2;

    let buf = *b"x";
    let mut rbuf = *b"x";
    let valid_iov: [[u64; 2]; 1] = [[buf.as_ptr() as u64, 1]];
    let bad_piece_iov: [[u64; 2]; 1] = [[NOWHERE, 1]];
    let kern_piece_iov: [[u64; 2]; 1] = [[KERNELS, 1]];

    let probe_write = |fd: u64| {
        say(b"  write valid ", call(WRITE, [fd, buf.as_ptr() as u64, 1]));
        say(b"  write zero ", call(WRITE, [fd, buf.as_ptr() as u64, 0]));
        say(b"  write bad_buf ", call(WRITE, [fd, NOWHERE, 1]));
        say(b"  write kern_buf ", call(WRITE, [fd, KERNELS, 1]));
        say(
            b"  writev valid ",
            call(WRITEV, [fd, valid_iov.as_ptr() as u64, 1]),
        );
        say(b"  writev bad_iov ", call(WRITEV, [fd, NOWHERE, 1]));
        say(b"  writev bad_iov_2 ", call(WRITEV, [fd, 8, 2]));
        say(
            b"  writev bad_piece ",
            call(WRITEV, [fd, bad_piece_iov.as_ptr() as u64, 1]),
        );
        say(
            b"  writev kern_piece ",
            call(WRITEV, [fd, kern_piece_iov.as_ptr() as u64, 1]),
        );
        say(
            b"  writev zero_cnt ",
            call(WRITEV, [fd, valid_iov.as_ptr() as u64, 0]),
        );
        say(
            b"  writev neg_cnt ",
            call(WRITEV, [fd, valid_iov.as_ptr() as u64, (-1i64) as u64]),
        );
        say(
            b"  writev huge_cnt ",
            call(WRITEV, [fd, valid_iov.as_ptr() as u64, 1025]),
        );
    };

    let probe_read = |fd: u64, buf: &mut [u8; 1]| {
        let valid_riov: [[u64; 2]; 1] = [[buf.as_mut_ptr() as u64, 1]];
        say(
            b"  read valid ",
            call(READ, [fd, buf.as_mut_ptr() as u64, 1]),
        );
        say(
            b"  read zero ",
            call(READ, [fd, buf.as_mut_ptr() as u64, 0]),
        );
        say(b"  read bad_buf ", call(READ, [fd, NOWHERE, 1]));
        say(b"  read kern_buf ", call(READ, [fd, KERNELS, 1]));
        say(
            b"  readv valid ",
            call(READV, [fd, valid_riov.as_ptr() as u64, 1]),
        );
        say(b"  readv bad_iov ", call(READV, [fd, NOWHERE, 1]));
        say(b"  readv bad_iov_2 ", call(READV, [fd, 8, 2]));
        say(
            b"  readv bad_piece ",
            call(READV, [fd, bad_piece_iov.as_ptr() as u64, 1]),
        );
        say(
            b"  readv kern_piece ",
            call(READV, [fd, kern_piece_iov.as_ptr() as u64, 1]),
        );
        say(
            b"  readv zero_cnt ",
            call(READV, [fd, valid_riov.as_ptr() as u64, 0]),
        );
        say(
            b"  readv neg_cnt ",
            call(READV, [fd, valid_riov.as_ptr() as u64, (-1i64) as u64]),
        );
        say(
            b"  readv huge_cnt ",
            call(READV, [fd, valid_riov.as_ptr() as u64, 1025]),
        );
    };

    let probe_proc = |label: &[u8], flags: u64| {
        title(label);
        let fd = open(c"/proc/self/stat", flags);
        if fd < 0 {
            say(b"  open ", fd);
            return;
        }
        let fd = fd as u64;
        say(b"  open_ok ", 1);
        probe_write(fd);
        must(call(CLOSE, [fd]));
    };

    probe_proc(b"O_RDONLY /proc/self/stat", 0);
    probe_proc(b"O_WRONLY /proc/self/stat", O_WRONLY);
    probe_proc(b"O_RDWR /proc/self/stat", O_RDWR);

    title(b"epoll set");
    let epfd = must(call(EPOLL_CREATE1, [0]));
    probe_write(epfd);
    probe_read(epfd, &mut rbuf);
    must(call(CLOSE, [epfd]));

    title(b"pidfd");
    let pid = must(call(GETPID, []));
    let pidfd = must(call(PIDFD_OPEN, [pid, 0]));
    probe_write(pidfd);
    probe_read(pidfd, &mut rbuf);
    must(call(CLOSE, [pidfd]));
}

fn main(start: Start) {
    match start.part {
        b"" => single_process(),
        b"threads" => with_threads(),
        b"writev" => writev_ro(),
        _ => no_such_part(),
    }
}
