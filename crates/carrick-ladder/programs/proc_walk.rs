#![no_std]
#![no_main]

//! Questions to real Linux for the unified file layer (#5439):
//! - `getcwd`, `..`, and `st_dev` at the border of `/proc`
//! - `pread64` at 0 twice while state changes, and in the middle before any `read`
//! - `lseek` from `SEEK_END` before and after `read`
//! - `fstat` size, blocks, and times on `/proc/self/stat` and `/proc/self/task`
//! - `O_WRONLY` + `write`, `mmap`, `FIONREAD`, and `execve` on `/proc/self/stat`
//! - a working folder in `/proc/<pid>` whose process has gone
//! - `/proc/<pid>/task` when only the first thread has ended while a sibling still lives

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
const EXECVE: u64 = number(59, 221);
const FCHDIR: u64 = number(81, 50);
const DUP3: u64 = number(292, 24);
const PR_SET_NAME: u64 = 15;
const SEEK_SET: u64 = 0;
const SEEK_END: u64 = 2;
const PROT_READ: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const FIONREAD: u64 = 0x541B;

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
    fn as_bytes(&self) -> &[u8] {
        &self.buf[self.from..95]
    }
}

fn path_pid(pid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push_num(pid);
    p.push(b"/proc/");
    p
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
fn path_pid_task_tid(pid: u64, tid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push_num(tid);
    p.push(b"/task/");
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

fn parse_comm_state_threads(raw: &[u8]) -> Option<(&[u8], u8, u64)> {
    let line = raw.strip_suffix(b"\n").unwrap_or(raw);
    let open = line.iter().position(|&b| b == b'(')?;
    let close = line.iter().rposition(|&b| b == b')')?;
    if close <= open {
        return None;
    }
    let comm = &line[open + 1..close];
    let after = line.get(close + 1..)?.strip_prefix(b" ")?;
    let mut fields = after.split(|&b| b == b' ');
    let state = *fields.next()?.first()?;
    // Fields 4..=19 (16 fields before num_threads at field 20).
    for _ in 0..16 {
        let _ = fields.next()?;
    }
    let num_threads = parse_u64(fields.next()?)?;
    Some((comm, state, num_threads))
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

fn wait_state(path: &CStr, want: u8) -> ([u8; 512], usize) {
    let mut buf = [0u8; 512];
    loop {
        let n = read_stat(path, &mut buf);
        if n < 0 {
            exit(1);
        }
        if n > 0 {
            if let Some((_, state, _)) = parse_comm_state_threads(&buf[..n as usize]) {
                if state == want {
                    return (buf, n as usize);
                }
            }
        }
        must(call(SCHED_YIELD, []));
    }
}

fn getcwd_bytes(buf: &mut [u8; 128]) -> Result<&[u8], i64> {
    let n = call(GETCWD, [buf.as_mut_ptr() as u64, buf.len() as u64]);
    if n < 0 {
        return Err(n);
    }
    let len = (n as usize).saturating_sub(1);
    Ok(&buf[..len])
}

fn set_name(name: &CStr) {
    must(call(PRCTL, [PR_SET_NAME, name.as_ptr() as u64]));
}

fn check_border() {
    title(b"border: st_dev, getcwd, ..");
    let pid = must(call(GETPID, []));
    let st_root = Stat::of(AT_FDCWD, c"/", 0).unwrap();
    let st_proc = Stat::of(AT_FDCWD, c"/proc", 0).unwrap();
    let st_dotdot = Stat::of(AT_FDCWD, c"/proc/..", 0).unwrap();
    let st_self = Stat::of(AT_FDCWD, c"/proc/self", 0).unwrap();
    let st_stat = Stat::of(AT_FDCWD, c"/proc/self/stat", 0).unwrap();
    let st_task = Stat::of(AT_FDCWD, c"/proc/self/task", 0).unwrap();
    say(
        b"  proc dev != root dev ",
        (st_proc.device != st_root.device).into(),
    );
    say(
        b"  proc/.. dev == root dev ",
        (st_dotdot.device == st_root.device).into(),
    );
    say(
        b"  proc/self dev == proc dev ",
        (st_self.device == st_proc.device).into(),
    );
    say(
        b"  proc/self/stat dev == proc dev ",
        (st_stat.device == st_proc.device).into(),
    );
    say(
        b"  proc/self/task dev == proc dev ",
        (st_task.device == st_proc.device).into(),
    );

    let mut cwd = [0u8; 128];
    must(call(CHDIR, [c"/proc".as_ptr() as u64]));
    say(
        b"  cwd /proc ",
        (getcwd_bytes(&mut cwd) == Ok(b"/proc".as_slice())).into(),
    );

    must(call(CHDIR, [c"self".as_ptr() as u64]));
    let expected = path_pid(pid);
    say(
        b"  cwd /proc/self ",
        (getcwd_bytes(&mut cwd) == Ok(expected.as_bytes())).into(),
    );

    must(call(CHDIR, [c"..".as_ptr() as u64]));
    say(
        b"  cwd .. from self ",
        (getcwd_bytes(&mut cwd) == Ok(b"/proc".as_slice())).into(),
    );

    must(call(CHDIR, [c"..".as_ptr() as u64]));
    say(
        b"  cwd .. from /proc ",
        (getcwd_bytes(&mut cwd) == Ok(b"/".as_slice())).into(),
    );
}

fn check_pread_and_lseek() {
    title(b"pread64 at 0 twice and middle before read");
    set_name(c"first_nm");
    let fd = must(open(c"/proc/self/stat", 0));
    let mut b1 = [0u8; 512];
    let n1 = must(call(PREAD64, [fd, b1.as_mut_ptr() as u64, 512, 0])) as usize;
    let c1_ok = parse_comm_state_threads(&b1[..n1]).is_some_and(|(c, _, _)| c == b"first_nm");
    say(b"  first pread(0) sees first_nm ", c1_ok.into());

    set_name(c"second_n");
    let mut b2 = [0u8; 512];
    let n2 = must(call(PREAD64, [fd, b2.as_mut_ptr() as u64, 512, 0])) as usize;
    let saw_first = parse_comm_state_threads(&b2[..n2]).is_some_and(|(c, _, _)| c == b"first_nm");
    let saw_second = parse_comm_state_threads(&b2[..n2]).is_some_and(|(c, _, _)| c == b"second_n");
    say(b"  second pread(0) sees first_nm ", saw_first.into());
    say(b"  second pread(0) sees second_n ", saw_second.into());
    must(call(CLOSE, [fd]));

    // Fresh fd: pread in the middle (offset 2) before any read.
    let fd2 = must(open(c"/proc/self/stat", 0));
    let mut mid = [0u8; 16];
    let mid_n = call(PREAD64, [fd2, mid.as_mut_ptr() as u64, 16, 2]);
    say(b"  pread(2) before read ", mid_n);
    let mut full = [0u8; 512];
    let full_n = must(read_stat(c"/proc/self/stat", &mut full)) as usize;
    let mid_matches = mid_n == 16 && full_n >= 18 && &mid[..16] == &full[2..18];
    say(b"  pread(2) matches stat[2..18] ", mid_matches.into());
    must(call(CLOSE, [fd2]));

    title(b"lseek from SEEK_END");
    let fd3 = must(open(c"/proc/self/stat", 0));
    say(
        b"  before read SEEK_END 0 ",
        call(LSEEK, [fd3, 0, SEEK_END]),
    );
    say(
        b"  before read SEEK_END -1 ",
        call(LSEEK, [fd3, -1i64 as u64, SEEK_END]),
    );
    must(call(LSEEK, [fd3, 0, SEEK_SET]));
    let mut all = [0u8; 512];
    let all_n = must(read_all(fd3, &mut all)) as i64;
    let e0 = call(LSEEK, [fd3, 0, SEEK_END]);
    if e0 <= 0 {
        say(b"  after read SEEK_END 0 ", e0);
    } else {
        say(b"  after read SEEK_END 0 == len ", (e0 == all_n).into());
    }
    let em1 = call(LSEEK, [fd3, -1i64 as u64, SEEK_END]);
    if em1 <= 0 {
        say(b"  after read SEEK_END -1 ", em1);
    } else {
        say(
            b"  after read SEEK_END -1 == len-1 ",
            (em1 == all_n - 1).into(),
        );
    }
    must(call(CLOSE, [fd3]));
}

fn check_metadata_and_ops() {
    title(b"fstat size, blocks, times");
    let fd_s = must(open(c"/proc/self/stat", 0));
    let st_s = Stat::opened(fd_s).unwrap();
    say(b"  stat size ", st_s.size);
    say(b"  stat blocks ", st_s.blocks);
    say(b"  stat atime > 0 ", (st_s.read[0] > 0).into());
    say(b"  stat mtime > 0 ", (st_s.written[0] > 0).into());
    say(b"  stat ctime > 0 ", (st_s.changed[0] > 0).into());

    let fd_t = must(open(c"/proc/self/task", O_DIRECTORY));
    let st_t = Stat::opened(fd_t).unwrap();
    say(b"  task size ", st_t.size);
    say(b"  task blocks ", st_t.blocks);
    say(b"  task atime > 0 ", (st_t.read[0] > 0).into());
    say(b"  task mtime > 0 ", (st_t.written[0] > 0).into());
    say(b"  task ctime > 0 ", (st_t.changed[0] > 0).into());
    must(call(CLOSE, [fd_t]));

    title(b"O_WRONLY, mmap, FIONREAD, execve");
    let wfd = open(c"/proc/self/stat", O_WRONLY);
    if wfd >= 0 {
        say(b"  open O_WRONLY ", 1);
        let b = b'x';
        say(
            b"  write ",
            call(WRITE, [wfd as u64, &raw const b as u64, 1]),
        );
        must(call(CLOSE, [wfd as u64]));
    } else {
        say(b"  open O_WRONLY ", wfd);
    }

    let m = call(MMAP, [0, 4096, PROT_READ, MAP_PRIVATE, fd_s, 0]);
    say(b"  mmap ", if m < 0 { m } else { 1 });

    let mut avail: i32 = -1;
    let io = call(IOCTL, [fd_s, FIONREAD, &raw mut avail as u64]);
    say(b"  ioctl FIONREAD ", io);
    if io == 0 {
        say(b"  FIONREAD avail ", avail.into());
    }
    must(call(CLOSE, [fd_s]));

    let argv = [c"/proc/self/stat".as_ptr() as u64, 0];
    let envp = [0u64];
    say(
        b"  execve ",
        call(
            EXECVE,
            [
                c"/proc/self/stat".as_ptr() as u64,
                argv.as_ptr() as u64,
                envp.as_ptr() as u64,
            ],
        ),
    );
}

fn check_gone_cwd() {
    title(b"cwd in /proc/<pid> after process is gone");
    let ready = Pipe::new();
    let go = Pipe::new();
    let child = fork();
    if child == 0 {
        let r = ready.writer();
        let g = go.reader();
        r.give(1);
        g.wait();
        exit(0);
    }
    let r = ready.reader();
    let g = go.writer();
    let _ = r.take();
    let cpath = path_pid(child);
    let dir_fd = must(open(cpath.as_cstr(), O_DIRECTORY));
    must(call(CHDIR, [cpath.as_cstr().as_ptr() as u64]));
    let mut cwd = [0u8; 128];
    say(
        b"  cwd before reap ",
        (getcwd_bytes(&mut cwd) == Ok(cpath.as_bytes())).into(),
    );
    g.close();
    r.close();
    ended(child, 0);

    match getcwd_bytes(&mut cwd) {
        Err(e) => say(b"  getcwd after reap ", e),
        Ok(b) => {
            say(b"  getcwd after reap > 0 ", 1);
            say(
                b"  getcwd ends with (deleted) ",
                b.ends_with(b" (deleted)").into(),
            );
        }
    }
    say(b"  open . ", opens(open(c".", O_DIRECTORY)));
    say(b"  open stat ", opens(open(c"stat", 0)));
    say(b"  open .. ", opens(open(c"..", O_DIRECTORY)));
    say(b"  chdir .. ", call(CHDIR, [c"..".as_ptr() as u64]));
    say(
        b"  stat .. ",
        match Stat::of(AT_FDCWD, c"..", 0) {
            Ok(_) => 1,
            Err(e) => e,
        },
    );
    say(
        b"  stat ../self ",
        match Stat::of(AT_FDCWD, c"../self", 0) {
            Ok(_) => 1,
            Err(e) => e,
        },
    );
    say(
        b"  stat nothing ",
        match Stat::of(AT_FDCWD, c"nothing", 0) {
            Ok(_) => 1,
            Err(e) => e,
        },
    );
    say(b"  open nothing ", opens(open(c"nothing", 0)));
    say(
        b"  fstat gone dir ",
        match Stat::opened(dir_fd) {
            Ok(_) => 1,
            Err(e) => e,
        },
    );
    say(b"  fchdir gone dir ", call(FCHDIR, [dir_fd]));
    say(
        b"  openat gone dir stat ",
        opens(open_from(dir_fd, c"stat", 0)),
    );
    say(
        b"  openat gone dir .. ",
        opens(open_from(dir_fd, c"..", O_DIRECTORY)),
    );
    must(call(CLOSE, [dir_fd]));
    must(call(CHDIR, [c"/".as_ptr() as u64]));
}

static SIB_READY_WR: AtomicU64 = AtomicU64::new(0);
static SIB_GO_RD: AtomicU64 = AtomicU64::new(0);
static SIB_POSTED: AtomicU32 = AtomicU32::new(0);

extern "C" fn surviving_sibling(_: u64) {
    let tid = must(call(GETTID, []));
    let wr = SIB_READY_WR.load(Ordering::Acquire);
    must(call(WRITE, [wr, &raw const tid as u64, 8]));
    SIB_POSTED.store(1, Ordering::Release);
    let rd = SIB_GO_RD.load(Ordering::Acquire);
    let mut b = 0u64;
    let _ = call(READ, [rd, &raw mut b as u64, 8]);
    exit(0);
}

fn check_leader_gone_task() {
    title(b"task when only first thread has ended");
    let mut ready_fds = [0u32; 2];
    let mut go_fds = [0u32; 2];
    must(call(PIPE2, [ready_fds.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [go_fds.as_mut_ptr() as u64, 0]));

    let child = fork();
    if child == 0 {
        must(call(CLOSE, [u64::from(ready_fds[0])]));
        must(call(CLOSE, [u64::from(go_fds[1])]));
        SIB_READY_WR.store(u64::from(ready_fds[1]), Ordering::Release);
        SIB_GO_RD.store(u64::from(go_fds[0]), Ordering::Release);
        let _thread = Thread::new(surviving_sibling, 0);
        while SIB_POSTED.load(Ordering::Acquire) == 0 {
            must(call(SCHED_YIELD, []));
        }
        // Exit ONLY the first thread, leaving the sibling alive.
        call(EXIT_THREAD, [0]);
        exit(98);
    }
    must(call(CLOSE, [u64::from(ready_fds[1])]));
    must(call(CLOSE, [u64::from(go_fds[0])]));

    let mut sib_tid = 0u64;
    let n = must(call(
        READ,
        [u64::from(ready_fds[0]), &raw mut sib_tid as u64, 8],
    ));
    if n != 8 {
        exit(1);
    }

    let leader_stat = path_pid_stat(child);
    let (lbuf, ln) = wait_state(leader_stat.as_cstr(), b'Z');
    let (_, lstate, lthreads) = parse_comm_state_threads(&lbuf[..ln]).unwrap();
    say(b"  leader stat is Z ", (lstate == b'Z').into());
    say(b"  leader stat num_threads ", lthreads as i64);

    let sib_stat = path_pid_task_tid_stat(child, sib_tid);
    let (sbuf, sn) = wait_state(sib_stat.as_cstr(), b'S');
    let (_, sstate, sthreads) = parse_comm_state_threads(&sbuf[..sn]).unwrap();
    say(b"  sibling stat is S ", (sstate == b'S').into());
    say(b"  sibling stat num_threads ", sthreads as i64);

    // List /proc/<child>/task.
    let task_path = path_pid_task(child);
    let fd = must(open(task_path.as_cstr(), O_DIRECTORY));
    let mut buf = [0u8; 1024];
    let mut count = 0i64;
    let mut has_leader = false;
    let mut has_sib = false;
    loop {
        let got = must(call(GETDENTS64, [fd, buf.as_mut_ptr() as u64, 1024])) as usize;
        if got == 0 {
            break;
        }
        let mut at = 0usize;
        while at < got {
            let reclen = u16::from_le_bytes([buf[at + 16], buf[at + 17]]) as usize;
            let name_bytes = &buf[at + 19..at + reclen];
            let nul = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let name = &name_bytes[..nul];
            count += 1;
            if parse_u64(name) == Some(child) {
                has_leader = true;
            } else if parse_u64(name) == Some(sib_tid) {
                has_sib = true;
            }
            at += reclen;
        }
    }
    must(call(CLOSE, [fd]));
    say(b"  task count ", count);
    say(b"  task has leader ", has_leader.into());
    say(b"  task has sibling ", has_sib.into());

    must(call(CLOSE, [u64::from(go_fds[1])]));
    must(call(CLOSE, [u64::from(ready_fds[0])]));
    ended(child, 0);
}

static EXEC_PATH: AtomicU64 = AtomicU64::new(0);
static EXEC_READY_WR: AtomicU64 = AtomicU64::new(0);
static EXEC_TRIG_RD: AtomicU64 = AtomicU64::new(0);

extern "C" fn exec_sibling(_: u64) {
    let one = 1u64;
    let wr = EXEC_READY_WR.load(Ordering::Acquire);
    must(call(WRITE, [wr, &raw const one as u64, 8]));
    let rd = EXEC_TRIG_RD.load(Ordering::Acquire);
    let mut b = 0u64;
    let _ = call(READ, [rd, &raw mut b as u64, 8]);
    let path = EXEC_PATH.load(Ordering::Acquire);
    let argv = [path, c"idle".as_ptr() as u64, 0];
    let envp = [0u64];
    call(EXECVE, [path, argv.as_ptr() as u64, envp.as_ptr() as u64]);
    exit(97);
}

fn check_execve_from_sibling(self_path: &CStr) {
    title(b"stat open across sibling execve");
    let mut ready_fds = [0u32; 2];
    let mut trig_fds = [0u32; 2];
    let mut done_fds = [0u32; 2];
    let mut go_fds = [0u32; 2];
    must(call(PIPE2, [ready_fds.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [trig_fds.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [done_fds.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [go_fds.as_mut_ptr() as u64, 0]));

    let child = fork();
    if child == 0 {
        must(call(CLOSE, [u64::from(ready_fds[0])]));
        must(call(CLOSE, [u64::from(trig_fds[1])]));
        must(call(CLOSE, [u64::from(done_fds[0])]));
        must(call(CLOSE, [u64::from(go_fds[1])]));
        // Pin done_wr to fd 20 and go_rd to fd 21 across execve.
        must(call(DUP3, [u64::from(done_fds[1]), 20, 0]));
        must(call(DUP3, [u64::from(go_fds[0]), 21, 0]));
        must(call(CLOSE, [u64::from(done_fds[1])]));
        must(call(CLOSE, [u64::from(go_fds[0])]));
        set_name(c"pre_exec");
        EXEC_PATH.store(self_path.as_ptr() as u64, Ordering::Release);
        EXEC_READY_WR.store(u64::from(ready_fds[1]), Ordering::Release);
        EXEC_TRIG_RD.store(u64::from(trig_fds[0]), Ordering::Release);
        let _thread = Thread::new(exec_sibling, 0);
        // Leader waits on fd 21 until sibling's execve replaces the process.
        let mut b = 0u64;
        let _ = call(READ, [21, &raw mut b as u64, 8]);
        exit(96);
    }
    must(call(CLOSE, [u64::from(ready_fds[1])]));
    must(call(CLOSE, [u64::from(trig_fds[0])]));
    must(call(CLOSE, [u64::from(done_fds[1])]));
    must(call(CLOSE, [u64::from(go_fds[0])]));

    let mut got = 0u64;
    let _ = must(call(
        READ,
        [u64::from(ready_fds[0]), &raw mut got as u64, 8],
    ));

    let cstat = path_pid_stat(child);
    let fd_seek = must(open(cstat.as_cstr(), 0));
    let fd_unread = must(open(cstat.as_cstr(), 0));
    let mut head = [0u8; 5];
    must(call(READ, [fd_seek, head.as_mut_ptr() as u64, 5]));

    // Trigger sibling execve and wait for "idle" to report in on fd 20.
    let one = 1u64;
    must(call(
        WRITE,
        [u64::from(trig_fds[1]), &raw const one as u64, 8],
    ));
    let n_done = must(call(READ, [u64::from(done_fds[0]), &raw mut got as u64, 8]));
    if n_done != 8 {
        exit(1);
    }

    say(b"  lseek 0 ", call(LSEEK, [fd_seek, 0, SEEK_SET]));
    let mut buf1 = [0u8; 512];
    let n1 = read_all(fd_seek, &mut buf1);
    if n1 < 0 {
        say(b"  read after execve ", n1);
    } else {
        let ok = parse_comm_state_threads(&buf1[..n1 as usize])
            .is_some_and(|(comm, _, threads)| comm != b"pre_exec" && threads == 1);
        say(b"  read after execve valid ", ok.into());
    }
    let mut buf2 = [0u8; 512];
    let n2 = read_all(fd_unread, &mut buf2);
    if n2 < 0 {
        say(b"  unread after execve ", n2);
    } else {
        let ok = parse_comm_state_threads(&buf2[..n2 as usize])
            .is_some_and(|(comm, _, threads)| comm != b"pre_exec" && threads == 1);
        say(b"  unread after execve valid ", ok.into());
    }

    must(call(CLOSE, [fd_seek]));
    must(call(CLOSE, [fd_unread]));
    must(call(CLOSE, [u64::from(go_fds[1])]));
    must(call(CLOSE, [u64::from(ready_fds[0])]));
    must(call(CLOSE, [u64::from(trig_fds[1])]));
    must(call(CLOSE, [u64::from(done_fds[0])]));
    ended(child, 0);
}

fn idle_after_exec() {
    let one = 1u64;
    must(call(WRITE, [20, &raw const one as u64, 8]));
    let mut b = 0u64;
    let _ = call(READ, [21, &raw mut b as u64, 8]);
    exit(0);
}

static GONE_SIB_READY_WR: AtomicU64 = AtomicU64::new(0);
static GONE_SIB_GO_RD: AtomicU64 = AtomicU64::new(0);

extern "C" fn short_sibling(_: u64) {
    let tid = must(call(GETTID, []));
    let wr = GONE_SIB_READY_WR.load(Ordering::Acquire);
    must(call(WRITE, [wr, &raw const tid as u64, 8]));
    let rd = GONE_SIB_GO_RD.load(Ordering::Acquire);
    let mut b = 0u64;
    let _ = call(READ, [rd, &raw mut b as u64, 8]);
    call(EXIT_THREAD, [0]);
}

fn check_thread_gone() {
    title(b"sibling thread folder and stat after thread exits");
    let mut ready_fds = [0u32; 2];
    let mut go_fds = [0u32; 2];
    let mut done_fds = [0u32; 2];
    must(call(PIPE2, [ready_fds.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [go_fds.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [done_fds.as_mut_ptr() as u64, 0]));

    let child = fork();
    if child == 0 {
        must(call(CLOSE, [u64::from(ready_fds[0])]));
        must(call(CLOSE, [u64::from(go_fds[1])]));
        must(call(CLOSE, [u64::from(done_fds[1])]));
        GONE_SIB_READY_WR.store(u64::from(ready_fds[1]), Ordering::Release);
        GONE_SIB_GO_RD.store(u64::from(go_fds[0]), Ordering::Release);
        let _thread = Thread::new(short_sibling, 0);
        let mut b = 0u64;
        let _ = call(READ, [u64::from(done_fds[0]), &raw mut b as u64, 8]);
        exit(0);
    }
    must(call(CLOSE, [u64::from(ready_fds[1])]));
    must(call(CLOSE, [u64::from(go_fds[0])]));
    must(call(CLOSE, [u64::from(done_fds[0])]));

    let mut sib_tid = 0u64;
    let n = must(call(
        READ,
        [u64::from(ready_fds[0]), &raw mut sib_tid as u64, 8],
    ));
    if n != 8 {
        exit(1);
    }

    // While sibling is alive, /proc/<tid>/task preserves <tid> in getcwd and ..
    let tid_dir_path = path_pid(sib_tid);
    let tid_task_path = path_pid_task(sib_tid);
    let tid_stat_path = path_pid_stat(sib_tid);
    let task_tid_dir_path = path_pid_task_tid(child, sib_tid);
    let task_tid_stat_path = path_pid_task_tid_stat(child, sib_tid);

    let mut cwd = [0u8; 128];
    must(call(CHDIR, [tid_task_path.as_cstr().as_ptr() as u64]));
    say(
        b"  cwd /proc/<tid>/task ",
        (getcwd_bytes(&mut cwd) == Ok(tid_task_path.as_bytes())).into(),
    );
    must(call(CHDIR, [c"..".as_ptr() as u64]));
    say(
        b"  cwd .. from /proc/<tid>/task ",
        (getcwd_bytes(&mut cwd) == Ok(tid_dir_path.as_bytes())).into(),
    );

    let fd_tid_dir = must(open(tid_dir_path.as_cstr(), 0));
    let fd_tid_stat = must(open(tid_stat_path.as_cstr(), 0));
    let fd_task_tid_dir = must(open(task_tid_dir_path.as_cstr(), 0));
    let fd_task_tid_stat = must(open(task_tid_stat_path.as_cstr(), 0));

    // Release the sibling thread and wait until /proc/<child>/task/<tid> disappears.
    must(call(CLOSE, [u64::from(go_fds[1])]));
    while Stat::of(AT_FDCWD, task_tid_dir_path.as_cstr(), 0).is_ok() {
        must(call(SCHED_YIELD, []));
    }
    // Nobody finds the thread any more. But Linux takes the name of its other folder, `/proc/<tid>`, away a little later, and
    // until then `getcwd` knows it. No other answer here changes in between (#5544).
    while getcwd_bytes(&mut cwd).is_ok() {
        must(call(SCHED_YIELD, []));
    }

    let mut buf = [0u8; 512];
    say(
        b"  read gone /proc/<tid>/stat ",
        call(READ, [fd_tid_stat, buf.as_mut_ptr() as u64, 512]),
    );
    say(
        b"  read gone task/<tid>/stat ",
        call(READ, [fd_task_tid_stat, buf.as_mut_ptr() as u64, 512]),
    );
    say(
        b"  openat stat in /proc/<tid> ",
        call(OPENAT, [fd_tid_dir, c"stat".as_ptr() as u64, 0, 0]),
    );
    say(
        b"  openat stat in task/<tid> ",
        call(OPENAT, [fd_task_tid_dir, c"stat".as_ptr() as u64, 0, 0]),
    );
    say(
        b"  getdents64 gone /proc/<tid> ",
        call(GETDENTS64, [fd_tid_dir, buf.as_mut_ptr() as u64, 512]),
    );
    say(
        b"  getcwd gone /proc/<tid> ",
        call(GETCWD, [cwd.as_mut_ptr() as u64, cwd.len() as u64]),
    );
    say(
        b"  chdir . gone /proc/<tid> ",
        call(CHDIR, [c".".as_ptr() as u64]),
    );
    say(
        b"  stat . gone /proc/<tid> ",
        match Stat::of(AT_FDCWD, c".", 0) {
            Ok(_) => 0,
            Err(e) => e,
        },
    );
    say(
        b"  open . O_PATH gone /proc/<tid> ",
        call(OPENAT, [AT_FDCWD, c".".as_ptr() as u64, O_PATH, 0]),
    );

    // P1.1: working folder in `/proc/P/task/T` after T has gone (while P lives), then after P goes too.
    must(call(FCHDIR, [fd_task_tid_dir]));
    say(
        b"  getcwd in task/<tid> (T gone, P lives) ",
        call(GETCWD, [cwd.as_mut_ptr() as u64, cwd.len() as u64]),
    );
    say(
        b"  getdents64 gone task/<tid> (T gone) ",
        call(GETDENTS64, [fd_task_tid_dir, buf.as_mut_ptr() as u64, 512]),
    );
    say(
        b"  stat .. in task/<tid> (T gone, P lives) ",
        match Stat::of(AT_FDCWD, c"..", 0) {
            Ok(_) => 0,
            Err(e) => e,
        },
    );

    must(call(CLOSE, [u64::from(done_fds[1])]));
    ended(child, 0);

    say(
        b"  getcwd in task/<tid> (P gone) ",
        call(GETCWD, [cwd.as_mut_ptr() as u64, cwd.len() as u64]),
    );

    say(
        b"  stat . in task/<tid> (P gone) ",
        match Stat::of(AT_FDCWD, c".", 0) {
            Ok(_) => 0,
            Err(e) => e,
        },
    );
    say(
        b"  chdir . in task/<tid> (P gone) ",
        call(CHDIR, [c".".as_ptr() as u64]),
    );
    let open_dot = call(OPENAT, [AT_FDCWD, c".".as_ptr() as u64, O_PATH, 0]);
    if open_dot >= 0 {
        must(call(CLOSE, [open_dot as u64]));
        say(b"  open . O_PATH in task/<tid> (P gone) ", 0);
    } else {
        say(b"  open . O_PATH in task/<tid> (P gone) ", open_dot);
    }
    say(
        b"  stat nothing in task/<tid> (P gone) ",
        match Stat::of(AT_FDCWD, c"nothing", 0) {
            Ok(_) => 0,
            Err(e) => e,
        },
    );
    say(
        b"  open ../../stat in task/<tid> (P gone) ",
        call(OPENAT, [AT_FDCWD, c"../../stat".as_ptr() as u64, 0, 0]),
    );

    must(call(CHDIR, [c"/".as_ptr() as u64]));
    must(call(CLOSE, [fd_tid_dir]));
    must(call(CLOSE, [fd_tid_stat]));
    must(call(CLOSE, [fd_task_tid_dir]));
    must(call(CLOSE, [fd_task_tid_stat]));
    must(call(CLOSE, [u64::from(ready_fds[0])]));
}

static TU_T_READY_WR: AtomicU64 = AtomicU64::new(0);
static TU_T_GO_RD: AtomicU64 = AtomicU64::new(0);
static TU_U_READY_WR: AtomicU64 = AtomicU64::new(0);
static TU_U_GO_RD: AtomicU64 = AtomicU64::new(0);

extern "C" fn tu_thread_t(_: u64) {
    let tid = must(call(GETTID, []));
    must(call(
        WRITE,
        [
            TU_T_READY_WR.load(Ordering::Acquire),
            &raw const tid as u64,
            8,
        ],
    ));
    let mut b = 0u64;
    let _ = call(
        READ,
        [TU_T_GO_RD.load(Ordering::Acquire), &raw mut b as u64, 8],
    );
    call(EXIT_THREAD, [0]);
    exit(98);
}

extern "C" fn tu_thread_u(_: u64) {
    let tid = must(call(GETTID, []));
    must(call(
        WRITE,
        [
            TU_U_READY_WR.load(Ordering::Acquire),
            &raw const tid as u64,
            8,
        ],
    ));
    let mut b = 0u64;
    let _ = call(
        READ,
        [TU_U_GO_RD.load(Ordering::Acquire), &raw mut b as u64, 8],
    );
    call(EXIT_THREAD, [0]);
    exit(98);
}

fn check_t_gone_u_lives() {
    title(b"task/U when outer thread T has gone and U lives");
    let mut t_ready = [0u32; 2];
    let mut t_go = [0u32; 2];
    let mut u_ready = [0u32; 2];
    let mut u_go = [0u32; 2];
    must(call(PIPE2, [t_ready.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [t_go.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [u_ready.as_mut_ptr() as u64, 0]));
    must(call(PIPE2, [u_go.as_mut_ptr() as u64, 0]));

    let child = fork();
    if child == 0 {
        must(call(CLOSE, [u64::from(t_ready[0])]));
        must(call(CLOSE, [u64::from(t_go[1])]));
        must(call(CLOSE, [u64::from(u_ready[0])]));
        must(call(CLOSE, [u64::from(u_go[1])]));
        TU_T_READY_WR.store(u64::from(t_ready[1]), Ordering::Release);
        TU_T_GO_RD.store(u64::from(t_go[0]), Ordering::Release);
        TU_U_READY_WR.store(u64::from(u_ready[1]), Ordering::Release);
        TU_U_GO_RD.store(u64::from(u_go[0]), Ordering::Release);
        let _t = Thread::new(tu_thread_t, 0);
        let _u = Thread::new(tu_thread_u, 0);
        let mut b = 0u64;
        let _ = call(READ, [u64::from(u_go[0]), &raw mut b as u64, 8]);
        exit(0);
    }
    must(call(CLOSE, [u64::from(t_ready[1])]));
    must(call(CLOSE, [u64::from(t_go[0])]));
    must(call(CLOSE, [u64::from(u_ready[1])]));
    must(call(CLOSE, [u64::from(u_go[0])]));

    let mut tid_t = 0u64;
    let mut tid_u = 0u64;
    if must(call(
        READ,
        [u64::from(t_ready[0]), &raw mut tid_t as u64, 8],
    )) != 8
        || must(call(
            READ,
            [u64::from(u_ready[0]), &raw mut tid_u as u64, 8],
        )) != 8
    {
        exit(1);
    }

    let t_dir = path_pid(tid_t);
    let t_u_dir = path_pid_task_tid(tid_t, tid_u);
    let fd_tu = must(open(t_u_dir.as_cstr(), 0));
    must(call(FCHDIR, [fd_tu]));

    // Let T exit while U and child stay alive.
    must(call(CLOSE, [u64::from(t_go[1])]));
    while Stat::of(AT_FDCWD, t_dir.as_cstr(), 0).is_ok() {
        must(call(SCHED_YIELD, []));
    }

    let mut cwd = [0u8; 128];
    say(
        b"  getcwd /proc/T/task/U (T gone, U lives) ",
        (getcwd_bytes(&mut cwd) == Ok(t_u_dir.as_bytes())).into(),
    );
    let stat_fd = open(c"stat", 0);
    let mut buf = [0u8; 512];
    let stat_ok = if stat_fd >= 0 {
        let n = call(READ, [stat_fd as u64, buf.as_mut_ptr() as u64, 512]);
        must(call(CLOSE, [stat_fd as u64]));
        n > 0
    } else {
        false
    };
    say(
        b"  read stat in /proc/T/task/U (T gone, U lives) ",
        stat_ok.into(),
    );
    let dents = call(GETDENTS64, [fd_tu, buf.as_mut_ptr() as u64, 512]);
    say(
        b"  getdents64 /proc/T/task/U (T gone, U lives) ",
        (dents > 0).into(),
    );
    say(
        b"  chdir .. in /proc/T/task/U (T gone, U lives) ",
        call(CHDIR, [c"..".as_ptr() as u64]),
    );
    say(
        b"  open ../../stat in /proc/T/task/U (T gone, U lives) ",
        call(OPENAT, [AT_FDCWD, c"../../stat".as_ptr() as u64, 0, 0]),
    );
    say(
        b"  open .. O_DIRECTORY in /proc/T/task/U (T gone, U lives) ",
        call(OPENAT, [AT_FDCWD, c"..".as_ptr() as u64, O_DIRECTORY, 0]),
    );

    must(call(CHDIR, [c"/".as_ptr() as u64]));
    must(call(CLOSE, [fd_tu]));
    must(call(CLOSE, [u64::from(u_go[1])]));
    must(call(CLOSE, [u64::from(t_ready[0])]));
    must(call(CLOSE, [u64::from(u_ready[0])]));
    ended(child, 0);
}

fn main(start: Start) {
    match start.part {
        b"" => {
            check_execve_from_sibling(start.path);
            check_border();
            check_pread_and_lseek();
            check_metadata_and_ops();
            check_gone_cwd();
            check_leader_gone_task();
            check_thread_gone();
            check_t_gone_u_lives();
        }
        b"idle" => idle_after_exec(),
        _ => no_such_part(),
    }
}
