#![no_std]
#![no_main]

//! `/proc/self/exe` and `/proc/<pid>/exe`: proc_pid_exe(5).
//!
//! Asks about self, `/proc/<pid>/exe`, short `readlinkat` buffer, `stat`, `open`,
//! `O_PATH | O_NOFOLLOW` + `readlinkat(fd, "")`, `execve("/proc/self/exe", ...)`, a living
//! dumpable child, a dumpable zombie child, an undumpable child (living and zombie), and a
//! reaped child.

use core::ffi::CStr;

mod shared;
mod shared_files;
use shared::*;
use shared_files::*;

const EXECVE: u64 = number(59, 221);
const PR_SET_DUMPABLE: u64 = 4;
const P_PID: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;
const S_IFMT: u32 = 0o170_000;
const S_IFLNK: u32 = 0o120_000;

struct PathBuf {
    buf: [u8; 160],
    from: usize,
}
impl PathBuf {
    fn new() -> Self {
        let mut buf = [0u8; 160];
        buf[159] = 0;
        PathBuf { buf, from: 159 }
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

fn path_pid_exe(pid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/exe");
    p.push_num(pid);
    p.push(b"/proc/");
    p
}

fn readlink_at(dir: u64, path: &CStr, buf: &mut [u8]) -> i64 {
    call(
        READLINKAT,
        [
            dir,
            path.as_ptr() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        ],
    )
}

fn readlink(path: &CStr, buf: &mut [u8]) -> i64 {
    readlink_at(AT_FDCWD, path, buf)
}

fn open_reads_elf(path: &CStr) -> i64 {
    let fd = open(path, 0);
    if fd < 0 {
        return fd;
    }
    let mut magic = [0u8; 4];
    let n = call(READ, [fd as u64, magic.as_mut_ptr() as u64, 4]);
    must(call(CLOSE, [fd as u64]));
    if n < 0 {
        return n;
    }
    (n == 4 && magic == *b"\x7fELF").into()
}

fn stat_code(path: &CStr, flags: u64) -> i64 {
    match Stat::of(AT_FDCWD, path, flags) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

fn wait_zombie(pid: u64) {
    let mut info = [0u64; 16];
    must(call(
        WAITID,
        [P_PID, pid, info.as_mut_ptr() as u64, WEXITED | WNOWAIT, 0],
    ));
}

fn reap(pid: u64) -> i32 {
    let mut status = 0i32;
    must(call(WAIT4, [pid, &raw mut status as u64, 0, 0]));
    status
}

fn plain() {
    let pid = must(call(GETPID, []));
    let mut self_buf = [0u8; 256];

    title(b"self and pid");
    let lst = match Stat::of(AT_FDCWD, c"/proc/self/exe", AT_SYMLINK_NOFOLLOW) {
        Ok(s) => s,
        Err(e) => stop(b"  lstat /proc/self/exe failed ", e),
    };
    say(
        b"  lstat is symlink ",
        ((lst.mode & S_IFMT) == S_IFLNK).into(),
    );
    say(b"  lstat mode 0777 ", ((lst.mode & 0o777) == 0o777).into());
    say(b"  lstat size ", lst.size);

    let self_len = must(readlink(c"/proc/self/exe", &mut self_buf)) as usize;
    let self_target = &self_buf[..self_len];
    say(b"  readlink > 0 ", (self_len > 0).into());
    say(
        b"  starts with slash ",
        (self_target.first() == Some(&b'/')).into(),
    );

    let my_path = path_pid_exe(pid);
    let mut pid_buf = [0u8; 256];
    let pid_len = must(readlink(my_path.as_cstr(), &mut pid_buf)) as usize;
    say(
        b"  pid/exe equals self/exe ",
        (pid_len == self_len && pid_buf[..pid_len] == *self_target).into(),
    );

    let mut short_buf = [0u8; 4];
    let short_n = must(readlink(c"/proc/self/exe", &mut short_buf)) as usize;
    say(b"  short buffer len ", short_n as i64);
    say(
        b"  short buffer prefix matches ",
        (self_len >= 4 && short_buf == self_target[..4]).into(),
    );

    let st_exe = match Stat::of(AT_FDCWD, c"/proc/self/exe", 0) {
        Ok(s) => s,
        Err(e) => stop(b"  stat /proc/self/exe failed ", e),
    };
    if self_len >= self_buf.len() {
        stop(b"  target path too long ", self_len as i64);
    }
    self_buf[self_len] = 0;
    let target_cstr = CStr::from_bytes_with_nul(&self_buf[..=self_len]).unwrap();
    let st_target = match Stat::of(AT_FDCWD, target_cstr, 0) {
        Ok(s) => s,
        Err(e) => stop(b"  stat target failed ", e),
    };
    say(
        b"  stat matches target ",
        (st_exe.device == st_target.device && st_exe.inode == st_target.inode).into(),
    );
    say(b"  open reads elf ", open_reads_elf(c"/proc/self/exe"));

    let pfd = must(open(c"/proc/self/exe", O_PATH | O_NOFOLLOW));
    let mut pbuf = [0u8; 256];
    let plen = must(readlink_at(pfd, c"", &mut pbuf)) as usize;
    must(call(CLOSE, [pfd]));
    say(
        b"  O_PATH readlinkat empty matches ",
        (plen == self_len && pbuf[..plen] == self_buf[..self_len]).into(),
    );

    title(b"execve self/exe");
    let child = fork();
    if child == 0 {
        let args = [
            c"/proc/self/exe".as_ptr() as u64,
            c"after".as_ptr() as u64,
            0,
        ];
        let env = [0u64];
        call(
            EXECVE,
            [
                c"/proc/self/exe".as_ptr() as u64,
                args.as_ptr() as u64,
                env.as_ptr() as u64,
            ],
        );
        exit(127);
    }
    let status = reap(child);
    say(b"  child exited 42 ", (status == (42 << 8)).into());

    title(b"living dumpable child");
    let ready = Pipe::new();
    let done = Pipe::new();
    let child = fork();
    if child == 0 {
        let ready = ready.writer();
        let done = done.reader();
        ready.give(1);
        let _ = done.take();
        exit(0);
    }
    let ready = ready.reader();
    let done = done.writer();
    let _ = ready.take();
    let cpath = path_pid_exe(child);
    let mut cbuf = [0u8; 256];
    let clen = readlink(cpath.as_cstr(), &mut cbuf);
    say(
        b"  readlink equals parent ",
        (clen == self_len as i64 && cbuf[..self_len] == self_buf[..self_len]).into(),
    );
    done.give(1);
    ready.close();
    done.close();
    let _ = reap(child);

    title(b"dumpable zombie child");
    let child = fork();
    if child == 0 {
        exit(0);
    }
    wait_zombie(child);
    let zpath = path_pid_exe(child);
    say(b"  lstat ", stat_code(zpath.as_cstr(), AT_SYMLINK_NOFOLLOW));
    say(b"  readlink ", readlink(zpath.as_cstr(), &mut cbuf));
    say(b"  stat ", stat_code(zpath.as_cstr(), 0));
    say(b"  open ", opens(open(zpath.as_cstr(), 0)));
    let _ = reap(child);
    say(
        b"  after reap readlink ",
        readlink(zpath.as_cstr(), &mut cbuf),
    );

    title(b"undumpable child");
    let ready = Pipe::new();
    let done = Pipe::new();
    let child = fork();
    if child == 0 {
        let ready = ready.writer();
        let done = done.reader();
        must(call(PRCTL, [PR_SET_DUMPABLE, 0, 0, 0, 0]));
        let mut own = [0u8; 256];
        let ok = i64::from(readlink(c"/proc/self/exe", &mut own) > 0);
        ready.give(ok);
        let _ = done.take();
        exit(0);
    }
    let ready = ready.reader();
    let done = done.writer();
    let own_ok = ready.take();
    say(b"  child own readlink ", own_ok);
    let upath = path_pid_exe(child);
    say(b"  lstat ", stat_code(upath.as_cstr(), AT_SYMLINK_NOFOLLOW));
    say(b"  readlink ", readlink(upath.as_cstr(), &mut cbuf));
    say(b"  stat ", stat_code(upath.as_cstr(), 0));
    say(b"  open ", opens(open(upath.as_cstr(), 0)));
    done.give(1);
    ready.close();
    done.close();
    wait_zombie(child);
    say(
        b"  zombie lstat ",
        stat_code(upath.as_cstr(), AT_SYMLINK_NOFOLLOW),
    );
    say(b"  zombie readlink ", readlink(upath.as_cstr(), &mut cbuf));
    say(b"  zombie stat ", stat_code(upath.as_cstr(), 0));
    say(b"  zombie open ", opens(open(upath.as_cstr(), 0)));
    let _ = reap(child);
}

fn main(start: Start) {
    match start.part {
        b"" => plain(),
        b"after" => exit(42),
        _ => no_such_part(),
    }
}
