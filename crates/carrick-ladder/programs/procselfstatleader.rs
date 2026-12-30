#![no_std]
#![no_main]

//! proc_pid_stat(5): reading `/proc/self/stat`, `/proc/self/task/<pid>/stat`, and
//! `/proc/self/task/<tid>/stat` from a sibling thread after the thread-group leader
//! has exited with `exit(2)`.

use core::ffi::CStr;

mod shared;
mod shared_files;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_files::*;
use shared_proc::state_of;
use shared_signals::*;

const EXIT_THREAD: u64 = number(60, 93);
const PR_SET_NAME: u64 = 15;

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

fn path_task_stat(tid: u64) -> PathBuf {
    let mut p = PathBuf::new();
    p.push(b"/stat");
    p.push_num(tid);
    p.push(b"/proc/self/task/");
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

fn say_stat_summary(label: &[u8], path: &CStr) {
    let fd = must(open(path, 0));
    let mut buf = [0u8; 1024];
    let n = must(read_all(fd, &mut buf)) as usize;
    must(call(CLOSE, [fd]));
    let line = &buf[..n];
    let lparen = line.iter().position(|&b| b == b'(').unwrap();
    let rparen = line.iter().rposition(|&b| b == b')').unwrap();
    let name = &line[lparen + 1..rparen];
    let after = &line[rparen + 2..];
    let mut fields = after.split(|&b| b == b' ');
    let state = fields.next().unwrap();
    // After ') ', field 0 is state (field 3), so num_threads (field 20) is index 17.
    let num_threads = fields.nth(16).unwrap();

    put_bytes(label);
    put_bytes(b"name=");
    put_bytes(name);
    put_bytes(b" state=");
    put_bytes(state);
    put_bytes(b" threads=");
    put_bytes(num_threads);
    put_bytes(b"\n");
}

extern "C" fn sibling_main(arg: u64) {
    let pid = arg;
    let tid = must(call(GETTID, []));
    must(call(
        PRCTL,
        [PR_SET_NAME, c"sib_stat".as_ptr() as u64, 0, 0, 0],
    ));
    until(|| match state_of(pid, pid) {
        Ok(b'Z') => true,
        Ok(_) => false,
        Err(e) => stop(b"state_of failed", e),
    });
    title(b"exited leader /proc/self/stat");
    say_stat_summary(b"  /proc/self/stat ", c"/proc/self/stat");
    let lead_path = path_task_stat(pid);
    say_stat_summary(b"  task/pid/stat ", lead_path.as_cstr());
    let sib_path = path_task_stat(tid);
    say_stat_summary(b"  task/tid/stat ", sib_path.as_cstr());
    exit(0);
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part();
    }
    let child = fork();
    if child == 0 {
        let cpid = must(call(GETPID, []));
        must(call(
            PRCTL,
            [PR_SET_NAME, c"lead_stat".as_ptr() as u64, 0, 0, 0],
        ));
        let _ = must(clone_does(A_THREAD, [0, 0, 0], sibling_main, cpid));
        call(EXIT_THREAD, [0]);
        exit(96);
    }
    ended(child, 0);
    exit(0);
}
