#![no_std]
#![no_main]

//! What Linux says about `SCM_RIGHTS` over `socketpair(AF_UNIX, SOCK_STREAM)` when a socket's
//! buffer is full (`EAGAIN` on `sendmsg`) or when one message with a descriptor is longer than
//! the buffer (1,000,000 bytes from a child process) (#5840, N5b).

mod shared;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_signals::*;
use shared_tcp::{IN, PPOLL};

const SOCKETPAIR: u64 = number(53, 199);
const SENDMSG: u64 = number(46, 211);
const RECVMSG: u64 = number(47, 212);
const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOCK_NONBLOCK: u64 = 0o4_000;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_DONTWAIT: u64 = 0x40;
const SIGPIPE: u64 = 13;
const ONE_FD: usize = 24;
const BIG_LEN: usize = 1_000_000;

#[repr(C)]
struct Polled(i32, i16, i16);
#[repr(C)]
struct CmsgHdr(usize, i32, i32);

#[track_caller]
fn pair(flags: u64) -> [u64; 2] {
    let mut f = [0i32; 2];
    must(call(
        SOCKETPAIR,
        [AF_UNIX, SOCK_STREAM | flags, 0, f.as_mut_ptr() as u64],
    ));
    [f[0] as u64, f[1] as u64]
}

#[track_caller]
fn pipe() -> [u64; 2] {
    let mut f = [0u32; 2];
    must(call(PIPE2, [f.as_mut_ptr() as u64]));
    [f[0] as u64, f[1] as u64]
}

#[track_caller]
fn close_all(fds: &[u64]) {
    for &fd in fds {
        must(call(CLOSE, [fd]));
    }
}

fn poll_pipe(fd: u64) -> i64 {
    let mut p = Polled(fd as i32, IN, 0);
    let zero = [0u64, 0];
    must(call(
        PPOLL,
        [&raw mut p as u64, 1, &raw const zero as u64, 0],
    ));
    p.2 as i64
}

fn send_one_fd(sock: u64, data: &[u8], fd: i32) -> i64 {
    let iov = [data.as_ptr() as u64, data.len() as u64];
    let mut ctrl = [0u64; 4];
    let cptr = ctrl.as_mut_ptr() as *mut u8;
    // SAFETY: `ctrl` is 8-byte aligned and 32 bytes long (`ONE_FD = 24`).
    unsafe {
        *(cptr as *mut CmsgHdr) = CmsgHdr(20, SOL_SOCKET, SCM_RIGHTS);
        core::ptr::copy_nonoverlapping(fd.to_ne_bytes().as_ptr(), cptr.add(16), 4);
    }
    let msg: [u64; 7] = [0, 0, iov.as_ptr() as u64, 1, cptr as u64, ONE_FD as u64, 0];
    call(SENDMSG, [sock, msg.as_ptr() as u64, 0])
}

fn recv_chunk(sock: u64, buf: &mut [u8], flags: u64) -> (i64, Option<u64>) {
    let iov = [buf.as_mut_ptr() as u64, buf.len() as u64];
    let mut ctrl = [0u64; 4];
    let cptr = ctrl.as_mut_ptr() as *mut u8;
    let mut msg: [u64; 7] = [0, 0, iov.as_ptr() as u64, 1, cptr as u64, ONE_FD as u64, 0];
    let rc = call(RECVMSG, [sock, msg.as_mut_ptr() as u64, flags]);
    let mut got = None;
    if rc >= 0 && msg[5] >= 20 {
        // SAFETY: kernel wrote a valid `CmsgHdr` and 4-byte fd within `msg[5] <= ONE_FD`.
        let hdr = unsafe { &*(cptr as *const CmsgHdr) };
        if hdr.1 == SOL_SOCKET && hdr.2 == SCM_RIGHTS && hdr.0 >= 20 {
            let mut raw = [0u8; 4];
            // SAFETY: `16 + 4 <= hdr.0 <= msg[5]`.
            unsafe { core::ptr::copy_nonoverlapping(cptr.add(16), raw.as_mut_ptr(), 4) };
            got = Some(i32::from_ne_bytes(raw) as u64);
        }
    }
    (rc, got)
}

fn full_socket_eagain() {
    title(b"sendmsg with descriptor when socket is full");
    let [a, b] = pair(SOCK_NONBLOCK);
    let chunk = [b'x'; 4096];
    let mut filled = 0usize;
    loop {
        let rc = call(WRITE, [b, chunk.as_ptr() as u64, chunk.len() as u64]);
        if rc > 0 {
            filled += rc as usize;
        } else {
            say(b"  fill hit ", rc);
            break;
        }
    }
    let [pr, pw] = pipe();
    say(b"  sendmsg when full ", send_one_fd(b, b"d", pw as i32));
    say(b"  pipe poll before close ", poll_pipe(pr));
    close_all(&[pw]);
    say(b"  pipe poll after close ", poll_pipe(pr));

    let mut drain = [0u8; 4096];
    let mut total = 0usize;
    let mut fds_seen = 0i64;
    loop {
        let (rc, got) = recv_chunk(a, &mut drain, MSG_DONTWAIT);
        if let Some(fd) = got {
            fds_seen += 1;
            close_all(&[fd]);
        }
        if rc > 0 {
            total += rc as usize;
        } else {
            say(b"  drain ended with ", rc);
            break;
        }
    }
    say(b"  all bytes read ", (total == filled) as i64);
    say(b"  fds received ", fds_seen);
    close_all(&[pr, a, b]);
}

fn long_message_with_descriptor() {
    title(b"1,000,000 bytes with one descriptor");
    const READ_WRITE: u64 = 3;
    const PRIVATE_ANON: u64 = 0x22;
    let map_len = ((BIG_LEN + PAGE - 1) / PAGE) * PAGE;
    let base = must(call(
        MMAP,
        [0, map_len as u64, READ_WRITE, PRIVATE_ANON, u64::MAX, 0],
    ));
    let [a, b] = pair(0);
    let [pr, pw] = pipe();
    let answer_pipe = Pipe::new();

    let child = fork();
    if child == 0 {
        close_all(&[a, pr]);
        let writer = answer_pipe.writer();
        // SAFETY: `base..base + BIG_LEN` is a readable anonymous mapping.
        let big = unsafe { core::slice::from_raw_parts(base as *const u8, BIG_LEN) };
        let sent = send_one_fd(b, big, pw as i32);
        writer.give(sent);
        writer.close();
        close_all(&[pw, b]);
        exit(0)
    }

    close_all(&[b, pw]);
    let reader = answer_pipe.reader();
    let mut buf = [0u8; 4096];
    let mut reads = 0u64;
    let mut total = 0usize;
    let mut first_fds = 0i64;
    let mut later_fds = 0i64;
    while total < BIG_LEN {
        let (rc, got) = recv_chunk(a, &mut buf, 0);
        if let Some(fd) = got {
            if reads == 0 {
                first_fds += 1;
            } else {
                later_fds += 1;
            }
            close_all(&[fd]);
        }
        if rc <= 0 {
            break;
        }
        total += rc as usize;
        reads += 1;
    }
    close_all(&[a]);
    let sent = reader.take();
    reader.close();
    ended(child, 0);
    say(b"  sendmsg rc ", sent);
    say(b"  first read got fd ", first_fds);
    say(b"  later reads got fds ", later_fds);
    say(b"  more than one read ", (reads > 1) as i64);
    say(b"  all bytes arrived ", (total == BIG_LEN) as i64);
    say(b"  pipe poll after close ", poll_pipe(pr));
    close_all(&[pr]);
    must(call(MUNMAP, [base, map_len as u64]));
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    Action::plain(IGNORE).set(SIGPIPE);
    full_socket_eagain();
    long_message_with_descriptor();
}
