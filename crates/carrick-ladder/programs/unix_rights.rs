#![no_std]
#![no_main]

//! What Linux says about passing file descriptors (`SCM_RIGHTS`) over `socketpair(AF_UNIX,
//! SOCK_STREAM)`: the rows of section 13 in `docs/design/NETWORK.md`, but for the rings of `unix_ring`, plus `MSG_CMSG_CLOEXEC`,
//! `MSG_PEEK`, and a control buffer with room for one of three descriptors (#5840, N5b).

mod shared;
mod shared_signals;
mod shared_tcp;
use shared::*;
use shared_signals::FCNTL;
use shared_tcp::{IN, PPOLL};

const SOCKETPAIR: u64 = number(53, 199);
const SENDMSG: u64 = number(46, 211);
const RECVMSG: u64 = number(47, 212);
const AF_UNIX: u64 = 1;
const SOCK_STREAM: u64 = 1;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const F_GETFD: u64 = 1;
const MSG_PEEK: u64 = 0x02;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_WAITALL: u64 = 0x100;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
const ONE_FD: usize = 24;

#[repr(C)]
struct Polled(i32, i16, i16);
#[repr(C)]
struct CmsgHdr(usize, i32, i32);

const fn cmsg_space(bytes: usize) -> usize {
    16 + ((bytes + 7) & !7)
}

#[track_caller]
fn pair() -> [u64; 2] {
    let mut f = [0i32; 2];
    must(call(
        SOCKETPAIR,
        [AF_UNIX, SOCK_STREAM, 0, f.as_mut_ptr() as u64],
    ));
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
    let ts = &raw const zero as u64;
    must(call(PPOLL, [&raw mut p as u64, 1, ts, 0]));
    p.2 as i64
}

fn send_fds(sock: u64, data: &[u8], fds: &[i32]) -> i64 {
    let iov = [data.as_ptr() as u64, data.len() as u64];
    let mut ctrl = [0u64; 132];
    let cptr = ctrl.as_mut_ptr() as *mut u8;
    let clen = if fds.is_empty() {
        0
    } else {
        let bytes = fds.len() * 4;
        // SAFETY: `ctrl` is 8-byte aligned and holds up to 256 fds (1056 bytes).
        unsafe {
            *(cptr as *mut CmsgHdr) = CmsgHdr(16 + bytes, SOL_SOCKET, SCM_RIGHTS);
            for (i, &fd) in fds.iter().enumerate() {
                core::ptr::copy_nonoverlapping(fd.to_ne_bytes().as_ptr(), cptr.add(16 + i * 4), 4);
            }
        }
        cmsg_space(bytes)
    };
    let has = u64::from(!data.is_empty());
    let iov_p = if has != 0 { iov.as_ptr() as u64 } else { 0 };
    let c_p = if clen != 0 { cptr as u64 } else { 0 };
    let msg: [u64; 7] = [0, 0, iov_p, has, c_p, clen as u64, 0];
    call(SENDMSG, [sock, msg.as_ptr() as u64, 0])
}

#[track_caller]
fn pipe() -> [u64; 2] {
    let mut f = [0u32; 2];
    must(call(PIPE2, [f.as_mut_ptr() as u64]));
    [f[0] as u64, f[1] as u64]
}

fn send_pipe(sock: u64, data: &[u8]) -> u64 {
    let [pr, pw] = pipe();
    must(send_fds(sock, data, &[pw as i32]));
    close_all(&[pw]);
    pr
}

struct Recv {
    buf: [u8; 8],
    fds: [i32; 256],
}

impl Recv {
    fn new() -> Self {
        Self {
            buf: [0; 8],
            fds: [0; 256],
        }
    }
    fn get(&mut self, tag: &[u8], sock: u64, len: usize, cap: usize, fl: u64) -> usize {
        let iov = [self.buf.as_mut_ptr() as u64, len as u64];
        let mut ctrl = [0u64; 132];
        let cptr = ctrl.as_mut_ptr() as *mut u8;
        let c_p = if cap == 0 { 0 } else { cptr as u64 };
        let mut msg: [u64; 7] = [0, 0, iov.as_ptr() as u64, 1, c_p, cap as u64, 0];
        let rc = call(RECVMSG, [sock, msg.as_mut_ptr() as u64, fl]);
        let mut got = 0usize;
        if rc >= 0 && msg[5] >= 16 {
            // SAFETY: kernel wrote a valid `CmsgHdr` within `msg[5] <= cap <= 1056`.
            let hdr = unsafe { &*(cptr as *const CmsgHdr) };
            if hdr.1 == SOL_SOCKET && hdr.2 == SCM_RIGHTS && hdr.0 >= 16 {
                got = (hdr.0 - 16) / 4;
                for (i, slot) in self.fds.iter_mut().take(got).enumerate() {
                    let mut raw = [0u8; 4];
                    // SAFETY: `16 + (i + 1) * 4 <= hdr.0 <= msg[5]`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(cptr.add(16 + i * 4), raw.as_mut_ptr(), 4)
                    };
                    *slot = i32::from_ne_bytes(raw);
                }
            }
        }
        say(tag, rc);
        say(b"    flags ", (msg[6] as u32) as i32 as i64);
        say(b"    fds ", got as i64);
        got
    }
    fn one(&mut self, tag: &[u8], sock: u64, fl: u64) -> usize {
        self.get(tag, sock, 8, ONE_FD, fl)
    }
}

fn close_in_flight(r: &mut Recv) {
    title(b"sender closes while fd is in flight");
    let [a, b] = pair();
    let pr = send_pipe(b, b"a");
    close_all(&[b]);
    if r.one(b"  recv ", a, 0) > 0 {
        say(b"  pipe poll ", poll_pipe(pr));
        let w = call(WRITE, [r.fds[0] as u64, b"z".as_ptr() as u64, 1]);
        // Without this byte the read behind it would wait for ever.
        say(b"  write ", must(w) as i64);
        let mut byte = [0u8; 1];
        say(b"  read ", call(READ, [pr, byte.as_mut_ptr() as u64, 1]));
        say(b"  matches ", (byte[0] == b'z') as i64);
        close_all(&[r.fds[0] as u64]);
    }
    close_all(&[pr, a]);

    title(b"reader closes while fd is in flight");
    let [a, b] = pair();
    let pr = send_pipe(b, b"a");
    say(b"  pipe poll before ", poll_pipe(pr));
    close_all(&[a]);
    say(b"  pipe poll after ", poll_pipe(pr));
    close_all(&[pr, b]);
}

fn boundaries(r: &mut Recv) {
    title(b"read or recvmsg without control room");
    let [a, b] = pair();
    let pr = send_pipe(b, b"ab");
    say(
        b"  plain read ",
        call(READ, [a, r.buf.as_mut_ptr() as u64, 8]),
    );
    say(b"  pipe poll after read ", poll_pipe(pr));
    close_all(&[pr]);
    let pr = send_pipe(b, b"cd");
    r.get(b"  recvmsg cap=0 ", a, 8, 0, 0);
    say(b"  pipe poll after cap=0 ", poll_pipe(pr));
    close_all(&[pr, a, b]);

    title(b"aa with fd then bb without");
    let [a, b] = pair();
    let pr = send_pipe(b, b"aa");
    must(send_fds(b, b"bb", &[]));
    if r.one(b"  first ", a, 0) > 0 {
        close_all(&[r.fds[0] as u64]);
    }
    r.one(b"  second ", a, 0);
    close_all(&[pr, a, b]);

    title(b"aa without fd then bb with fd");
    let [a, b] = pair();
    must(send_fds(b, b"aa", &[]));
    let pr = send_pipe(b, b"bb");
    let n = r.one(b"  recv ", a, 0);
    say(b"  matches aabb ", (&r.buf[..4] == b"aabb") as i64);
    if n > 0 {
        close_all(&[r.fds[0] as u64]);
    }
    close_all(&[pr, a, b]);

    title(b"half of a message is read");
    let [a, b] = pair();
    let pr = send_pipe(b, b"abcd");
    if r.get(b"  first half ", a, 2, ONE_FD, 0) > 0 {
        close_all(&[r.fds[0] as u64]);
    }
    r.get(b"  second half ", a, 2, ONE_FD, 0);
    close_all(&[pr, a, b]);

    title(b"the rest of a message, and the next one");
    for next_has_one in [false, true] {
        let [a, b] = pair();
        let pr = send_pipe(b, b"abcd");
        let next = if next_has_one {
            send_pipe(b, b"ee")
        } else {
            must(send_fds(b, b"ee", &[]));
            pipe()[0]
        };
        if r.get(b"  two bytes ", a, 2, ONE_FD, 0) > 0 {
            close_all(&[r.fds[0] as u64]);
        }
        if r.one(b"  all that there is ", a, MSG_DONTWAIT) > 0 {
            close_all(&[r.fds[0] as u64]);
        }
        close_all(&[pr, next, a, b]);
    }

    title(b"MSG_WAITALL for aa with fd and bb without");
    let [a, b] = pair();
    let pr = send_pipe(b, b"aa");
    must(send_fds(b, b"bb", &[]));
    if r.get(b"  four bytes ", a, 4, ONE_FD, MSG_WAITALL) > 0 {
        close_all(&[r.fds[0] as u64]);
    }
    close_all(&[pr, a, b]);
}

fn limits_and_flags(r: &mut Recv) {
    title(b"no bytes only a descriptor");
    let [a, b] = pair();
    let [pr, pw] = pipe();
    say(b"  send 0 bytes ", send_fds(b, b"", &[pw as i32]));
    close_all(&[pw]);
    say(b"  pipe poll ", poll_pipe(pr));
    r.one(b"  recv dontwait ", a, MSG_DONTWAIT);
    close_all(&[pr, a, b]);

    title(b"253, 254, and EBADF");
    let [a, b] = pair();
    let [pr, pw] = pipe();
    let many = [pw as i32; 254];
    say(b"  send 253 ", must(send_fds(b, b"x", &many[..253])) as i64);
    let n = r.get(b"  recv 253 ", a, 8, cmsg_space(253 * 4), 0);
    for &fd in &r.fds[..n] {
        close_all(&[fd as u64]);
    }
    say(b"  send 254 ", send_fds(b, b"y", &many));
    say(b"  send bad fd ", send_fds(b, b"z", &[9999]));
    r.one(b"  recv after bad ", a, MSG_DONTWAIT);
    close_all(&[pw, pr, a, b]);

    title(b"MSG_CMSG_CLOEXEC, MSG_PEEK, and room for 1 of 3");
    let [a, b] = pair();
    let pr = send_pipe(b, b"e");
    if r.one(b"  cloexec ", a, MSG_CMSG_CLOEXEC) > 0 {
        say(
            b"  F_GETFD with flag ",
            call(FCNTL, [r.fds[0] as u64, F_GETFD]),
        );
        close_all(&[r.fds[0] as u64]);
    }
    close_all(&[pr]);

    let pr = send_pipe(b, b"pk");
    if r.one(b"  peek ", a, MSG_PEEK) > 0 {
        say(b"  F_GETFD plain ", call(FCNTL, [r.fds[0] as u64, F_GETFD]));
        close_all(&[r.fds[0] as u64]);
    }
    say(b"  pipe poll after peek ", poll_pipe(pr));
    if r.one(b"  take ", a, 0) > 0 {
        close_all(&[r.fds[0] as u64]);
    }
    say(b"  pipe poll after take ", poll_pipe(pr));
    close_all(&[pr]);

    let ([p1r, p1w], [p2r, p2w], [p3r, p3w]) = (pipe(), pipe(), pipe());
    must(send_fds(b, b"3", &[p1w as i32, p2w as i32, p3w as i32]));
    close_all(&[p1w, p2w, p3w]);
    let n = r.get(b"  1-of-3 ", a, 8, 20, 0);
    for (tag, pr) in [
        (&b"  p1 poll "[..], p1r),
        (b"  p2 poll ", p2r),
        (b"  p3 poll ", p3r),
    ] {
        say(tag, poll_pipe(pr));
    }
    for &fd in &r.fds[..n] {
        close_all(&[fd as u64]);
    }
    say(b"  p1 poll after close ", poll_pipe(p1r));
    close_all(&[p1r, p2r, p3r, a, b]);
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    let mut r = Recv::new();
    close_in_flight(&mut r);
    boundaries(&mut r);
    limits_and_flags(&mut r);
}
