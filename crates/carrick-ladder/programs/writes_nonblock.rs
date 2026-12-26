#![no_std]
#![no_main]

//! write(2) and writev(2) into a pipe when another process sets `O_NONBLOCK` on the shared writing end while a long write waits.
//!
//! Nobody can see that a process sleeps. On a busy machine `O_NONBLOCK` can land just before the writer sleeps, or once it sleeps.
//! Either way it must stop once the room that is freed has been filled, without waiting for the rest.

mod shared;
use shared::*;

const IOCTL: u64 = number(16, 29);
const WRITEV: u64 = number(20, 66);
const FCNTL: u64 = number(72, 25);
const PPOLL: u64 = number(271, 73);

const F_SETFL: u64 = 4;
const O_NONBLOCK: u64 = 0o4000;
const FIONBIO: u64 = 0x5421;
const POLLIN: u16 = 1;
const POLLOUT: u16 = 4;
const POLLHUP: u16 = 16;

/// A pipe of Linux holds 16 pages: pipe(7).
const FULL: usize = 16 * PAGE;
const ROUND: usize = 251;

static mut BUFFER: Memory<{ FULL + 3 * PAGE }> = Memory([0; FULL + 3 * PAGE]);

fn buffer() -> &'static mut [u8; FULL + 3 * PAGE] {
    // SAFETY: each process has one thread, and each case uses this after the last one has ended.
    unsafe { &mut (*(&raw mut BUFFER)).0 }
}

fn fill_pattern(bytes: &mut [u8]) {
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = (i % ROUND) as u8;
    }
}

fn matches_pattern(bytes: &[u8], from: usize) -> bool {
    bytes
        .iter()
        .enumerate()
        .all(|(i, &byte)| byte == ((from + i) % ROUND) as u8)
}

fn raw_pipe() -> [u64; 2] {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    ends.map(u64::from)
}

/// Waits until `write_end` has no room for a page, or the child has already answered on `done`.
fn wait_until_full(write_end: u64, done: u64) {
    let no_time = [0u64; 2];
    loop {
        let mut asked = [
            write_end as u32,
            u32::from(POLLOUT),
            done as u32,
            u32::from(POLLIN),
        ];
        must(call(
            PPOLL,
            [asked.as_mut_ptr() as u64, 2, no_time.as_ptr() as u64],
        ));
        let write_revents = (asked[1] >> 16) as u16;
        let done_revents = (asked[3] >> 16) as u16;
        if write_revents & POLLOUT == 0 || done_revents & (POLLIN | POLLHUP) != 0 {
            break;
        }
        call(SCHED_YIELD, []);
    }
}

fn time_to_sleep() {
    for _ in 0..200 {
        call(SCHED_YIELD, []);
    }
}

/// Reads until `into` is full or the pipe ends.
fn read_all(from: u64, into: &mut [u8]) -> usize {
    let mut got = 0;
    while got < into.len() {
        let n = must(call(
            READ,
            [
                from,
                into[got..].as_mut_ptr() as u64,
                (into.len() - got) as u64,
            ],
        )) as usize;
        if n == 0 {
            break;
        }
        got += n;
    }
    got
}

/// How the parent turns `O_NONBLOCK` on for the shared writing end.
enum SetHow {
    Fcntl,
    Fionbio,
}

/// Which call the child makes.
enum CallKind {
    Write,
    Writev,
}

/// Child writes `want` bytes; parent waits until the pipe is full, sets `O_NONBLOCK`, reads `take` bytes, and expects the child
/// to stop before writing all `want` bytes.
fn check_case(name: &[u8], kind: CallKind, how: SetHow, want: usize, take: usize) {
    title(name);
    let ends = raw_pipe();
    let done = Pipe::new();
    let child = fork();
    if child == 0 {
        must(call(CLOSE, [ends[0]]));
        let report = done.writer();
        let bytes = &mut buffer()[..want];
        fill_pattern(bytes);
        let wrote = match kind {
            CallKind::Write => call(WRITE, [ends[1], bytes.as_ptr() as u64, want as u64]),
            CallKind::Writev => {
                let first = FULL;
                let rest = want - first;
                let list = [
                    bytes.as_ptr() as u64,
                    first as u64,
                    bytes[first..].as_ptr() as u64,
                    rest as u64,
                ];
                call(WRITEV, [ends[1], list.as_ptr() as u64, 2])
            }
        };
        report.give(wrote);
        report.close();
        must(call(CLOSE, [ends[1]]));
        exit(0)
    }
    let report = done.reader();
    wait_until_full(ends[1], report.0);
    time_to_sleep();
    match how {
        SetHow::Fcntl => {
            must(call(FCNTL, [ends[1], F_SETFL, O_NONBLOCK]));
        }
        SetHow::Fionbio => {
            let on = 1u32;
            must(call(IOCTL, [ends[1], FIONBIO, &raw const on as u64]));
        }
    }
    // Only the child holds the writing end from now on.
    must(call(CLOSE, [ends[1]]));
    let out = buffer();
    let first = read_all(ends[0], &mut out[..take]);
    let wrote = report.take();
    report.close();
    ended(child, 0);
    if wrote < 0 {
        stop(b"  the writer has answered ", wrote)
    }
    let rest = read_all(ends[0], &mut out[first..]);
    must(call(CLOSE, [ends[0]]));
    let total = first + rest;
    let wrote = wrote as usize;
    let expected_range = wrote >= FULL && wrote <= FULL + take && (wrote - FULL) % PAGE == 0;
    say(b"  stopped early ", (wrote < want && expected_range).into());
    say(
        b"  every byte matches ",
        (total == wrote && matches_pattern(&out[..total], 0)).into(),
    );
}

pub fn main(_: Start) {
    check_case(
        b"write, fcntl, one page",
        CallKind::Write,
        SetHow::Fcntl,
        FULL + 2 * PAGE,
        PAGE,
    );
    check_case(
        b"writev, fcntl, one page",
        CallKind::Writev,
        SetHow::Fcntl,
        FULL + 2 * PAGE,
        PAGE,
    );
    check_case(
        b"write, fcntl, two pages",
        CallKind::Write,
        SetHow::Fcntl,
        FULL + 3 * PAGE,
        2 * PAGE,
    );
    check_case(
        b"write, fionbio, one page",
        CallKind::Write,
        SetHow::Fionbio,
        FULL + 2 * PAGE,
        PAGE,
    );
}
