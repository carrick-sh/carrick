#![no_std]
#![no_main]

//! When `ppoll` writes the remaining time back to user memory, and when it leaves the page untouched.
//!
//! Uses a copy-on-write page after `fork` and `/proc/self/smaps` (`Private_Dirty`) to observe whether the kernel wrote
//! back `tmo_p` without relying on the written value differing from the original.

mod shared;
use shared::*;

const PPOLL: u64 = number(271, 73);
const AT_FDCWD: u64 = -100_i64 as u64;
const PROT_NONE: u64 = 0;
const PROT_READ_WRITE: u64 = 3;
const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;
const POLLOUT: u16 = 4;
const SET_LEN: u64 = 8;
/// Larger than any host page size (4 KiB, 16 KiB, 64 KiB) so the middle mapping stays its own VMA.
const STEP: u64 = 64 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
    fd: i32,
    events: u16,
    revents: u16,
}

/// Formats `addr` as lowercase hex followed by `'-'`, returning the slice within `buf`.
fn hex_prefix(addr: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut at = buf.len();
    at -= 1;
    buf[at] = b'-';
    let mut n = addr;
    loop {
        at -= 1;
        let digit = (n & 0xf) as u8;
        buf[at] = if digit < 10 {
            b'0' + digit
        } else {
            b'a' + (digit - 10)
        };
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    &buf[at..]
}

/// Reads `Private_Dirty` (in KiB) for the VMA starting at `addr` from `/proc/self/smaps`.
fn private_dirty(addr: u64) -> u64 {
    let mut prefix_buf = [0u8; 20];
    let prefix = hex_prefix(addr, &mut prefix_buf);
    let fd = must(call(
        OPENAT,
        [AT_FDCWD, c"/proc/self/smaps".as_ptr() as u64, 0],
    ));
    let mut chunk = [0u8; 1024];
    let mut line = [0u8; 128];
    let mut len = 0usize;
    let mut in_vma = false;
    let mut found: Option<u64> = None;
    loop {
        let got = must(call(
            READ,
            [fd, chunk.as_mut_ptr() as u64, chunk.len() as u64],
        )) as usize;
        if got == 0 {
            break;
        }
        for &byte in &chunk[..got] {
            if byte == b'\n' {
                let text = &line[..len];
                if let Some(&first) = text.first() {
                    if first.is_ascii_digit() || matches!(first, b'a'..=b'f') {
                        in_vma = text.starts_with(prefix);
                    } else if in_vma && let Some(rest) = text.strip_prefix(b"Private_Dirty:") {
                        let digits = rest
                            .iter()
                            .skip_while(|b| **b == b' ' || **b == b'\t')
                            .take_while(|b| b.is_ascii_digit());
                        let mut value = 0u64;
                        let mut any = false;
                        for &d in digits {
                            value = value * 10 + u64::from(d - b'0');
                            any = true;
                        }
                        if any {
                            found = Some(value);
                        }
                    }
                }
                len = 0;
            } else if len < line.len() {
                line[len] = byte;
                len += 1;
            }
        }
    }
    must(call(CLOSE, [fd]));
    match found {
        Some(kb) => kb,
        None => stop(b"  smaps had no entry for the page ", 0),
    }
}

fn check_case(name: &[u8], page: u64, time: [i64; 2], run: impl FnOnce(u64) -> i64) {
    // SAFETY: `page` is the start of our private read-write mapping, aligned to 64 KiB.
    unsafe { (page as *mut [i64; 2]).write_volatile(time) };
    let child = fork();
    if child == 0 {
        // SAFETY: same mapping, copy-on-write after `fork`.
        let _ = unsafe { (page as *const [i64; 2]).read_volatile() };
        let before = private_dirty(page);
        if before != 0 {
            stop(
                b"  the copy-on-write page was already dirty ",
                before as i64,
            );
        }
        let answer = run(page);
        let after = private_dirty(page);
        title(name);
        say(b"    answer ", answer);
        say(b"    written ", (after > 0).into());
        exit(0)
    }
    ended(child, 0);
}

fn ask_all(heading: &[u8], page: u64, time: [i64; 2]) {
    title(heading);
    check_case(b"  ready", page, time, |at| {
        let mut one = Entry {
            fd: 1,
            events: POLLOUT,
            revents: 0,
        };
        call(PPOLL, [&raw mut one as u64, 1, at, 0, SET_LEN])
    });
    check_case(b"  too many descriptors", page, time, |at| {
        call(PPOLL, [0, u64::MAX, at, 0, SET_LEN])
    });
    check_case(b"  bad list", page, time, |at| {
        call(PPOLL, [NOWHERE, 1, at, 0, SET_LEN])
    });
    check_case(b"  bad mask length", page, time, |at| {
        let mask = 0u64;
        call(PPOLL, [0, 0, at, &raw const mask as u64, SET_LEN - 1])
    });
    check_case(b"  bad mask", page, time, |at| {
        call(PPOLL, [0, 0, at, NOWHERE, SET_LEN])
    });
}

pub fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    let base = must(call(
        MMAP,
        [0, 3 * STEP, PROT_NONE, MAP_PRIVATE_ANONYMOUS, u64::MAX, 0],
    ));
    let page = base + STEP;
    must(call(MPROTECT, [page, STEP, PROT_READ_WRITE]));
    ask_all(b"time {0, 0}", page, [0, 0]);
    ask_all(b"time {5, 0}", page, [5, 0]);
}
