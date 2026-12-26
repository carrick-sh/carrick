#![no_std]
#![no_main]

//! socket(2) and getpeername(2) for whoever has no socket. Which families a Linux has depends on how it was built. So this asks only
//! for families that nobody has, and what else may be wrong about such a call. A family that Linux knows has a part in one thing: there
//! the type comes first.

mod shared;
use shared::*;

const SOCKET: u64 = number(41, 198);
const GETPEERNAME: u64 = number(52, 205);
const IOCTL: u64 = number(16, 29);
/// Where this process is.
const AT_FDCWD: u64 = -100i64 as u64;
/// No file has this number.
const MISSING: u64 = 99;
/// Only the place of a file, and not what is in it.
const O_PATH: u64 = 0o10_000_000;

const STREAM: u64 = 1;
const CLOSES: u64 = 0o2_000_000;
const NONBLOCKING: u64 = 0o4_000;
/// Far more than there are.
const NO_FAMILY: u64 = 1_000;
const NO_TYPE: u64 = 15;
/// The first number behind the types. Linux has a few that socket(2) doesn't name.
const FIRST_NO_TYPE: u64 = 11;
/// `AF_UNIX`, and an old one that hardly any Linux still has, `AF_AX25`: address_families(7).
const KNOWN: [u64; 2] = [1, 3];
/// The lowest bit behind the types. It isn't one of the two flags that go with them.
const NO_FLAG: u64 = 0x10;

const ROOT: &[u8] = b"/\0";
const DEVICE: &[u8] = b"/dev/null\0";

#[track_caller]
fn open(path: *const u8, flags: u64) -> u64 {
    must(call(OPENAT, [AT_FDCWD, path as u64, flags]))
}
fn no_family() {
    title(b"socket");
    for (words, family) in [
        (&b"  a family that nobody has "[..], NO_FAMILY),
        (b"  the largest number ", u64::MAX),
        (b"  the same with an upper half ", NO_FAMILY | HIGH),
    ] {
        say(words, call(SOCKET, [family, STREAM]));
    }
    for (words, kind) in [
        (&b"  both of its flags "[..], STREAM | CLOSES | NONBLOCKING),
        (b"  another flag too ", STREAM | NO_FLAG),
        (b"  no such type ", NO_TYPE),
        (b"  no such type, and a flag ", NO_TYPE | CLOSES),
        (b"  every bit ", u64::MAX),
    ] {
        say(words, call(SOCKET, [NO_FAMILY, kind]));
    }
    say(
        b"  no such protocol ",
        call(SOCKET, [NO_FAMILY, STREAM, u64::MAX]),
    );
    for family in KNOWN {
        say(b"  a family that Linux knows ", family as i64);
        for (words, kind) in [
            (&b"    no such type "[..], NO_TYPE),
            (b"    the first that isn't one ", FIRST_NO_TYPE),
            (
                b"    the same, and both flags ",
                FIRST_NO_TYPE | CLOSES | NONBLOCKING,
            ),
        ] {
            say(words, call(SOCKET, [family, kind]));
        }
    }
}
fn no_socket(own: *const u8) {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let whom = [
        (&b"getpeername: a pipe"[..], ends[0].into()),
        (b"its other end", ends[1].into()),
        (b"a device", open(DEVICE.as_ptr(), 0)),
        (b"a file", open(own, 0)),
        (b"a folder", open(ROOT.as_ptr(), 0)),
        (b"only a place", open(ROOT.as_ptr(), O_PATH)),
        (b"not open", MISSING),
        (b"the largest number", u64::MAX),
    ];
    for (words, fd) in whom {
        title(words);
        let (mut name, mut len) = ([OLD; 16], 16u32);
        let (name_at, len_at) = (name.as_mut_ptr() as u64, &raw mut len as u64);
        say(b"  its name ", call(GETPEERNAME, [fd, name_at, len_at]));
        say(b"  no place ", call(GETPEERNAME, [fd, NOWHERE, NOWHERE]));
        say(
            b"  an upper half ",
            call(GETPEERNAME, [fd | HIGH, name_at, len_at]),
        );
        len = u32::MAX;
        say(
            b"  less than no room ",
            call(GETPEERNAME, [fd, name_at, &raw mut len as u64]),
        );
        say(
            b"  has anybody written ",
            changed(&name) + i64::from(len != u32::MAX),
        );
    }
}
/// What a shell asks of its terminal: ioctl_tty(2).
fn no_terminal(own: *const u8) {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64]));
    let whom = [
        ends[0].into(),
        ends[1].into(),
        open(DEVICE.as_ptr(), 0),
        open(own, 0),
        open(ROOT.as_ptr(), 0),
        open(ROOT.as_ptr(), O_PATH),
        MISSING,
    ];
    title(b"no terminal: two ends of a pipe, a device, a file, a folder, a place, and nothing");
    for (words, what) in [
        (&b"  TCGETS "[..], 0x5401),
        (b"  TCSETSW ", 0x5403),
        (b"  TIOCSCTTY ", 0x540e),
        (b"  TIOCGPGRP ", 0x540f),
        (b"  TIOCSPGRP ", 0x5410),
        (b"  TIOCGWINSZ ", 0x5413),
        (b"  TIOCNOTTY ", 0x5422),
        (b"  TIOCGSID ", 0x5429),
    ] {
        for fd in whom {
            let mut place = [OLD; 64];
            say(words, call(IOCTL, [fd, what, place.as_mut_ptr() as u64]));
            say(b"    no place ", call(IOCTL, [fd, what, NOWHERE]));
        }
    }
}

fn main(start: Start) {
    let own = start.path.as_ptr().cast();
    no_family();
    no_socket(own);
    no_terminal(own);
}
