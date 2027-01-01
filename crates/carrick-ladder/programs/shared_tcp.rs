//! What the programs about streams over loopback need beside `shared.rs`: two ends, and a way to wait for what one of them will see. See
//! `shared_files.rs` for why it's a file of its own.
//!
//! **No answer depends on how fast something arrives.** Linux carries even loopback's packets a little later. So whoever wants to see what comes of
//! a close waits for that with `poll` first, for ten seconds at most.
#![allow(dead_code)]

use crate::shared::*;

pub const SOCKET: u64 = number(41, 198);
pub const BIND: u64 = number(49, 200);
pub const LISTEN: u64 = number(50, 201);
pub const ACCEPT4: u64 = number(288, 242);
pub const CONNECT: u64 = number(42, 203);
pub const GETSOCKNAME: u64 = number(51, 204);
pub const GETPEERNAME: u64 = number(52, 205);
pub const SETSOCKOPT: u64 = number(54, 208);
pub const GETSOCKOPT: u64 = number(55, 209);
pub const SHUTDOWN: u64 = number(48, 210);
pub const SENDTO: u64 = number(44, 206);
pub const RECVFROM: u64 = number(45, 207);
pub const PPOLL: u64 = number(271, 73);

/// `AF_INET`: ip(7).
pub const INET: u64 = 2;
pub const STREAM: u64 = 1;
pub const NONBLOCKING: u64 = 0o4_000;
pub const SOL_SOCKET: u64 = 1;
pub const SO_REUSEADDR: u64 = 2;
pub const SO_ERROR: u64 = 4;
pub const SO_LINGER: u64 = 13;
pub const MSG_NOSIGNAL: u64 = 0x4000;
pub const MSG_DONTWAIT: u64 = 0x40;
pub const SHUT_RD: u64 = 0;
pub const SHUT_WR: u64 = 1;

pub const IN: i16 = 1;
pub const OUT: i16 = 4;
pub const ERR: i16 = 8;
pub const HUP: i16 = 16;
/// The other side has ended its own sending: poll(2).
pub const RDHUP: i16 = 0x2000;

pub const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
/// An address of IPv4 and a port, as ip(7) has it.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address {
    family: u16,
    /// The high byte comes first.
    port: [u8; 2],
    pub at: [u8; 4],
    rest: [u8; 8],
}
impl Address {
    pub const LEN: u64 = 16;
    pub const fn new(at: [u8; 4], port: u16) -> Address {
        Address {
            family: INET as u16,
            port: port.to_be_bytes(),
            at,
            rest: [0; 8],
        }
    }
    pub const fn port(&self) -> u16 {
        u16::from_be_bytes(self.port)
    }
}

/// One end, or what will be one.
#[derive(Clone, Copy)]
pub struct Tcp(pub u64);
impl Tcp {
    #[track_caller]
    pub fn new(flags: u64) -> Tcp {
        Tcp(must(call(SOCKET, [INET, STREAM | flags])))
    }
    /// It listens at a free port.
    #[track_caller]
    pub fn listens(length: u64) -> Tcp {
        let it = Tcp::new(0);
        must(it.bind(Address::new(LOOPBACK, 0)));
        must(call(LISTEN, [it.0, length]));
        it
    }
    pub fn bind(&self, to: Address) -> i64 {
        call(BIND, [self.0, &raw const to as u64, Address::LEN])
    }
    pub fn connect(&self, to: Address) -> i64 {
        call(CONNECT, [self.0, &raw const to as u64, Address::LEN])
    }
    #[track_caller]
    pub fn accept(&self) -> Tcp {
        Tcp(must(call(ACCEPT4, [self.0])))
    }
    #[track_caller]
    pub fn address(&self) -> Address {
        let (mut it, mut len) = (Address::new([0; 4], 0), Address::LEN as u32);
        let to = [self.0, &raw mut it as u64, &raw mut len as u64];
        must(call(GETSOCKNAME, to));
        it
    }
    /// Two ends of one connection. The one that has connected is the first.
    #[track_caller]
    pub fn pair() -> [Tcp; 2] {
        let listener = Tcp::listens(1);
        let client = Tcp::new(0);
        must(client.connect(listener.address()));
        let server = listener.accept();
        listener.close();
        [client, server]
    }
    #[track_caller]
    pub fn close(self) {
        must(call(CLOSE, [self.0]));
    }
    /// So many bytes, without the signal for somebody who writes to nobody. It never waits.
    pub fn sends(&self, bytes: &[u8]) -> i64 {
        let flags = MSG_NOSIGNAL | MSG_DONTWAIT;
        let (at, len) = (bytes.as_ptr() as u64, bytes.len() as u64);
        call(SENDTO, [self.0, at, len, flags])
    }
    /// How many of at most 64 bytes have come. It never waits.
    pub fn takes(&self) -> i64 {
        let mut bytes = [0u8; 64];
        let to = [self.0, bytes.as_mut_ptr() as u64, 64, MSG_DONTWAIT];
        call(RECVFROM, to)
    }
    /// The error that the socket has kept, which is gone by that: socket(7).
    #[track_caller]
    pub fn error(&self) -> i64 {
        let (mut error, mut len) = (0i32, 4u32);
        let to = [&raw mut error as u64, &raw mut len as u64];
        must(call(
            GETSOCKOPT,
            [self.0, SOL_SOCKET, SO_ERROR, to[0], to[1]],
        ));
        error.into()
    }
    /// A close breaks the connection off from now on: socket(7), `SO_LINGER`.
    #[track_caller]
    pub fn breaks_off(&self) {
        let linger = [1i32, 0];
        let of = [self.0, SOL_SOCKET, SO_LINGER, &raw const linger as u64, 8];
        must(call(SETSOCKOPT, of));
    }
    fn polls(&self, events: i16, seconds: u64) -> Option<i16> {
        #[repr(C)]
        struct Polled {
            descriptor: i32,
            events: i16,
            came: i16,
        }
        let mut it = Polled {
            descriptor: self.0 as i32,
            events,
            came: 0,
        };
        let time = [seconds, 0];
        let args = [&raw mut it as u64, 1, &raw const time as u64];
        (must(call(PPOLL, args)) > 0).then_some(it.came)
    }
    /// What `poll` says now of all that it can say here.
    #[track_caller]
    pub fn signs(&self) -> i64 {
        self.polls(IN | OUT | RDHUP, 0).unwrap_or(0).into()
    }
    /// Waits until one of these is so, or an error or the end of both directions, which nobody has to ask for.
    #[track_caller]
    pub fn waits_for(&self, events: i16) {
        if self.polls(events, 10).is_none() {
            stop(b"  it waits in vain for ", events.into())
        }
    }
}

// What came later stands below this line, so that the programs before it stay as they are: a line that says where it stopped has its number.

pub const IOCTL: u64 = number(16, 29);
/// How many bytes can be read: tcp(7).
const FIONREAD: u64 = 0x541b;
impl Tcp {
    #[track_caller]
    pub fn listen(&self, length: u64) {
        must(call(LISTEN, [self.0, length]));
    }
    /// It has begun to connect, and doesn't wait for the end of that.
    #[track_caller]
    pub fn begins(to: Address) -> Tcp {
        let it = Tcp::new(NONBLOCKING);
        let answer = it.connect(to);
        if answer != 0 && answer != IN_PROGRESS {
            stop(b"  a connect has answered ", answer)
        }
        it
    }
    /// It has connected, and whoever listens has room for it.
    #[track_caller]
    pub fn gets_in(to: Address) -> Tcp {
        let it = Tcp::begins(to);
        it.waits_for(OUT);
        it
    }
    /// Waits until exactly so many bytes can be read.
    #[track_caller]
    pub fn has_come(&self, bytes: i32) {
        for _ in 0..10_000 {
            let mut there = 0i32;
            must(call(IOCTL, [self.0, FIONREAD, &raw mut there as u64]));
            if there == bytes {
                return;
            }
            let time = [0u64, 1_000_000];
            must(call(PPOLL, [0, 0, &raw const time as u64]));
        }
        stop(b"  not all has come, after ten seconds ", bytes.into())
    }
    pub fn sets(&self, level: u64, option: u64, to: i32) -> i64 {
        let at = &raw const to as u64;
        call(SETSOCKOPT, [self.0, level, option, at, 4])
    }
    #[track_caller]
    pub fn option(&self, level: u64, option: u64) -> i64 {
        let (mut it, mut len) = (0i32, 4u32);
        let to = [&raw mut it as u64, &raw mut len as u64];
        must(call(GETSOCKOPT, [self.0, level, option, to[0], to[1]]));
        it.into()
    }
}
/// `EINPROGRESS`, for a connect that nobody waits for: connect(2).
pub const IN_PROGRESS: i64 = -115;
pub const SOMEWHERE: [u8; 4] = [0; 4];
pub const FCNTL: u64 = number(72, 25);
pub const GET_FLAGS: u64 = 3;
pub const SET_FLAGS: u64 = 4;
impl Tcp {
    /// What `poll` says now if somebody asks for each sign that there is: also those for which a page has another name.
    #[track_caller]
    pub fn each_sign(&self) -> i64 {
        self.polls(-1, 0).unwrap_or(0).into()
    }
}
