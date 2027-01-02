#![no_std]
#![no_main]

//! How much may stand beside the bytes of a message: sendmsg(2), cmsg(3). The pages say nothing of a limit (#5840, N5b).
//!
//! Here it's headers that name no file, one behind the other, so the limit of the files has no say.

mod shared;
use shared::*;

const SOCKETPAIR: u64 = number(53, 199);
const SENDMSG: u64 = number(46, 211);
const RECVMSG: u64 = number(47, 212);
const ENOBUFS: i64 = -105;
/// There is so much room for headers.
const ROOM: u64 = 1 << 20;
const HEADER: u64 = 16;
/// Longer than any `int`.
const LONGEST: u64 = 1 << 32;

/// What a message has beside its one byte, and what may be wrong with the rest of it.
struct Message {
    name: [u64; 2],
    pieces: u64,
    beside: [u64; 2],
}
impl Message {
    fn of(beside: u64, len: u64) -> Message {
        Message {
            name: [0; 2],
            pieces: 1,
            beside: [beside, len],
        }
    }
    fn goes(&self, through: u64) -> i64 {
        let [name, name_len] = self.name;
        let [beside, len] = self.beside;
        let one = [b"a".as_ptr() as u64, 1];
        let at = one.as_ptr() as u64;
        let header = [name, name_len, at, self.pieces, beside, len, 0];
        call(SENDMSG, [through, header.as_ptr() as u64, 0])
    }
}
/// So many bytes of headers go, and one byte more doesn't.
fn the_most_that_goes(through: u64, headers: u64) -> u64 {
    let (mut goes, mut too_many) = (0, ROOM);
    while too_many - goes > 1 {
        let len = goes + (too_many - goes) / 2;
        match Message::of(headers, len).goes(through) {
            1 => goes = len,
            ENOBUFS => too_many = len,
            why => stop(b"  neither of both: ", why),
        }
    }
    goes
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    let mut ends = [0u32; 2];
    must(call(SOCKETPAIR, [1, 1, 0, ends.as_mut_ptr() as u64]));
    let [reader, sender] = ends.map(u64::from);
    let headers = must(call(MMAP, [0, ROOM, 3, 0x22, u64::MAX, 0]));
    for nth in 0..ROOM / HEADER {
        // SAFETY: the mapping is ours, and has room for each of them.
        unsafe { ((headers + nth * HEADER) as *mut [u64; 2]).write([HEADER, 1 << 32 | 1]) }
    }
    title(b"headers without a file:");
    let most = the_most_that_goes(sender, headers);
    say(b"  so many bytes of them go ", most as i64);
    let goes = |message: Message| message.goes(sender);
    say(b"  one more ", goes(Message::of(headers, most + 1)));
    say(b"  a multiple of 16 ", goes(Message::of(headers, ROOM)));

    title(b"too many, and something else is wrong:");
    let too_many = || Message::of(headers, ROOM);
    say(b"  they are nowhere ", goes(Message::of(NOWHERE, ROOM)));
    say(
        b"  longer than an int ",
        goes(Message::of(headers, LONGEST)),
    );
    let name = [NOWHERE, 16];
    say(b"  a name ", goes(Message { name, ..too_many() }));
    let pieces = 1025;
    say(
        b"  1025 pieces ",
        goes(Message {
            pieces,
            ..too_many()
        }),
    );

    title(b"as much room for whoever reads:");
    let mut room = [0u8; 64];
    let one = [room.as_mut_ptr() as u64, 64];
    let message = [0, 0, one.as_ptr() as u64, 1, headers, ROOM, 0];
    say(
        b"  it reads ",
        i64::from(call(RECVMSG, [reader, message.as_ptr() as u64, 0]) > 0),
    );
    must(call(CLOSE, [reader]));
    title(b"nobody reads any more:");
    say(b"  too many ", goes(too_many()))
}
