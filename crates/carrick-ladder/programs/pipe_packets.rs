#![no_std]
#![no_main]

//! A pipe of packets: `O_DIRECT` in pipe2(2) and fcntl(2), as in pipe(7).
//!
//! **What the pages don't say:** which of the two open files decides, what a `read` takes if there are bytes before a packet or behind one, what stays of a
//! packet if the program's memory ends in the middle, and how long a pipe of short packets is.
//!
//! No end of these waits, so nobody sleeps here.

mod shared;
mod shared_files;
mod shared_signals;
use shared::*;
use shared_files::*;
use shared_signals::{FCNTL, O_NONBLOCK};

const O_DIRECT: u64 = number(0o40000, 0o200000);
const O_APPEND: u64 = 0o2000;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_SETPIPE_SZ: u64 = 1031;
const FIONREAD: u64 = 0x541b;
const PPOLL: u64 = number(271, 73);
const READV: u64 = number(19, 65);
const WRITEV: u64 = number(20, 66);
const P: u64 = PAGE as u64;

static FROM: [u8; 3 * PAGE] = [7; 3 * PAGE];
static mut TO: [u8; 4 * PAGE] = [0; 4 * PAGE];

#[derive(Clone, Copy)]
struct Both {
    from: u64,
    to: u64,
}
fn pipe(how: u64) -> Both {
    let mut ends = [0u32; 2];
    must(call(PIPE2, [ends.as_mut_ptr() as u64, how | O_NONBLOCK]));
    let [from, to] = ends.map(u64::from);
    Both { from, to }
}
impl Both {
    fn closes(self) {
        for end in [self.from, self.to] {
            must(call(CLOSE, [end]));
        }
    }
    fn puts(self, bytes: u64) -> i64 {
        call(WRITE, [self.to, FROM.as_ptr() as u64, bytes])
    }
    fn takes(self, most: u64) -> i64 {
        call(READ, [self.from, &raw mut TO as u64, most])
    }
    fn inside(self) -> i64 {
        let mut bytes = 0i32;
        must(call(IOCTL, [self.from, FIONREAD, &raw mut bytes as u64]));
        bytes.into()
    }
    /// All that `poll` says at once of both ends: 1 is IN, 4 OUT.
    fn signs(self) {
        for (words, end) in [
            (&b"    poll to read "[..], self.from),
            (b"    and to write ", self.to),
        ] {
            let mut one = end & 0xffff_ffff | 5 << 32;
            let at_once = [0u64; 2];
            must(call(
                PPOLL,
                [&raw mut one as u64, 1, at_once.as_ptr() as u64],
            ));
            say(words, (one >> 48) as i64)
        }
    }
    /// What one `read` after the other gets, until there is nothing.
    fn empties(self, most: u64) {
        loop {
            let some = self.takes(most);
            say(b"    read ", some);
            if some <= 0 {
                break;
            }
        }
    }
}
/// Whether it says `O_DIRECT`.
fn is_direct(end: u64) -> i64 {
    (must(call(FCNTL, [end, F_GETFL])) & O_DIRECT != 0).into()
}
fn sets(end: u64, flags: u64) -> i64 {
    call(FCNTL, [end, F_SETFL, flags | O_NONBLOCK])
}

fn flags() {
    title(b"pipe2 with O_DIRECT:");
    let it = pipe(O_DIRECT);
    say(b"  the reader says so ", is_direct(it.from));
    say(b"  the writer says so ", is_direct(it.to));
    it.closes();
    let mut ends = [0u32; 2];
    say(
        b"  with O_APPEND too ",
        call(PIPE2, [ends.as_mut_ptr() as u64, O_DIRECT | O_APPEND]),
    );
    title(b"fcntl sets it at both ends of another one:");
    let it = pipe(0);
    for end in [it.from, it.to] {
        say(b"  before ", is_direct(end));
        say(b"  it sets ", sets(end, O_DIRECT));
        say(b"  after ", is_direct(end));
    }
    it.closes()
}
fn reads() {
    title(b"packets of 3 and 4 bytes:");
    let it = pipe(O_DIRECT);
    for bytes in [3, 4] {
        must(it.puts(bytes));
    }
    say(b"  so many are in it ", it.inside());
    it.signs();
    title(b"  a read with room for more:");
    it.empties(100);
    title(b"  a read for 2 bytes of each:");
    for bytes in [3, 4] {
        must(it.puts(bytes));
    }
    say(b"    read ", it.takes(2));
    say(b"    so many are left ", it.inside());
    it.empties(2);
    title(b"  a read for none:");
    must(it.puts(3));
    say(b"    read ", it.takes(0));
    say(b"    so many are left ", it.inside());
    title(b"  into two places, of 2 bytes and of 100:");
    must(it.puts(5));
    for _ in 0..2 {
        let to = &raw mut TO as u64;
        let places = [[to, 2], [to + 50, 100]];
        say(
            b"    readv ",
            call(READV, [it.from, places.as_ptr() as u64, 2]),
        );
    }
    title(b"  a write of nothing:");
    say(b"    write ", it.puts(0));
    it.signs();
    title(b"  a write from two places is one:");
    let from = FROM.as_ptr() as u64;
    let places = [[from, 2], [from, 4]];
    say(
        b"    writev ",
        call(WRITEV, [it.to, places.as_ptr() as u64, 2]),
    );
    it.empties(100);
    it.closes()
}
fn long_ones() {
    let it = pipe(O_DIRECT);
    for (words, bytes) in [
        (&b"a page:"[..], P),
        (b"a page and 5 bytes:", P + 5),
        (b"two pages and 5 bytes:", 2 * P + 5),
    ] {
        title(words);
        say(b"  write ", it.puts(bytes));
        say(b"  so many are in it ", it.inside());
        it.empties(4 * P)
    }
    title(b"a page and 5 bytes, read for 100:");
    must(it.puts(P + 5));
    it.empties(100);
    it.closes()
}
/// One byte in each, until there is no room.
fn full() {
    for (words, how) in [
        (&b"bytes, one by one:"[..], 0),
        (b"packets of a byte:", O_DIRECT),
    ] {
        title(words);
        let it = pipe(how);
        let mut fit = 0;
        let full = loop {
            match it.puts(1) {
                1 => fit += 1,
                why => break why,
            }
        };
        say(b"  so many fit ", fit);
        say(b"  and the next one ", full);
        it.signs();
        must(it.takes(1));
        title(b"  one read for a byte:");
        it.signs();
        it.closes()
    }
    title(b"a long write into a pipe with room for two more:");
    let it = pipe(O_DIRECT);
    for _ in 0..14 {
        must(it.puts(1));
    }
    say(
        b"  write of a page and a byte more than it ",
        it.puts(2 * P + 1),
    );
    say(b"  so many are in it ", it.inside());
    it.closes();
    title(b"a smaller pipe:");
    let it = pipe(O_DIRECT);
    for bytes in [3, 4, 5] {
        must(it.puts(bytes));
    }
    let shrinks = |to| call(FCNTL, [it.to, F_SETPIPE_SZ, to]);
    say(b"  with room for two ", shrinks(2 * P));
    say(b"  with room for four ", shrinks(4 * P));
    it.empties(100);
    it.closes()
}
/// Bytes and packets in one pipe, in the order in which they were written. A number below 0 is a packet.
fn mixed() {
    const PAGE_OF: i64 = P as i64;
    for (words, all) in [
        (&b"2 bytes, and a packet of 3:"[..], &[2, -3][..]),
        (b"a packet of 3, and 4 bytes:", &[-3, 4]),
        (b"a packet of 3, 4 bytes, and a packet of 5:", &[-3, 4, -5]),
        (
            b"a packet of 3, 4 bytes twice, and a packet of 5:",
            &[-3, 4, 4, -5],
        ),
        (
            b"a page of bytes, a packet of 3, and 4 bytes:",
            &[PAGE_OF, -3, 4],
        ),
        (
            b"two pages of bytes, and two packets of 3:",
            &[2 * PAGE_OF, -3, -3],
        ),
        (
            b"2 bytes, and a packet of a page and 5 bytes:",
            &[2, -PAGE_OF - 5],
        ),
        (b"2 bytes, and a packet of a page:", &[2, -PAGE_OF]),
    ] {
        title(words);
        for (words, most) in [
            (&b"  for all:"[..], 4 * P),
            (b"  for 4 at most, once, and then for all:", 4),
        ] {
            title(words);
            let it = pipe(0);
            for bytes in all {
                must(sets(it.to, if *bytes < 0 { O_DIRECT } else { 0 }));
                must(it.puts(bytes.unsigned_abs()));
            }
            if most == 4 {
                say(b"    read ", it.takes(most));
                say(b"    so many are left ", it.inside())
            }
            it.empties(4 * P);
            it.closes()
        }
    }
    title(b"only the reader has it:");
    let it = pipe(0);
    must(sets(it.from, O_DIRECT));
    for bytes in [2, 3] {
        must(it.puts(bytes));
    }
    it.empties(100);
    title(b"the writer had it, and has it no more as somebody reads:");
    must(sets(it.to, O_DIRECT));
    for bytes in [2, 3] {
        must(it.puts(bytes));
    }
    must(sets(it.to, 0));
    must(sets(it.from, 0));
    it.empties(100);
    it.closes()
}
/// Memory that ends in the middle: two pages, and nobody has the second one.
fn faults() {
    let pages = must(call(MMAP, [0, 2 * P, 3, 0x22, u64::MAX, 0]));
    must(call(MUNMAP, [pages + P, P]));
    let end = pages + P;
    let it = pipe(O_DIRECT);
    title(b"a packet of 5 bytes, into memory");
    for (words, at) in [
        (&b"  that isn't there:"[..], NOWHERE),
        (b"  that ends after 2:", end - 2),
    ] {
        title(words);
        for bytes in [5, 3] {
            must(it.puts(bytes));
        }
        say(b"    read ", call(READ, [it.from, at, 5]));
        say(b"    so many are left ", it.inside());
        it.empties(100)
    }
    title(b"  that ends after 2, with a place before it:");
    for bytes in [5, 3] {
        must(it.puts(bytes));
    }
    let places = [[pages, 2], [NOWHERE, 3]];
    say(
        b"    readv ",
        call(READV, [it.from, places.as_ptr() as u64, 2]),
    );
    say(b"    so many are left ", it.inside());
    it.empties(100);
    title(b"from memory that ends after 2:");
    say(b"  write ", call(WRITE, [it.to, end - 2, 5]));
    say(b"  so many are in it ", it.inside());
    it.closes()
}

pub fn main(_: Start) {
    flags();
    reads();
    long_ones();
    full();
    mixed();
    faults()
}
