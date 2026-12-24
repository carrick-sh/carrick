#![no_std]
#![no_main]

//! getrandom(2): each flag, how many bytes come for each length and where they go, and what a program hears that gives a wrong flag
//! or a wrong address. The page doesn't say which of the two mistakes wins, nor what a buffer gets that ends in a hole. Real Linux has
//! answered both. It has also outgrown the page's two largest lengths, 512 bytes and 32 MiB less one.
//!
//! What came is random if no 16 bytes of it came twice, and none of them are as before. Neither happens by chance.
//!
//! EAGAIN isn't here, because it needs a machine that has just started, and EINTR needs a signal.

mod shared;
use shared::*;

const GRND_NONBLOCK: u64 = 1;
const GRND_RANDOM: u64 = 2;
/// Linux has no such flag.
const WRONG: u64 = 1 << 31;
/// The page says that one call gives a byte less.
const MOST: usize = 32 << 20;

static mut MEMORY: Memory<{ MOST + 2 * PAGE }> = Memory([0; MOST + 2 * PAGE]);
/// It ends with a page, and behind that there is a hole.
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}
fn getrandom(to: u64, len: u64, flags: u64) -> i64 {
    call(GETRANDOM, [to, len, flags])
}
fn into(bytes: &mut [u8], flags: u64) -> i64 {
    getrandom(bytes.as_mut_ptr() as u64, bytes.len() as u64, flags)
}
/// How many pieces of 16 bytes there are twice, and how many are as before. It leaves them in another order.
fn say_random(bytes: &mut [u8]) {
    let pieces = bytes.as_chunks_mut::<16>().0;
    let old = pieces.iter().filter(|piece| **piece == [OLD; 16]).count();
    pieces.sort_unstable_by_key(|piece| u128::from_ne_bytes(*piece));
    let twice = pieces.windows(2).filter(|two| two[0] == two[1]).count();
    say(b"    pieces that came twice ", twice as i64);
    say(b"    pieces that are as before ", old as i64);
}

fn flags() {
    title(b"4096 bytes, and the flags");
    // The page has a name for the first two bits only.
    for flags in 0..8 {
        let mut bytes = [OLD; PAGE];
        say(b"  flags ", flags as i64);
        let answer = into(&mut bytes, flags);
        say(b"    came ", answer);
        if answer < 0 {
            say(b"    changed ", changed(&bytes));
        } else {
            say_random(&mut bytes);
        }
    }
    let mut bytes = [OLD; 64];
    for bit in 3..34 {
        say(b"  bit ", bit);
        say(b"    alone ", into(&mut bytes, 1 << bit));
        say(
            b"    with GRND_RANDOM ",
            into(&mut bytes, 1 << bit | GRND_RANDOM),
        );
        let both = GRND_RANDOM | GRND_NONBLOCK;
        say(b"    with both ", into(&mut bytes, 1 << bit | both));
    }
    // Linux looks only at the lower half, so the last two came.
    bytes.fill(OLD);
    into(&mut bytes, WRONG);
    say(b"  changed by a call with a wrong flag ", changed(&bytes));
}
/// The place for the bytes has another page on each side, and begins with an odd address.
fn length(len: usize, flags: u64) {
    const FIRST: usize = 2049;
    let behind = FIRST + len..FIRST + len + 1024;
    memory()[..behind.end].fill(OLD);
    say(b"  asked for ", len as i64);
    say(b"    came ", into(&mut memory()[FIRST..][..len], flags));
    let beside = changed(&memory()[..FIRST]) + changed(&memory()[behind]);
    say(b"    changed beside it ", beside);
    say_random(&mut memory()[FIRST..][..len]);
}
fn lengths() {
    for flags in [0, GRND_RANDOM] {
        say(b"lengths, with the flags ", flags as i64);
        for len in [0, 1, 7, 256, 257, 512, 513, PAGE, 1 << 20] {
            length(len, flags)
        }
    }
    title(b"more than the page says that one call gives");
    length(MOST, 0);
}
/// One byte in 256 is what it was before, by chance. In 64 draws, that can't be so each time.
fn each_byte_is_new() {
    for len in [1, 256, 3000] {
        let mut fresh = [false; 3000];
        for _ in 0..64 {
            let bytes = &mut memory()[..len];
            bytes.fill(OLD);
            must(into(bytes, 0));
            for (fresh, byte) in fresh.iter_mut().zip(bytes) {
                *fresh |= *byte != OLD;
            }
        }
        say(b"bytes that a call has to fill ", len as i64);
        let filled = fresh.iter().filter(|fresh| **fresh).count();
        say(b"  and that it fills ", filled as i64);
    }
}
/// The answer as one number. 8 bytes don't come twice by chance either.
fn draw() -> i64 {
    let mut number = [0; 8];
    must(into(&mut number, 0));
    i64::from_ne_bytes(number)
}
fn nobody_gets_the_same() {
    say(b"two draws are the same ", (draw() == draw()).into());
    let drawn = Pipe::new();
    let child = fork();
    let mine = draw();
    if child == 0 {
        drawn.writer().give(mine);
        exit(0)
    }
    let its = drawn.reader().take();
    ended(child, 0);
    say(
        b"a parent and its child draw the same ",
        (mine == its).into(),
    );
}
fn wrong_places() {
    let hole = memory().as_ptr_range().end as u64;
    for (words, to) in [
        (&b"to address 0"[..], 0),
        (b"to nowhere", NOWHERE),
        (b"to a hole", hole),
        (b"to the last address", u64::MAX),
        (b"to the kernel's memory", KERNELS),
        (
            b"to memory that may only be read",
            READ_ONLY.as_ptr() as u64,
        ),
        (b"to the program's code", main as *const () as u64),
    ] {
        title(words);
        say(b"  a byte ", getrandom(to, 1, 0));
        say(b"  a byte, GRND_RANDOM ", getrandom(to, 1, GRND_RANDOM));
        say(b"  nothing ", getrandom(to, 0, 0));
        say(b"  a byte, a wrong flag ", getrandom(to, 1, WRONG));
        say(b"  nothing, a wrong flag ", getrandom(to, 0, WRONG));
    }
    say(
        b"changed where one may only read ",
        changed_where_one_may_only_read(),
    );
}
/// Nobody can have a buffer of all these lengths. So it ends in a hole.
///
/// The hole is behind a whole page. Behind an odd number of bytes, a kernel for arm64 may give a few fewer than there is room for, and
/// how many is its own business: `docs/linux.md`.
fn too_long() {
    let hole = memory().as_ptr_range().end as u64;
    title(b"a hole behind 4096 bytes");
    for (words, len) in [
        (&b"  asked for 4096, came "[..], PAGE as u64),
        (b"  for one more ", PAGE as u64 + 1),
        (b"  for 2^31 - 1 ", i32::MAX as u64),
        (b"  for 2^31 ", 1 << 31),
        (b"  for 2^32 ", 1 << 32),
        (b"  for 2^63 - 1 ", i64::MAX as u64),
        (b"  for 2^63 ", 1 << 63),
        (b"  for 2^64 - 1 ", u64::MAX),
    ] {
        memory()[MOST..].fill(OLD);
        say(words, getrandom(hole - PAGE as u64, len, 0));
        let (before, last) = memory()[MOST..].split_at_mut(PAGE);
        say_random(last);
        say(b"    changed before them ", changed(before));
    }
}

fn main(_: Start) {
    flags();
    lengths();
    each_byte_is_new();
    nobody_gets_the_same();
    wrong_places();
    too_long();
}
